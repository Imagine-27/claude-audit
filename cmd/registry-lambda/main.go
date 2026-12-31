package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxPayloadBytes = 4096

var allowedTiers = map[string]bool{
	"Claude Ultra ($250/mo App Store)": true,
	"Claude Max 20x ($200/mo)":         true,
	"Claude Max 5x ($100/mo)":          true,
	"Claude Pro ($20/mo)":              true,
	"API / Commercial":                 true,
}

var allowedFindings = map[string]bool{
	"opus56-threshold-drop":     true,
	"opus56-unasked-hold":       true,
	"opus56-mass-deletion":      true,
	"tracker-umber-finch":       true,
	"tracker-glistening-summit": true,
	"tracker-sift":              true,
}

// FunctionURLRequest models the AWS Lambda Function URL v2.0 request payload.
type FunctionURLRequest struct {
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded"`
	RequestContext  struct {
		HTTP struct {
			Method    string `json:"method"`
			Path      string `json:"path"`
			SourceIP  string `json:"sourceIp"`
			UserAgent string `json:"userAgent"`
		} `json:"http"`
	} `json:"requestContext"`
}

// FunctionURLResponse models the AWS Lambda Function URL v2.0 response payload.
type FunctionURLResponse struct {
	StatusCode int               `json:"statusCode"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
}

// SubmissionInput is the strict client JSON schema accepted from the registry form.
type SubmissionInput struct {
	SubmittedUTC        string   `json:"submitted_utc"`
	Email               string   `json:"email"`
	Tier                string   `json:"tier"`
	EstimatedSpendUSD   string   `json:"estimated_spend_usd"`
	LocalManifestSHA256 string   `json:"local_manifest_sha256"`
	Findings            []string `json:"findings"`
	Summary             string   `json:"summary"`
}

// StoredRecord is the append-only encrypted S3 record.
type StoredRecord struct {
	SchemaVersion       string   `json:"schema_version"`
	EntryID             string   `json:"entry_id"`
	EntrySHA256         string   `json:"entry_sha256"`
	ReceivedUTC         string   `json:"received_utc"`
	ClientSubmittedUTC  string   `json:"client_submitted_utc,omitempty"`
	Origin              string   `json:"origin,omitempty"`
	SourceIPHash        string   `json:"source_ip_hash,omitempty"`
	Email               string   `json:"email"`
	Tier                string   `json:"tier"`
	EstimatedSpendUSD   string   `json:"estimated_spend_usd,omitempty"`
	LocalManifestSHA256 string   `json:"local_manifest_sha256,omitempty"`
	Findings            []string `json:"findings"`
	Summary             string   `json:"summary,omitempty"`
}

// StoreNotifier abstracts S3 persistence and SES notification for unit testing.
type StoreNotifier interface {
	PutEntry(ctx context.Context, key string, data []byte) error
	SendReceiptNotice(ctx context.Context, key string, rec StoredRecord) error
}

// Config controls handler validation and storage behavior.
type Config struct {
	Bucket         string
	AllowedOrigins map[string]bool
	IPHashSalt     string
	Now            func() time.Time
	Backend        StoreNotifier
}

func defaultAllowedOrigins(csv string) map[string]bool {
	if strings.TrimSpace(csv) == "" {
		csv = "https://imagine-27.github.io,https://sgyal.ai,https://www.sgyal.ai"
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(csv, ",") {
		o := strings.TrimRight(strings.TrimSpace(part), "/")
		if o != "" {
			out[strings.ToLower(o)] = true
		}
	}
	return out
}

func headerValue(headers map[string]string, want string) string {
	wantLower := strings.ToLower(want)
	for k, v := range headers {
		if strings.ToLower(k) == wantLower {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func jsonResponse(code int, v any) FunctionURLResponse {
	b, _ := json.Marshal(v)
	return FunctionURLResponse{
		StatusCode: code,
		Headers: map[string]string{
			"Content-Type":  "application/json; charset=utf-8",
			"Cache-Control": "no-store",
		},
		Body: string(b),
	}
}

func validateAndNormalize(raw []byte, now time.Time, origin, sourceIP, salt string) (StoredRecord, string, error) {
	if len(raw) == 0 {
		return StoredRecord{}, "", errors.New("empty request body")
	}
	if len(raw) > maxPayloadBytes {
		return StoredRecord{}, "", fmt.Errorf("payload exceeds %d-byte limit", maxPayloadBytes)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in SubmissionInput
	if err := dec.Decode(&in); err != nil {
		return StoredRecord{}, "", fmt.Errorf("invalid JSON schema: %w", err)
	}
	if dec.More() {
		return StoredRecord{}, "", errors.New("trailing data after JSON object")
	}

	email := strings.TrimSpace(in.Email)
	if email == "" || len(email) > 254 || strings.ContainsAny(email, "\r\n\t ") {
		return StoredRecord{}, "", errors.New("valid contact email is required")
	}
	parsedAddr, err := mail.ParseAddress(email)
	if err != nil || parsedAddr.Address != email || !strings.Contains(email, "@") {
		return StoredRecord{}, "", errors.New("valid contact email is required")
	}

	tier := strings.TrimSpace(in.Tier)
	if !allowedTiers[tier] {
		return StoredRecord{}, "", errors.New("unsupported plan tier")
	}

	spend := strings.TrimSpace(in.EstimatedSpendUSD)
	if spend != "" {
		if len(spend) > 10 {
			return StoredRecord{}, "", errors.New("estimated_spend_usd out of range")
		}
		val, err := strconv.ParseFloat(spend, 64)
		if err != nil || val < 0 || val > 10000000 {
			return StoredRecord{}, "", errors.New("estimated_spend_usd must be a non-negative number")
		}
	}

	digest := strings.ToLower(strings.TrimSpace(in.LocalManifestSHA256))
	if digest != "" {
		if len(digest) != 64 {
			return StoredRecord{}, "", errors.New("local_manifest_sha256 must be a 64-character hex SHA-256 digest")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return StoredRecord{}, "", errors.New("local_manifest_sha256 must be valid hexadecimal")
		}
	}

	seenFindings := make(map[string]bool)
	findings := make([]string, 0, len(in.Findings))
	for _, f := range in.Findings {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !allowedFindings[f] {
			return StoredRecord{}, "", fmt.Errorf("unsupported finding flag: %s", f)
		}
		if !seenFindings[f] {
			seenFindings[f] = true
			findings = append(findings, f)
		}
	}

	summary := strings.TrimSpace(in.Summary)
	if len(summary) > 1500 {
		return StoredRecord{}, "", errors.New("summary exceeds 1500-character limit")
	}
	lowerSummary := strings.ToLower(summary)
	if strings.Contains(summary, "```") ||
		strings.Contains(lowerSummary, `"tool_use_id"`) ||
		strings.Contains(lowerSummary, `"parentuuid"`) ||
		strings.Contains(lowerSummary, "-----begin ") {
		return StoredRecord{}, "", errors.New("do not upload source code, private keys, or raw session transcripts")
	}

	clientUTC := strings.TrimSpace(in.SubmittedUTC)
	if len(clientUTC) > 64 {
		clientUTC = clientUTC[:64]
	}

	utcNow := now.UTC()
	receivedUTC := utcNow.Format(time.RFC3339Nano)

	var ipHash string
	if sourceIP != "" {
		h := sha256.Sum256([]byte(salt + ":" + sourceIP))
		ipHash = hex.EncodeToString(h[:8])
	}

	canonicalSeed := strings.Join([]string{
		receivedUTC,
		strings.ToLower(email),
		tier,
		spend,
		digest,
		strings.Join(findings, ","),
		summary,
	}, "\n")
	sum := sha256.Sum256([]byte(canonicalSeed))
	fullHash := hex.EncodeToString(sum[:])
	entryID := fmt.Sprintf("reg-%s-%s", utcNow.Format("20060102T150405Z"), fullHash[:12])
	s3Key := fmt.Sprintf("entries/%s/%s.json", utcNow.Format("2006/01/02"), entryID)

	rec := StoredRecord{
		SchemaVersion:       "claude-audit-registry.v1",
		EntryID:             entryID,
		EntrySHA256:         fullHash,
		ReceivedUTC:         receivedUTC,
		ClientSubmittedUTC:  clientUTC,
		Origin:              origin,
		SourceIPHash:        ipHash,
		Email:               email,
		Tier:                tier,
		EstimatedSpendUSD:   spend,
		LocalManifestSHA256: digest,
		Findings:            findings,
		Summary:             summary,
	}
	return rec, s3Key, nil
}

func handleInvocation(ctx context.Context, cfg Config, req FunctionURLRequest) FunctionURLResponse {
	method := strings.ToUpper(strings.TrimSpace(req.RequestContext.HTTP.Method))
	path := strings.TrimSpace(req.RequestContext.HTTP.Path)

	if method == http.MethodGet && (path == "/health" || path == "/healthz") {
		return jsonResponse(http.StatusOK, map[string]any{
			"ok":      true,
			"service": "claude-audit-registry",
		})
	}
	if method == http.MethodOptions {
		return FunctionURLResponse{StatusCode: http.StatusNoContent}
	}
	if method != http.MethodPost {
		return jsonResponse(http.StatusMethodNotAllowed, map[string]any{
			"ok":    false,
			"error": "method not allowed; use POST",
		})
	}

	origin := strings.TrimRight(strings.ToLower(headerValue(req.Headers, "origin")), "/")
	if origin != "" && !cfg.AllowedOrigins[origin] {
		return jsonResponse(http.StatusForbidden, map[string]any{
			"ok":    false,
			"error": "origin not permitted",
		})
	}

	var rawBody []byte
	if req.IsBase64Encoded {
		if len(req.Body) > maxPayloadBytes*2 {
			return jsonResponse(http.StatusRequestEntityTooLarge, map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("payload exceeds %d-byte limit", maxPayloadBytes),
			})
		}
		decoded, err := base64.StdEncoding.DecodeString(req.Body)
		if err != nil {
			return jsonResponse(http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "invalid base64 request body",
			})
		}
		rawBody = decoded
	} else {
		rawBody = []byte(req.Body)
	}

	if len(rawBody) > maxPayloadBytes {
		return jsonResponse(http.StatusRequestEntityTooLarge, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("payload exceeds %d-byte limit", maxPayloadBytes),
		})
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rec, key, err := validateAndNormalize(rawBody, nowFn(), origin, req.RequestContext.HTTP.SourceIP, cfg.IPHashSalt)
	if err != nil {
		return jsonResponse(http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
	}

	recordBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return jsonResponse(http.StatusInternalServerError, map[string]any{
			"ok":    false,
			"error": "failed to encode record",
		})
	}
	recordBytes = append(recordBytes, '\n')

	if err := cfg.Backend.PutEntry(ctx, key, recordBytes); err != nil {
		log.Printf("ERROR s3 put %s: %v", key, err)
		return jsonResponse(http.StatusInternalServerError, map[string]any{
			"ok":    false,
			"error": "storage write failed",
		})
	}

	notifySent := true
	if err := cfg.Backend.SendReceiptNotice(ctx, key, rec); err != nil {
		notifySent = false
		log.Printf("WARN ses notify %s: %v", rec.EntryID, err)
	}

	return jsonResponse(http.StatusCreated, map[string]any{
		"ok":           true,
		"entry_id":     rec.EntryID,
		"entry_sha256": rec.EntrySHA256,
		"received_utc": rec.ReceivedUTC,
		"notified":     notifySent,
	})
}

// AWSBackend implements StoreNotifier with pure Go stdlib SigV4 HTTP requests (zero external dependencies).
type AWSBackend struct {
	Region          string
	Bucket          string
	NotifyFrom      string
	NotifyFromFallb string
	NotifyTo        string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	HTTPClient      *http.Client
}

func (b *AWSBackend) PutEntry(ctx context.Context, key string, data []byte) error {
	escapedParts := strings.Split(key, "/")
	for i, p := range escapedParts {
		escapedParts[i] = url.PathEscape(p)
	}
	endpoint := fmt.Sprintf("https://%s.s3.%s.amazonaws.com/%s", b.Bucket, b.Region, strings.Join(escapedParts, "/"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-amz-server-side-encryption", "AES256")
	req.Header.Set("If-None-Match", "*") // Append-only immutability lock

	if err := b.signV4(req, "s3", data, time.Now().UTC()); err != nil {
		return err
	}
	resp, err := b.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return fmt.Errorf("s3 put status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
}

func (b *AWSBackend) SendReceiptNotice(ctx context.Context, key string, rec StoredRecord) error {
	if b.NotifyTo == "" || (b.NotifyFrom == "" && b.NotifyFromFallb == "") {
		return nil
	}
	subject := fmt.Sprintf("[claude-audit] Incident Registry %s (%s)", rec.EntryID, rec.Tier)
	bodyText := fmt.Sprintf(
		"Affected Developer & Subscriber Incident Registry Entry Recorded\n\n"+
			"Entry ID:       %s\n"+
			"Entry SHA-256:  %s\n"+
			"Received UTC:   %s\n"+
			"S3 URI:         s3://%s/%s\n"+
			"Contact Email:  %s\n"+
			"Plan Tier:      %s\n"+
			"Est. Paid USD:  %s\n"+
			"Manifest Hash:  %s\n"+
			"Findings (%d):   %s\n"+
			"Origin:         %s\n\n"+
			"Summary:\n%s\n",
		rec.EntryID,
		rec.EntrySHA256,
		rec.ReceivedUTC,
		b.Bucket,
		key,
		rec.Email,
		rec.Tier,
		rec.EstimatedSpendUSD,
		rec.LocalManifestSHA256,
		len(rec.Findings),
		strings.Join(rec.Findings, ", "),
		rec.Origin,
		rec.Summary,
	)

	fromPrimary := b.NotifyFrom
	if fromPrimary == "" {
		fromPrimary = b.NotifyFromFallb
	}
	err := b.sendSESEmail(ctx, fromPrimary, b.NotifyTo, rec.Email, subject, bodyText)
	if err != nil && b.NotifyFromFallb != "" && b.NotifyFromFallb != fromPrimary {
		return b.sendSESEmail(ctx, b.NotifyFromFallb, b.NotifyTo, rec.Email, subject, bodyText)
	}
	return err
}

func (b *AWSBackend) sendSESEmail(ctx context.Context, fromAddr, toAddr, replyTo, subject, bodyText string) error {
	payload := map[string]any{
		"FromEmailAddress": fromAddr,
		"Destination": map[string]any{
			"ToAddresses": []string{toAddr},
		},
		"ReplyToAddresses": []string{replyTo},
		"Content": map[string]any{
			"Simple": map[string]any{
				"Subject": map[string]string{
					"Data":    subject,
					"Charset": "UTF-8",
				},
				"Body": map[string]any{
					"Text": map[string]string{
						"Data":    bodyText,
						"Charset": "UTF-8",
					},
				},
			},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("https://email.%s.amazonaws.com/v2/email/outbound-emails", b.Region)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := b.signV4(req, "ses", raw, time.Now().UTC()); err != nil {
		return err
	}
	resp, err := b.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return fmt.Errorf("ses status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
}

func (b *AWSBackend) client() *http.Client {
	if b.HTTPClient != nil {
		return b.HTTPClient
	}
	return &http.Client{Timeout: 8 * time.Second}
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func (b *AWSBackend) signV4(req *http.Request, service string, payload []byte, now time.Time) error {
	if b.AccessKeyID == "" || b.SecretAccessKey == "" {
		return errors.New("missing AWS credentials in runtime environment")
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if b.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", b.SessionToken)
	}

	headerMap := make(map[string]string, len(req.Header)+1)
	var signedNames []string
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		headerMap[lk] = strings.TrimSpace(strings.Join(vals, ","))
		signedNames = append(signedNames, lk)
	}
	if _, ok := headerMap["host"]; !ok {
		headerMap["host"] = req.URL.Host
		signedNames = append(signedNames, "host")
	}
	sort.Strings(signedNames)

	var canonicalHeaders strings.Builder
	for _, name := range signedNames {
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headerMap[name])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(signedNames, ";")

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := req.URL.Query().Encode()

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	canonSum := sha256.Sum256([]byte(canonicalReq))
	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, b.Region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(canonSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+b.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, b.Region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		b.AccessKeyID,
		credentialScope,
		signedHeaders,
		signature,
	)
	req.Header.Set("Authorization", authHeader)
	return nil
}

func runLambdaLoop(cfg Config) error {
	runtimeAPI := os.Getenv("AWS_LAMBDA_RUNTIME_API")
	if runtimeAPI == "" {
		return errors.New("AWS_LAMBDA_RUNTIME_API is not set")
	}
	runtimeClient := &http.Client{Timeout: 0}
	nextURL := fmt.Sprintf("http://%s/2018-06-01/runtime/invocation/next", runtimeAPI)

	for {
		resp, err := runtimeClient.Get(nextURL)
		if err != nil {
			return fmt.Errorf("poll runtime api: %w", err)
		}
		reqID := resp.Header.Get("Lambda-Runtime-Aws-Request-Id")
		eventBytes, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("read runtime event: %w", err)
		}

		var fnReq FunctionURLRequest
		var fnResp FunctionURLResponse
		if err := json.Unmarshal(eventBytes, &fnReq); err != nil {
			fnResp = jsonResponse(http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "malformed invocation payload",
			})
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			fnResp = handleInvocation(ctx, cfg, fnReq)
			cancel()
		}

		outBytes, _ := json.Marshal(fnResp)
		replyURL := fmt.Sprintf("http://%s/2018-06-01/runtime/invocation/%s/response", runtimeAPI, reqID)
		replyResp, err := runtimeClient.Post(replyURL, "application/json", bytes.NewReader(outBytes))
		if err != nil {
			log.Printf("ERROR runtime response post %s: %v", reqID, err)
			continue
		}
		io.Copy(io.Discard, replyResp.Body)
		replyResp.Body.Close()
	}
}

func main() {
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "us-west-2"
	}
	bucket := os.Getenv("REGISTRY_BUCKET")
	if bucket == "" {
		log.Fatal("REGISTRY_BUCKET environment variable is required")
	}
	backend := &AWSBackend{
		Region:          region,
		Bucket:          bucket,
		NotifyFrom:      os.Getenv("NOTIFY_FROM"),
		NotifyFromFallb: os.Getenv("NOTIFY_FROM_FALLBACK"),
		NotifyTo:        os.Getenv("NOTIFY_TO"),
		AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
		SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
		SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
	}
	cfg := Config{
		Bucket:         bucket,
		AllowedOrigins: defaultAllowedOrigins(os.Getenv("ALLOWED_ORIGINS")),
		IPHashSalt:     os.Getenv("IP_HASH_SALT"),
		Now:            time.Now,
		Backend:        backend,
	}
	if err := runLambdaLoop(cfg); err != nil {
		log.Fatal(err)
	}
}
