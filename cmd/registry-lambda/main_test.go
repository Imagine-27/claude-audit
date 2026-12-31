package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type memBackend struct {
	objects map[string][]byte
	notices []StoredRecord
}

func (m *memBackend) PutEntry(_ context.Context, key string, data []byte) error {
	if m.objects == nil {
		m.objects = make(map[string][]byte)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.objects[key] = cp
	return nil
}

func (m *memBackend) SendReceiptNotice(_ context.Context, _ string, rec StoredRecord) error {
	m.notices = append(m.notices, rec)
	return nil
}

func testConfig(mb *memBackend) Config {
	return Config{
		Bucket:         "test-registry-bucket",
		AllowedOrigins: defaultAllowedOrigins(""),
		IPHashSalt:     "unit-test-salt",
		Now: func() time.Time {
			return time.Date(2026, 12, 30, 23, 45, 0, 0, time.UTC)
		},
		Backend: mb,
	}
}

func makePostRequest(origin, body string) FunctionURLRequest {
	var req FunctionURLRequest
	req.RequestContext.HTTP.Method = "POST"
	req.RequestContext.HTTP.Path = "/"
	req.RequestContext.HTTP.SourceIP = "203.0.113.42"
	if origin != "" {
		req.Headers = map[string]string{"origin": origin}
	}
	req.Body = body
	return req
}

func TestHandleInvocationValidEntry(t *testing.T) {
	mb := &memBackend{}
	cfg := testConfig(mb)

	payload := map[string]any{
		"submitted_utc":         "2026-12-30T23:44:59Z",
		"email":                 "dev@example.com",
		"tier":                  "Claude Ultra ($250/mo App Store)",
		"estimated_spend_usd":   "1762",
		"local_manifest_sha256": "46277389a20e8de0e3e78c5211f731c1a846229c0e223ae1ef53be8bcb294616",
		"findings": []string{
			"opus56-threshold-drop",
			"opus56-unasked-hold",
			"opus56-mass-deletion",
			"tracker-umber-finch",
			"opus56-threshold-drop", // duplicate should be collapsed
		},
		"summary": "Verified threshold drops and unrequested ON HOLD edits; bundle frozen locally.",
	}
	raw, _ := json.Marshal(payload)

	resp := handleInvocation(context.Background(), cfg, makePostRequest("https://imagine-27.github.io", string(raw)))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", resp.StatusCode, resp.Body)
	}

	if len(mb.objects) != 1 {
		t.Fatalf("expected 1 stored S3 object, got %d", len(mb.objects))
	}
	if len(mb.notices) != 1 {
		t.Fatalf("expected 1 SES notice, got %d", len(mb.notices))
	}

	for key, val := range mb.objects {
		if !strings.HasPrefix(key, "entries/2026/12/30/reg-20261230T234500Z-") {
			t.Fatalf("unexpected S3 key format: %s", key)
		}
		var stored StoredRecord
		if err := json.Unmarshal(val, &stored); err != nil {
			t.Fatalf("unmarshal stored object: %v", err)
		}
		if len(stored.Findings) != 4 {
			t.Fatalf("expected deduplicated 4 findings, got %d", len(stored.Findings))
		}
		if stored.SourceIPHash == "" || stored.SourceIPHash == "203.0.113.42" {
			t.Fatalf("expected hashed source IP, got %q", stored.SourceIPHash)
		}
	}
}

func TestHandleInvocationRejectsUnauthorizedOrigin(t *testing.T) {
	mb := &memBackend{}
	cfg := testConfig(mb)

	resp := handleInvocation(context.Background(), cfg, makePostRequest("https://evil.example.org", `{"email":"a@b.com","tier":"Claude Pro ($20/mo)"}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %d", resp.StatusCode)
	}
	if len(mb.objects) != 0 {
		t.Fatalf("expected 0 stored objects on forbidden origin")
	}
}

func TestHandleInvocationRejectsOversizedAndCodeUploads(t *testing.T) {
	mb := &memBackend{}
	cfg := testConfig(mb)

	big := `{"email":"a@b.com","tier":"Claude Pro ($20/mo)","summary":"` + strings.Repeat("x", maxPayloadBytes) + `"}`
	resp := handleInvocation(context.Background(), cfg, makePostRequest("https://sgyal.ai", big))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Payload Too Large, got %d", resp.StatusCode)
	}

	codeAttempt := `{"email":"a@b.com","tier":"Claude Pro ($20/mo)","summary":"Here is code:\n` + "```go\\nfunc main(){}\\n```" + `"}`
	resp2 := handleInvocation(context.Background(), cfg, makePostRequest("https://sgyal.ai", codeAttempt))
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for code fence upload, got %d: %s", resp2.StatusCode, resp2.Body)
	}

	badDigest := `{"email":"a@b.com","tier":"Claude Pro ($20/mo)","local_manifest_sha256":"not-a-64-char-hex"}`
	resp3 := handleInvocation(context.Background(), cfg, makePostRequest("https://sgyal.ai", badDigest))
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for invalid sha256 digest, got %d", resp3.StatusCode)
	}

	unknownField := `{"email":"a@b.com","tier":"Claude Pro ($20/mo)","extra_secret":"nope"}`
	resp4 := handleInvocation(context.Background(), cfg, makePostRequest("https://sgyal.ai", unknownField))
	if resp4.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for unknown JSON field, got %d", resp4.StatusCode)
	}
}

func TestHandleInvocationBase64AndHealth(t *testing.T) {
	mb := &memBackend{}
	cfg := testConfig(mb)

	var healthReq FunctionURLRequest
	healthReq.RequestContext.HTTP.Method = "GET"
	healthReq.RequestContext.HTTP.Path = "/health"
	hResp := handleInvocation(context.Background(), cfg, healthReq)
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on /health, got %d", hResp.StatusCode)
	}

	b64Req := makePostRequest("https://www.sgyal.ai", base64.StdEncoding.EncodeToString([]byte(`{"email":"ok@sgyal.ai","tier":"API / Commercial"}`)))
	b64Req.IsBase64Encoded = true
	bResp := handleInvocation(context.Background(), cfg, b64Req)
	if bResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created on base64 body, got %d: %s", bResp.StatusCode, bResp.Body)
	}
}

func TestSigV4SigningHeaders(t *testing.T) {
	var capturedAuth, capturedSSE, capturedIfNoneMatch string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		capturedSSE = r.Header.Get("x-amz-server-side-encryption")
		capturedIfNoneMatch = r.Header.Get("If-None-Match")
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	b := &AWSBackend{
		Region:          "us-west-2",
		Bucket:          "bucket",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		SessionToken:    "AQoDYXdzEJr...",
		HTTPClient:      srv.Client(),
	}
	req, err := http.NewRequest(http.MethodPut, srv.URL+"/entries/2026/12/30/test.json", strings.NewReader(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-amz-server-side-encryption", "AES256")
	req.Header.Set("If-None-Match", "*")
	if err := b.signV4(req, "s3", []byte(`{"ok":true}`), time.Date(2026, 12, 30, 23, 45, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if !strings.HasPrefix(capturedAuth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261230/us-west-2/s3/aws4_request,") {
		t.Fatalf("unexpected SigV4 Authorization header: %s", capturedAuth)
	}
	if capturedSSE != "AES256" || capturedIfNoneMatch != "*" {
		t.Fatalf("missing encryption or append-only headers: sse=%q if-none-match=%q", capturedSSE, capturedIfNoneMatch)
	}
}

func TestAWSBackendPutEntryAndSendReceiptFallback(t *testing.T) {
	var s3Calls, sesCalls int
	var lastFrom string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPut {
			s3Calls++
			w.WriteHeader(http.StatusOK)
			return
		}
		sesCalls++
		var parsed map[string]any
		_ = json.Unmarshal(body, &parsed)
		lastFrom, _ = parsed["FromEmailAddress"].(string)
		if sesCalls == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"domain pending DKIM"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"MessageId":"msg-123"}`))
	}))
	defer srv.Close()

	// Route test requests to our local httptest TLS server via custom RoundTripper.
	targetURL := strings.TrimPrefix(srv.URL, "https://")
	baseTransport := srv.Client().Transport
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cp := req.Clone(req.Context())
		cp.URL.Host = targetURL
		return baseTransport.RoundTrip(cp)
	})

	b := &AWSBackend{
		Region:          "us-west-2",
		Bucket:          "registry-bucket",
		NotifyFrom:      "registry@sgyal.ai",
		NotifyFromFallb: "noreply@wtfglobal.co",
		NotifyTo:        "j@sgyal.com",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		HTTPClient:      &http.Client{Transport: rt},
	}

	if err := b.PutEntry(context.Background(), "entries/2026/12/30/reg-1.json", []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("PutEntry failed: %v", err)
	}
	rec := StoredRecord{
		EntryID:     "reg-1",
		EntrySHA256: strings.Repeat("a", 64),
		ReceivedUTC: "2026-12-30T23:45:00Z",
		Email:       "dev@example.com",
		Tier:        "Claude Pro ($20/mo)",
		Findings:    []string{"opus56-threshold-drop"},
		Summary:     "Threshold lowered.",
	}
	if err := b.SendReceiptNotice(context.Background(), "entries/2026/12/30/reg-1.json", rec); err != nil {
		t.Fatalf("SendReceiptNotice fallback failed: %v", err)
	}
	if s3Calls != 1 || sesCalls != 2 || lastFrom != "noreply@wtfglobal.co" {
		t.Fatalf("expected 1 s3 call and 2 ses calls ending on fallback, got s3=%d ses=%d from=%q", s3Calls, sesCalls, lastFrom)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRunLambdaLoopSingleCycle(t *testing.T) {
	mb := &memBackend{}
	cfg := testConfig(mb)

	var served bool
	var gotResp FunctionURLResponse
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/invocation/next") {
			if served {
				srv.CloseClientConnections()
				return
			}
			served = true
			w.Header().Set("Lambda-Runtime-Aws-Request-Id", "req-99")
			req := makePostRequest("https://sgyal.ai", `{"email":"loop@example.com","tier":"Claude Max 20x ($200/mo)","estimated_spend_usd":"400"}`)
			_ = json.NewEncoder(w).Encode(req)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/invocation/req-99/response") {
			_ = json.NewDecoder(r.Body).Decode(&gotResp)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	t.Setenv("AWS_LAMBDA_RUNTIME_API", strings.TrimPrefix(srv.URL, "http://"))
	_ = runLambdaLoop(cfg)
	if gotResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected runtime loop to post 201 Created, got %d: %s", gotResp.StatusCode, gotResp.Body)
	}
}

