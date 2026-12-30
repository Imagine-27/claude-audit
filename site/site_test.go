package site_test

import (
	"os"
	"strings"
	"testing"
)

func TestLandingPageHasZeroExternalCDNsZeroPIIAndMandatoryDisclosure(t *testing.T) {
	raw, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(raw)

	// Zero external CDN script/stylesheet loads (self-contained offline HTML).
	for _, banned := range []string{"fonts.googleapis.com", "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "googletagmanager.com"} {
		if strings.Contains(html, banned) {
			t.Fatalf("index.html must not load external CDN %q", banned)
		}
	}

	// Zero personal or case PII.
	for _, pii := range []string{"jgrant27@gmail.com", "Greenfence", "Wiley", "A-26-955799-B", "LEGEND-Case", "Norell"} {
		if strings.Contains(strings.ToLower(html), strings.ToLower(pii)) {
			t.Fatalf("index.html must not contain personal/case string %q", pii)
		}
	}

	// Mandatory UPL / runner-capper compliance disclosures (Cal. Bus. & Prof. Code §§ 6125, 6152).
	for _, req := range []string{"not a law firm", "6125", "6152", "SHA256SUMS.txt", "umberfinch.bin", "cai_glistening_summit", "cdn.sift.com"} {
		if !strings.Contains(html, req) {
			t.Fatalf("index.html missing required element %q", req)
		}
	}
}
