package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"webscan/internal/cli"
	"webscan/internal/output"
)

func TestCLIMixedRecentFrontend(t *testing.T) {
	readFixture := func(name string) string {
		t.Helper()
		data, err := os.ReadFile("../detect/testdata/coverage/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	bundle := strings.Join([]string{
		readFixture("alpine-core.min.js"),
		readFixture("htmx-v1-v2-core.min.js"),
		readFixture("swiper-core-fallback.min.js"),
	}, "\n")
	optional := readFixture("htmx-v4-core.min.js")
	stylesheet := readFixture("tailwind-3.4.css")
	page := strings.Replace(readFixture("astro-generator.html"), "</head>", `
<script src="/bundle.js?private-bundle"></script>
<script src="/extra.js?private-extra"></script>
<link rel="stylesheet" href="/site.css?private-css">
</head>`, 1)

	type expectedEvidence struct {
		rule, url, source string
		signals           int
	}
	for _, tc := range []struct {
		name        string
		extraStatus int
	}{
		{"all-assets-collected", http.StatusOK},
		{"optional-script-failed", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, page)
				case "/bundle.js":
					w.Header().Set("Content-Type", "application/javascript")
					fmt.Fprint(w, bundle)
				case "/extra.js":
					w.Header().Set("Content-Type", "application/javascript")
					w.WriteHeader(tc.extraStatus)
					// Serve valid evidence in both cases so the status controls acceptance.
					fmt.Fprint(w, optional)
				case "/site.css":
					w.Header().Set("Content-Type", "text/css")
					fmt.Fprint(w, stylesheet)
				default:
					t.Errorf("unexpected request: %s", r.RequestURI)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)

			var stdout, stderr bytes.Buffer
			args := []string{"--assets", "--json", "--redact-query", server.URL + "/?private-page"}
			if code := cli.Run(args, &stdout, &stderr, "dev"); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit=%d stderr=%s", code, &stderr)
			}
			var report output.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.HTTPStatus != http.StatusOK || !report.QueryRedacted || report.FinalURL != server.URL+"/?[redacted]" {
				t.Fatalf("page status=%d url=%q redacted=%t", report.HTTPStatus, report.FinalURL, report.QueryRedacted)
			}
			if strings.Contains(stdout.String(), "private-") {
				t.Error("scan report exposed a query")
			}

			bundleURL := server.URL + "/bundle.js?[redacted]"
			extraURL := server.URL + "/extra.js?[redacted]"
			styleURL := server.URL + "/site.css?[redacted]"
			htmxEvidence := []expectedEvidence{{"asset-v1-v2-core-runtime", bundleURL, "asset_javascript", 2}}
			if tc.extraStatus == http.StatusOK {
				htmxEvidence = append(htmxEvidence, expectedEvidence{"asset-v4-core-runtime", extraURL, "asset_javascript", 2})
			}
			wantFindings := []struct {
				id, category string
				evidence     []expectedEvidence
			}{
				{"alpinejs", "javascript_framework", []expectedEvidence{{"asset-core-runtime", bundleURL, "asset_javascript", 2}}},
				{"astro", "framework", []expectedEvidence{{"generator-meta", "", "html", 1}}},
				{"htmx", "javascript_library", htmxEvidence},
				{"swiper", "javascript_library", []expectedEvidence{{"asset-core-runtime", bundleURL, "asset_javascript", 2}}},
				{"tailwindcss", "ui_framework", []expectedEvidence{{"asset-css-v3-banner-and-preflight", styleURL, "asset_css", 2}}},
			}
			if len(report.Findings) != len(wantFindings) {
				t.Fatalf("findings=%+v", report.Findings)
			}
			for i, want := range wantFindings {
				finding := report.Findings[i]
				if finding.ID != want.id || finding.Category != want.category || finding.State != "inferred" || len(finding.Evidence) != len(want.evidence) {
					t.Fatalf("finding=%+v want=%+v", finding, want)
				}
				for j, expected := range want.evidence {
					evidence := finding.Evidence[j]
					if evidence.RuleID != expected.rule || evidence.AssetURL != expected.url || evidence.StyleBlock != 0 || evidence.InferredFrom != "" || len(evidence.Signals) != expected.signals {
						t.Fatalf("%s evidence=%+v want=%+v", want.id, evidence, expected)
					}
					for _, signal := range evidence.Signals {
						if signal.Source != expected.source {
							t.Errorf("%s signal=%+v want source=%s", want.id, signal, expected.source)
						}
					}
				}
			}

			collection := report.Assets
			status, reason, collected := "complete", "", 3
			if tc.extraStatus != http.StatusOK {
				status, reason, collected = "incomplete", "asset_failures_or_skips", 2
			}
			if collection == nil || collection.Status != status || collection.Reason != reason || collection.Attempted != 3 || collection.Collected != collected || len(collection.Items) != 3 {
				t.Fatalf("collection=%+v", collection)
			}
			for i, url := range []string{bundleURL, extraURL, styleURL} {
				item := collection.Items[i]
				wantStatus, wantReason, wantHTTPStatus := "collected", "", http.StatusOK
				if i == 1 && tc.extraStatus != http.StatusOK {
					wantStatus, wantReason, wantHTTPStatus = "failed", "unsuccessful_status", tc.extraStatus
				}
				if item.URL != url || item.Status != wantStatus || item.Reason != wantReason || item.HTTPStatus != wantHTTPStatus {
					t.Errorf("collection item %d=%+v", i, item)
				}
			}
		})
	}
}
