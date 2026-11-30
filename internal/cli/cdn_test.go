package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"webscan/internal/cli"
	"webscan/internal/detect"
	"webscan/internal/output"
)

func TestCDNCoverageThroughCLI(t *testing.T) {
	engine, err := detect.LoadBundled()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, id, display, header, value, rule string
		status                                 int
		redirect                               bool
	}{
		{"cloudflare", "cloudflare", "Cloudflare", "CF-Ray", "230b030023ae2822-SJC", "ray-header", 200, false},
		{"cloudfront-error", "cloudfront", "Amazon CloudFront", "Via", "1.1 fixture123.cloudfront.net (CloudFront)", "via-header", 403, false},
		{"redirect-to-cloudfront", "cloudfront", "Amazon CloudFront", "Via", "1.1 fixture123.cloudfront.net (CloudFront)", "via-header", 200, true},
		{"redirect-without-final-evidence", "", "", "", "", "", 200, true},
		{"generic-forbidden", "", "", "", "", "", 403, false},
	} {
		for _, format := range []string{"terminal", "json"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					if r.URL.Path == "/start" {
						w.Header().Set("CF-Ray", "abcdef0123456789-LIS")
						http.Redirect(w, r, "/final", http.StatusFound)
						return
					}
					// Header evidence must work independently of HTML filtering.
					w.Header().Set("Content-Type", "text/plain")
					if tc.header != "" {
						w.Header().Set(tc.header, tc.value)
					}
					w.WriteHeader(tc.status)
					fmt.Fprint(w, `<script src="/asset.js"></script><a href="/other">fixture</a>`)
				}))
				defer server.Close()
				url := server.URL + "/final"
				wantRequests := int32(1)
				if tc.redirect {
					url = server.URL + "/start"
					wantRequests++
				}
				args := []string{"--no-color"}
				if format == "json" {
					args = append(args, "--json")
				}
				var stdout, stderr bytes.Buffer
				if code := cli.Run(append(args, url), &stdout, &stderr, "dev"); code != 0 || stderr.Len() != 0 {
					t.Fatalf("exit=%d stderr=%q", code, stderr.String())
				}
				if requests.Load() != wantRequests {
					t.Errorf("requests=%d, want only %d page/redirect requests", requests.Load(), wantRequests)
				}
				for _, raw := range []string{"230b030023ae2822-SJC", "abcdef0123456789-LIS", "fixture123.cloudfront.net"} {
					if strings.Contains(stdout.String(), raw) {
						t.Errorf("raw header value exposed: %s", raw)
					}
				}
				if format == "terminal" {
					if tc.id == "" {
						if !strings.Contains(stdout.String(), "No technologies detected.") {
							t.Fatalf("unexpected finding: %s", &stdout)
						}
					} else if !strings.Contains(stdout.String(), "✓ "+tc.display+" [CDN/edge]") || strings.Count(stdout.String(), "[CDN/edge]") != 1 {
						t.Fatalf("unexpected CDN output: %s", &stdout)
					}
					if tc.status == 403 && !strings.Contains(stdout.String(), "Findings describe the returned HTTP error page.") {
						t.Error("missing error-response scope")
					}
					return
				}
				var report output.Report
				if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
					t.Fatal(err)
				}
				wantScope := "final_response"
				if tc.status >= 400 {
					wantScope = "http_error_response"
				}
				if report.CatalogSize != engine.Len() || report.SchemaVersion != 1 || report.HTTPStatus != tc.status || report.ResponseScope != wantScope || len(report.Redirects) != int(wantRequests-1) {
					t.Errorf("unexpected report metadata: %+v", report)
				}
				if tc.id == "" {
					if report.Findings == nil || len(report.Findings) != 0 {
						t.Fatalf("want empty findings array, got %+v", report.Findings)
					}
					return
				}
				if len(report.Findings) != 1 || report.Findings[0].ID != tc.id || report.Findings[0].Category != "cdn" || report.Findings[0].State != "detected" {
					t.Fatalf("unexpected findings or capability inference: %+v", report.Findings)
				}
				evidence := report.Findings[0].Evidence
				// Report evidence preserves the loader's canonical header name.
				wantHeader := http.CanonicalHeaderKey(tc.header)
				if len(evidence) != 1 || evidence[0].RuleID != tc.rule || evidence[0].InferredFrom != "" || len(evidence[0].Signals) != 1 || evidence[0].Signals[0].Source != "header" || evidence[0].Signals[0].Name != wantHeader {
					t.Errorf("unexpected evidence: %+v", evidence)
				}
			})
		}
	}
}

func TestFastlyUsesFinalPageHeaders(t *testing.T) {
	const (
		nodes = "cache-lis4821-LIS, cache-mad-lemc7654321-MAD"
		timer = "S1796034567.123456,VS0,VE12"
	)
	for _, tc := range []struct {
		name                             string
		finalNodes, finalTimer, hopTimer bool
	}{
		{name: "final-header-pair", finalNodes: true, finalTimer: true},
		{name: "hop-and-asset-only", hopTimer: true},
		{name: "node-from-hop-and-timer-from-final", finalTimer: true},
		{name: "node-from-final-and-timer-from-asset", finalNodes: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case "/start":
					w.Header().Set("X-Served-By", nodes)
					if tc.hopTimer {
						w.Header().Set("X-Timer", timer)
					}
					http.Redirect(w, r, "/page", http.StatusFound)
				case "/page":
					w.Header().Set("Content-Type", "text/html")
					if tc.finalNodes {
						w.Header().Set("X-Served-By", nodes)
					}
					if tc.finalTimer {
						w.Header().Set("X-Timer", timer)
					}
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `<script src="/asset"></script>`)
				case "/asset":
					w.Header().Set("Content-Type", "application/javascript")
					w.Header().Set("X-Served-By", nodes)
					w.Header().Set("X-Timer", timer)
					fmt.Fprint(w, "void 0;")
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)
			var stdout, stderr bytes.Buffer
			if code := cli.Run([]string{"--json", "--assets", server.URL + "/start"}, &stdout, &stderr, "dev"); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit=%d stderr=%s", code, &stderr)
			}
			var report output.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 3 || report.HTTPStatus != 403 || report.ResponseScope != "http_error_response" || len(report.Redirects) != 1 ||
				report.Assets == nil || report.Assets.Collected != 1 {
				t.Fatalf("requests=%d report=%+v", requests.Load(), report)
			}
			wantFastly := tc.finalNodes && tc.finalTimer
			if wantFastly {
				if len(report.Findings) != 1 || report.Findings[0].ID != "fastly" || report.Findings[0].State != "detected" ||
					report.Findings[0].Category != "cdn" || len(report.Findings[0].Evidence) != 1 {
					t.Fatalf("unexpected findings: %+v", report.Findings)
				}
				e := report.Findings[0].Evidence[0]
				if e.RuleID != "served-by-timer-headers" || e.AssetURL != "" || len(e.Signals) != 2 ||
					e.Signals[0] != (output.Signal{Source: "header", Name: "X-Served-By"}) ||
					e.Signals[1] != (output.Signal{Source: "header", Name: "X-Timer"}) {
					t.Errorf("unexpected evidence: %+v", e)
				}
			} else if len(report.Findings) != 0 {
				t.Fatalf("found evidence outside the final response: %+v", report.Findings)
			}
			var terminal bytes.Buffer
			if err := output.Terminal(&terminal, report, false); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(terminal.String(), "✓ Fastly [CDN/edge]") != wantFastly {
				t.Errorf("unexpected terminal output: %s", &terminal)
			}
			for _, body := range []string{stdout.String(), terminal.String()} {
				for _, raw := range []string{"cache-lis4821-LIS", "cache-mad-lemc7654321-MAD", timer} {
					if strings.Contains(body, raw) {
						t.Errorf("raw header value exposed: %s", raw)
					}
				}
			}
		})
	}
}
