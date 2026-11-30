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

func TestLoadBalancerCookiesThroughCLI(t *testing.T) {
	engine, err := detect.LoadBundled()
	if err != nil {
		t.Fatal(err)
	}
	for _, tech := range []struct{ id, name, base, cors string }{
		{"aws-alb", "AWS Application Load Balancer", "AWSALB", "AWSALBCORS"},
		{"aws-clb", "AWS Classic Load Balancer", "AWSELB", "AWSELBCORS"},
		{"azure-application-gateway", "Azure Application Gateway", "ApplicationGatewayAffinity", "ApplicationGatewayAffinityCORS"},
	} {
		for _, tc := range []struct {
			name                string
			start, final, asset []string
			status              int
			want                bool
		}{
			{name: "pair", final: []string{tech.base, tech.cors}, status: 200, want: true},
			{name: "error-pair", final: []string{tech.base, tech.cors}, status: 403, want: true},
			{name: "duplicate-pair", final: []string{tech.base, tech.cors, tech.base}, status: 200, want: true},
			{name: "redirect-only", start: []string{tech.base, tech.cors}, status: 200},
			{name: "split-across-redirect", start: []string{tech.base}, final: []string{tech.cors}, status: 200},
			{name: "split-across-asset", final: []string{tech.base}, asset: []string{tech.cors}, status: 200},
			{name: "cookie-values-only", final: []string{"example"}, status: 200},
		} {
			for _, format := range []string{"terminal", "json"} {
				t.Run(tech.id+"/"+tc.name+"/"+format, func(t *testing.T) {
					var requests, replayed atomic.Int32
					// These deliberately contain marker names. Values must never
					// become detection inputs, report evidence, or replayed cookies.
					secret := "private-value-" + tech.base + "-" + tech.cors
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						requests.Add(1)
						if r.Header.Get("Cookie") != "" {
							replayed.Add(1)
						}
						var names []string
						switch r.URL.Path {
						case "/start":
							names = tc.start
						case "/final":
							names = tc.final
						case "/asset.js":
							names = tc.asset
						default:
							t.Errorf("unexpected request: %s", r.URL.Path)
							http.NotFound(w, r)
							return
						}
						for _, name := range names {
							http.SetCookie(w, &http.Cookie{Name: name, Value: secret, Path: "/"})
						}
						if r.URL.Path == "/start" {
							http.Redirect(w, r, "/final", http.StatusFound)
							return
						}
						if r.URL.Path == "/asset.js" {
							w.Header().Set("Content-Type", "application/javascript")
							fmt.Fprint(w, "void 0;")
							return
						}
						if tc.asset != nil {
							w.Header().Set("Content-Type", "text/html")
							w.WriteHeader(tc.status)
							fmt.Fprint(w, `<script src="/asset.js"></script>`)
							return
						}
						w.Header().Set("Content-Type", "text/plain")
						w.WriteHeader(tc.status)
						fmt.Fprint(w, tech.base+" "+tech.cors)
					}))
					defer server.Close()
					url, wantRedirects := server.URL+"/final", 0
					if tc.start != nil {
						url, wantRedirects = server.URL+"/start", 1
					}
					wantRequests := int32(1 + wantRedirects)
					args := []string{"--no-color"}
					if tc.asset != nil {
						args = append(args, "--assets")
						wantRequests++
					}
					if format == "json" {
						args = append(args, "--json")
					}
					var stdout, stderr bytes.Buffer
					if code := cli.Run(append(args, url), &stdout, &stderr, "dev"); code != 0 || stderr.Len() != 0 {
						t.Fatalf("exit=%d stderr=%q", code, stderr.String())
					}
					if requests.Load() != wantRequests || replayed.Load() != 0 {
						t.Errorf("requests=%d want=%d replayed=%d", requests.Load(), wantRequests, replayed.Load())
					}
					if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
						t.Error("cookie value exposed")
					}
					if format == "terminal" {
						want := "No technologies detected."
						if tc.want {
							want = "? " + tech.name + " [load balancer]"
						}
						if !strings.Contains(stdout.String(), want) {
							t.Fatalf("missing %q in %s", want, &stdout)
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
					if report.CatalogSize != engine.Len() || report.SchemaVersion != 1 || report.HTTPStatus != tc.status || report.ResponseScope != wantScope || len(report.Redirects) != wantRedirects {
						t.Errorf("unexpected metadata: %+v", report)
					}
					if tc.asset != nil && (report.Assets == nil || report.Assets.Collected != 1) {
						t.Errorf("expected a collected script, got %+v", report.Assets)
					}
					if !tc.want {
						if report.Findings == nil || len(report.Findings) != 0 {
							t.Fatalf("unexpected findings: %+v", report.Findings)
						}
						return
					}
					if len(report.Findings) != 1 || report.Findings[0].ID != tech.id || report.Findings[0].State != "inferred" || report.Findings[0].Category != "load_balancer" {
						t.Fatalf("unexpected findings: %+v", report.Findings)
					}
					evidence := report.Findings[0].Evidence
					if len(evidence) != 1 || evidence[0].RuleID != "stickiness-cookie-pair" || evidence[0].InferredFrom != "" || len(evidence[0].Signals) != 2 {
						t.Fatalf("unexpected evidence: %+v", evidence)
					}
					for _, signal := range evidence[0].Signals {
						if signal.Source != "cookie" || signal.Name != "" {
							t.Errorf("unexpected cookie signal: %+v", signal)
						}
					}
				})
			}
		}
	}
}
