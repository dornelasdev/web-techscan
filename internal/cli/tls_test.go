package cli_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"webscan/internal/cli"
	"webscan/internal/output"
)

func TestCLITLSReport(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	record := func(server string, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, server+r.URL.Path)
	}
	startTLS := func(version uint16, handler http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(handler)
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = &tls.Config{MinVersion: version, MaxVersion: version}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	hopMux := http.NewServeMux()
	hop := startTLS(tls.VersionTLS12, hopMux)
	final := startTLS(tls.VersionTLS13, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record("final", r)
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `<script src="%s/asset"></script>`, hop.URL)
	}))
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record("plain", r)
		w.Header().Set("Server", "nginx")
		fmt.Fprint(w, "plain response")
	}))
	t.Cleanup(plain.Close)
	hopMux.HandleFunc("/upgrade", func(w http.ResponseWriter, r *http.Request) {
		record("hop", r)
		http.Redirect(w, r, final.URL+"/final?token=private-final", http.StatusFound)
	})
	hopMux.HandleFunc("/downgrade", func(w http.ResponseWriter, r *http.Request) {
		record("hop", r)
		http.Redirect(w, r, plain.URL+"/plain", http.StatusFound)
	})
	hopMux.HandleFunc("/asset", func(w http.ResponseWriter, r *http.Request) {
		record("hop", r)
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "void 0;")
	})

	cert := final.Certificate()
	for _, tc := range []struct {
		name, url string
		flags     []string
		paths     []string
		wantTLS   bool
		terminal  bool
		untrusted bool
	}{
		{name: "default", url: final.URL + "/final", paths: []string{"final/final"}},
		{name: "terminal", url: final.URL + "/final", flags: []string{"--tls"}, paths: []string{"final/final"}, wantTLS: true, terminal: true},
		{name: "final-over-hop-and-asset", url: hop.URL + "/upgrade", flags: []string{"--tls", "--assets", "--asset-origin", hop.URL}, paths: []string{"hop/upgrade", "final/final", "hop/asset"}, wantTLS: true},
		{name: "plain-final-after-TLS", url: hop.URL + "/downgrade", flags: []string{"--tls", "--allow-http-downgrade"}, paths: []string{"hop/downgrade", "plain/plain"}},
		{name: "untrusted", url: final.URL + "/final", flags: []string{"--tls"}, untrusted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			requests = nil
			mu.Unlock()
			// Trust the test servers only. Keep certificate verification active.
			original := http.DefaultTransport
			transport := original.(*http.Transport).Clone()
			transport.Proxy = nil
			roots := x509.NewCertPool()
			if !tc.untrusted {
				roots.AddCert(cert)
				roots.AddCert(hop.Certificate())
			}
			transport.TLSClientConfig = &tls.Config{RootCAs: roots}
			http.DefaultTransport = transport
			t.Cleanup(func() {
				http.DefaultTransport = original
				transport.CloseIdleConnections()
			})

			args := append([]string{"--redact-query", "--no-color"}, tc.flags...)
			if !tc.terminal {
				args = append(args, "--json")
			}
			var stdout, stderr bytes.Buffer
			code := cli.Run(append(args, tc.url), &stdout, &stderr, "dev")
			mu.Lock()
			visited := slices.Clone(requests)
			mu.Unlock()
			if !slices.Equal(visited, tc.paths) {
				t.Errorf("requests=%v want=%v", visited, tc.paths)
			}
			if tc.untrusted {
				if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "TLS certificate verification failed") {
					t.Fatalf("exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
				}
				return
			}
			if code != 0 || stderr.Len() != 0 || strings.Contains(stdout.String(), "private-final") {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
			}
			if tc.terminal {
				for _, want := range []string{"TLS: TLS 1.3", "Certificate issuer: " + cert.Issuer.String(),
					"Certificate expires: " + cert.NotAfter.UTC().Format(time.RFC3339), "nginx [web server]"} {
					if !strings.Contains(stdout.String(), want) {
						t.Errorf("missing %q in %s", want, &stdout)
					}
				}
				return
			}
			var report output.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.SchemaVersion != 1 || len(report.Findings) != 1 || report.Findings[0].ID != "nginx" || report.Findings[0].State != "detected" {
				t.Fatalf("schema=%d findings=%+v", report.SchemaVersion, report.Findings)
			}
			if !tc.wantTLS {
				if report.TLS != nil || strings.Contains(stdout.String(), `"tls":`) {
					t.Errorf("unexpected TLS report: %s", &stdout)
				}
				return
			}
			if report.FinalURL != final.URL+"/final?[redacted]" || report.HTTPStatus != http.StatusForbidden ||
				report.Assets == nil || report.Assets.Collected != 1 {
				t.Fatalf("final page or asset evidence=%+v", report)
			}
			info := report.TLS
			if info == nil || info.Version != "TLS 1.3" || info.Issuer != cert.Issuer.String() || !info.NotAfter.Equal(cert.NotAfter) {
				t.Fatalf("TLS info=%+v", info)
			}
			var raw struct {
				TLS map[string]json.RawMessage `json:"tls"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			if len(raw.TLS) != 3 || raw.TLS["not_after"] == nil || raw.TLS["version"] == nil || raw.TLS["issuer"] == nil {
				t.Errorf("TLS should contain summary fields only, got %v", raw.TLS)
			}
		})
	}
}

func TestCLITLSRequiresScan(t *testing.T) {
	for _, args := range [][]string{{"--tls"}, {"--version", "--tls"}, {"--techs", "--tls=false"}} {
		var stdout, stderr bytes.Buffer
		if code := cli.Run(args, &stdout, &stderr, "dev"); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--tls") {
			t.Errorf("args=%v exit=%d stdout=%s stderr=%s", args, code, &stdout, &stderr)
		}
	}
}
