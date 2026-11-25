package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"webscan/internal/cli"
	"webscan/internal/output"
)

func TestCLIAssetKindUsageErrorsBeforeNetwork(t *testing.T) {
	original := http.DefaultTransport
	transport := original.(*http.Transport).Clone()
	var connections atomic.Int32
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		connections.Add(1)
		return nil, errors.New("network forbidden for invalid asset filters")
	}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = original
		transport.CloseIdleConnections()
	})

	const target = "https://example.test"
	for _, args := range [][]string{
		{"--asset-kind", "js", target},
		{"--assets=false", "--asset-kind", "css", target},
		{"--assets", "--asset-kind=js"},
		{"--assets", "--asset-kind=js", target, target},
		{"--assets", "--asset-kind"},
		{"--assets", "--asset-kind=", target},
		{"--assets", "--asset-kind=JS", target},
		{"--assets", "--asset-kind=js,css", target},
		{"--assets", "--asset-kind=private-value", target},
		{"--assets", "--asset-kind=js", "--version"},
		{"--techs", "--asset-kind=css"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := cli.Run(args, &stdout, &stderr, "dev")
			if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "asset-kind") || strings.Contains(stderr.String(), "private-value") {
				t.Fatalf("exit=%d stdout=%q stderr=%q", code, &stdout, &stderr)
			}
		})
	}
	if connections.Load() != 0 {
		t.Errorf("invalid filters attempted %d connections", connections.Load())
	}
}

func TestCLIAssetKindSelection(t *testing.T) {
	style, err := os.ReadFile("../detect/testdata/coverage/tailwind-3.4.css")
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile("../detect/testdata/coverage/alpine-core.min.js")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		filter                   string
		requests, findings       []string
		originScripts, originCSS int
	}{
		{"", []string{"/style1", "/style2", "/style3", "/style4", "/style5"}, []string{"nginx", "tailwindcss"}, 1, 1},
		{"js", []string{"cdn:/core?private-token", "/helper"}, []string{"alpinejs", "nginx"}, 1, 0},
		{"css", []string{"/style1", "/style2", "/style3", "/style4", "/style5"}, []string{"nginx", "tailwindcss"}, 0, 1},
	} {
		name := tc.filter
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			record := func(path string) {
				mu.Lock()
				defer mu.Unlock()
				requests = append(requests, path)
			}
			excluded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("requested an excluded origin: %s", r.RequestURI)
				http.NotFound(w, r)
			}))
			t.Cleanup(excluded.Close)
			cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				record("cdn:" + r.RequestURI)
				w.Header().Set("Content-Type", "application/javascript")
				w.Write(script)
			}))
			t.Cleanup(cdn.Close)
			page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				record(r.RequestURI)
				switch r.URL.Path {
				case "/":
					w.Header().Set("Content-Type", "text/html")
					w.Header().Set("Server", "nginx")
					fmt.Fprintf(w, "<!doctype html><style>%s</style>", style)
					for i := 1; i <= 5; i++ {
						fmt.Fprintf(w, `<link rel="stylesheet" href="/style%d">`, i)
					}
					fmt.Fprintf(w, `<script src="%s/core?private-token"></script><script src="/helper"></script>`, cdn.URL)
					fmt.Fprintf(w, `<script src="%[1]s/blocked-js"></script><link rel="stylesheet" href="%[1]s/blocked-css">`, excluded.URL)
				case "/style1":
					w.Header().Set("Content-Type", "text/css")
					w.Write(style)
				case "/style2", "/style3", "/style4", "/style5":
					w.Header().Set("Content-Type", "text/css")
					fmt.Fprint(w, "p { color: black; }")
				case "/helper":
					w.Header().Set("Content-Type", "application/javascript")
					fmt.Fprint(w, "void 0;")
				default:
					t.Errorf("unexpected request: %s", r.RequestURI)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(page.Close)

			args := []string{"--assets", "--asset-origin", cdn.URL, "--json", "--redact-query"}
			if tc.filter != "" {
				args = append(args, "--asset-kind", tc.filter)
			}
			var stdout, stderr bytes.Buffer
			if code := cli.Run(append(args, page.URL), &stdout, &stderr, "dev"); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit=%d stderr=%q", code, &stderr)
			}
			mu.Lock()
			visited := slices.Clone(requests)
			mu.Unlock()
			if want := append([]string{"/"}, tc.requests...); !slices.Equal(visited, want) {
				t.Errorf("requests=%v want=%v", visited, want)
			}
			if strings.Contains(stdout.String(), "private-token") {
				t.Error("report exposed the asset query")
			}
			if strings.Contains(stdout.String(), `"kind_filter"`) != (tc.filter != "") {
				t.Error("kind_filter should appear only when explicitly selected")
			}
			var report output.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			wantStatus, wantReason := "complete", ""
			if tc.filter == "" {
				wantStatus, wantReason = "incomplete", "reference_limit"
			}
			a := report.Assets
			if a == nil || a.KindFilter != tc.filter || a.Status != wantStatus || a.Reason != wantReason || a.Truncated != (tc.filter == "") || a.Attempted != len(tc.requests) || a.Collected != a.Attempted || len(a.Items) != a.Attempted {
				t.Fatalf("assets=%+v", a)
			}
			wantOrigin := output.ExternalOrigin{Origin: excluded.URL, Scripts: tc.originScripts, Stylesheets: tc.originCSS}
			if !slices.Equal(a.ExternalOrigins, []output.ExternalOrigin{wantOrigin}) || a.SkippedDeclarations != tc.originScripts+tc.originCSS {
				t.Errorf("skipped declarations=%d origins=%+v", a.SkippedDeclarations, a.ExternalOrigins)
			}
			wantInline, inlineStatus, inlineReason := 1, "complete", ""
			if tc.filter == "js" {
				wantInline, inlineStatus, inlineReason = 0, "skipped", "asset_kind_filter"
			}
			if a.InlineCSS.Seen != wantInline || a.InlineCSS.Collected != wantInline || a.InlineCSS.Status != inlineStatus || a.InlineCSS.Reason != inlineReason {
				t.Errorf("inline CSS=%+v", a.InlineCSS)
			}

			var ids []string
			for _, f := range report.Findings {
				ids = append(ids, f.ID)
				switch f.ID {
				case "alpinejs":
					if len(f.Evidence) != 1 || f.Evidence[0].AssetURL != cdn.URL+"/core?[redacted]" {
						t.Errorf("Alpine.js evidence=%+v", f.Evidence)
					}
				case "tailwindcss":
					if len(f.Evidence) != 2 || f.Evidence[0].AssetURL != page.URL+"/style1" || f.Evidence[1].StyleBlock != 1 {
						t.Errorf("Tailwind CSS evidence=%+v", f.Evidence)
					}
				}
			}
			if !slices.Equal(ids, tc.findings) {
				t.Errorf("findings=%v want=%v", ids, tc.findings)
			}

			var terminal bytes.Buffer
			if err := output.Terminal(&terminal, report, false); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(terminal.String(), "Asset kind filter: "+tc.filter); got != (tc.filter != "") {
				t.Errorf("unexpected filter display: %s", &terminal)
			}
		})
	}
}
