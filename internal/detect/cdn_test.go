package detect_test

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"webscan/internal/detect"
)

func TestCDNHeaders(t *testing.T) {
	engine := bundledEngine(t)
	for _, tc := range []struct {
		id, header, rule   string
		positive, negative []string
	}{
		{"cloudflare", "CF-Ray", "ray-header",
			[]string{"230b030023ae2822-SJC", " ABCDEF0123456789-lis\t"},
			[]string{"", " ", "cloudflare", "230b030023ae2822", "230b030023ae282-SJC", "230b030023ae28222-SJC", "230b030023ae282g-SJC", "230b030023ae2822-SJ", "230b030023ae2822-SJC-extra", "prefix 230b030023ae2822-SJC", "230b030023ae2822-SJC\n", "230b030023ae2822-SJC, 230b030023ae2822-LIS"}},
		{"cloudfront", "Via", "via-header",
			[]string{"1.1 fixture123.cloudfront.net (CloudFront)", " 2 ABC123.CLOUDFRONT.NET\t(cloudfront) "},
			[]string{"", "1.1 proxy", "CloudFront", "1.1 fixture.cloudfront.net", "1.1 fixture.cloudfront.net (Other)", "1.1 fixture.cloudfront.net (CloudFrontish)", "1.1 fixture.cloudfront.net.example.test (CloudFront)", "1.1 fixture.notcloudfront.net (CloudFront)", "1.1 cloudfront.net (CloudFront)", "1.1 fixture.cloudfrontXnet (CloudFront)", "x fixture.cloudfront.net (CloudFront)", "1.1 fixture.cloudfront.net (CloudFront) extra", "1.1 proxy (example 1.1 fixture.cloudfront.net (CloudFront))", "1.1 fixture.cloudfront.net (CloudFront)\n",
				// Combined Via lists are deliberately outside this first rule.
				"1.1 proxy, 1.1 fixture.cloudfront.net (CloudFront)"}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			for _, value := range tc.positive {
				// Repeated fields still yield exactly one evidence entry.
				got := engine.Detect(detect.Input{Headers: http.Header{strings.ToLower(tc.header): {"unrelated", value, value}}})
				if len(got) != 1 || got[0].ID != tc.id || got[0].Category != detect.CDN || got[0].State != detect.Detected {
					t.Fatalf("header=%q findings=%+v, want only detected %s", value, got, tc.id)
				}
				evidence := got[0].Evidence
				// The loader stores header names in Go's canonical form.
				wantHeader := http.CanonicalHeaderKey(tc.header)
				if len(evidence) != 1 || evidence[0].RuleID != tc.rule || evidence[0].InferredFrom != "" || !reflect.DeepEqual(evidence[0].Signals, []detect.Signal{{Source: detect.Header, Name: wantHeader}}) {
					t.Fatalf("unexpected evidence: %+v", evidence)
				}
				if strings.Contains(evidence[0].Description, strings.TrimSpace(value)) {
					t.Error("evidence must not expose raw header values")
				}
			}
			for _, value := range tc.negative {
				if got := engine.Detect(detect.Input{Headers: http.Header{tc.header: {value}}}); len(got) != 0 {
					t.Errorf("near miss %q produced %+v", value, got)
				}
			}
			for _, input := range []detect.Input{
				{Headers: http.Header{"X-Example": {tc.positive[0]}}},
				{HTML: []byte(tc.header + ": " + tc.positive[0])},
				{CookieNames: []string{tc.positive[0]}},
			} {
				if got := engine.Detect(input); len(got) != 0 {
					t.Errorf("wrong signal location produced %+v", got)
				}
			}
		})
	}
}

func TestFastlyHeaderPair(t *testing.T) {
	engine := bundledEngine(t)
	const (
		legacy  = "cache-lis4821-LIS"
		current = "cache-mad-lemc7654321-MAD"
		timer   = "S1796034567.123456,VS0,VE12"
	)
	wantSignals := []detect.Signal{{Source: detect.Header, Name: "X-Served-By"}, {Source: detect.Header, Name: "X-Timer"}}
	for _, tc := range []struct {
		name         string
		nodes, times []string
		want         bool
	}{
		{"classic", []string{legacy}, []string{timer}, true},
		{"expanded", []string{current}, []string{timer}, true},
		{"mixed-list", []string{" \t" + legacy + "\t, " + current + "\t"}, []string{" \tS1796034567.123456, VS0,\tVE0 "}, true},
		{"repeated", []string{"other", current, current}, []string{timer, timer}, true},
		{"node-alone", []string{legacy}, nil, false},
		{"timer-alone", nil, []string{timer}, false},
		{"generic-node", []string{"cache-01"}, []string{timer}, false},
		{"partial-expanded-node", []string{"cache-mad-lem7654321-MAD"}, []string{timer}, false},
		{"surplus-node-part", []string{current + "-extra"}, []string{timer}, false},
		{"bad-prefix", []string{"proxy " + legacy}, []string{timer}, false},
		{"host-suffix", []string{legacy + ".example.test"}, []string{timer}, false},
		{"foreign-entry", []string{legacy + ", proxy"}, []string{timer}, false},
		{"trailing-comma", []string{current + ","}, []string{timer}, false},
		{"embedded-empty-entry", []string{legacy + ",," + current}, []string{timer}, false},
		{"newline", []string{current + "\n"}, []string{timer}, false},
		{"custom-timer", []string{current}, []string{"32ms"}, false},
		{"nonzero-start", []string{current}, []string{strings.Replace(timer, "VS0", "VS1", 1)}, false},
		{"short-fraction", []string{current}, []string{"S1796034567.12345,VS0,VE12"}, false},
		{"extra-timer-token", []string{current}, []string{timer + ",VE13"}, false},
		{"negative-duration", []string{current}, []string{strings.Replace(timer, "VE12", "VE-12", 1)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{"x-served-by": tc.nodes, "X-TIMER": tc.times, "X-Cache": {"HIT"}}
			got := engine.Detect(detect.Input{Headers: headers})
			if !tc.want {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].ID != "fastly" || got[0].Name != "Fastly" || got[0].Category != detect.CDN || got[0].State != detect.Detected || len(got[0].Evidence) != 1 {
				t.Fatalf("findings=%+v", got)
			}
			e := got[0].Evidence[0]
			if e.RuleID != "served-by-timer-headers" || e.InferredFrom != "" || !reflect.DeepEqual(e.Signals, wantSignals) {
				t.Errorf("evidence=%+v", e)
			}
		})
	}
	for _, headers := range []http.Header{{"Server": {"Fastly"}}, {"Via": {"1.1 varnish"}}} {
		input := detect.Input{Headers: headers, HTML: []byte("X-Served-By: " + legacy + "\nX-Timer: " + timer), CookieNames: []string{legacy, timer}}
		if got := engine.Detect(input); len(got) != 0 {
			t.Errorf("unrelated headers and non-header values produced %+v", got)
		}
	}
}

func TestCDNCoverageBoundaries(t *testing.T) {
	engine := bundledEngine(t)
	// These may merit later rules, but are not enough for this initial coverage.
	for _, headers := range []http.Header{
		{"Server": {"cloudflare"}}, {"Server": {"CloudFront"}},
		{"CF-Cache-Status": {"HIT"}}, {"X-Cache": {"Hit from cloudfront"}},
		{"X-Amz-Cf-Id": {"example"}, "X-Amz-Cf-Pop": {"LIS50-P1"}},
		{"Via": {"1.1 proxy"}, "X-Cache": {"HIT"}},
	} {
		if got := engine.Detect(detect.Input{Headers: headers}); len(got) != 0 {
			t.Errorf("unsupported signals produced %+v", got)
		}
	}
	got := engine.Detect(detect.Input{Headers: http.Header{
		"CF-Ray":      {"230b030023ae2822-SJC"},
		"Via":         {"1.1 fixture123.cloudfront.net (CloudFront)"},
		"X-Served-By": {"cache-lis4821-LIS"},
		"X-Timer":     {"S1796034567.123456,VS0,VE12"},
		"Server":      {"nginx"}, "X-Powered-By": {"Express"},
	}})
	var ids []string
	for _, finding := range got {
		ids = append(ids, finding.ID)
		if finding.State != detect.Detected || len(finding.Evidence) != 1 || finding.Evidence[0].InferredFrom != "" {
			t.Errorf("unexpected state or inferred relationship: %+v", finding)
		}
	}
	if !reflect.DeepEqual(ids, []string{"cloudflare", "cloudfront", "express", "fastly", "nginx"}) {
		t.Fatalf("unexpected mixed stack or extra capability inference: %v", ids)
	}
	if got := engine.Detect(detect.Input{}); len(got) != 0 {
		t.Errorf("findings leaked between scans: %+v", got)
	}
}
