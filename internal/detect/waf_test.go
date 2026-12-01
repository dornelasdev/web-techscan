package detect_test

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"webscan/internal/detect"
)

func TestAWSWAFActionHeader(t *testing.T) {
	engine := bundledEngine(t)
	for _, value := range []string{"challenge", "captcha", " challenge\t", "\tcaptcha "} {
		got := engine.Detect(detect.Input{Headers: http.Header{
			"x-amzn-waf-action": {"unrelated", value, value},
		}})
		if len(got) != 1 || got[0].ID != "aws-waf" || got[0].Category != detect.WAF || got[0].State != detect.Detected {
			t.Fatalf("value=%q findings=%+v, want only detected AWS WAF", value, got)
		}
		evidence := got[0].Evidence
		if len(evidence) != 1 || evidence[0].RuleID != "action-header" || evidence[0].InferredFrom != "" || !reflect.DeepEqual(evidence[0].Signals, []detect.Signal{{Source: detect.Header, Name: "X-Amzn-Waf-Action"}}) {
			t.Fatalf("unexpected action evidence: %+v", evidence)
		}
	}
	for _, value := range []string{
		"", " ", "block", "allow", "count", "CHALLENGE", "Captcha",
		"challenge-extra", "notcaptcha", "prefix challenge", "captcha suffix",
		"challenge,captcha", "challenge; mode=1", `"challenge"`, "challenge\n",
	} {
		if got := engine.Detect(detect.Input{Headers: http.Header{"X-Amzn-Waf-Action": {value}}}); len(got) != 0 {
			t.Errorf("near miss %q produced %+v", value, got)
		}
	}
	for _, input := range []detect.Input{
		{},
		{Headers: http.Header{"X-Waf-Action": {"challenge"}, "X-Amzn-Waf-Action-Example": {"captcha"}}},
		{HTML: []byte("AWS WAF X-Amzn-Waf-Action: challenge captcha access denied")},
		{CookieNames: []string{"aws-waf-token", "challenge", "captcha"}},
	} {
		if got := engine.Detect(input); len(got) != 0 {
			t.Errorf("unsupported signals produced %+v", got)
		}
	}
}

func TestF5WAFRejectionPage(t *testing.T) {
	engine := bundledEngine(t)
	page := string(htmlFixture(t, "f5-waf-rejection.html"))
	const id = "54876123900811234567"
	const title = "Request Rejected"
	const message = "The requested URL was rejected."
	const advice = "Please consult with your administrator."

	for _, tc := range []struct {
		name   string
		body   string
		status int
	}{
		{"ok", page, http.StatusOK},
		{"forbidden", page, http.StatusForbidden},
		{"format-variation", "\ufeff" + strings.NewReplacer("<html>", "<HTML>", "<title>", "<TITLE >", "</title>", "</TITLE >", "<br><br>", "<BR />\r\n<BR/>", "Your support", "Your\n support").Replace(page), http.StatusForbidden},
		{"body-close-after-id", strings.SplitN(page, id, 2)[0] + id + "</body></html>", http.StatusOK},
		{"image-after-id", strings.SplitN(page, id, 2)[0] + id + `<img alt="notice" src="data:image/gif;base64,AA=="></body></html>`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := engine.Detect(detect.Input{HTTPStatus: tc.status, HTML: []byte(tc.body)})
			if len(got) != 1 || got[0].ID != "f5-waf" || got[0].Category != detect.WAF || got[0].State != detect.Inferred || len(got[0].Evidence) != 1 {
				t.Fatalf("findings=%+v", got)
			}
			e := got[0].Evidence[0]
			if e.RuleID != "rejection-page-html" || e.InferredFrom != "" || e.AssetURL != "" || e.StyleBlock != 0 ||
				!reflect.DeepEqual(e.Signals, []detect.Signal{{Source: detect.HTML}}) || strings.Contains(e.Description, id) {
				t.Errorf("evidence=%+v", e)
			}
		})
	}

	for name, body := range map[string]string{
		"generic-denial":     `<html><head><title>Forbidden</title></head><body>Access denied.</body></html>`,
		"missing-title":      strings.Replace(page, title, "Access denied", 1),
		"missing-message":    strings.Replace(page, message, "", 1),
		"missing-advice":     strings.Replace(page, advice, "", 1),
		"missing-id":         strings.Replace(page, id, "", 1),
		"nonnumeric-id":      strings.Replace(page, id, "request-123", 1),
		"qualified-id":       strings.Replace(page, id, id+"-x", 1),
		"incomplete-image":   strings.SplitN(page, id, 2)[0] + id + "<img alt=",
		"single-break":       strings.Replace(page, "<br><br>", "<br>", 1),
		"disjoint-text":      strings.Replace(page, advice, "<div>"+advice+"</div>", 1),
		"wrong-title-tag":    strings.ReplaceAll(page, "title>", "title-note>"),
		"wrong-body-tag":     strings.ReplaceAll(page, "body>", "body-note>"),
		"prefix-text":        "<p>Example</p>" + page,
		"commented-template": "<!--" + page + "-->",
		"script-template":    "<script>const example = `" + page + "`;</script>",
	} {
		t.Run(name, func(t *testing.T) {
			if got := engine.Detect(detect.Input{HTTPStatus: http.StatusForbidden, HTML: []byte(body)}); len(got) != 0 {
				t.Fatalf("unexpected findings: %+v", got)
			}
		})
	}
	for _, input := range []detect.Input{
		{HTTPStatus: http.StatusForbidden, Headers: http.Header{"Server": {"BigIP"}, "X-Example": {page}}},
		{HTTPStatus: http.StatusForbidden, CookieNames: []string{page}},
		{HTTPStatus: http.StatusForbidden, Assets: []detect.Asset{{URL: "https://example.test/asset", Source: detect.AssetJavaScript, Body: []byte(page)}}},
	} {
		if got := engine.Detect(input); len(got) != 0 {
			t.Errorf("unexpected findings from another source: %+v", got)
		}
	}
}

func TestWAFRequiresIndependentEvidence(t *testing.T) {
	engine := bundledEngine(t)
	input := detect.Input{
		Headers: http.Header{
			"Via":    {"1.1 fixture123.cloudfront.net (CloudFront)"},
			"CF-Ray": {"230b030023ae2822-SJC"}, "X-Powered-By": {"Express"},
		},
		CookieNames: []string{"AWSALB", "AWSALBCORS"},
	}
	for _, withWAF := range []bool{false, true} {
		if withWAF {
			input.Headers.Set("X-Amzn-Waf-Action", "challenge")
		}
		got := engine.Detect(input)
		var ids []string
		for _, finding := range got {
			ids = append(ids, finding.ID)
			wantState := detect.Detected
			if finding.ID == "aws-alb" {
				wantState = detect.Inferred
			}
			if finding.State != wantState || len(finding.Evidence) != 1 || finding.Evidence[0].InferredFrom != "" {
				t.Errorf("unexpected evidence/state: %+v", finding)
			}
		}
		want := []string{"aws-alb", "cloudflare", "cloudfront", "express"}
		if withWAF {
			want = []string{"aws-alb", "aws-waf", "cloudflare", "cloudfront", "express"}
		}
		if !reflect.DeepEqual(ids, want) {
			t.Fatalf("withWAF=%v IDs=%v want=%v", withWAF, ids, want)
		}
	}
	input.HTML = htmlFixture(t, "f5-waf-rejection.html")
	got := engine.Detect(input)
	var ids []string
	for _, finding := range got {
		ids = append(ids, finding.ID)
	}
	if !reflect.DeepEqual(ids, []string{"aws-alb", "aws-waf", "cloudflare", "cloudfront", "express", "f5-waf"}) ||
		got[len(got)-1].State != detect.Inferred || got[len(got)-1].Evidence[0].InferredFrom != "" {
		t.Fatalf("unexpected WAF coexistence: %+v", got)
	}
	if got := engine.Detect(detect.Input{}); len(got) != 0 {
		t.Errorf("findings leaked between scans: %+v", got)
	}
}
