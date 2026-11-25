// Package output builds and renders scan reports without fetching or detecting.
package output

import (
	"slices"
	"strings"
	"time"

	"webscan/internal/detect"
	"webscan/internal/fetch"
)

// Report is the versioned JSON contract, independent of internal detector types.
type Report struct {
	SchemaVersion int          `json:"schema_version"`
	URL           string       `json:"url"`
	FinalURL      string       `json:"final_url"`
	QueryRedacted bool         `json:"query_redacted,omitempty"`
	HTTPStatus    int          `json:"http_status"`
	ResponseScope string       `json:"response_scope"`
	BodyBytes     int          `json:"body_bytes"`
	CatalogSize   int          `json:"catalog_size"`
	Redirects     []Redirect   `json:"redirects"`
	Findings      []Finding    `json:"findings"`
	Assets        *AssetReport `json:"assets,omitempty"`
	TLS           *TLSReport   `json:"tls,omitempty"`
}

type TLSReport struct {
	Version  string    `json:"version"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
}

type Redirect struct {
	FromURL    string `json:"from_url"`
	ToURL      string `json:"to_url"`
	StatusCode int    `json:"status_code"`
}

type Finding struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Category string     `json:"category"`
	State    string     `json:"state"`
	Evidence []Evidence `json:"evidence"`
}

type Evidence struct {
	RuleID       string   `json:"rule_id,omitempty"`
	Description  string   `json:"description"`
	Signals      []Signal `json:"signals"`
	InferredFrom string   `json:"inferred_from,omitempty"`
	AssetURL     string   `json:"asset_url,omitempty"`
	StyleBlock   int      `json:"style_block,omitempty"`
}

type Signal struct {
	Source string `json:"source"`
	Name   string `json:"name,omitempty"`
}

// NewReport copies only reportable metadata and evidence. Response bodies,
// header values, and cookie values are never included. Arrays stay non-null.
func NewReport(snapshot fetch.Snapshot, findings []detect.Finding, catalogSize int) Report {
	report := Report{
		SchemaVersion: 1,
		URL:           snapshot.OriginalURL,
		FinalURL:      snapshot.FinalURL,
		HTTPStatus:    snapshot.StatusCode,
		ResponseScope: "final_response",
		BodyBytes:     len(snapshot.Body),
		CatalogSize:   catalogSize,
		Redirects:     make([]Redirect, 0, len(snapshot.Redirects)),
		Findings:      make([]Finding, 0, len(findings)),
	}
	if snapshot.StatusCode >= 400 {
		report.ResponseScope = "http_error_response"
	}
	if info := snapshot.TLS; info != nil {
		report.TLS = &TLSReport{Version: info.Version, Issuer: info.Issuer, NotAfter: info.NotAfter}
	}
	for _, redirect := range snapshot.Redirects {
		report.Redirects = append(report.Redirects, Redirect{
			FromURL: redirect.FromURL, ToURL: redirect.ToURL, StatusCode: redirect.StatusCode,
		})
	}
	for _, finding := range findings {
		item := Finding{
			ID: finding.ID, Name: finding.Name, Category: string(finding.Category),
			State: string(finding.State), Evidence: make([]Evidence, 0, len(finding.Evidence)),
		}
		for _, evidence := range finding.Evidence {
			detail := Evidence{
				RuleID: evidence.RuleID, Description: evidence.Description,
				InferredFrom: evidence.InferredFrom, Signals: make([]Signal, 0, len(evidence.Signals)),
				AssetURL:   evidence.AssetURL,
				StyleBlock: evidence.StyleBlock,
			}
			for _, signal := range evidence.Signals {
				detail.Signals = append(detail.Signals, Signal{Source: string(signal.Source), Name: signal.Name})
			}
			item.Evidence = append(item.Evidence, detail)
		}
		report.Findings = append(report.Findings, item)
	}
	return report
}

// RedactQueries returns a report copy with every URL query replaced. It never
// modifies the source report or fetch snapshot. QueryRedacted records the policy
// even when none of the URLs contain a query. Asset evidence URLs are copied too.
func (r Report) RedactQueries() Report {
	r.QueryRedacted = true
	r.URL = redactURLQuery(r.URL)
	r.FinalURL = redactURLQuery(r.FinalURL)
	r.Redirects = slices.Clone(r.Redirects)
	for i := range r.Redirects {
		r.Redirects[i].FromURL = redactURLQuery(r.Redirects[i].FromURL)
		r.Redirects[i].ToURL = redactURLQuery(r.Redirects[i].ToURL)
	}
	if r.Assets != nil {
		copy := *r.Assets
		copy.Items = slices.Clone(copy.Items)
		copy.ExternalOrigins = slices.Clone(copy.ExternalOrigins)
		copy.AllowedOrigins = slices.Clone(copy.AllowedOrigins)
		copy.InlineCSS.Items = slices.Clone(copy.InlineCSS.Items)
		for i := range copy.Items {
			copy.Items[i].URL = redactURLQuery(copy.Items[i].URL)
		}
		r.Assets = &copy
	}
	if r.TLS != nil {
		copy := *r.TLS
		r.TLS = &copy
	}
	r.Findings = slices.Clone(r.Findings)
	for i := range r.Findings {
		r.Findings[i].Evidence = slices.Clone(r.Findings[i].Evidence)
		for j := range r.Findings[i].Evidence {
			detail := &r.Findings[i].Evidence[j]
			detail.AssetURL = redactURLQuery(detail.AssetURL)
		}
	}
	return r
}

func redactURLQuery(raw string) string {
	// Report URLs come from validated, fragment-free snapshots. Cut at the
	// literal query delimiter without decoding escapes, parsing parameters, or
	// normalizing the path. This also handles malformed query escapes safely.
	base, _, hasQuery := strings.Cut(raw, "?")
	if hasQuery {
		return base + "?[redacted]"
	}
	return raw
}
