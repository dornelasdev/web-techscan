package assets

import (
	"context"
	"errors"
	"mime"
	"net"
	"net/http"
	"strings"

	"webscan/internal/fetch"
)

const (
	MaxAttempts = 5
	// Standard profile defaults; expanded limits are selected explicitly.
	MaxAssetDecodedBytes int64 = 512 << 10
	MaxAssetEncodedBytes int64 = 1 << 20
	MaxTotalDecodedBytes int64 = 2 << 20
	MaxTotalEncodedBytes int64 = 4 << 20
)

type Fetcher interface {
	FetchAsset(context.Context, string, fetch.AssetOptions) (fetch.AssetResponse, error)
}

// Item contains only safe metadata. Reason values are fixed codes, never raw
// error strings, response headers, cookie values or redirect destinations.
type Item struct {
	Reference
	Status     string // collected, failed, or skipped (no request attempted).
	Reason     string
	HTTPStatus int
	Usage      fetch.BodyUsage
}

type Capture struct {
	Reference
	Body []byte
}

type Collection struct {
	InlineCSS                InlineCSSCollection
	Budget                   Budget
	AllowedOrigins           []string // Configured scope, not evidence of requests or ownership.
	KindFilter               KindFilter
	Status                   string // complete within the bounded scope, incomplete, or skipped.
	Reason                   string
	Truncated                bool
	SkippedDeclarations      int
	Duplicates               int
	ExternalOrigins          []ExternalOrigin
	ExternalOriginsTruncated bool
	Attempted                int
	Collected                int
	Usage                    fetch.BodyUsage
	Items                    []Item
	Captures                 []Capture // Never included in reports or passed as page HTML.
}

// CollectionOptions configures the budget, allowed origins and asset selection.
type CollectionOptions struct {
	Budget         Budget
	AllowedOrigins []string
	KindFilter     KindFilter
}

// Collect selects references only from the final HTML page. ctx must carry the
// same deadline used for page fetching; it is never reset per asset. Failures
// remain metadata, so valid page findings can still be reported.
func Collect(ctx context.Context, client Fetcher, page fetch.Snapshot) Collection {
	return collect(ctx, client, page, CollectionOptions{Budget: standardBudget()})
}

// CollectWithBudget applies one supported profile without changing selection,
// attempts, deadline or fetch policies. Invalid budgets fail before any I/O.
func CollectWithBudget(ctx context.Context, client Fetcher, page fetch.Snapshot, budget Budget) (Collection, error) {
	return CollectWithOptions(ctx, client, page, CollectionOptions{Budget: budget})
}

// CollectWithOptions validates its configuration before selection or I/O.
// Allowed origins share all request, byte and deadline limits with same-origin assets.
func CollectWithOptions(ctx context.Context, client Fetcher, page fetch.Snapshot, options CollectionOptions) (Collection, error) {
	if err := options.Budget.validate(); err != nil {
		return Collection{}, err
	}
	if err := options.KindFilter.validate(); err != nil {
		return Collection{}, err
	}
	origins, err := NormalizeOrigins(options.AllowedOrigins)
	if err != nil {
		return Collection{}, err
	}
	options.AllowedOrigins = origins
	return collect(ctx, client, page, options), nil
}

func collect(ctx context.Context, client Fetcher, page fetch.Snapshot, options CollectionOptions) Collection {
	budget := options.Budget
	result := Collection{
		Budget: budget, AllowedOrigins: append([]string{}, options.AllowedOrigins...), KindFilter: options.KindFilter,
		Status: "complete", Items: make([]Item, 0), Captures: make([]Capture, 0),
		InlineCSS: newInlineCSS("skipped", "not_started"),
	}
	if ctx.Err() != nil {
		result.Status, result.Reason = "skipped", failureReason(ctx.Err())
		result.InlineCSS.Reason = result.Reason
		return result
	}
	if !extractableHTML(page) {
		result.Status, result.Reason = "skipped", "unsupported_page_type"
		result.InlineCSS.Reason = result.Reason
		return result
	}
	extraction := DefaultOptions()
	extraction.MaxReferences = MaxAttempts
	extraction.AllowedOrigins = options.AllowedOrigins
	extraction.KindFilter = options.KindFilter
	refs, err := Extract(page.FinalURL, page.Body, extraction)
	if err != nil {
		result.Status, result.Reason = "skipped", "extraction_failed"
		if errors.Is(err, ErrHTMLLimit) {
			result.Reason = "html_limit"
		} else if errors.Is(err, ErrInvalidHTML) {
			result.Reason = "invalid_utf8_html"
		}
		result.InlineCSS.Reason = result.Reason
		return result
	}
	result.Truncated, result.SkippedDeclarations, result.Duplicates = refs.Truncated, refs.Skipped, refs.Duplicates
	result.ExternalOrigins, result.ExternalOriginsTruncated = refs.ExternalOrigins, refs.ExternalOriginsTruncated
	result.InlineCSS = refs.InlineCSS
	if refs.Truncated {
		result.Status, result.Reason = "incomplete", "reference_limit"
	}
	for _, ref := range refs.References {
		item := Item{Reference: ref, Status: "skipped"}
		decodedLeft := budget.MaxTotalDecodedBytes - result.Usage.Decoded
		encodedLeft := budget.MaxTotalEncodedBytes - result.Usage.Encoded
		switch {
		case ctx.Err() != nil:
			item.Reason = failureReason(ctx.Err())
		case decodedLeft <= 1 || encodedLeft <= 1:
			item.Reason = "total_byte_limit"
		default:
			mediaTypes := []string{"text/css"}
			if ref.Kind == JavaScript {
				mediaTypes = []string{"text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript", "application/x-javascript"}
			}
			// Reserve one byte in each remaining aggregate budget for the
			// overflow probe. Even failed reads cannot exceed combined caps.
			response, err := client.FetchAsset(ctx, ref.URL, fetch.AssetOptions{
				MaxBodyBytes:        min(budget.MaxAssetDecodedBytes, decodedLeft-1),
				MaxEncodedBodyBytes: min(budget.MaxAssetEncodedBytes, encodedLeft-1),
				MediaTypes:          mediaTypes,
			})
			result.Attempted++
			item.HTTPStatus, item.Usage = response.StatusCode, response.Usage
			result.Usage.Decoded += response.Usage.Decoded
			result.Usage.Encoded += response.Usage.Encoded
			if err != nil {
				item.Status, item.Reason = "failed", failureReason(err)
			} else {
				item.Status = "collected"
				result.Collected++
				result.Captures = append(result.Captures, Capture{Reference: ref, Body: response.Body})
			}
		}
		if item.Status != "collected" {
			result.Status = "incomplete"
			if result.Reason == "" {
				result.Reason = "asset_failures_or_skips"
			}
		}
		result.Items = append(result.Items, item)
	}
	return result
}

func extractableHTML(page fetch.Snapshot) bool {
	values := page.Headers.Values("Content-Type")
	if len(values) > 1 {
		return false
	}
	contentType := page.Headers.Get("Content-Type")
	if contentType == "" {
		contentType = http.DetectContentType(page.Body)
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	// XHTML requires different parsing semantics; do not interpret it as HTML5.
	if err != nil || mediaType != "text/html" {
		return false
	}
	charset := strings.ToLower(params["charset"])
	return charset == "" || charset == "utf-8" || charset == "us-ascii"
}

func failureReason(err error) string {
	var network net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, fetch.ErrAssetRedirect):
		return "redirect_not_allowed"
	case errors.Is(err, fetch.ErrAssetStatus):
		return "unsuccessful_status"
	case errors.Is(err, fetch.ErrAssetMediaType):
		return "unsuitable_content_type"
	case errors.Is(err, fetch.ErrBodyLimit):
		return "decoded_body_limit"
	case errors.Is(err, fetch.ErrEncodedBodyLimit):
		return "encoded_body_limit"
	case errors.Is(err, fetch.ErrContentEncoding):
		return "unsupported_content_encoding"
	default:
		return "request_or_body_error"
	}
}
