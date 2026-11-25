// Package cli handles command-line arguments and coordinates the application.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"

	"webscan/internal/assets"
	"webscan/internal/detect"
	"webscan/internal/fetch"
	"webscan/internal/output"
)

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

const usage = `Usage: webscan [options] <url>
       webscan --techs [--json]

Inspect the likely technology stack of a single website.
Fetch a page and match its signals against the bundled fingerprint catalog.

Options:
  -h, --help                 Show help
  --version                 Show version
  --techs                   List supported technologies without fetching a URL
  --json                    Print a JSON scan report or technology catalog
  --redact-query            Redact URL queries in scan reports (default false)
  --prefer-html             Prefer HTML responses for pages, not assets (default false)
  --tls                     Show TLS and certificate details for the final HTTPS response
  --assets                  Inspect bounded JS/CSS assets and inline CSS; list skipped origins
  --asset-budget profile    Asset budget: standard or expanded (default standard; requires --assets)
  --asset-kind kind         Inspect only js or css (default both; requires --assets)
  --asset-origin origin     Allow an additional asset origin (repeatable; requires --assets)
  --color mode              Color: auto, always, never (default auto)
  --no-color                Disable color, overriding --color
  --timeout duration        Total page-and-assets timeout (default 15s)
  --max-redirects n          Maximum followed redirects (default 5; 0 disallows redirects)
  --max-body bytes           Maximum decoded response body size (default 2097152)
  --max-encoded-body bytes   Maximum body size before decoding (default 4194304)
  --allow-http-downgrade     Allow HTTPS-to-HTTP redirects (default false)

Place options before the URL. Include http:// or https://.
`

// Run executes the CLI and returns a process exit code. It does not exit the
// process or use global output streams, so callers control its lifecycle.
func Run(args []string, stdout, stderr io.Writer, version string) int {
	flags := flag.NewFlagSet("webscan", flag.ContinueOnError)
	// Handle parsing output ourselves so help goes to stdout and errors to stderr.
	flags.SetOutput(io.Discard)
	showVersion := flags.Bool("version", false, "Show version")
	showTechs := flags.Bool("techs", false, "List supported technologies")
	collectAssets := flags.Bool("assets", false, "Inspect bounded JS/CSS assets and inline CSS; list skipped origins")
	assetBudgetProfile := flags.String("asset-budget", "standard", "Asset budget profile: standard or expanded")
	assetKind := flags.String("asset-kind", "", "Inspect only js or css")
	var originInputs []string
	flags.Func("asset-origin", "Allow an additional asset origin (repeatable; requires --assets)", func(value string) error {
		// Validate after parsing so flag errors cannot echo rejected secrets.
		originInputs = append(originInputs, value)
		return nil
	})
	presentation := outputOptions{}
	flags.BoolVar(&presentation.json, "json", false, "Print a JSON scan report or technology catalog")
	flags.StringVar(&presentation.color, "color", "auto", "Color: auto, always, never")
	flags.BoolVar(&presentation.noColor, "no-color", false, "Disable color")
	flags.BoolVar(&presentation.redactQuery, "redact-query", false, "Redact URL queries in scan reports")
	options := fetch.DefaultOptions()
	flags.DurationVar(&options.Timeout, "timeout", options.Timeout, "Total fetch timeout")
	flags.IntVar(&options.MaxRedirects, "max-redirects", options.MaxRedirects, "Maximum followed redirects")
	flags.Int64Var(&options.MaxBodyBytes, "max-body", options.MaxBodyBytes, "Maximum decoded response body size")
	flags.Int64Var(&options.MaxEncodedBodyBytes, "max-encoded-body", options.MaxEncodedBodyBytes, "Maximum body size before decoding")
	flags.BoolVar(&options.AllowHTTPDowngrade, "allow-http-downgrade", options.AllowHTTPDowngrade, "Allow HTTPS-to-HTTP redirects")
	flags.BoolVar(&options.PreferHTML, "prefer-html", options.PreferHTML, "Prefer HTML responses for page requests")
	flags.BoolVar(&options.IncludeTLS, "tls", options.IncludeTLS, "Show TLS and certificate details for the final HTTPS response")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		return usageError(stderr, err.Error())
	}

	if presentation.color != "auto" && presentation.color != "always" && presentation.color != "never" {
		return usageError(stderr, "color must be auto, always, or never")
	}

	if *showTechs {
		if *showVersion {
			return usageError(stderr, "--techs cannot be combined with --version")
		}
		if flags.NArg() != 0 {
			return usageError(stderr, "--techs does not accept a URL")
		}
		fetchFlag := ""
		redactionFlag := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "redact-query" {
				redactionFlag = true
			}
			switch f.Name {
			case "timeout", "max-redirects", "max-body", "max-encoded-body", "allow-http-downgrade", "prefer-html", "tls", "assets", "asset-budget", "asset-kind", "asset-origin":
				if fetchFlag == "" {
					fetchFlag = f.Name
				}
			}
		})
		if redactionFlag {
			return usageError(stderr, "--techs cannot be combined with --redact-query")
		}
		if fetchFlag != "" {
			return usageError(stderr, "--techs cannot be combined with --"+fetchFlag)
		}
		return listTechnologies(presentation.json, stdout, stderr)
	}

	budget, err := assets.BudgetForProfile(*assetBudgetProfile)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	var budgetExplicit, kindExplicit, tlsExplicit bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "asset-budget":
			budgetExplicit = true
		case "asset-kind":
			kindExplicit = true
		case "tls":
			tlsExplicit = true
		}
	})
	if tlsExplicit && (*showVersion || flags.NArg() != 1) {
		return usageError(stderr, "--tls requires a URL scan")
	}
	if budgetExplicit && (!*collectAssets || *showVersion) {
		return usageError(stderr, "--asset-budget requires a scan with --assets")
	}
	var kindFilter assets.KindFilter
	if kindExplicit {
		if !*collectAssets || *showVersion || flags.NArg() != 1 {
			return usageError(stderr, "--asset-kind requires a scan with --assets")
		}
		kindFilter, err = assets.ParseKindFilter(*assetKind)
		if err != nil {
			return usageError(stderr, err.Error())
		}
	}
	if len(originInputs) > 0 && (!*collectAssets || *showVersion || flags.NArg() != 1) {
		return usageError(stderr, "--asset-origin requires a scan with --assets")
	}
	allowedOrigins, err := assets.NormalizeOrigins(originInputs)
	if err != nil {
		return usageError(stderr, err.Error())
	}

	if *showVersion {
		if flags.NArg() != 0 {
			return usageError(stderr, "--version does not accept a URL")
		}
		fmt.Fprintf(stdout, "webscan %s\n", version)
		return exitOK
	}

	switch flags.NArg() {
	case 0:
		fmt.Fprint(stdout, usage)
		return exitOK
	case 1:
		if flags.Arg(0) == "" {
			return usageError(stderr, "URL must not be empty")
		}
		assetOptions := assets.CollectionOptions{Budget: budget, AllowedOrigins: allowedOrigins, KindFilter: kindFilter}
		return fetchPage(flags.Arg(0), options, presentation, *collectAssets, assetOptions, stdout, stderr)
	default:
		return usageError(stderr, "expected a single URL; place options before the URL")
	}
}

func listTechnologies(asJSON bool, stdout, stderr io.Writer) int {
	engine, err := detect.LoadBundled()
	if err != nil {
		fmt.Fprintf(stderr, "webscan: load fingerprints: %s\n", err)
		return exitError
	}
	report := output.NewCatalogReport(engine.Technologies())
	if asJSON {
		err = output.CatalogJSON(stdout, report)
	} else {
		err = output.CatalogTerminal(stdout, report)
	}
	if err != nil {
		fmt.Fprintf(stderr, "webscan: write catalog: %s\n", err)
		return exitError
	}
	return exitOK
}

func fetchPage(target string, options fetch.Options, presentation outputOptions, collectAssets bool, assetOptions assets.CollectionOptions, stdout, stderr io.Writer) int {
	client, err := fetch.New(options)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	defer client.CloseIdleConnections()
	engine, err := detect.LoadBundled()
	if err != nil {
		fmt.Fprintf(stderr, "webscan: load fingerprints: %s\n", err)
		return exitError
	}
	ctx, cancel := context.WithTimeout(context.Background(), options.Timeout)
	defer cancel()
	snapshot, err := client.Fetch(ctx, target)
	if err != nil {
		if errors.Is(err, fetch.ErrInvalidURL) {
			return usageError(stderr, err.Error())
		}
		fmt.Fprintf(stderr, "webscan: %s\n", err)
		return exitError
	}
	input := detect.Input{
		HTTPStatus:  snapshot.StatusCode,
		Headers:     snapshot.Headers,
		CookieNames: snapshot.CookieNames,
		HTML:        htmlForDetection(snapshot.Headers, snapshot.Body),
	}
	var assetReport *output.AssetReport
	if collectAssets {
		collection, err := assets.CollectWithOptions(ctx, client, *snapshot, assetOptions)
		if err != nil {
			return usageError(stderr, err.Error())
		}
		for _, capture := range collection.Captures {
			source := detect.AssetJavaScript
			if capture.Kind == assets.Stylesheet {
				source = detect.AssetCSS
			}
			input.Assets = append(input.Assets, detect.Asset{URL: capture.URL, Source: source, Body: capture.Body})
		}
		for _, block := range collection.InlineCSS.Blocks {
			input.InlineStyles = append(input.InlineStyles, detect.InlineStyle{Index: block.Index, Body: block.Body})
		}
		assetReport = output.NewAssetReport(collection)
	}
	findings := engine.Detect(input)
	report := output.NewReport(*snapshot, findings, engine.Len())
	report.Assets = assetReport
	if presentation.redactQuery {
		report = report.RedactQueries()
	}
	if presentation.json {
		err = output.JSON(stdout, report)
	} else {
		err = output.Terminal(stdout, report, useColor(presentation, stdout))
	}
	if err != nil {
		fmt.Fprintf(stderr, "webscan: write report: %s\n", err)
		return exitError
	}
	return exitOK
}

func htmlForDetection(headers http.Header, body []byte) []byte {
	contentType := headers.Get("Content-Type")
	if contentType == "" {
		contentType = http.DetectContentType(body)
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err == nil && (mediaType == "text/html" || mediaType == "application/xhtml+xml") {
		return body
	}
	return nil
}

func usageError(stderr io.Writer, message string) int {
	fmt.Fprintf(stderr, "webscan: %s\nRun 'webscan --help' for usage.\n", message)
	return exitUsage
}
