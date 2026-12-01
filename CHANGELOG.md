# Changelog

## Unreleased

- Added F5 WAF inference from the rejection page template shared by BIG-IP ASM
  and F5 WAF for NGINX. The development catalog contains 49 technologies
  across ten categories.
- Added Azure Application Gateway inference from its default affinity cookie
  pair on the final response.
- Added Fastly CDN detection from paired `X-Served-By` and `X-Timer` values
  on the final response.
- Added `--tls` to show the negotiated TLS version, certificate issuer,
  and expiry for the final HTTPS response.
- Added `--asset-kind js|css` to limit `--assets` inspection to scripts or
  CSS before selecting the first five eligible references. CSS mode includes
  inline styles. Reports show the active filter.

## v0.4.0 — 2026-11-24

Broader stack coverage and more control over asset inspection. The bundled
catalog contains 46 technologies across ten categories.

### Added

- `--asset-origin` allows directly referenced assets from explicitly selected
  origins. With `--assets`, reports list skipped external origins and their
  declaration counts. All allowed origins share the existing request, byte,
  and time limits.
- `--assets` inspects bounded inline CSS for Bootstrap and Tailwind CSS.
  Evidence identifies the style block by number. The limits are 20 eligible
  blocks, 512 KiB per block, and 1 MiB retained in total.
- `--prefer-html` sends an HTML preference on page requests and page redirects.
- Added Astro generator and hydration markup, plus Alpine.js, htmx, Swiper,
  lazySizes, and Modernizr from captured JavaScript. htmx has separate rules
  for reviewed 1.x/2.x and 4.x runtime shapes. Modernizr has separate 2.x and
  3.x rules, and lazySizes covers compact and documented readable builds.
- Added Tailwind CSS from generated stylesheets, Radix UI from Popover or
  Tooltip JavaScript mappings, and shadcn/ui from structured Sidebar markup.
- Added ASP.NET Core, FastAPI, Fiber, and Spring Boot fingerprints. Spring
  Boot and Apache Tomcat can use status-gated final-page error markup.
- Added web server coverage for Apache Tomcat, Caddy, Gunicorn, Jetty, Kestrel,
  LiteSpeed, OpenResty, and Uvicorn. Caddy also has a standalone Via-header
  inference rule.
- Added Python inference from Django and Ruby inference from Ruby on Rails.
  Both findings carry the supporting framework's identity.

### Changed

- Tightened Apache HTTP Server matching. Module banners require an Apache
  version to avoid confusing an Apache Tomcat banner with Apache HTTP Server.
- Kept JSON schema version 1. Asset reports add configured and skipped origin
  metadata and inline CSS collection details. Inline evidence adds
  `style_block`. Existing asset evidence uses `asset_url`.
- Expanded mixed stack regressions for page and asset evidence, optional
  collection failures, shared limits, and URL redaction.

Build locally from source. See [usage](docs/usage.md), [collection
policies](docs/policies.md), and [fingerprint coverage](docs/fingerprints.md).

## v0.3.0 — 2026-10-16

Bounded asset inspection, broader frontend/infrastructure coverage, and fetching
and reporting hardening. The catalog contains 23 technologies across ten categories.

### Added

- Opt-in `--assets` inspection of directly referenced same-origin JS/CSS, with
  bounded requests/reads, a shared network deadline, MIME/status validation,
  per-item collection metadata and asset URL evidence. Optional failures preserve
  page findings.
- `--asset-budget standard|expanded` profiles. Standard remains the default;
  expanded permits larger bounded captures without changing discovery, origins,
  attempt limits or execution behavior.
- Inferred asset rules for Next.js manifests, React client/ReactDOM, Vue,
  Angular component-runtime shapes, Bootstrap CSS and jQuery core indicators.
  Added Angular HTML inference from paired attributes on one tag. No version reporting.
- Nuxt header/HTML detection, Django CSRF cookie/input inference, and Ruby on
  Rails CSRF metadata inference.
- Cloudflare/CloudFront header fingerprints, AWS Application/Classic Load
  Balancer cookie-pair inference, and independent AWS WAF action-header detection.
- `--redact-query` for page, redirect, asset and evidence report URLs.

### Changed

- Organized terminal `--techs` output as group → category → technology under
  Web development and Infrastructure.
- Added `javascript_framework` for Angular/React/Vue and `javascript_library`
  for jQuery. Next.js/Nuxt retain `framework`. Technology IDs and evidence states
  remain stable; groups are presentation metadata, not additional findings.
- Retained schema 1 for scan/catalog JSON, with additive asset, budget, provenance
  and query-redaction fields. Catalog JSON remains flat, without a `group` field.
- Added bounded HTML reference extraction using `golang.org/x/net v0.61.0`;
  accepted explicit `application/x-javascript` responses without MIME sniffing.
- Reorganized documentation into usage, policies and fingerprint references.

### Hardened

- Blocked HTTPS-to-HTTP page redirects by default; added `--allow-http-downgrade`.
  Removed cross-origin Referer and raw rejected URLs from diagnostics.
- Added explicit content-encoding validation and `--max-encoded-body`
  (4 MiB default), retaining normal TLS verification.
- Tightened nginx/Apache banner patterns and terminal handling of Unicode bidi
  and line/paragraph controls.
- Expanded local regression coverage for mixed stacks, split/partial indicators,
  source isolation, fetch/asset failures, byte budgets, privacy and output contracts.

### Scope

Single-URL inspection with optional direct same-origin assets. No crawling,
JavaScript execution, version extraction, bulk scanning or vulnerability testing.
Local-source builds remain the installation method.

## v0.2.0 — 2026-10-06

Catalog discovery, CMS coverage, and detection hardening. The bundled catalog
now contains ten technologies. Local-source builds and the existing collection
scope remain unchanged; no CDN, load-balancer, or WAF detection is included.

- Hardened Next.js HTML inference to require complete script opening tags and
  actual attribute tokens; asset markers must be in URL paths, not hostnames,
  query strings, or fragments. Added quote-style and URL-boundary regressions.
- Restricted WordPress/Joomla generator version suffixes to numbered prerelease
  forms, rejecting lookalikes such as `-compatible`.
- Added WordPress, Drupal, and Joomla generator fingerprints in a new `cms`
  category. HTML markers remain inferred; Drupal's identifying header is detected.
  Added CMS fixtures and near-miss/integration checks without new network behavior
  or automatic PHP inference from CMS markers.
- Added offline `--techs` listing from the bundled catalog, grouped by category
  with stable name ordering, plus a separate `--techs --json` catalog report.

## v0.1.0 — 2026-10-05

Initial single-URL technology inspection CLI. The repository is named
`web-techscan`; the local module and executable use `webscan`. Build from local
source for this version; a public module path and remote `go install` are deferred.

### Included

- Bounded HTTP(S) fetching with configurable timeout, redirect count, and body
  size; normal TLS verification and separate redirect metadata.
- Embedded, validated fingerprint catalogs for nginx, Apache HTTP Server,
  Microsoft IIS, Express, Next.js, Laravel, and PHP.
- Explicit detected/inferred states and per-finding evidence, including
  supported language relationships, without confidence percentages.
- Terminal output with optional color and schema-versioned JSON output.
- Local fixtures and automated checks for fetching, rule validation, detection,
  output, and the integrated CLI. No live third-party targets are needed.

### Release boundaries

One final response only. No asset downloading, crawling, JavaScript execution,
version extraction, bulk targets, or vulnerability checks. Detection describes
observed signals, not proof of the complete stack or hidden origin.
