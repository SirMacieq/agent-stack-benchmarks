# Layer 2 Methodology & Audit Protocol (`bench_layer2_scraping.py`)

Full empirical findings and sanitized failure logs: **[https://agentstackbench.com/benchmarks/layer2-2026-12](https://agentstackbench.com/benchmarks/layer2-2026-12)**  
Interactive workload cost model: **[https://agentstackbench.com/calculator](https://agentstackbench.com/calculator)**

---

## 1. Strict Two-Tier Separation: Basket A vs. Basket B

Scraping tools fall into two distinct infrastructure classes that are **never ranked together**:

### Tier 1 (`tier1_plain_js`) — Basket A (Public, n=15)
- **Targets:** Published verbatim in [`config/urls_public_a.json`](config/urls_public_a.json) — developer documentation, W3C/MDN pages, JS-rendered SPAs, and public `*.toscrape.com` sandboxes.
- **Entrants (7):** Jina Reader, Firecrawl, ZenRows, Bright Data, ScrapingBee, Crawl4AI (self-hosted), and Apify.
- **Reproducibility:** Every non-valid response emits a standalone `curl` command in [`repro/layer2-2026-12/curl_repro.sh`](repro/layer2-2026-12/curl_repro.sh) referencing environment variables (`$ZENROWS_API_KEY`, `$SCRAPINGBEE_API_KEY`, etc.).

### Tier 2 (`tier2_waf_stealth`) — Basket B (Private Commercial WAF, n=35)
- **Targets:** 35 real-world e-commerce, travel, classifieds, and directory pages behind active bot mitigation:
  - **Cloudflare** (`n=12`)
  - **DataDome** (`n=8`)
  - **Akamai** (`n=8`)
  - **Standard JS** (`n=7`)
- **Entrants (6 rows across 5 WAF-bypass vendors):** Firecrawl v2 (Default 48h Cache), Firecrawl v2 (Live, `maxAge: 0`), Bright Data (Web Unlocker), ScrapingBee (Premium Proxy), ZenRows (JS + Premium Proxy), and Apify (Residential Proxy). Pure Tier 1 extractors (`jina`, `crawl4ai`) are excluded by design.
- **Anti-Gaming & Anonymization:** Commercial hostnames are never committed to Git or printed in logs. The harness hashes each URL into `<waf_category>:<8-char-sha256>` (for example `Cloudflare:8f3c21a9`) and scrubs both raw and Base64-encoded domain traces from response headers/cookies before sanitization. This prevents vendors from allowlisting benchmark targets while keeping category-level failure rates auditable.

---

## 2. Silent-Failure Detection & Cost Formulas

An `HTTP 200` status from a scraping proxy frequently wraps a Cloudflare Turnstile page, a DataDome interstitial, or an empty JS shell. Every response is classified deterministically:

1. **`HARD FAILURE`**: Non-2xx API status, upstream target status >= 400, or transport timeout / disconnect.
2. **`SILENT FAILURE`**: `HTTP 200` response that:
   - carries a challenge header (`cf-mitigated`, or `x-datadome` / PerimeterX block markers, normalized across `spb-*` and `zr-*` forwarded prefixes),
   - contains WAF challenge markers (`just a moment`, `attention required`, `access denied`, `checking your browser`, `cf-turnstile`, `datadome`, `perimeterx`) in the HTML `<title>` or first 300 characters of Markdown,
   - exhibits cookie-wall boilerplate (`text_ratio < 0.005` with `< 200` extracted words), or
   - yields fewer than **`MIN_WORDS = 80`** words of main body text (`trafilatura` for HTML responses; Markdown structural strip for native Markdown APIs).
   - *Zero-false-positive guard:* Technical articles *about* Cloudflare or CAPTCHAs that pass `<title>`/head checks and contain >= 80 main-content words are classified `VALID`.
3. **`VALID`**: Passes all guards above with >= 80 words of usable content.

### Cost Accounting Formulas

Credits are converted to USD using each vendor's **entry-level self-serve paid plan** (never `$0.00` free-tier credits):

$$\text{Nominal \$/1k} = \frac{\text{Total Cost USD}}{\text{URLs Completed}} \times 1000$$

$$\text{Effective \$/1k Valid} = \frac{\text{Total Cost USD}}{\text{VALID Pages}} \times 1000$$

$$\text{Hidden Tax Multiplier} = \frac{\text{Effective \$/1k Valid}}{\text{Nominal \$/1k}}$$

Each request logs its `cost_source` in strict priority order:
- `api_header`: Exact credits reported per call by the vendor (`spb-cost`, `x-request-credits`, `creditsUsed`, `usage.tokens`).
- `measured_usage`: Metered requests, compute units (`usageTotalUsd`), or response bytes.
- `estimated_pricing`: Published unit rate or the **Crawl4AI self-hosted cost model** ($24/mo VPS amortized over 300k sustained pages/mo + $4/GB residential proxy bandwidth with 3x page overhead — never reported as `$0.00`).

**Incomplete Run Disqualification:** Any vendor hitting a hard plan/quota block before completing all tier targets (`quota_exhausted_at_n < total_urls_target`, e.g., Apify `HTTP 402` at `2/35` on Free-plan residential proxies) is flagged `[INCOMPLETE n/total]` and automatically disqualified from `COST WINNER` selection.

---

## 3. Zero-Custom-Config Rule & Forensic Control Audits

In production agent workflows, an autonomous research or pricing agent cannot hand-author CSS selectors or custom Playwright scripts per unknown domain. Every vendor receives **one documented LLM/Markdown configuration per tier** — zero per-domain selectors, zero custom wait scripts, zero manual retries.

Before publishing `layer2-2026-12`, we ran two targeted control experiments to verify that observed gaps were structural rather than harness artifacts:

### Control Audit A — ScrapingBee `wait_browser=networkidle2` (Tier 1 XHR Targets)
- **Hypothesis tested:** Did ScrapingBee's 6 Tier 1 `thin_content` silent failures (`1.88x` / `+88%` hidden tax) happen because default `render_js=true` returned before XHR finished?
- **Control run:** Re-tested the 2 public XHR/scroll targets (`quotes-scroll` and `scrapethissite-ajax`) with `wait_browser=networkidle2` enabled.
- **Result:** **`0/2` fixed** — both remained `thin_content`. Because ScrapingBee returns raw rendered HTML without an LLM content-extraction pipeline (and pages gated behind scroll/click XHR require site-specific `js_scenario` instructions), adding a generic network-idle flag does not recover usable text.

### Control Audit B — Firecrawl v2 Global 48h Cache vs. Live `maxAge: 0` & Credit Ledger
- **Discovery:** Inspecting `debug_headers.jsonl` on default Firecrawl v2 in Tier 2 (`"proxy": "stealth"`, `"onlyMainContent": true`) revealed **`cacheState: "hit"` on 7 of 35 URLs (20.0%)** from Firecrawl's default 48-hour index (`maxAge`), with server `x-response-time` averaging `~312 ms` on hits vs. `~3.85 s` on misses.
- **Live control variant (`firecrawl_live`):** Added a dedicated Tier 2 variant sending the identical stealth payload plus `"maxAge": 0`:
  - `cacheState`: **0 hits / 35 URLs** (`100%` live execution).
  - `proxyUsed`: **22 `stealth` escalations**, **12 `basic`**, and **1 explicit `HTTP 500`** on a DataDome target.
  - Latency shifted from `p50 = 3,762 ms / p95 = 8,784 ms` (48h cache) to `p50 = 5,064 ms / p95 = 10,829 ms` (live).
- **Credit accounting audit (`GET /v2/team/credit-usage`):** Snapshot before and after `firecrawl_live` confirmed an exact ledger delta of **34 credits for 34 completed scrapes** (0 credits charged for the 1 HTTP 500 error). Even live `stealth` escalations with `maxAge: 0` billed at 1 credit per completed fetch in v2 (`$0.855/1k` valid vs `$0.854/1k` cached).

### Additional Audited Vendor Policies
- **ZenRows (`REQS001`):** Returned HTTP 400 `REQS001` (*"Requests to this domain are forbidden"*, 0 credits billed) on all 3 `*.toscrape.com` sandbox URLs on the Free plan.
- **Bright Data (`policy_20050`):** Returned `x-brd-err-code: policy_20050` (compliance/KYC restriction requiring account verification) on 1 commercial Tier 2 target, alongside hung-connection disconnects driving `p95 = 53,557 ms`.

---

## 4. Running the Harness (`--dry-run`, `--only-vendors`, `--merge-from`)

### A. Offline Dry-Run (No API Keys Required)
Validates URL JSON files, checks which vendor credentials are present, and prints the projected credit budget per tier without making network requests:

```bash
python harnesses/bench_layer2_scraping.py \
  --dry-run \
  --urls config/urls_public_a.json
```

### B. Running a Single Vendor Subset (`--only-vendors`)
Execute only selected vendors (for example, testing `jina` and `firecrawl` on Tier 1 with header telemetry enabled):

```bash
python harnesses/bench_layer2_scraping.py \
  --slug my-layer2-test \
  --urls config/urls_public_a.json \
  --only-vendors jina,firecrawl \
  --debug-headers
```

### C. Incremental Re-Runs Without Burning Completed Vendor Credits (`--merge-from`)
When adding a control variant (such as `firecrawl_live`) or retrying a vendor after fixing an environment variable, combine `--only-vendors` with `--merge-from` to preserve all untouched vendors' metrics and failure logs verbatim:

```bash
python harnesses/bench_layer2_scraping.py \
  --slug layer2-2026-12 \
  --urls config/urls_public_a.json \
  --private-urls /path/to/private/urls_commercial_b.json \
  --only-vendors firecrawl_live \
  --merge-from results/layer2-2026-12/results.json \
  --debug-headers
```
