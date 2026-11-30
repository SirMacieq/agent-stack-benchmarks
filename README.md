![Tier 2 Hidden Tax](assets/chart_tier2_hidden_tax.png)

# AgentMark — Layer 2 Benchmark Harness (Web-Data & Scraping APIs)

**[Interactive TCO & Hybrid Routing Calculator →](https://agentmark.tech/calculator/)** · **[Full Layer 2 Empirical Report (`layer2-2026-12`) →](https://agentmark.tech/benchmarks/layer2-2026-12/)** · **[Head-to-Head API Comparisons →](https://agentmark.tech/compare/)** · **[Methodology & Audit Rules →](METHODOLOGY.md)**

Open-source deterministic benchmark harness measuring **real cost per 1,000 VALID Markdown pages**, latency tails (`p50`/`p95`), and **Silent CAPTCHA Tax** (`HTTP 200` responses returning WAF interstitials or thin boilerplate) across commercial Web-Data & Scraping APIs for AI agents.

## The Tier 2 Paradox (`layer2-2026-12`, n=35 Commercial WAF Targets)

When we audited response headers on the cheapest Tier 2 entrant, we caught a **20% hit rate (7/35)** from a default 48-hour global index (`maxAge`) masking stealth proxy latency. Forcing live execution (`"maxAge": 0`) and auditing `GET /v2/team/credit-usage` before and after exposed the real latency vs. billing split:

| Tier 2 Mode / Entrant Cohort | Effective $/1k Valid | Valid Markdown | Latency (`p50` / `p95`) | Audited Billing & Telemetry Mechanism |
|---|---:|---:|---:|---|
| **Firecrawl v2 (Default 48h Cache)** | **$0.854** | 97.1% (34/35) | 3,762 ms / 8,784 ms | `20%` global 48h cache hits (`~312 ms` server hit vs `~3.85 s` miss); 1 credit/req |
| **Firecrawl v2 (Live, `maxAge: 0`)** | **$0.855** | 94.3% (33/35) | 5,064 ms / 10,829 ms | `0%` cache hits (`100%` live: 22 `stealth`, 12 `basic`, 1 DataDome 500); 34 credits billed for 34 fetches |
| **Bright Data / ScrapingBee / ZenRows** | **$1.88 / $6.01 / $7.89** | 68.6% / 62.9% / 80.0% | 2.8–7.8 s / 43.6–53.6 s | **+25% to +59% Hidden Tax** from billed `HTTP 200` CAPTCHAs, `policy_20050` KYC gates, and `25x` proxy multipliers |

> **Model your own traffic:** Compare pure Tier 1, pure Tier 2 WAF, and automated **Tier 1 → Tier 2 fallback routing** (with a live `maxAge: 0` vs `48h Cache` switch) in the **[TCO Calculator](https://agentmark.tech/calculator/)**, or inspect all sanitized failure logs in the **[Layer 2 Report](https://agentmark.tech/benchmarks/layer2-2026-12/)**.

---

## Quickstart (Zero-Credit Dry Run & Public Reproduction)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. Validate target schema, vendor availability, and credit caps (0 network calls, 0 credits)
python harnesses/bench_layer2_scraping.py --dry-run --urls config/urls_public_a.json

# 2. Syntax-check or execute sanitized curl reproductions for public Basket A failures
bash -n repro/layer2-2026-12/curl_repro.sh
```

## Repository Layout

| Path | Description |
|---|---|
| `harnesses/bench_layer2_scraping.py` | Deterministic async benchmark harness, silent-failure detector (`trafilatura` + Markdown WAF head check), and credit-header parser |
| `config/urls_public_a.json` | **Basket A (Public, Tier 1):** 15 open docs, standards, and JS SPA test targets |
| `repro/layer2-2026-12/summary_public.json` | Aggregate metrics for run `layer2-2026-12` (Tier 1 & Tier 2, zero private URLs) |
| `repro/layer2-2026-12/curl_repro.sh` | Copy-pasteable `curl` commands reproducing every Tier 1 failure using `$VENDOR_API_KEY` |
| `scripts/check_urls.py` | Pre-flight URL schema and reachability validator |
| `METHODOLOGY.md` | Full protocol: Basket A vs Basket B hashing, cost formulas, `wait_browser` & `maxAge: 0` control experiments |

## License

Code and harness released under the [MIT License](LICENSE). Benchmark summaries are published under CC BY 4.0 with attribution to [AgentMark (agentmark.tech)](https://agentmark.tech/).
