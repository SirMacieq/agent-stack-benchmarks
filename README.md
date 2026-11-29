# agent-stack-benchmarks

Reproducible benchmarks for the **Production Agent Stack**. Layer 2: Web-Data & Scraping APIs for AI agents.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python harnesses/bench_layer2_scraping.py --dry-run          # no network, no credits
python harnesses/bench_layer2_scraping.py --slug my-run      # needs vendor keys in .env
```

Two tiers, which are never ranked against each other:

| Tier | id | What it measures |
|------|----|------------------|
| 1 | `tier1_plain_js` | Every tool on open docs/SPA pages, output as Markdown |
| 2 | `tier2_waf_stealth` | Only vendors that offer JS + stealth/premium proxy against WAF-protected pages |

Each request gets a cost source: `api_header` (taken from a vendor response header or body), `measured_usage` (bytes or compute units we measured), or `estimated_pricing` (worked out from the published price list).

Public target list: `config/urls_public_a.json`. Commercial targets stay private and only appear as `waf_category` plus an 8-character SHA-256 hash.
