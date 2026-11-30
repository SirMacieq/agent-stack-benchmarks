#!/usr/bin/env bash
# AgentMark Layer 2 (run: layer2-2026-12) — Sanitized curl Reproductions
# Scope: STRICTLY Tier 1 (Basket A — config/urls_public_a.json, n=15 public targets).
# Tier 2 (Basket B commercial WAF targets) is intentionally excluded to prevent vendor allowlisting.
# Usage: export vendor API keys ($SCRAPINGBEE_API_KEY, $ZENROWS_API_KEY, $JINA_API_KEY,
#        $APIFY_API_TOKEN, $BRIGHTDATA_API_KEY, $BRIGHTDATA_ZONE) before running individual commands.
# Full report & Failure Inspector: https://agentmark.tech/benchmarks/layer2-2026-12/
set -euo pipefail

# scrapingbee | tier1_plain_js | HARD FAILURE | https://developer.mozilla.org/en-US/docs/Web/HTTP/Status
curl -sG "https://app.scrapingbee.com/api/v1/" --data-urlencode "api_key=$SCRAPINGBEE_API_KEY" --data-urlencode url=https://developer.mozilla.org/en-US/docs/Web/HTTP/Status -d render_js=true -D -

# zenrows | tier1_plain_js | HARD FAILURE | https://quotes.toscrape.com/js/
curl -sG "https://api.zenrows.com/v1/" --data-urlencode "apikey=$ZENROWS_API_KEY" --data-urlencode url=https://quotes.toscrape.com/js/ -d js_render=true -d response_type=markdown -D -

# zenrows | tier1_plain_js | HARD FAILURE | https://quotes.toscrape.com/scroll
curl -sG "https://api.zenrows.com/v1/" --data-urlencode "apikey=$ZENROWS_API_KEY" --data-urlencode url=https://quotes.toscrape.com/scroll -d js_render=true -d response_type=markdown -D -

# zenrows | tier1_plain_js | HARD FAILURE | https://books.toscrape.com/
curl -sG "https://api.zenrows.com/v1/" --data-urlencode "apikey=$ZENROWS_API_KEY" --data-urlencode url=https://books.toscrape.com/ -d js_render=true -d response_type=markdown -D -

# scrapingbee | tier1_plain_js | SILENT FAILURE | https://quotes.toscrape.com/scroll
curl -sG "https://app.scrapingbee.com/api/v1/" --data-urlencode "api_key=$SCRAPINGBEE_API_KEY" --data-urlencode url=https://quotes.toscrape.com/scroll -d render_js=true -D -

# crawl4ai | tier1_plain_js | HARD FAILURE | https://developer.mozilla.org/en-US/docs/Web/HTTP/Status
crwl https://developer.mozilla.org/en-US/docs/Web/HTTP/Status -o markdown

# scrapingbee | tier1_plain_js | SILENT FAILURE | https://books.toscrape.com/
curl -sG "https://app.scrapingbee.com/api/v1/" --data-urlencode "api_key=$SCRAPINGBEE_API_KEY" --data-urlencode url=https://books.toscrape.com/ -d render_js=true -D -

# jina | tier1_plain_js | SILENT FAILURE | https://quotes.toscrape.com/js/
curl -s https://r.jina.ai/https://quotes.toscrape.com/js/ -H "Authorization: Bearer $JINA_API_KEY" -H "X-Return-Format: markdown"

# scrapingbee | tier1_plain_js | SILENT FAILURE | https://www.scrapethissite.com/pages/ajax-javascript/
curl -sG "https://app.scrapingbee.com/api/v1/" --data-urlencode "api_key=$SCRAPINGBEE_API_KEY" --data-urlencode url=https://www.scrapethissite.com/pages/ajax-javascript/ -d render_js=true -D -

# scrapingbee | tier1_plain_js | SILENT FAILURE | https://www.postgresql.org/docs/current/tutorial-start.html
curl -sG "https://app.scrapingbee.com/api/v1/" --data-urlencode "api_key=$SCRAPINGBEE_API_KEY" --data-urlencode url=https://www.postgresql.org/docs/current/tutorial-start.html -d render_js=true -D -

# scrapingbee | tier1_plain_js | SILENT FAILURE | https://doc.rust-lang.org/book/ch01-00-getting-started.html
curl -sG "https://app.scrapingbee.com/api/v1/" --data-urlencode "api_key=$SCRAPINGBEE_API_KEY" --data-urlencode url=https://doc.rust-lang.org/book/ch01-00-getting-started.html -d render_js=true -D -

# scrapingbee | tier1_plain_js | SILENT FAILURE | https://webscraper.io/test-sites/e-commerce/allinone
curl -sG "https://app.scrapingbee.com/api/v1/" --data-urlencode "api_key=$SCRAPINGBEE_API_KEY" --data-urlencode url=https://webscraper.io/test-sites/e-commerce/allinone -d render_js=true -D -

# apify | tier1_plain_js | SILENT FAILURE | https://www.scrapethissite.com/pages/ajax-javascript/
curl -s -X POST "https://api.apify.com/v2/acts/apify~website-content-crawler/run-sync-get-dataset-items" -H "Authorization: Bearer $APIFY_API_TOKEN" -H 'Content-Type: application/json' -d '{"startUrls": [{"url": "https://www.scrapethissite.com/pages/ajax-javascript/"}], "maxCrawlPages": 1, "saveMarkdown": true}'

# apify | tier1_plain_js | SILENT FAILURE | https://www.postgresql.org/docs/current/tutorial-start.html
curl -s -X POST "https://api.apify.com/v2/acts/apify~website-content-crawler/run-sync-get-dataset-items" -H "Authorization: Bearer $APIFY_API_TOKEN" -H 'Content-Type: application/json' -d '{"startUrls": [{"url": "https://www.postgresql.org/docs/current/tutorial-start.html"}], "maxCrawlPages": 1, "saveMarkdown": true}'

# apify | tier1_plain_js | SILENT FAILURE | https://doc.rust-lang.org/book/ch01-00-getting-started.html
curl -s -X POST "https://api.apify.com/v2/acts/apify~website-content-crawler/run-sync-get-dataset-items" -H "Authorization: Bearer $APIFY_API_TOKEN" -H 'Content-Type: application/json' -d '{"startUrls": [{"url": "https://doc.rust-lang.org/book/ch01-00-getting-started.html"}], "maxCrawlPages": 1, "saveMarkdown": true}'

# apify | tier1_plain_js | SILENT FAILURE | https://webscraper.io/test-sites/e-commerce/allinone
curl -s -X POST "https://api.apify.com/v2/acts/apify~website-content-crawler/run-sync-get-dataset-items" -H "Authorization: Bearer $APIFY_API_TOKEN" -H 'Content-Type: application/json' -d '{"startUrls": [{"url": "https://webscraper.io/test-sites/e-commerce/allinone"}], "maxCrawlPages": 1, "saveMarkdown": true}'

# brightdata | tier1_plain_js | SILENT FAILURE | https://quotes.toscrape.com/js/
curl -s "https://api.brightdata.com/request" -H "Authorization: Bearer $BRIGHTDATA_API_KEY" -H 'Content-Type: application/json' -d "{\"zone\":\"$BRIGHTDATA_ZONE\",\"url\":\"https://quotes.toscrape.com/js/\",\"format\":\"raw\",\"data_format\":\"markdown\"}"

# brightdata | tier1_plain_js | SILENT FAILURE | https://quotes.toscrape.com/scroll
curl -s "https://api.brightdata.com/request" -H "Authorization: Bearer $BRIGHTDATA_API_KEY" -H 'Content-Type: application/json' -d "{\"zone\":\"$BRIGHTDATA_ZONE\",\"url\":\"https://quotes.toscrape.com/scroll\",\"format\":\"raw\",\"data_format\":\"markdown\"}"
