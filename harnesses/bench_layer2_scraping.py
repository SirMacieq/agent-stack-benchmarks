#!/usr/bin/env python3
"""Deterministic Layer 2 benchmark harness: Web-Data & Scraping APIs for AI agents.

Two separate tiers that are never ranked together:

* ``tier1_plain_js``    : all 7 tools on open pages (docs and JS test SPAs), output as Markdown.
* ``tier2_waf_stealth`` : JS + stealth/premium proxy, only for vendors that sell WAF bypass.

Cost accounting records the cost source of every request:

* ``api_header``        : credits or cost the vendor reported (header or JSON body)
* ``measured_usage``    : bytes, compute units or tokens we measured or the vendor reported
* ``estimated_pricing`` : estimate from the published price list or a cost model (crawl4ai)

Examples::

    python harnesses/bench_layer2_scraping.py --dry-run
    python harnesses/bench_layer2_scraping.py --slug 2026-12-layer2 --debug-headers
    python harnesses/bench_layer2_scraping.py --private-urls ../agent-stack-site/private/urls_commercial_b.json \\
        --budget-caps ../agent-stack-site/config/budget_caps.json --env-file ../agent-stack-site/.env
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as _dt
import hashlib
import json
import math
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote, urlsplit

HARNESS_VERSION = "3.2.0"
REPO_ROOT = Path(__file__).resolve().parents[1]

TIER1 = "tier1_plain_js"
TIER2 = "tier2_waf_stealth"
TIERS = (TIER1, TIER2)
TIER_LABELS = {
    TIER1: "Tier 1: Plain + JS pages -> Markdown (all tools)",
    TIER2: "Tier 2: WAF-protected pages, JS + stealth proxy (WAF-bypass vendors only)",
}

# ---------------------------------------------------------------------------
# Silent-failure detector (pure function, no I/O)
# ---------------------------------------------------------------------------
VALID = "VALID"
SILENT_FAILURE = "SILENT FAILURE"
HARD_FAILURE = "HARD FAILURE"

MIN_WORDS = 80
MARKDOWN_HEAD_CHARS = 300
# Cookie wall / boilerplate guard: tiny main text inside a large HTML document.
LOW_TEXT_RATIO = 0.005
LOW_TEXT_RATIO_MAX_WORDS = 200

WAF_MARKERS = (
    "just a moment",
    "attention required",
    "access denied",
    "checking your browser",
    "cf-turnstile",
    "datadome",
    "perimeterx",
)
# Scraping APIs forward target headers with a prefix; normalise before matching.
_FORWARDED_HEADER_PREFIXES = ("spb-", "zr-", "x-target-", "target-")

_WORD_RE = re.compile(r"[^\W\d_]+(?:['\u2019-][^\W\d_]+)*", re.UNICODE)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)


@dataclass(frozen=True)
class Detection:
    verdict: str  # VALID | SILENT FAILURE | HARD FAILURE
    reason: str
    word_count: int = 0
    text_ratio: float | None = None
    markers: tuple[str, ...] = ()

    @property
    def is_valid(self) -> bool:
        return self.verdict == VALID


def _normalise_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        key = str(k).lower().strip()
        out[key] = str(v)
        for p in _FORWARDED_HEADER_PREFIXES:
            if key.startswith(p):
                out.setdefault(key[len(p):], str(v))
    return out


def _waf_header_hits(h: dict[str, str], *, thin: bool, http_status: int) -> list[str]:
    hits = []
    # cf-mitigated is only sent when Cloudflare served a challenge, so it always counts.
    if "cf-mitigated" in h:
        hits.append(f"header:cf-mitigated={h['cf-mitigated']}")
    # x-datadome also appears on protected pages that passed, so it only counts for thin/blocked pages.
    if "x-datadome" in h and (thin or http_status >= 400 or "captcha" in h["x-datadome"].lower()):
        hits.append(f"header:x-datadome={h['x-datadome']}")
    if "x-px-block" in h or "x-perimeterx-block" in h:
        hits.append("header:perimeterx-block")
    return hits


def _find_markers(text: str) -> list[str]:
    low = text.lower()
    return [m for m in WAF_MARKERS if m in low]


def count_words(text: str) -> int:
    return len(_WORD_RE.findall(text or ""))


_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_MD_REFDEF = re.compile(r"^\s*\[[^\]]+\]:\s*\S+.*$", re.MULTILINE)
_MD_AUTOLINK = re.compile(r"<https?://[^>]+>|https?://\S+")
_MD_HTML_TAG = re.compile(r"<[^>]+>")
_MD_SEPARATOR = re.compile(r"^\s*([-*_=]\s*){3,}$", re.MULTILINE)
_MD_FENCE = re.compile(r"^\s*(```|~~~).*$", re.MULTILINE)
_MD_TABLE_RULE = re.compile(r"^\s*\|?(\s*:?-+:?\s*\|)+\s*:?-*:?\s*$", re.MULTILINE)
_MD_PUNCT = re.compile(r"[#>*_`|~]")


def strip_markdown(md: str) -> str:
    """Strip Markdown syntax so only prose words are left. Link text stays, URLs and images go."""
    t = _MD_IMAGE.sub(" ", md)
    t = _MD_LINK.sub(r" \1 ", t)
    t = _MD_REFDEF.sub(" ", t)
    t = _MD_AUTOLINK.sub(" ", t)
    t = _MD_HTML_TAG.sub(" ", t)
    t = _MD_FENCE.sub(" ", t)
    t = _MD_TABLE_RULE.sub(" ", t)
    t = _MD_SEPARATOR.sub(" ", t)
    t = _MD_PUNCT.sub(" ", t)
    return re.sub(r"\s+", " ", t).strip()


def _markdown_head(md: str) -> str:
    """First heading line plus the first 300 characters (the only zone checked for WAF markers)."""
    head = md[:MARKDOWN_HEAD_CHARS]
    for line in md.splitlines():
        s = line.strip()
        if s.startswith("#") or s.lower().startswith("title:"):
            return head + "\n" + s
        if s:  # first non-empty line counts as a heading for Setext/Jina style output
            head += "\n" + s
            break
    return head


def _html_title(html: str) -> str:
    m = _TITLE_RE.search(html or "")
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def _trafilatura_main_text(html: str) -> str:
    import trafilatura  # local import keeps module import cheap

    try:
        txt = trafilatura.extract(
            html,
            include_comments=False,
            include_tables=True,
            include_links=False,
            favor_precision=False,
            deduplicate=False,
        )
    except Exception:  # trafilatura can choke on malformed markup
        txt = None
    return txt or ""


def detect_silent_failure(
    content: str | bytes | None,
    content_format: str,
    http_status: int | None,
    headers: Mapping[str, Any] | None = None,
) -> Detection:
    """Classify one scraped response as VALID, SILENT FAILURE or HARD FAILURE.

    * ``markdown``: no trafilatura (the content is already extracted). Strip Markdown syntax
      and count real words. Look for WAF/CAPTCHA markers only in the head (first heading and
      first 300 chars), in HTTP headers, or anywhere when the page has fewer than 80 words.
    * ``html``: trafilatura main-text word count plus main-text/HTML ratio. Look for markers
      only in ``<title>``, in HTTP headers, or anywhere when trafilatura found fewer than 80 words.
      So a technical article *about* Cloudflare challenges still comes out VALID.
    """
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")
    content = content or ""
    fmt = (content_format or "").lower()
    if fmt not in ("html", "markdown"):
        raise ValueError(f"content_format must be 'html' or 'markdown', got {content_format!r}")

    status = int(http_status) if http_status is not None else 0
    if not 200 <= status < 300:
        return Detection(HARD_FAILURE, f"http_status_{status or 'none'}")
    if not content.strip():
        return Detection(SILENT_FAILURE, "empty_body_with_2xx")

    h = _normalise_headers(headers)

    if fmt == "markdown":
        words = count_words(strip_markdown(content))
        thin = words < MIN_WORDS
        header_hits = _waf_header_hits(h, thin=thin, http_status=status)
        if header_hits:
            return Detection(SILENT_FAILURE, "waf_header", words, None, tuple(header_hits))
        head_markers = _find_markers(_markdown_head(content))
        if head_markers:
            return Detection(SILENT_FAILURE, "waf_marker_in_head", words, None, tuple(head_markers))
        if thin:
            body_markers = _find_markers(content)
            reason = "waf_marker_thin_content" if body_markers else "thin_content"
            return Detection(SILENT_FAILURE, reason, words, None, tuple(body_markers))
        return Detection(VALID, "ok", words)

    # --- HTML -------------------------------------------------------------
    main_text = _trafilatura_main_text(content)
    words = count_words(main_text)
    ratio = round(len(main_text) / max(len(content), 1), 5)
    thin = words < MIN_WORDS
    title_markers = _find_markers(_html_title(content))
    if title_markers:
        return Detection(SILENT_FAILURE, "waf_marker_in_title", words, ratio, tuple(title_markers))
    header_hits = _waf_header_hits(h, thin=thin, http_status=status)
    if header_hits:
        return Detection(SILENT_FAILURE, "waf_header", words, ratio, tuple(header_hits))
    if thin:
        body_markers = _find_markers(content)
        reason = "waf_marker_thin_content" if body_markers else "thin_content"
        return Detection(SILENT_FAILURE, reason, words, ratio, tuple(body_markers))
    if ratio < LOW_TEXT_RATIO and words < LOW_TEXT_RATIO_MAX_WORDS:
        return Detection(SILENT_FAILURE, "low_text_to_html_ratio", words, ratio)
    return Detection(VALID, "ok", words, ratio)


# ---------------------------------------------------------------------------
# Config, URLs and anonymisation
# ---------------------------------------------------------------------------
DEFAULT_BUDGET: dict[str, Any] = {
    "max_urls_tier1": 15,
    "max_urls_tier2": 35,
    "max_credits_per_vendor": {
        "zenrows": {"free_pool": 1000, "unit": "credits", "plan_tier_tested": "Free trial",
                    "multipliers": {TIER1: 5, TIER2: 25}},
        "firecrawl": {"free_pool": 500, "unit": "credits", "plan_tier_tested": "Free",
                      "multipliers": {TIER1: 1, TIER2: 5}},
        "scrapingbee": {"free_pool": 1000, "unit": "credits", "plan_tier_tested": "Free trial",
                        "multipliers": {TIER1: 5, TIER2: 25}},
        "apify": {"free_pool": 5.0, "unit": "usd_platform_credit", "plan_tier_tested": "Free",
                  "multipliers": {TIER1: 1, TIER2: 1}},
        "brightdata": {"free_pool": 5.0, "unit": "usd_trial_credit", "plan_tier_tested": "Trial",
                       "multipliers": {TIER1: 1, TIER2: 1}},
        "jina": {"free_pool": 1_000_000, "unit": "tokens", "plan_tier_tested": "Free API key",
                 "multipliers": {TIER1: 1}},
        "crawl4ai": {"free_pool": None, "unit": "self_hosted", "plan_tier_tested": "Self-hosted",
                     "multipliers": {TIER1: 1}},
    },
    "pricing_assumptions_usd": {
        "zenrows": {"usd_per_credit": 0.000276},
        "firecrawl": {"usd_per_credit": 0.00083},
        "scrapingbee": {"usd_per_credit": 0.000196},
        "apify": {"usd_per_compute_unit": 0.4, "usd_per_residential_gb": 8.0},
        "brightdata": {"usd_per_1k_requests": 1.5, "usd_per_gb": 0.0},
        "jina": {"usd_per_1m_tokens": 0.05},
    },
    "crawl4ai_cost_model": {
        "vps_usd_per_month": 24.0,
        "vps_sustained_pages_per_month": 300_000,
        "proxy_usd_per_gb": 4.0,
        "use_proxy": True,
        "avg_page_overhead_factor": 3.0,
    },
    "graceful_stop": {
        "stop_on_http_status": [402],
        "stop_on_429_if_body_matches": ["quota", "credit", "insufficient", "usage limit",
                                        "limit exceeded", "plan limit", "out of", "upgrade"],
        "rate_limit_retry": {"max_retries": 3, "backoff_seconds": [2, 5, 10]},
        "stop_when_projected_credits_exceed_cap": True,
        "shared_quota_across_tiers": True,
    },
    "request_timeout_seconds": 90,
    "tier2_mode": {"scrapingbee": "premium", "zenrows": "premium", "firecrawl": "stealth"},
}


def load_budget(path: Path | None) -> dict[str, Any]:
    budget = json.loads(json.dumps(DEFAULT_BUDGET))
    if path:
        user = json.loads(Path(path).read_text(encoding="utf-8"))
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(budget.get(k), dict):
                budget[k].update(v)
            else:
                budget[k] = v
    return budget


def url_hash8(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:8]


@dataclass
class Target:
    ref: str  # public: id/url ; private: "<waf_category>:<hash8>"
    url: str  # never serialised for private targets
    visibility: str  # public | private
    category: str  # docs/spa_test/... or waf_category
    js_required: bool = True

    @property
    def public_url(self) -> str | None:
        return self.url if self.visibility == "public" else None

    def label(self) -> dict[str, Any]:
        if self.visibility == "private":
            return {"url_ref": self.ref, "waf_category": self.category, "url_visibility": "private"}
        return {"url_ref": self.ref, "target_url": self.url, "category": self.category,
                "url_visibility": "public"}


def load_targets(path: Path, *, private: bool, limit: int) -> list[Target]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = data["urls"] if isinstance(data, dict) else data
    out: list[Target] = []
    for i, row in enumerate(rows[:limit]):
        url = row["url"] if isinstance(row, dict) else str(row)
        if private:
            waf = (row.get("waf_category") if isinstance(row, dict) else None) or "Standard JS"
            out.append(Target(f"{waf}:{url_hash8(url)}", url, "private", waf, True))
        else:
            rid = row.get("id", f"public-{i + 1:02d}") if isinstance(row, dict) else f"public-{i + 1:02d}"
            cat = row.get("category", "public") if isinstance(row, dict) else "public"
            js = bool(row.get("js_required", True)) if isinstance(row, dict) else True
            out.append(Target(rid, url, "public", cat, js))
    return out


def scrub_private(obj: Any, target: Target) -> Any:
    """Replace every hostname/URL of a private target with its anonymous ref (recursively)."""
    if target.visibility != "private":
        return obj
    parts = urlsplit(target.url)
    host = (parts.hostname or "").lower()
    needles = {target.url, quote(target.url, safe=""), quote(target.url, safe=":/")}
    if host:
        needles |= {host, host.removeprefix("www.")}
        bare = host.removeprefix("www.")
        if bare.count(".") >= 1:
            needles.add(bare.split(".")[-2])  # registrable label, e.g. "example" (only if long)
    needles = {n for n in needles if n and len(n) >= 4}
    placeholder = f"<PRIVATE:{target.ref}>"

    def _s(s: str) -> str:
        for n in sorted(needles, key=len, reverse=True):
            s = re.sub(re.escape(n), placeholder, s, flags=re.IGNORECASE)
        return s

    def _walk(o: Any) -> Any:
        if isinstance(o, str):
            return _s(o)
        if isinstance(o, dict):
            return {(_s(k) if isinstance(k, str) else k): _walk(v) for k, v in o.items()}
        if isinstance(o, (list, tuple)):
            return [_walk(v) for v in o]
        return o

    return _walk(obj)


# ---------------------------------------------------------------------------
# Vendor adapters
# ---------------------------------------------------------------------------
@dataclass
class FetchResult:
    api_status: int | None
    target_status: int | None
    content: str
    content_format: str
    headers: dict[str, str]
    body_json: Any = None
    bytes_downloaded: int = 0
    credits: float | None = None
    credit_unit: str = "credits"
    cost_usd: float | None = None
    cost_source: str = "estimated_pricing"
    usage: dict[str, Any] = field(default_factory=dict)
    request: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


COST_HEADER_CANDIDATES = (
    "x-request-credits",
    "spb-cost",
    "x-credits-used",
    "x-zenrows-cost",
    "x-credits-cost",
)
COST_JSON_KEYS = ("creditsUsed", "credits_used", "creditsConsumed", "cost", "credits")


def _find_json_key(obj: Any, keys: tuple[str, ...]) -> tuple[str, Any] | None:
    if isinstance(obj, dict):
        for k in keys:
            if k in obj and isinstance(obj[k], (int, float)) and not isinstance(obj[k], bool):
                return k, obj[k]
        for v in obj.values():
            hit = _find_json_key(v, keys)
            if hit:
                return hit
    elif isinstance(obj, list):
        for v in obj[:5]:
            hit = _find_json_key(v, keys)
            if hit:
                return hit
    return None


def parse_reported_cost(headers: Mapping[str, Any], body_json: Any) -> tuple[float | None, str | None]:
    """Return (credits, source_key) reported by the vendor in headers or JSON body."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    for name in COST_HEADER_CANDIDATES:
        if name in h:
            try:
                return float(h[name]), f"header:{name}"
            except ValueError:
                continue
    hit = _find_json_key(body_json, COST_JSON_KEYS)
    if hit:
        return float(hit[1]), f"json:{hit[0]}"
    return None, None


def debug_header_view(headers: Mapping[str, Any], body_json: Any) -> dict[str, Any]:
    """All x-* headers plus every usage/cost-related key in the JSON body (for --debug-headers)."""
    view = {"x_headers": {}, "cost_headers": {}, "json_usage_keys": {}}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk.startswith("x-"):
            view["x_headers"][lk] = v
        if lk in COST_HEADER_CANDIDATES or "cost" in lk or "credit" in lk or "concurrency" in lk:
            view["cost_headers"][lk] = v

    def _walk(o: Any, path: str) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                p = f"{path}.{k}" if path else k
                lk = k.lower()
                if any(t in lk for t in ("usage", "cost", "credit", "computeunit", "token", "cachestate", "cachedat", "proxyused")):
                    if not isinstance(v, (dict, list)) or lk in ("usage", "stats"):
                        view["json_usage_keys"][p] = v
                _walk(v, p)
        elif isinstance(o, list):
            for i, v in enumerate(o[:3]):
                _walk(v, f"{path}[{i}]")

    _walk(body_json, "")
    return view


class Vendor:
    id: str = ""
    name: str = ""
    env_keys: tuple[str, ...] = ()
    tiers: tuple[str, ...] = (TIER1,)
    content_format: str = "markdown"
    credit_unit: str = "credits"

    def __init__(self, budget: dict[str, Any], env: Mapping[str, str]):
        self.budget = budget
        self.env = env
        self.pricing = budget.get("pricing_assumptions_usd", {}).get(self.id, {})
        caps = budget.get("max_credits_per_vendor", {}).get(self.id, {})
        self.multipliers = caps.get("multipliers", {})
        self.plan_tier_tested = caps.get("plan_tier_tested", "unknown")
        self.free_pool = caps.get("free_pool")
        self.timeout = float(budget.get("request_timeout_seconds", 90))

    # --- helpers ---------------------------------------------------------
    def key(self, name: str | None = None) -> str:
        return self.env.get(name or self.env_keys[0], "") if self.env_keys else ""

    def available(self) -> tuple[bool, str]:
        missing = [k for k in self.env_keys if not self.env.get(k)]
        return (not missing, f"missing env: {', '.join(missing)}" if missing else "ok")

    def expected_credits(self, tier: str) -> float:
        return float(self.multipliers.get(tier, 1))

    def usd_per_credit(self) -> float | None:
        return self.pricing.get("usd_per_credit")

    def advertised_cost_per_1k(self) -> float | None:
        """Headline price on the pricing page: one base request (1 credit)."""
        u = self.usd_per_credit()
        return round(u * 1000, 6) if u is not None else None

    def to_usd(self, credits: float | None) -> float | None:
        u = self.usd_per_credit()
        return None if credits is None or u is None else credits * u

    async def throttle(self) -> None:
        """Optional per-vendor pacing hook executed before the latency timer starts."""
        return None

    async def fetch(self, client: Any, target: Target, tier: str) -> FetchResult:  # pragma: no cover
        raise NotImplementedError

    def _finish_credit_based(self, r: Any, req: dict[str, Any], tier: str, *,
                             content: str, target_status: int | None, body_json: Any = None,
                             fmt: str | None = None) -> FetchResult:
        headers = {k.lower(): v for k, v in r.headers.items()}
        credits, src = parse_reported_cost(headers, body_json)
        if credits is not None:
            cost_source = "api_header"
        else:
            # Vendors usually do not bill failed requests; bill the multiplier only on 2xx.
            credits = self.expected_credits(tier) if 200 <= r.status_code < 300 else 0.0
            cost_source = "estimated_pricing"
        return FetchResult(
            api_status=r.status_code, target_status=target_status, content=content,
            content_format=fmt or self.content_format, headers=headers, body_json=body_json,
            bytes_downloaded=len(r.content), credits=credits, credit_unit=self.credit_unit,
            cost_usd=self.to_usd(credits), cost_source=cost_source,
            usage={"cost_key": src} if src else {}, request=req,
        )


def _int_or_none(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


class ZenRows(Vendor):
    id, name, env_keys = "zenrows", "ZenRows", ("ZENROWS_API_KEY",)
    tiers = (TIER1, TIER2)
    content_format = "markdown"
    ENDPOINT = "https://api.zenrows.com/v1/"

    async def fetch(self, client, target, tier):
        params = {"apikey": self.key(), "url": target.url, "js_render": "true",
                  "response_type": "markdown"}
        if tier == TIER2:
            params["premium_proxy"] = "true"
            params["antibot"] = "true"
        req = {"method": "GET", "endpoint": self.ENDPOINT, "params": params}
        r = await client.get(self.ENDPOINT, params=params, timeout=self.timeout)
        ts = _int_or_none(r.headers.get("zr-status")) or (r.status_code if r.status_code < 400 else None)
        res = self._finish_credit_based(r, req, tier, content=r.text, target_status=ts)
        # Fallback if ZenRows ever returns only `x-request-cost` ($0.001/credit scale) without `x-request-credits`.
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        if "x-request-credits" not in hdrs and "x-request-cost" in hdrs:
            try:
                raw_cost = float(hdrs["x-request-cost"])
                credits = raw_cost * 1000.0
                res.credits = credits
                res.cost_usd = self.to_usd(credits)
                res.cost_source = "api_header"
                res.usage["cost_key"] = "header:x-request-cost*1000"
            except ValueError:
                pass
        return res


class Firecrawl(Vendor):
    id, name, env_keys = "firecrawl", "Firecrawl", ("FIRECRAWL_API_KEY",)
    tiers = (TIER1, TIER2)
    content_format = "markdown"
    ENDPOINT = "https://api.firecrawl.dev/v2/scrape"
    MAX_RPM = 9.0
    MIN_INTERVAL_SECONDS = 60.0 / MAX_RPM  # <= 9 RPM (~6.67s spacing, safely under 10 RPM free cap)

    def __init__(self, budget: dict[str, Any], env: Mapping[str, str]):
        super().__init__(budget, env)
        self._last_request_at: float | None = None
        self._throttled_once = False

    async def throttle(self) -> None:
        rpm = float((self.budget.get("max_rpm_per_vendor") or {}).get(self.id, self.MAX_RPM))
        if rpm <= 0:
            return
        interval = 60.0 / rpm
        now = time.monotonic()
        if self._last_request_at is not None:
            wait = interval - (now - self._last_request_at)
            if wait > 0:
                await asyncio.sleep(wait)
        self._last_request_at = time.monotonic()
        self._throttled_once = True

    def _build_payload(self, target: Target, tier: str) -> dict[str, Any]:
        payload: dict[str, Any] = {"url": target.url, "formats": ["markdown"], "onlyMainContent": True,
                                   "timeout": int(self.timeout * 1000)}
        if tier == TIER2:
            payload["proxy"] = self.budget.get("tier2_mode", {}).get("firecrawl", "stealth")
        return payload

    async def fetch(self, client, target, tier):
        if not self._throttled_once:
            await self.throttle()
        self._throttled_once = False
        payload = self._build_payload(target, tier)
        headers = {"Authorization": f"Bearer {self.key()}", "Content-Type": "application/json"}
        req = {"method": "POST", "endpoint": self.ENDPOINT, "headers": headers, "json": payload}
        r = await client.post(self.ENDPOINT, json=payload, headers=headers, timeout=self.timeout + 10)
        body = _safe_json(r)
        data = (body or {}).get("data") or {}
        md = data.get("markdown") or ""
        ts = _int_or_none((data.get("metadata") or {}).get("statusCode"))
        if ts is None and r.status_code == 200 and md:
            ts = 200
        return self._finish_credit_based(r, req, tier, content=md, target_status=ts, body_json=body)


class FirecrawlLive(Firecrawl):
    """Tier 2 control variant of Firecrawl v2 with global 48h cache disabled (`maxAge: 0`)."""
    id, name, env_keys = "firecrawl_live", "Firecrawl v2 (Live, maxAge: 0)", ("FIRECRAWL_API_KEY",)
    tiers = (TIER2,)

    def __init__(self, budget: dict[str, Any], env: Mapping[str, str]):
        super().__init__(budget, env)
        if not self.pricing:
            self.pricing = budget.get("pricing_assumptions_usd", {}).get("firecrawl", {})
        fc_caps = budget.get("max_credits_per_vendor", {}).get("firecrawl", {})
        if not self.multipliers:
            self.multipliers = fc_caps.get("multipliers", {TIER2: 5})
        if self.plan_tier_tested == "unknown":
            self.plan_tier_tested = fc_caps.get("plan_tier_tested", "Free (1,000 credits)")
        if self.free_pool is None:
            self.free_pool = fc_caps.get("free_pool")

    def _build_payload(self, target: Target, tier: str) -> dict[str, Any]:
        payload = super()._build_payload(target, tier)
        payload["maxAge"] = 0
        return payload


class ScrapingBee(Vendor):
    id, name, env_keys = "scrapingbee", "ScrapingBee", ("SCRAPINGBEE_API_KEY",)
    tiers = (TIER1, TIER2)
    content_format = "html"
    ENDPOINT = "https://app.scrapingbee.com/api/v1/"

    def expected_credits(self, tier: str) -> float:
        if tier == TIER2 and self.budget.get("tier2_mode", {}).get("scrapingbee") == "stealth":
            return 75.0
        return super().expected_credits(tier)

    async def fetch(self, client, target, tier):
        params = {"api_key": self.key(), "url": target.url, "render_js": "true"}
        if tier == TIER2:
            mode = self.budget.get("tier2_mode", {}).get("scrapingbee", "premium")
            params["stealth_proxy" if mode == "stealth" else "premium_proxy"] = "true"
        req = {"method": "GET", "endpoint": self.ENDPOINT, "params": params}
        r = await client.get(self.ENDPOINT, params=params, timeout=self.timeout)
        ts = _int_or_none(r.headers.get("spb-initial-status-code")) or (
            r.status_code if r.status_code < 400 else None)
        return self._finish_credit_based(r, req, tier, content=r.text, target_status=ts)


class Apify(Vendor):
    id, name, env_keys = "apify", "Apify", ("APIFY_API_TOKEN",)
    tiers = (TIER1, TIER2)
    content_format = "markdown"
    credit_unit = "compute_units"
    ACTOR = "apify~website-content-crawler"
    BASE = "https://api.apify.com/v2"

    def expected_credits(self, tier: str) -> float:
        return 0.02  # rough CU per single-page run; real CU is recorded from the run object

    def advertised_cost_per_1k(self) -> float | None:
        cu = self.pricing.get("usd_per_compute_unit")
        return round(cu * 0.02 * 1000, 6) if cu else None

    async def fetch(self, client, target, tier):
        headers = {"Authorization": f"Bearer {self.key()}"}
        actor_input: dict[str, Any] = {
            "startUrls": [{"url": target.url}], "maxCrawlPages": 1, "maxCrawlDepth": 0,
            "crawlerType": "playwright:adaptive", "saveMarkdown": True, "removeCookieWarnings": True,
            "proxyConfiguration": {"useApifyProxy": True},
        }
        if tier == TIER2:
            actor_input["proxyConfiguration"]["apifyProxyGroups"] = ["RESIDENTIAL"]
            actor_input["crawlerType"] = "playwright:firefox"
        run_url = f"{self.BASE}/acts/{self.ACTOR}/runs"
        wait = int(min(self.timeout, 300))
        req = {"method": "POST", "endpoint": run_url, "params": {"waitForFinish": wait},
               "headers": headers, "json": actor_input}
        r = await client.post(run_url, params={"waitForFinish": wait}, json=actor_input,
                              headers=headers, timeout=wait + 30)
        run = (_safe_json(r) or {}).get("data") or {}
        md, ts, items_bytes = "", None, 0
        if run.get("defaultDatasetId"):
            ir = await client.get(f"{self.BASE}/datasets/{run['defaultDatasetId']}/items",
                                  params={"clean": "true", "format": "json"}, headers=headers,
                                  timeout=self.timeout)
            items = _safe_json(ir) or []
            items_bytes = len(ir.content)
            if items:
                md = items[0].get("markdown") or items[0].get("text") or ""
                ts = _int_or_none((items[0].get("crawl") or {}).get("httpStatusCode"))
        stats = run.get("stats") or {}
        cu = stats.get("computeUnits")
        usd = run.get("usageTotalUsd")
        usage = {"computeUnits": cu, "usageTotalUsd": usd, "usage": run.get("usage"),
                 "runStatus": run.get("status")}
        if usd is None and cu is not None:
            usd = cu * float(self.pricing.get("usd_per_compute_unit", 0.4))
        api_status = r.status_code if r.status_code >= 400 else (200 if run.get("status") == "SUCCEEDED" else 599)
        if ts is None and api_status == 200 and md:
            ts = 200
        return FetchResult(
            api_status=api_status, target_status=ts, content=md, content_format="markdown",
            headers={k.lower(): v for k, v in r.headers.items()}, body_json={"data": usage},
            bytes_downloaded=len(r.content) + items_bytes, credits=cu, credit_unit="compute_units",
            cost_usd=usd, cost_source="measured_usage" if cu is not None or usd is not None else "estimated_pricing",
            usage=usage, request=req,
        )


class BrightData(Vendor):
    id, name = "brightdata", "Bright Data"
    env_keys = ("BRIGHTDATA_API_KEY", "BRIGHTDATA_ZONE")
    tiers = (TIER1, TIER2)
    content_format = "markdown"
    credit_unit = "requests"
    ENDPOINT = "https://api.brightdata.com/request"

    def advertised_cost_per_1k(self) -> float | None:
        return self.pricing.get("usd_per_1k_requests")

    async def fetch(self, client, target, tier):
        headers = {"Authorization": f"Bearer {self.key('BRIGHTDATA_API_KEY')}",
                   "Content-Type": "application/json"}
        payload = {"zone": self.env.get("BRIGHTDATA_ZONE", ""), "url": target.url,
                   "format": "raw", "data_format": "markdown"}
        req = {"method": "POST", "endpoint": self.ENDPOINT, "headers": headers, "json": payload}
        r = await client.post(self.ENDPOINT, json=payload, headers=headers, timeout=self.timeout)
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        reported, src = parse_reported_cost(hdrs, None)
        nbytes = len(r.content)
        ok = 200 <= r.status_code < 300
        per_req = float(self.pricing.get("usd_per_1k_requests", 1.5)) / 1000
        per_gb = float(self.pricing.get("usd_per_gb", 0.0))
        usd = (per_req if ok else 0.0) + per_gb * nbytes / 1e9
        ts = _int_or_none(hdrs.get("x-brd-status-code") or hdrs.get("x-luminati-status-code")) or (
            r.status_code if ok else None)
        return FetchResult(
            api_status=r.status_code, target_status=ts, content=r.text, content_format="markdown",
            headers=hdrs, bytes_downloaded=nbytes, credits=reported if reported is not None else (1.0 if ok else 0.0),
            credit_unit="requests", cost_usd=usd,
            cost_source="api_header" if reported is not None else "measured_usage",
            usage={"bytes": nbytes, "cost_key": src}, request=req,
        )


class Jina(Vendor):
    id, name, env_keys = "jina", "Jina Reader", ("JINA_API_KEY",)
    tiers = (TIER1,)
    content_format = "markdown"
    credit_unit = "tokens"
    ENDPOINT = "https://r.jina.ai/"
    KEYLESS_PLAN_TIER = "Keyless public endpoint (20 RPM)"
    KEYLESS_MAX_RPM = 18.0
    KEYLESS_MIN_INTERVAL_SECONDS = 60.0 / KEYLESS_MAX_RPM  # <= 18 RPM (~3.34s spacing)

    def __init__(self, budget: dict[str, Any], env: Mapping[str, str]):
        super().__init__(budget, env)
        self.keyless = not bool(self.key())
        self._last_request_at: float | None = None
        self._throttled_once = False
        if self.keyless:
            self.plan_tier_tested = self.KEYLESS_PLAN_TIER
            self.free_pool = None

    def available(self) -> tuple[bool, str]:
        if self.keyless:
            return True, "keyless public endpoint (<=18 RPM)"
        return True, "ok"

    def expected_credits(self, tier: str) -> float:
        return 0.0 if self.keyless else 10_000.0

    def advertised_cost_per_1k(self) -> float | None:
        p = self.pricing.get("usd_per_1m_tokens")
        return round(p * 10_000 / 1e6 * 1000, 6) if p else None  # ~10k tokens/page reference

    async def throttle(self) -> None:
        if not self.keyless:
            return
        now = time.monotonic()
        if self._last_request_at is not None:
            wait = self.KEYLESS_MIN_INTERVAL_SECONDS - (now - self._last_request_at)
            if wait > 0:
                await asyncio.sleep(wait)
        self._last_request_at = time.monotonic()
        self._throttled_once = True

    async def fetch(self, client, target, tier):
        if self.keyless and not self._throttled_once:
            await self.throttle()
        self._throttled_once = False

        headers = {
            "Accept": "application/json",
            "X-Return-Format": "markdown",
            "X-Engine": "browser",
        }
        if not self.keyless:
            headers["Authorization"] = f"Bearer {self.key()}"
        endpoint = self.ENDPOINT + target.url
        req = {"method": "GET", "endpoint": endpoint, "headers": headers}
        r = await client.get(endpoint, headers=headers, timeout=self.timeout)
        body = _safe_json(r) or {}
        data = body.get("data") or {}
        content = data.get("content") or ("" if body else r.text)
        tokens = (data.get("usage") or {}).get("tokens") or (body.get("usage") or {}).get("tokens")
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        p = float(self.pricing.get("usd_per_1m_tokens", 0.05))
        ts = _int_or_none(body.get("code")) or (r.status_code if r.status_code < 400 else None)
        cost_usd = (tokens * p / 1e6) if tokens is not None else None
        return FetchResult(
            api_status=r.status_code, target_status=ts, content=content, content_format="markdown",
            headers=hdrs, body_json=body if not content else {"usage": data.get("usage")},
            bytes_downloaded=len(r.content), credits=float(tokens) if tokens is not None else None,
            credit_unit="tokens", cost_usd=cost_usd,
            cost_source="api_header" if tokens is not None else "estimated_pricing",
            usage={"tokens": tokens, "keyless": self.keyless}, request=req,
        )


class Crawl4AI(Vendor):
    id, name, env_keys = "crawl4ai", "Crawl4AI", ()
    tiers = (TIER1,)
    content_format = "markdown"
    credit_unit = "self_hosted"

    def available(self) -> tuple[bool, str]:
        try:
            import crawl4ai  # noqa: F401
        except Exception as exc:  # pragma: no cover - environment dependent
            return False, f"optional fallback: crawl4ai not importable ({type(exc).__name__})"
        return True, "ok"

    def cost_per_request(self, nbytes: int) -> float:
        m = self.budget.get("crawl4ai_cost_model", {})
        vps = float(m.get("vps_usd_per_month", 24.0)) / max(float(m.get("vps_sustained_pages_per_month", 300000)), 1)
        proxy = 0.0
        if m.get("use_proxy", True):
            proxy = float(m.get("proxy_usd_per_gb", 4.0)) * nbytes * float(m.get("avg_page_overhead_factor", 3.0)) / 1e9
        return vps + proxy

    def advertised_cost_per_1k(self) -> float | None:
        return round(self.cost_per_request(500_000) * 1000, 6)  # reference 500 KB page

    async def fetch(self, client, target, tier):
        from crawl4ai import AsyncWebCrawler  # type: ignore

        req = {"method": "LOCAL", "endpoint": "crawl4ai.AsyncWebCrawler.arun", "params": {"url": target.url}}
        async with AsyncWebCrawler() as crawler:
            res = await asyncio.wait_for(crawler.arun(url=target.url), timeout=self.timeout)
        md = res.markdown if isinstance(res.markdown, str) else getattr(res.markdown, "raw_markdown", "") or ""
        html = res.html or ""
        nbytes = len(html.encode("utf-8"))
        status = getattr(res, "status_code", None) or (200 if res.success else None)
        hdrs = {str(k).lower(): str(v) for k, v in (getattr(res, "response_headers", None) or {}).items()}
        return FetchResult(
            api_status=200 if res.success else 599, target_status=status, content=md,
            content_format="markdown", headers=hdrs, bytes_downloaded=nbytes, credits=None,
            credit_unit="self_hosted", cost_usd=self.cost_per_request(nbytes),
            cost_source="estimated_pricing", usage={"bytes": nbytes}, request=req,
            error=None if res.success else (res.error_message or "crawl failed"),
        )


VENDOR_CLASSES: dict[str, type[Vendor]] = {
    c.id: c for c in (ZenRows, Firecrawl, FirecrawlLive, ScrapingBee, Apify, BrightData, Jina, Crawl4AI)
}
TIER1_VENDORS = tuple(v for v, c in VENDOR_CLASSES.items() if TIER1 in c.tiers)
TIER2_VENDORS = tuple(v for v, c in VENDOR_CLASSES.items() if TIER2 in c.tiers)


def _safe_json(r: Any) -> Any:
    try:
        return r.json()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def percentile(values: list[float], pct: float) -> float | None:
    """Nearest-rank-interpolated percentile (same as numpy 'linear')."""
    if not values:
        return None
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 1)
    k = (len(s) - 1) * pct / 100.0
    f, c = math.floor(k), math.ceil(k)
    v = s[f] if f == c else s[f] + (s[c] - s[f]) * (k - f)
    return round(v, 1)


@dataclass
class Sample:
    latency_ms: float
    api_status: int | None
    target_status: int | None
    verdict: str
    reason: str
    word_count: int
    credits: float | None
    cost_usd: float | None
    cost_source: str
    bytes_downloaded: int
    category: str


def _r(v: float | None, n: int = 6) -> float | None:
    return None if v is None else round(v, n)


def aggregate(samples: list[Sample], *, vendor: Vendor, tier: str, total_target: int,
              quota_exhausted_at_n: int | None, stop_reason: str | None, status: str) -> dict[str, Any]:
    n = len(samples)
    lat = [s.latency_ms for s in samples if s.api_status is not None]
    http200 = [s for s in samples if s.api_status == 200 and (s.target_status in (None, 200))]
    valid = [s for s in samples if s.verdict == VALID]
    silent = [s for s in samples if s.verdict == SILENT_FAILURE]
    hard = [s for s in samples if s.verdict == HARD_FAILURE]
    credits = [s.credits for s in samples if s.credits is not None]
    costs = [s.cost_usd for s in samples if s.cost_usd is not None]
    total_cost = sum(costs) if costs else None
    nominal = (total_cost / n * 1000) if (total_cost is not None and n) else None
    effective = (total_cost / len(valid) * 1000) if (total_cost is not None and valid) else None
    sources: dict[str, int] = {}
    for s in samples:
        sources[s.cost_source] = sources.get(s.cost_source, 0) + 1
    by_cat: dict[str, dict[str, Any]] = {}
    for s in samples:
        c = by_cat.setdefault(s.category, {"n": 0, "valid": 0})
        c["n"] += 1
        c["valid"] += s.verdict == VALID
    for c in by_cat.values():
        c["valid_markdown_rate"] = round(c["valid"] / c["n"], 4) if c["n"] else None
    return {
        "vendor": vendor.id,
        "name": vendor.name,
        "tier": tier,
        "status": status,
        "stop_reason": stop_reason,
        "plan_tier_tested": vendor.plan_tier_tested,
        "content_format": vendor.content_format,
        "total_urls_target": total_target,
        "urls_completed": n,
        "quota_exhausted_at_n": quota_exhausted_at_n,
        "p50_ms": percentile(lat, 50),
        "p95_ms": percentile(lat, 95),
        "p99_ms": percentile(lat, 99),
        "http_200_rate": round(len(http200) / n, 4) if n else None,
        "valid_markdown_rate": round(len(valid) / n, 4) if n else None,
        "silent_failure_rate": round(len(silent) / len(http200), 4) if http200 else (0.0 if n else None),
        "hard_failure_rate": round(len(hard) / n, 4) if n else None,
        "valid_count": len(valid),
        "silent_failure_count": len(silent),
        "hard_failure_count": len(hard),
        "credit_unit": vendor.credit_unit,
        "total_credits": _r(sum(credits), 4) if credits else None,
        "avg_credits_per_request": _r(sum(credits) / len(credits), 4) if credits else None,
        "total_cost_usd": _r(total_cost),
        "advertised_cost_per_1k_usd": vendor.advertised_cost_per_1k(),
        "nominal_cost_per_1k_usd": _r(nominal, 4),
        "effective_cost_per_1k_valid_usd": _r(effective, 4),
        "hidden_tax_multiplier": _r(effective / nominal, 3) if (effective and nominal) else None,
        "cost_source": max(sources, key=sources.get) if sources else None,
        "cost_sources": sources,
        "bytes_downloaded": sum(s.bytes_downloaded for s in samples),
        "by_category": by_cat,
    }


METRIC_DEFINITIONS = {
    "http_200_rate": "Requests where the API returned 200 and the target status was 200 (or not reported), divided by urls_completed.",
    "valid_markdown_rate": "Requests the silent-failure detector classified as VALID, divided by urls_completed.",
    "silent_failure_rate": "SILENT FAILURE responses divided by HTTP-200 responses (a 200 that carries a CAPTCHA, WAF page or empty content).",
    "nominal_cost_per_1k_usd": "Total cost divided by urls_completed, times 1000 (what you pay per 1k requests).",
    "effective_cost_per_1k_valid_usd": "Total cost divided by VALID responses, times 1000 (what you pay per 1k usable pages).",
    "hidden_tax_multiplier": "effective_cost_per_1k_valid_usd divided by nominal_cost_per_1k_usd. The extra you pay for 200-OK pages that are CAPTCHA or junk.",
    "advertised_cost_per_1k_usd": "Headline price: 1 base credit (or the vendor's base unit) times 1000, from pricing_assumptions_usd.",
    "quota_exhausted_at_n": "Number of URLs completed when the vendor returned 402/429 quota or the budget cap was reached. null means the run finished.",
    "cost_source": "Most frequent cost source: api_header | measured_usage | estimated_pricing.",
}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
class QuotaExhausted(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


_RATE_LIMIT_PHRASES = (
    "rate limit",
    "req/min",
    "requests per minute",
    "requests/min",
    "per minute",
    "per second",
    "too many requests",
    "retry after",
    "slow down",
)
_HARD_QUOTA_PHRASES = (
    "insufficient credit",
    "insufficient_credit",
    "out of credit",
    "credits exhausted",
    "quota exceeded",
    "monthly quota",
    "monthly limit",
    "plan credit",
    "no credits remaining",
    "balance exhausted",
)


def is_quota_error(
    status: int | None,
    body: str,
    gs: dict[str, Any],
    headers: Mapping[str, Any] | None = None,
) -> bool:
    if status in gs.get("stop_on_http_status", [402]):
        return True
    if status == 429:
        low = (body or "").lower()
        h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        if any(p in low for p in _HARD_QUOTA_PHRASES):
            return True
        if "retry-after" in h or any(p in low for p in _RATE_LIMIT_PHRASES):
            return False
        return any(m in low for m in gs.get("stop_on_429_if_body_matches", []))
    return False


def _retry_after_seconds(headers: Mapping[str, Any] | None, body_json: Any) -> float | None:
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    raw = h.get("retry-after")
    if raw is not None:
        try:
            return max(0.0, min(float(raw), 75.0))
        except ValueError:
            pass
    if isinstance(body_json, dict):
        for key in ("retry_after", "retryAfter", "retry_after_seconds"):
            if isinstance(body_json.get(key), (int, float)):
                return max(0.0, min(float(body_json[key]), 75.0))
    return None


class Runner:
    def __init__(self, *, budget: dict[str, Any], env: Mapping[str, str], out_dir: Path, slug: str,
                 debug_headers: bool = False, log=print):
        self.budget = budget
        self.env = env
        self.out_dir = out_dir
        self.slug = slug
        self.debug_headers = debug_headers
        self.log = log
        self.gs = budget.get("graceful_stop", {})
        self.unsafe_path = out_dir / "raw_failures_unsafe.jsonl"
        self.debug_path = out_dir / "debug_headers.jsonl"
        self._lock = asyncio.Lock()
        self.credits_spent: dict[str, float] = {}
        self.exhausted: dict[str, str] = {}

    async def _append(self, path: Path, record: dict[str, Any]) -> None:
        async with self._lock:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    def _cap(self, vendor: Vendor) -> float | None:
        pool = vendor.free_pool
        return float(pool) if isinstance(pool, (int, float)) else None

    def _spend_unit(self, vendor: Vendor, res: FetchResult) -> float:
        # Free pools are counted in the vendor's unit (credits/tokens) or in USD for $ pools.
        unit = self.budget.get("max_credits_per_vendor", {}).get(vendor.id, {}).get("unit", "")
        if unit.startswith("usd"):
            return float(res.cost_usd or 0.0)
        return float(res.credits or 0.0)

    async def _one(self, client: Any, vendor: Vendor, target: Target, tier: str) -> tuple[Sample, FetchResult | None]:
        retry = self.gs.get("rate_limit_retry", {"max_retries": 3, "backoff_seconds": [2, 5, 10]})
        backoff = list(retry.get("backoff_seconds", [2, 5, 10]))
        attempt = 0
        while True:
            await vendor.throttle()
            t0 = time.perf_counter()
            try:
                res = await vendor.fetch(client, target, tier)
            except Exception as exc:  # network error / timeout / local crawler crash
                latency = (time.perf_counter() - t0) * 1000
                res = FetchResult(api_status=None, target_status=None, content="",
                                  content_format=vendor.content_format, headers={},
                                  credits=0.0, cost_usd=0.0, cost_source="estimated_pricing",
                                  error=f"{type(exc).__name__}: {exc}")
                if vendor.id == "crawl4ai":
                    res.cost_usd = vendor.cost_per_request(0)  # type: ignore[attr-defined]
                return self._sample(res, latency, target), res
            latency = (time.perf_counter() - t0) * 1000
            body_text = res.content or json.dumps(res.body_json or {})
            if is_quota_error(res.api_status, body_text, self.gs, res.headers):
                await self._record_failure(vendor, target, tier, res, latency, verdict="QUOTA_EXHAUSTED",
                                           reason=f"quota_{res.api_status}")
                raise QuotaExhausted(f"quota_{res.api_status}")
            if res.api_status == 429 and attempt < int(retry.get("max_retries", 3)):
                base_wait = backoff[min(attempt, len(backoff) - 1)] if backoff else 2
                ra = _retry_after_seconds(res.headers, res.body_json)
                wait = max(float(base_wait), (ra + 1.0) if ra is not None else 0.0)
                self.log(f"  [{vendor.id}] 429 rate limit, retry in {wait:.1f}s")
                await asyncio.sleep(wait)
                attempt += 1
                continue
            return self._sample(res, latency, target), res

    def _sample(self, res: FetchResult, latency: float, target: Target) -> Sample:
        status = res.target_status if res.target_status is not None else res.api_status
        if res.api_status is None or not (200 <= (res.api_status or 0) < 300):
            status = res.api_status
        det = detect_silent_failure(res.content, res.content_format, status, res.headers)
        return Sample(latency_ms=round(latency, 1), api_status=res.api_status, target_status=res.target_status,
                      verdict=det.verdict, reason=det.reason if not res.error else f"error:{res.error[:120]}",
                      word_count=det.word_count, credits=res.credits, cost_usd=res.cost_usd,
                      cost_source=res.cost_source, bytes_downloaded=res.bytes_downloaded,
                      category=target.category)

    async def _record_failure(self, vendor: Vendor, target: Target, tier: str, res: FetchResult,
                              latency: float, *, verdict: str, reason: str) -> None:
        rec = {
            "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "slug": self.slug, "vendor": vendor.id, "tier": tier, **target.label(),
            "verdict": verdict, "reason": reason, "api_status": res.api_status,
            "target_status": res.target_status, "latency_ms": round(latency, 1),
            "content_format": res.content_format, "cost_source": res.cost_source,
            "credits": res.credits, "request": res.request, "response_headers": res.headers,
            "body_snippet": (res.content or json.dumps(res.body_json, default=str) if res.body_json else res.content or "")[:2000],
            "error": res.error,
        }
        await self._append(self.unsafe_path, scrub_private(rec, target))

    async def run_vendor_tier(self, client: Any, vendor: Vendor, tier: str, targets: list[Target]) -> dict[str, Any]:
        total = len(targets)
        ok, why = vendor.available()
        if not ok:
            self.log(f"  [{vendor.id}] {tier}: SKIPPED ({why})")
            m = aggregate([], vendor=vendor, tier=tier, total_target=total, quota_exhausted_at_n=None,
                          stop_reason=why, status="skipped")
            return m
        samples: list[Sample] = []
        q_at: int | None = None
        stop_reason: str | None = None
        cap = self._cap(vendor)
        if self.gs.get("shared_quota_across_tiers", True) and vendor.id in self.exhausted:
            q_at, stop_reason = 0, self.exhausted[vendor.id]
        for i, target in enumerate(targets if q_at is None else []):
            spent = self.credits_spent.get(vendor.id, 0.0)
            if cap is not None and self.gs.get("stop_when_projected_credits_exceed_cap", True):
                unit = self.budget.get("max_credits_per_vendor", {}).get(vendor.id, {}).get("unit", "")
                projected = 0.0 if unit.startswith("usd") else vendor.expected_credits(tier)
                if spent + projected > cap:
                    q_at, stop_reason = i, "budget_cap"
                    break
            try:
                sample, res = await self._one(client, vendor, target, tier)
            except QuotaExhausted as qe:
                q_at, stop_reason = i, qe.reason
                self.exhausted[vendor.id] = qe.reason
                self.log(f"  [{vendor.id}] {tier}: QUOTA EXHAUSTED at n={i} ({qe.reason}), graceful stop")
                break
            samples.append(sample)
            if res is not None:
                self.credits_spent[vendor.id] = spent + self._spend_unit(vendor, res)
                if self.debug_headers:
                    view = {"vendor": vendor.id, "tier": tier, **target.label(), "api_status": res.api_status,
                            "cost_source": res.cost_source, "credits_parsed": res.credits,
                            **debug_header_view(res.headers, res.body_json)}
                    view = scrub_private(view, target)
                    await self._append(self.debug_path, view)
                    self.log("  [debug-headers] " + json.dumps(view, default=str)[:1500])
                if sample.verdict != VALID:
                    await self._record_failure(vendor, target, tier, res, sample.latency_ms,
                                               verdict=sample.verdict, reason=sample.reason)
            self.log(f"  [{vendor.id}] {tier} {i + 1}/{total} {target.ref:<28} {sample.verdict:<14} "
                     f"{sample.latency_ms:>8.0f} ms  credits={sample.credits}")
        status = "complete" if q_at is None else "incomplete"
        return aggregate(samples, vendor=vendor, tier=tier, total_target=total,
                         quota_exhausted_at_n=q_at, stop_reason=stop_reason, status=status)

    async def run(self, tier_targets: dict[str, list[Target]], vendors: dict[str, list[str]]) -> dict[str, Any]:
        import httpx

        self.out_dir.mkdir(parents=True, exist_ok=True)
        limits = httpx.Limits(max_connections=20, max_keepalive_connections=10)
        results: dict[str, Any] = {}
        async with httpx.AsyncClient(follow_redirects=True, limits=limits) as client:
            for tier in TIERS:
                targets = tier_targets.get(tier) or []
                if not targets:
                    results[tier] = {"label": TIER_LABELS[tier], "total_urls_target": 0, "skipped": True,
                                     "vendors": {}}
                    continue
                self.log(f"== {tier}: {len(targets)} URLs x {len(vendors[tier])} vendors")
                instances = [VENDOR_CLASSES[v](self.budget, self.env) for v in vendors[tier]]
                metrics = await asyncio.gather(*(self.run_vendor_tier(client, v, tier, targets) for v in instances))
                results[tier] = {"label": TIER_LABELS[tier], "total_urls_target": len(targets),
                                 "vendors": {m["vendor"]: m for m in metrics}}
        return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def load_env(env_file: Path | None) -> dict[str, str]:
    """Load non-empty shell env vars, then let explicit `--env-file` override empty/stale shell vars."""
    env = {k: v.strip() for k, v in os.environ.items() if isinstance(v, str) and v.strip()}
    candidates: list[Path] = []
    if env_file is not None:
        candidates.append(Path(env_file))
    if not candidates or not candidates[0].exists():
        for fallback in (Path.cwd() / ".env", REPO_ROOT.parent / "agent-stack-site" / ".env"):
            if fallback.exists():
                candidates.append(fallback)
                break
    for p in candidates:
        if p.exists():
            try:
                from dotenv import dotenv_values

                for k, v in dotenv_values(p).items():
                    if k and v is not None and str(v).strip():
                        env[k.strip()] = str(v).strip()
            except ImportError:  # minimal parser fallback
                for line in p.read_text(encoding="utf-8").splitlines():
                    if "=" in line and not line.lstrip().startswith("#"):
                        k, v = line.split("=", 1)
                        val = v.strip().strip('"').strip("'")
                        if k.strip() and val:
                            env[k.strip()] = val
            break
    return env


def recalculate_zenrows_entry(m: dict[str, Any], budget: dict[str, Any]) -> dict[str, Any]:
    """Fix 1000x undercounted ZenRows entries where `x-request-cost` ($0.001/credit) was parsed as credits."""
    out = json.loads(json.dumps(m))
    if out.get("vendor") != "zenrows":
        return out
    tot_cred = out.get("total_credits")
    avg_cred = out.get("avg_credits_per_request")
    n = int(out.get("urls_completed") or 0)
    valid = int(out.get("valid_count") or 0)
    # Only rescale if credits were recorded on the 0.001x `x-request-cost` scale (< 0.5 avg per request).
    if tot_cred is not None and avg_cred is not None and 0 < float(avg_cred) < 0.5 and n > 0:
        tot_cred = round(float(tot_cred) * 1000.0, 4)
        out["total_credits"] = tot_cred
        out["avg_credits_per_request"] = _r(tot_cred / n, 4)
    if out.get("total_credits") is not None and n > 0:
        zr_pricing = (budget.get("pricing_assumptions_usd") or {}).get("zenrows") or {}
        usd_per_credit = float(zr_pricing.get("usd_per_credit", 0.000276))
        total_cost = float(out["total_credits"]) * usd_per_credit
        nominal = (total_cost / n * 1000.0) if n else None
        effective = (total_cost / valid * 1000.0) if valid else None
        out["total_cost_usd"] = _r(total_cost)
        out["advertised_cost_per_1k_usd"] = round(usd_per_credit * 1000.0, 6)
        out["nominal_cost_per_1k_usd"] = _r(nominal, 4)
        out["effective_cost_per_1k_valid_usd"] = _r(effective, 4)
        out["hidden_tax_multiplier"] = _r(effective / nominal, 3) if (effective and nominal) else None
    plan_label = ((budget.get("max_credits_per_vendor") or {}).get("zenrows") or {}).get("plan_tier_tested")
    if plan_label:
        out["plan_tier_tested"] = plan_label
    return out


def recalculate_zenrows_results(results: dict[str, Any], budget: dict[str, Any]) -> dict[str, Any]:
    out = json.loads(json.dumps(results))
    for tdata in (out.get("tiers") or {}).values():
        vendors = tdata.get("vendors") or {}
        if "zenrows" in vendors:
            vendors["zenrows"] = recalculate_zenrows_entry(vendors["zenrows"], budget)
        if "jina" in vendors:
            jm = vendors["jina"]
            tot_tok = jm.get("total_credits")
            n = int(jm.get("urls_completed") or 0)
            valid = int(jm.get("valid_count") or 0)
            if tot_tok and n > 0 and not jm.get("total_cost_usd"):
                p = float(((budget.get("pricing_assumptions_usd") or {}).get("jina") or {}).get("usd_per_1m_tokens", 0.05))
                tot_usd = float(tot_tok) * p / 1e6
                nom = (tot_usd / n) * 1000.0
                eff = (tot_usd / valid) * 1000.0 if valid else None
                jm["total_cost_usd"] = _r(tot_usd)
                jm["advertised_cost_per_1k_usd"] = round(p * 10_000 / 1e6 * 1000.0, 6)
                jm["nominal_cost_per_1k_usd"] = _r(nom, 4)
                jm["effective_cost_per_1k_valid_usd"] = _r(eff, 4)
                jm["hidden_tax_multiplier"] = _r(eff / nom, 3) if (eff and nom) else None
    return out


def merge_results(
    base_results: dict[str, Any],
    new_tier_results: dict[str, Any],
    updated_vendors: set[str],
    *,
    budget: dict[str, Any],
    slug: str,
    recalc_zenrows: bool = True,
) -> dict[str, Any]:
    """Overlay newly executed `updated_vendors` onto `base_results` without touching other vendors."""
    merged = json.loads(json.dumps(base_results))
    if recalc_zenrows:
        merged = recalculate_zenrows_results(merged, budget)

    canonical_order = {TIER1: TIER1_VENDORS, TIER2: TIER2_VENDORS}
    for tier in TIERS:
        base_tier = (merged.setdefault("tiers", {})).setdefault(
            tier,
            {"label": TIER_LABELS[tier], "total_urls_target": 0, "vendors": {}},
        )
        new_tier = (new_tier_results or {}).get(tier) or {}
        if not new_tier.get("skipped") and new_tier.get("total_urls_target"):
            base_tier["total_urls_target"] = new_tier["total_urls_target"]
            base_tier.pop("skipped", None)
        base_v = base_tier.setdefault("vendors", {})
        new_v = new_tier.get("vendors") or {}
        for vid in updated_vendors:
            if vid in new_v:
                base_v[vid] = new_v[vid]
        caps_by_vendor = budget.get("max_credits_per_vendor") or {}
        for vid, entry in base_v.items():
            v_caps = caps_by_vendor.get(vid) or {}
            # Keep keyless plan_tier_tested intact if a vendor ran keyless
            if v_caps.get("plan_tier_tested") and "Keyless" not in str(entry.get("plan_tier_tested", "")):
                entry["plan_tier_tested"] = v_caps["plan_tier_tested"]
            if tier == TIER2 and v_caps.get("tier2_display_name"):
                entry["name"] = v_caps["tier2_display_name"]
        ordered = {k: base_v[k] for k in canonical_order[tier] if k in base_v}
        for k, v in base_v.items():
            if k not in ordered:
                ordered[k] = v
        base_tier["vendors"] = ordered

    now = _dt.datetime.now(_dt.timezone.utc)
    merged["harness_version"] = HARNESS_VERSION
    merged["slug"] = slug
    merged["generated_at"] = now.isoformat(timespec="seconds")
    meta = merged.setdefault("meta", {})
    meta["slug"] = slug
    meta["run_date"] = now.date().isoformat()
    meta["vendors_tier1"] = len(((merged["tiers"].get(TIER1) or {}).get("vendors")) or {})
    meta["vendors_tier2"] = len(((merged["tiers"].get(TIER2) or {}).get("vendors")) or {})
    merged["metric_definitions"] = METRIC_DEFINITIONS
    return merged


def _prepare_merged_jsonl(
    src_jsonl: Path,
    dst_jsonl: Path,
    updated_vendors: set[str],
    *,
    recalc_zenrows: bool = True,
) -> None:
    """Keep JSONL records for untouched vendors and drop stale records for `updated_vendors` before rerun."""
    kept: list[str] = []
    if src_jsonl.exists():
        for line in src_jsonl.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("vendor") in updated_vendors:
                continue
            if recalc_zenrows and rec.get("vendor") == "zenrows":
                for field_name in ("credits", "credits_parsed"):
                    val = rec.get(field_name)
                    if isinstance(val, (int, float)) and 0 < float(val) < 0.5:
                        rec[field_name] = round(float(val) * 1000.0, 4)
            kept.append(json.dumps(rec, ensure_ascii=False, default=str))
    dst_jsonl.parent.mkdir(parents=True, exist_ok=True)
    dst_jsonl.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")


def plan(tier_targets: dict[str, list[Target]], vendors: dict[str, list[str]], budget: dict[str, Any],
         env: Mapping[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {"tiers": {}, "vendors": {}}
    for tier in TIERS:
        out["tiers"][tier] = {"urls": len(tier_targets.get(tier) or []), "vendors": vendors[tier]}
    for vid, cls in VENDOR_CLASSES.items():
        v = cls(budget, env)
        ok, why = v.available()
        proj = sum(v.expected_credits(t) * len(tier_targets.get(t) or []) for t in TIERS if vid in vendors[t])
        out["vendors"][vid] = {"available": ok, "status": why, "plan_tier_tested": v.plan_tier_tested,
                               "free_pool": v.free_pool, "projected_units": proj,
                               "fits_free_pool": (v.free_pool is None or isinstance(v.free_pool, float)
                                                  or proj <= float(v.free_pool))}
    return out


def build_results(tier_results: dict[str, Any], *, slug: str, tier_targets: dict[str, list[Target]],
                  dry_run: bool = False) -> dict[str, Any]:
    waf_counts: dict[str, int] = {}
    for t in tier_targets.get(TIER2) or []:
        waf_counts[t.category] = waf_counts.get(t.category, 0) + 1
    now = _dt.datetime.now(_dt.timezone.utc)
    return {
        "schema_version": "1.0",
        "harness_version": HARNESS_VERSION,
        "slug": slug,
        "generated_at": now.isoformat(timespec="seconds"),
        "meta": {
            "slug": slug,
            "run_date": now.date().isoformat(),
            "layer": "layer2_web_data_scraping",
            "total_urls_tier1": len(tier_targets.get(TIER1) or []),
            "total_urls_tier2": len(tier_targets.get(TIER2) or []),
            "total_urls": sum(len(v or []) for v in tier_targets.values()),
            "vendors_tier1": len((tier_results.get(TIER1) or {}).get("vendors", {})),
            "vendors_tier2": len((tier_results.get(TIER2) or {}).get("vendors", {})),
            "waf_categories": waf_counts,
            "min_words_threshold": MIN_WORDS,
            "dry_run": dry_run,
        },
        "metric_definitions": METRIC_DEFINITIONS,
        "tiers": tier_results,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Layer 2 Web-Data & Scraping API benchmark harness")
    ap.add_argument("--urls", type=Path, default=REPO_ROOT / "config" / "urls_public_a.json",
                    help="Public Tier 1 URL list (default: config/urls_public_a.json)")
    ap.add_argument("--private-urls", type=Path, default=None,
                    help="Private Tier 2 commercial URL list (waf_category); hostnames are never written")
    ap.add_argument("--slug", default=None, help="Run identifier (default: layer2-YYYYMMDD-HHMM)")
    ap.add_argument("--output-dir", type=Path, default=None, help="Output dir (default: results/<slug>)")
    ap.add_argument("--dry-run", action="store_true", help="Validate config and print credit plan; no requests")
    ap.add_argument("--debug-headers", action="store_true",
                    help="Dump all x-* headers and usage/cost JSON keys per vendor response")
    ap.add_argument("--budget-caps", type=Path, default=None, help="budget_caps.json (default: built-in caps)")
    ap.add_argument("--env-file", type=Path, default=REPO_ROOT / ".env", help=".env with vendor keys")
    ap.add_argument("--vendors", default=None, help="Comma-separated subset of vendors")
    ap.add_argument("--only-vendors", default=None,
                    help="Run ONLY these comma-separated vendors (alias for --vendors; use with --merge-from)")
    ap.add_argument("--merge-from", type=Path, default=None,
                    help="Existing results.json to preserve non-targeted vendors from")
    ap.add_argument("--recalc-zenrows", action="store_true",
                    help="Recalculate ZenRows credits/USD in --merge-from if recorded on 0.001x x-request-cost scale")
    ap.add_argument("--max-urls", type=int, default=None, help="Override per-tier URL cap (smoke tests)")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    a = parse_args(argv)
    budget = load_budget(a.budget_caps)
    env = load_env(a.env_file)

    base_results: dict[str, Any] | None = None
    if a.merge_from:
        if not a.merge_from.exists():
            print(f"ERROR: --merge-from file not found: {a.merge_from}", file=sys.stderr)
            return 2
        base_results = json.loads(a.merge_from.read_text(encoding="utf-8"))

    slug = a.slug or (base_results.get("slug") if base_results else None) or _dt.datetime.now().strftime("layer2-%Y%m%d-%H%M")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", slug):
        print("ERROR: --slug may only contain [A-Za-z0-9._-]", file=sys.stderr)
        return 2
    out_dir = a.output_dir or (a.merge_from.parent if a.merge_from else REPO_ROOT / "results" / slug)

    lim1 = a.max_urls or int(budget["max_urls_tier1"])
    lim2 = a.max_urls or int(budget["max_urls_tier2"])
    tier_targets = {TIER1: load_targets(a.urls, private=False, limit=lim1), TIER2: []}
    if a.private_urls:
        tier_targets[TIER2] = load_targets(a.private_urls, private=True, limit=lim2)

    raw_subset = a.only_vendors if a.only_vendors is not None else a.vendors
    if raw_subset is not None and raw_subset.strip() == "":
        subset: set[str] | None = set()
    elif raw_subset:
        subset = {v.strip() for v in raw_subset.split(",") if v.strip()}
    else:
        subset = None
    unknown = (subset or set()) - set(VENDOR_CLASSES)
    if unknown:
        print(f"ERROR: unknown vendors: {sorted(unknown)}", file=sys.stderr)
        return 2
    vendors = {
        TIER1: [v for v in TIER1_VENDORS if subset is None or v in subset],
        TIER2: [v for v in TIER2_VENDORS if subset is None or v in subset],
    }

    if a.dry_run:
        p = plan(tier_targets, vendors, budget, env)
        print(json.dumps({"slug": slug, "output_dir": str(out_dir), **p}, indent=2))
        if not tier_targets[TIER2]:
            print("NOTE: Tier 2 skipped (no --private-urls).")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    if a.merge_from and base_results is not None:
        targeted = subset if subset is not None else set(VENDOR_CLASSES)
        _prepare_merged_jsonl(
            a.merge_from.parent / "raw_failures_unsafe.jsonl",
            out_dir / "raw_failures_unsafe.jsonl",
            targeted,
            recalc_zenrows=True,
        )
        if a.debug_headers or (a.merge_from.parent / "debug_headers.jsonl").exists():
            _prepare_merged_jsonl(
                a.merge_from.parent / "debug_headers.jsonl",
                out_dir / "debug_headers.jsonl",
                targeted,
                recalc_zenrows=True,
            )

    if subset == set():
        tier_results: dict[str, Any] = {t: {"label": TIER_LABELS[t], "total_urls_target": 0, "skipped": True, "vendors": {}} for t in TIERS}
        unsafe_exists = (out_dir / "raw_failures_unsafe.jsonl").exists()
    else:
        runner = Runner(budget=budget, env=env, out_dir=out_dir, slug=slug, debug_headers=a.debug_headers)
        tier_results = asyncio.run(runner.run(tier_targets, vendors))
        unsafe_exists = runner.unsafe_path.exists()

    if base_results is not None:
        targeted = subset if subset is not None else set(VENDOR_CLASSES)
        results = merge_results(
            base_results,
            tier_results,
            targeted,
            budget=budget,
            slug=slug,
            recalc_zenrows=True,
        )
    else:
        results = build_results(tier_results, slug=slug, tier_targets=tier_targets)

    (out_dir / "results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nresults.json -> {out_dir / 'results.json'}")
    if unsafe_exists:
        print(f"raw failures (UNSAFE, sanitize before sharing) -> {out_dir / 'raw_failures_unsafe.jsonl'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
