#!/usr/bin/env python3
"""Liveness check for config/urls_public_a.json (plain HTTP GET, no vendor APIs).

Exit code 0 only if every URL answers with HTTP 2xx/3xx->2xx within the timeout.

    python scripts/check_urls.py [--urls config/urls_public_a.json] [--timeout 15]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
UA = "Mozilla/5.0 (compatible; AgentStackBench-LinkCheck/1.0; +https://github.com/)"


def check(urls_path: Path, timeout: float) -> int:
    data = json.loads(urls_path.read_text(encoding="utf-8"))
    entries = data["urls"]
    dead = []
    with httpx.Client(follow_redirects=True, timeout=timeout, headers={"User-Agent": UA}) as client:
        for e in entries:
            url = e["url"]
            try:
                r = client.get(url)
                status = r.status_code
                ok = 200 <= status < 300
                info = f"{status} {len(r.content):>8}B"
            except httpx.HTTPError as exc:  # timeout / DNS / TLS
                ok, info = False, f"ERR {type(exc).__name__}"
            print(f"{'OK  ' if ok else 'DEAD'} {info:<22} {e.get('id', '')} {url}")
            if not ok:
                dead.append(url)
    print(f"\n{len(entries) - len(dead)}/{len(entries)} alive")
    if len(entries) != data.get("max_urls", len(entries)):
        print(f"WARNING: expected {data.get('max_urls')} URLs, found {len(entries)}")
        return 2
    return 1 if dead else 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--urls", type=Path, default=ROOT / "config" / "urls_public_a.json")
    ap.add_argument("--timeout", type=float, default=15.0)
    a = ap.parse_args()
    sys.exit(check(a.urls, a.timeout))


if __name__ == "__main__":
    main()
