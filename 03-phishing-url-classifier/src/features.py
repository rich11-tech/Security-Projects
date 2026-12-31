"""Lexical features from a URL string. No page content, no network lookups."""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

import pandas as pd

KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "bank",
            "confirm", "password", "wallet", "billing", "support")
RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "zip", "icu"}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

FEATURE_NAMES = [
    "url_len", "host_len", "path_len", "query_len",
    "n_host_dots", "n_subdomains", "n_host_hyphens", "digit_ratio",
    "has_at", "has_ip_host", "uses_https", "has_punycode", "path_depth",
    "n_special_chars", "host_entropy", "n_keywords", "risky_tld", "has_port",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def url_features(url: str) -> dict:
    raw = url.strip()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower()
    labels = [x for x in host.split(".") if x]
    low = raw.lower()
    return {
        "url_len": len(raw),
        "host_len": len(host),
        "path_len": len(parsed.path),
        "query_len": len(parsed.query),
        "n_host_dots": host.count("."),
        "n_subdomains": max(len(labels) - 2, 0),
        "n_host_hyphens": host.count("-"),
        "digit_ratio": sum(ch.isdigit() for ch in raw) / max(len(raw), 1),
        "has_at": int("@" in raw),
        "has_ip_host": int(bool(IP_RE.match(host))),
        "uses_https": int(parsed.scheme == "https"),
        "has_punycode": int("xn--" in host),
        "path_depth": len([p for p in parsed.path.split("/") if p]),
        "n_special_chars": sum(raw.count(c) for c in "?&=%_~#"),
        "host_entropy": _entropy(host),
        "n_keywords": sum(k in low for k in KEYWORDS),
        "risky_tld": int(bool(labels) and labels[-1] in RISKY_TLDS),
        "has_port": int(parsed.port is not None) if _safe_port(parsed) else 0,
    }


def _safe_port(parsed) -> bool:
    try:
        parsed.port
        return True
    except ValueError:
        return False


def extract(urls) -> pd.DataFrame:
    return pd.DataFrame([url_features(u) for u in urls], columns=FEATURE_NAMES)


def host_of(url: str) -> str:
    raw = url.strip()
    return (urlparse(raw if "://" in raw else "http://" + raw).hostname or "").lower()
