"""
cve_matcher.py -- Module II: Vulnerability Novelty Checker (paper Sec. 6).

Classifies each candidate ``Finding`` as KNOWN (matched to an existing
CVE/advisory) or NOVEL (no match found), using semantic-similarity
matching against a local cache by default.

Two backends are provided:

  * ``load_local_cache`` / ``match_against_cache`` -- fully offline,
    uses the bundled (synthetic, clearly labeled) demo CVE cache so the
    pipeline runs without network access. Swap in a real export of
    NVD/OSV/vendor-advisory records with the same schema for a real
    audit.
  * ``query_nvd_api`` -- an optional, opt-in live lookup against the
    public NVD REST API (requires network access and is disabled by
    default; see config/default_config.yaml).

Matching uses a simple, dependency-light text-similarity score
(``difflib`` ratio blended with keyword overlap). This is intentionally
a transparent, swappable baseline -- replace ``similarity()`` with an
embedding-based comparison for higher recall in a production
deployment.
"""
from __future__ import annotations

import difflib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

KNOWN = "known"
NOVEL = "novel"


@dataclass
class NoveltyResult:
    label: str
    matched_entry: Optional[dict[str, Any]] = None
    score: float = 0.0
    source: str = "local_cache"


@dataclass
class CveCache:
    path: str
    entries: list[dict[str, Any]] = field(default_factory=list)


def load_local_cache(path: str | Path) -> CveCache:
    path = Path(path)
    with open(path, "r") as f:
        raw = json.load(f)
    return CveCache(path=str(path), entries=raw.get("entries", []))


def _keyword_overlap(a: str, b_keywords: list[str]) -> float:
    a_lower = a.lower()
    if not b_keywords:
        return 0.0
    hits = sum(1 for kw in b_keywords if kw.lower() in a_lower)
    return hits / len(b_keywords)


def similarity(finding_description: str, entry: dict[str, Any]) -> float:
    text_ratio = difflib.SequenceMatcher(
        None, finding_description.lower(), entry.get("description", "").lower()
    ).ratio()
    kw_ratio = _keyword_overlap(finding_description, entry.get("keywords", []))
    # Weight keyword overlap more heavily: a domain-term match (e.g. "DBT",
    # "depth", "buffer") is a stronger novelty signal than prose similarity.
    return 0.4 * text_ratio + 0.6 * kw_ratio


def match_against_cache(finding_description: str, cache: CveCache, threshold: float = 0.35) -> NoveltyResult:
    best_entry = None
    best_score = 0.0
    for entry in cache.entries:
        score = similarity(finding_description, entry)
        if score > best_score:
            best_score = score
            best_entry = entry

    if best_entry is not None and best_score >= threshold:
        return NoveltyResult(label=KNOWN, matched_entry=best_entry, score=best_score, source="local_cache")
    return NoveltyResult(label=NOVEL, matched_entry=None, score=best_score, source="local_cache")


def query_nvd_api(keyword: str, api_key: Optional[str] = None, timeout: float = 10.0) -> list[dict[str, Any]]:
    """Optional, opt-in live lookup against the public NVD REST API.

    Disabled by default (see config). Requires network access, which
    this reference implementation's development sandbox does not have
    -- this function is provided for use in an environment with
    internet access, e.g. a real audit workstation or CI runner.
    """
    import requests  # imported lazily so `requests` is only required if this path is used

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {"keywordSearch": keyword}
    headers = {"apiKey": api_key} if api_key else {}
    resp = requests.get(url, params=params, headers=headers, timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        descriptions = cve.get("descriptions", [])
        description = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
        results.append({
            "id": cve.get("id"),
            "description": description,
            "keywords": [],
            "has_public_poc": None,
        })
    return results


def check_novelty(
    finding_description: str,
    cache: CveCache,
    online_lookup: bool = False,
    online_keyword: Optional[str] = None,
    nvd_api_key: Optional[str] = None,
    threshold: float = 0.35,
) -> NoveltyResult:
    """Entry point used by the pipeline: local-cache match first, with
    an optional live NVD fallback when ``online_lookup`` is enabled and
    the local cache found nothing."""
    result = match_against_cache(finding_description, cache, threshold=threshold)
    if result.label == KNOWN or not online_lookup:
        return result

    try:
        remote = query_nvd_api(online_keyword or finding_description[:80], api_key=nvd_api_key)
    except Exception:
        return result  # network unavailable or API error: fall back to the local result

    best_entry = None
    best_score = 0.0
    for entry in remote:
        score = similarity(finding_description, entry)
        if score > best_score:
            best_score = score
            best_entry = entry
    if best_entry is not None and best_score >= threshold:
        return NoveltyResult(label=KNOWN, matched_entry=best_entry, score=best_score, source="nvd_api")
    return result
