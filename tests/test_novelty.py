import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from maritime_vuln.novelty.cve_matcher import load_local_cache, check_novelty, KNOWN, NOVEL


CVE_CACHE_PATH = REPO_ROOT / "data" / "cve_cache" / "sample_cve_db.json"


def test_matches_known_dbt_buffer_bug():
    cache = load_local_cache(CVE_CACHE_PATH)
    description = (
        "DBT depth_feet field with excessive significant digits and no "
        "width or bounds check, buffer over-read risk"
    )
    result = check_novelty(description, cache)
    assert result.label == KNOWN
    assert result.matched_entry["id"] == "DEMO-CVE-2023-0001"


def test_unrelated_description_is_classified_novel():
    cache = load_local_cache(CVE_CACHE_PATH)
    description = "A completely unrelated finding about engine-room temperature sensor calibration drift."
    result = check_novelty(description, cache)
    assert result.label == NOVEL
    assert result.matched_entry is None
