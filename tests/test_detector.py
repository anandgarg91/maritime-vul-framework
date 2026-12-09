import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from maritime_vuln.normalize.spec_parser import load_spec
from maritime_vuln.normalize.code_parser import load_code
from maritime_vuln.normalize.traffic_parser import load_traffic
from maritime_vuln.detector.differential import (
    run_detector, GAP_SPEC_CODE, GAP_CODE_TRAFFIC, GAP_SPEC_TRAFFIC,
)


SPEC_PATH = REPO_ROOT / "data" / "sample_spec" / "nmea0183_subset.yaml"
CODE_PATH = REPO_ROOT / "data" / "sample_code" / "nmea_parser.py"
TRAFFIC_PATH = REPO_ROOT / "data" / "sample_traffic" / "sample_capture.log"


def _run():
    spec = load_spec(SPEC_PATH)
    code = load_code(CODE_PATH)
    traffic = load_traffic(TRAFFIC_PATH, code.parse_sentence, code.verify_checksum)
    return run_detector(spec, code, traffic)


def test_detector_finds_exactly_the_three_case_study_gap_classes():
    findings = _run()
    gap_classes = {f.gap_class for f in findings}
    assert gap_classes == {GAP_SPEC_CODE, GAP_CODE_TRAFFIC, GAP_SPEC_TRAFFIC}
    assert len(findings) == 3


def test_spec_code_finding_cites_spec_and_code():
    findings = _run()
    dbt_finding = next(f for f in findings if f.gap_class == GAP_SPEC_CODE)
    assert "depth_feet" in dbt_finding.spec_citation
    assert "parse_dbt" in dbt_finding.code_citation
    assert dbt_finding.evidence


def test_code_traffic_finding_flags_the_anomalous_direction_letter():
    findings = _run()
    rmc_finding = next(f for f in findings if f.gap_class == GAP_CODE_TRAFFIC)
    assert "'Q'" in rmc_finding.description
