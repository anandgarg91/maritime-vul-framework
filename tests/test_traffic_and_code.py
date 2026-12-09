import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from maritime_vuln.normalize.code_parser import load_code
from maritime_vuln.normalize.traffic_parser import load_traffic


CODE_PATH = REPO_ROOT / "data" / "sample_code" / "nmea_parser.py"
TRAFFIC_PATH = REPO_ROOT / "data" / "sample_traffic" / "sample_capture.log"


def test_checksum_validation_rejects_bad_checksum():
    code = load_code(CODE_PATH)
    assert code.verify_checksum("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47") is True
    assert code.verify_checksum("$GPGGA,123519*00") is False


def test_rmc_valid_direction_parses_correctly():
    code = load_code(CODE_PATH)
    result = code.parse_sentence(
        "$GPRMC,123520,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*60"
    )
    assert result["sentence"] == "RMC"
    assert result["mag_var_dir_raw"] == "W"
    assert result["magnetic_variation"] == -3.1


def test_traffic_sample_loads_and_tags_proprietary_sentences():
    code = load_code(CODE_PATH)
    traffic = load_traffic(TRAFFIC_PATH, code.parse_sentence, code.verify_checksum)
    assert len(traffic.records) > 0
    proprietary = traffic.unknown_or_proprietary()
    assert len(proprietary) >= 2
    assert all(r.parsed["tag"].startswith("P") for r in proprietary)


def test_code_citation_points_at_a_real_line():
    code = load_code(CODE_PATH)
    citation = code.cite("parse_dbt")
    assert "nmea_parser.py" in citation
    assert "parse_dbt" in citation
