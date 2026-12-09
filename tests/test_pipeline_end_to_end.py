import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from maritime_vuln.pipeline import run_pipeline


def test_full_pipeline_runs_and_writes_reports():
    with tempfile.TemporaryDirectory() as tmp_out:
        config_path = REPO_ROOT / "config" / "default_config.yaml"
        import yaml
        config = yaml.safe_load(open(config_path))
        config["output"]["out_dir"] = tmp_out
        tmp_config_path = Path(tmp_out) / "config.yaml"
        yaml.safe_dump(config, open(tmp_config_path, "w"))

        result = run_pipeline(tmp_config_path, repo_root=REPO_ROOT)

        assert len(result["findings"]) == 3
        assert Path(result["written"]["json"]).exists()
        assert Path(result["written"]["markdown"]).exists()

        report = result["report"]
        labels = {entry["novelty"]["label"] for entry in report["findings"]}
        assert labels <= {"known", "novel"}
        branches = {entry["assessment"]["branch"] for entry in report["findings"]}
        assert branches <= {"reuse_public_poc", "attack_chain_generation"}
