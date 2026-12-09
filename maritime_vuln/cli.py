"""
cli.py -- command-line entry point.

Usage:
    python -m maritime_vuln.cli run [--config CONFIG] [--out OUT_DIR]
                                     [--spec SPEC] [--code CODE] [--traffic TRAFFIC]

With no arguments, runs the full pipeline against the bundled sample
data (config/default_config.yaml) and writes output/report.{json,md}.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from maritime_vuln.pipeline import run_pipeline
from maritime_vuln.utils.config import load_config


REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="maritime_vuln", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run the full detect -> novelty -> exploit pipeline")
    run_p.add_argument("--config", default=str(REPO_ROOT / "config" / "default_config.yaml"),
                        help="Path to a YAML config file (default: config/default_config.yaml)")
    run_p.add_argument("--out", default=None, help="Override output.out_dir from the config")
    run_p.add_argument("--spec", default=None, help="Override inputs.spec_path")
    run_p.add_argument("--code", default=None, help="Override inputs.code_path")
    run_p.add_argument("--traffic", default=None, help="Override inputs.traffic_path")
    run_p.add_argument("--online-cve-lookup", action="store_true",
                        help="Override novelty.online_lookup to true (requires network access)")
    run_p.add_argument("--llm", action="store_true",
                        help="Override llm.enabled to true (requires ANTHROPIC_API_KEY)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        config = load_config(args.config)
        if args.out:
            config.setdefault("output", {})["out_dir"] = args.out
        if args.spec:
            config.setdefault("inputs", {})["spec_path"] = args.spec
        if args.code:
            config.setdefault("inputs", {})["code_path"] = args.code
        if args.traffic:
            config.setdefault("inputs", {})["traffic_path"] = args.traffic
        if args.online_cve_lookup:
            config.setdefault("novelty", {})["online_lookup"] = True
        if args.llm:
            config.setdefault("llm", {})["enabled"] = True

        import tempfile
        import yaml
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tmp:
            yaml.safe_dump(config, tmp)
            tmp_path = tmp.name

        result = run_pipeline(tmp_path, repo_root=REPO_ROOT)

        n = len(result["findings"])
        print(f"[maritime_vuln] {n} candidate finding(s) detected.")
        for f in result["findings"]:
            print(f"  - {f.short_summary()}")
        print(f"[maritime_vuln] JSON report: {result['written']['json']}")
        print(f"[maritime_vuln] Markdown report: {result['written']['markdown']}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
