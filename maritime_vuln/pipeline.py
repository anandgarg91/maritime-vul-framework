"""
pipeline.py -- end-to-end orchestration of the three-stage framework
(paper Fig. 1): Module I (detect) -> Module II (novelty) -> Module III
(exploitability + attack-chain generation) -> disclosure report.

This is the single place that wires the modules together; each module
is independently importable and testable (see tests/).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from maritime_vuln.normalize.spec_parser import load_spec
from maritime_vuln.normalize.code_parser import load_code
from maritime_vuln.normalize.traffic_parser import load_traffic
from maritime_vuln.detector.differential import run_detector, Finding
from maritime_vuln.detector import llm_client
from maritime_vuln.novelty.cve_matcher import load_local_cache, check_novelty, NoveltyResult
from maritime_vuln.exploit.attack_mapper import load_attack_techniques
from maritime_vuln.exploit.cti_grounding import load_cti_corpus
from maritime_vuln.exploit.assessment import assess_finding, ExploitAssessment
from maritime_vuln.report.report_builder import build_json_report, write_reports, now_iso
from maritime_vuln.utils.config import load_config, resolve_path


def run_pipeline(config_path: str | Path, repo_root: Optional[str | Path] = None) -> dict[str, Any]:
    repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parent.parent
    config = load_config(config_path)

    spec_path = resolve_path(repo_root, config["inputs"]["spec_path"])
    code_path = resolve_path(repo_root, config["inputs"]["code_path"])
    traffic_path = resolve_path(repo_root, config["inputs"]["traffic_path"])

    # --- Normalize the three inputs -------------------------------------------------
    spec = load_spec(spec_path)
    code = load_code(code_path)
    traffic = load_traffic(traffic_path, code.parse_sentence, code.verify_checksum)

    # --- Module I: detect candidate findings ----------------------------------------
    llm_cfg = config.get("llm", {})
    llm_explain = None
    if llm_cfg.get("enabled") and llm_client.is_available():
        llm_explain = llm_client.explain_finding

    findings: list[Finding] = run_detector(spec, code, traffic, llm_explain=llm_explain)

    # --- Module II: novelty check per finding ----------------------------------------
    novelty_cfg = config.get("novelty", {})
    cve_cache = load_local_cache(resolve_path(repo_root, novelty_cfg["cve_cache_path"]))
    novelty_results: dict[str, NoveltyResult] = {}
    for f in findings:
        # Include the sentence type and field name alongside the free-text
        # description: CVE/advisory descriptions often key on the protocol
        # field name (e.g. "DBT") more than on prose phrasing.
        combined_text = f"{f.sentence_type} {f.field_name or ''} {f.description}"
        novelty_results[f.id] = check_novelty(
            combined_text,
            cve_cache,
            online_lookup=bool(novelty_cfg.get("online_lookup", False)),
            nvd_api_key=novelty_cfg.get("nvd_api_key"),
            threshold=float(novelty_cfg.get("match_threshold", 0.35)),
        )

    # --- Module III: exploitability + attack-chain generation ------------------------
    exploit_cfg = config.get("exploit", {})
    technique_set = load_attack_techniques(resolve_path(repo_root, exploit_cfg["attack_techniques_path"]))
    cti_corpus = load_cti_corpus(resolve_path(repo_root, exploit_cfg["cti_corpus_path"]))

    llm_draft_narrative = None
    if llm_cfg.get("enabled") and llm_client.is_available():
        llm_draft_narrative = llm_client.draft_attack_narrative

    assessments: dict[str, ExploitAssessment] = {}
    for f in findings:
        assessments[f.id] = assess_finding(
            f, novelty_results[f.id], technique_set, cti_corpus, llm_draft_narrative=llm_draft_narrative
        )

    # --- Report -----------------------------------------------------------------------
    run_metadata = {
        "generated_at": now_iso(),
        "spec_path": spec_path,
        "code_path": code_path,
        "traffic_path": traffic_path,
        "llm_enabled": bool(llm_cfg.get("enabled")) and llm_client.is_available(),
    }
    report = build_json_report(findings, novelty_results, assessments, run_metadata)

    out_dir = resolve_path(repo_root, config.get("output", {}).get("out_dir", "output"))
    written = write_reports(report, out_dir)

    return {"report": report, "written": written, "findings": findings}
