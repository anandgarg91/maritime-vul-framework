"""
report_builder.py -- assembles the pipeline's per-finding results into
the disclosure-ready output described in Fig. 1: "Validated PoC +
ATT&CK-Mapped Attack Chain + Disclosure Report".

Produces both a machine-readable JSON file (for tooling / CI gating)
and a human-readable Markdown report (for a vendor/operator
disclosure), matching the paper's case study presentation (Sec. 8).
"""
from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from maritime_vuln.detector.differential import Finding
from maritime_vuln.novelty.cve_matcher import NoveltyResult
from maritime_vuln.exploit.assessment import ExploitAssessment


def _finding_to_dict(f: Finding) -> dict[str, Any]:
    return asdict(f)


def _novelty_to_dict(n: NoveltyResult) -> dict[str, Any]:
    return {
        "label": n.label,
        "score": round(n.score, 3),
        "source": n.source,
        "matched_entry_id": (n.matched_entry or {}).get("id"),
    }


def _assessment_to_dict(a: ExploitAssessment) -> dict[str, Any]:
    out = {
        "finding_id": a.finding_id,
        "novelty": a.novelty,
        "branch": a.branch,
        "public_poc_reference": a.public_poc_reference,
        "mapped_techniques": a.mapped_techniques,
        "cti_notes": a.cti_notes,
        "llm_narrative": a.llm_narrative,
    }
    if a.synthesized_poc:
        out["synthesized_poc"] = {
            "description": a.synthesized_poc.description,
            "crafted_sentences": a.synthesized_poc.crafted_sentences,
            "replay_instructions": a.synthesized_poc.replay_instructions,
        }
    return out


def build_json_report(
    findings: list[Finding],
    novelty_results: dict[str, NoveltyResult],
    assessments: dict[str, ExploitAssessment],
    run_metadata: dict[str, Any],
) -> dict[str, Any]:
    return {
        "metadata": run_metadata,
        "findings": [
            {
                "finding": _finding_to_dict(f),
                "novelty": _novelty_to_dict(novelty_results[f.id]),
                "assessment": _assessment_to_dict(assessments[f.id]),
            }
            for f in findings
        ],
    }


def _render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = report["metadata"]
    lines.append("# Maritime Protocol Vulnerability Disclosure Report")
    lines.append("")
    lines.append(f"- **Generated:** {meta['generated_at']}")
    lines.append(f"- **Specification:** `{meta['spec_path']}`")
    lines.append(f"- **Implementation:** `{meta['code_path']}`")
    lines.append(f"- **Traffic capture:** `{meta['traffic_path']}`")
    lines.append(f"- **Findings:** {len(report['findings'])}")
    lines.append("")
    lines.append(
        "> **For authorized testing and responsible disclosure only.** "
        "See the framework README, Ethics section, before acting on any "
        "finding below."
    )
    lines.append("")

    for entry in report["findings"]:
        f = entry["finding"]
        n = entry["novelty"]
        a = entry["assessment"]

        lines.append(f"## {f['id']} -- {f['gap_class']} ({f['sentence_type']}.{f['field_name'] or '-'})")
        lines.append("")
        lines.append(f"**Description:** {f['description']}")
        lines.append("")
        lines.append(f"- **Specification citation:** {f['spec_citation']}")
        lines.append(f"- **Code citation:** {f['code_citation']}")
        lines.append(f"- **Confidence:** {f['confidence']}")
        lines.append(f"- **Evidence:**")
        for line in f["evidence"]:
            lines.append(f"  - `{line}`")
        if f.get("extra", {}).get("llm_rationale"):
            lines.append("")
            lines.append(f"**Analyst rationale (LLM-augmented):** {f['extra']['llm_rationale']}")
        lines.append("")

        lines.append(f"**Novelty:** `{n['label']}` (score={n['score']}, source={n['source']}"
                      + (f", matched={n['matched_entry_id']}" if n["matched_entry_id"] else "") + ")")
        lines.append("")

        lines.append(f"**Exploitability branch:** `{a['branch']}`")
        if a["branch"] == "reuse_public_poc":
            lines.append(f"- Public PoC available: `{a['public_poc_reference']}`")
        else:
            if a["mapped_techniques"]:
                lines.append("- **Mapped ATT&CK (ICS) techniques:**")
                for t in a["mapped_techniques"]:
                    lines.append(f"  - `{t['id']}` {t['name']} -- {t['description']}")
            if a["cti_notes"]:
                lines.append("- **CTI grounding:**")
                for note in a["cti_notes"]:
                    lines.append(f"  - {note}")
            if a.get("llm_narrative"):
                lines.append("")
                lines.append(f"**Attack-chain narrative (LLM-augmented):** {a['llm_narrative']}")
            if a.get("synthesized_poc"):
                poc = a["synthesized_poc"]
                lines.append("")
                lines.append(f"**Synthesized PoC:** {poc['description']}")
                for s in poc["crafted_sentences"]:
                    lines.append(f"  - `{s}`")
                lines.append(f"  - Replay: `{poc['replay_instructions']}`")
        lines.append("")
        lines.append("---")
        lines.append("")

    return "\n".join(lines)


def write_reports(report: dict[str, Any], out_dir: str | Path) -> dict[str, str]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"

    with open(json_path, "w") as f:
        json.dump(report, f, indent=2)

    with open(md_path, "w") as f:
        f.write(_render_markdown(report))

    return {"json": str(json_path), "markdown": str(md_path)}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
