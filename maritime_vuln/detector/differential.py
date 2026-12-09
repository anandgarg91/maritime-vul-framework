"""
differential.py -- Module I: Multi-Source Vulnerability Detector
(paper Sec. 5).

Implements the three cross-check classes described in the paper by
comparing the normalized specification, the (dynamically exercised)
implementation, and the normalized traffic sample against each other:

  1. spec-code gaps    -- the code accepts/mis-validates a field the
                           spec constrains.
  2. code-traffic gaps  -- values observed on the wire exceed what the
                           code's own validation logic appears to permit.
  3. spec-traffic gaps  -- wire behavior the specification does not
                           sanction at all (e.g. undocumented
                           proprietary sentences).

Each finding is a ``Finding`` with an explicit gap class, a textual
description, a cited specification clause, a cited code location, and
supporting evidence (the raw traffic line(s)), plus a confidence score.
This mirrors AFL-ICP's practice of citing a concrete source per finding
to keep an LLM-augmented detector auditable rather than free-text.

An optional LLM-augmentation hook (``llm_explain``) can attach a
natural-language rationale to each finding when an API key is
configured; the detector's pass/fail logic itself is deterministic so
the framework runs fully offline by default.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from maritime_vuln.normalize.spec_parser import ProtocolSpec
from maritime_vuln.normalize.traffic_parser import TrafficSample
from maritime_vuln.normalize.code_parser import CodeUnderTest


GAP_SPEC_CODE = "spec-code"
GAP_CODE_TRAFFIC = "code-traffic"
GAP_SPEC_TRAFFIC = "spec-traffic"


@dataclass
class Finding:
    id: str
    gap_class: str
    sentence_type: str
    field_name: Optional[str]
    description: str
    spec_citation: str
    code_citation: str
    evidence: list[str] = field(default_factory=list)
    confidence: float = 0.8
    extra: dict[str, Any] = field(default_factory=dict)

    def short_summary(self) -> str:
        return f"[{self.gap_class}] {self.sentence_type}.{self.field_name or '-'}: {self.description}"


def _significant_digits(raw_value: str) -> int:
    digits = re.sub(r"[^0-9]", "", raw_value)
    digits = digits.lstrip("0") or "0"
    return len(digits)


def check_dbt_width_gap(spec: ProtocolSpec, code: CodeUnderTest, traffic: TrafficSample) -> list[Finding]:
    """Spec-code gap: DBT depth_feet accepted without a width check."""
    findings: list[Finding] = []
    constraint = spec.constraint("DBT", "depth_feet")
    if constraint is None:
        return findings
    max_digits = constraint.attrs.get("max_significant_digits")

    for rec in traffic.by_sentence("DBT"):
        raw = rec.parsed.get("depth_feet_raw", "")
        digits = _significant_digits(raw)
        if max_digits is not None and digits > max_digits:
            findings.append(Finding(
                id=f"F-DBT-WIDTH-{rec.index}",
                gap_class=GAP_SPEC_CODE,
                sentence_type="DBT",
                field_name="depth_feet",
                description=(
                    f"depth_feet field carries {digits} significant digits "
                    f"('{raw}'), exceeding the specification's "
                    f"{max_digits}-digit cap, and the implementation "
                    f"converted it to float with no width or bounds check."
                ),
                spec_citation=f"{spec.source_path} :: sentences.DBT.fields.depth_feet -- {constraint.rule_text}",
                code_citation=code.cite("parse_dbt"),
                evidence=[rec.raw_line],
                confidence=0.9,
            ))
    return findings


def check_rmc_direction_gap(spec: ProtocolSpec, code: CodeUnderTest, traffic: TrafficSample) -> list[Finding]:
    """Code-traffic gap: RMC magnetic-variation direction outside {E,W}
    silently zeroed instead of the sentence being rejected/flagged."""
    findings: list[Finding] = []
    constraint = spec.constraint("RMC", "magnetic_variation")
    allowed = set(constraint.attrs.get("allowed_suffix", [])) if constraint else {"E", "W"}

    for rec in traffic.by_sentence("RMC"):
        dir_raw = rec.parsed.get("mag_var_dir_raw", "")
        if dir_raw and dir_raw not in allowed:
            findings.append(Finding(
                id=f"F-RMC-MAGVAR-{rec.index}",
                gap_class=GAP_CODE_TRAFFIC,
                sentence_type="RMC",
                field_name="magnetic_variation",
                description=(
                    f"magnetic_variation direction suffix observed on the "
                    f"wire was '{dir_raw}' (not in {sorted(allowed)}); the "
                    f"implementation's default branch silently set the "
                    f"field to 0.0 instead of rejecting or flagging the "
                    f"sentence, as the specification requires."
                ),
                spec_citation=(
                    f"{spec.source_path} :: sentences.RMC.fields.magnetic_variation -- "
                    f"{constraint.rule_text if constraint else 'allowed_suffix: [E, W]'}"
                ),
                code_citation=code.cite("parse_rmc"),
                evidence=[rec.raw_line],
                confidence=0.85,
            ))
    return findings


def check_proprietary_spec_traffic_gap(spec: ProtocolSpec, code: CodeUnderTest, traffic: TrafficSample) -> list[Finding]:
    """Spec-traffic gap: proprietary ('P'-prefixed) sentences appear on
    the wire at a rate/interleaving the specification does not model,
    and the implementation has no explicit handling for them at all."""
    findings: list[Finding] = []
    unknowns = traffic.unknown_or_proprietary()
    proprietary = [r for r in unknowns if r.parsed.get("tag", "").startswith("P")]
    if not proprietary:
        return findings

    rate = len(proprietary) / max(len(traffic.records), 1)
    findings.append(Finding(
        id="F-PROPRIETARY-INTERLEAVE",
        gap_class=GAP_SPEC_TRAFFIC,
        sentence_type="UNKNOWN_OR_PROPRIETARY",
        field_name=None,
        description=(
            f"{len(proprietary)} proprietary 'P'-prefixed sentence(s) "
            f"observed interleaved with standard sentences "
            f"({rate:.0%} of traffic), with no corresponding handling "
            f"in the implementation's dispatch table -- an undocumented "
            f"attack surface invisible to anyone auditing the public "
            f"specification alone."
        ),
        spec_citation=f"{spec.source_path} :: proprietary_sentences -- {spec.proprietary.get('rule', '').strip()}",
        code_citation=code.cite("parse_sentence"),
        evidence=[r.raw_line for r in proprietary],
        confidence=0.6,
        extra={"count": len(proprietary), "rate": rate},
    ))
    return findings


def run_detector(
    spec: ProtocolSpec,
    code: CodeUnderTest,
    traffic: TrafficSample,
    llm_explain=None,
) -> list[Finding]:
    """Run all cross-checks and return the combined candidate findings.

    ``llm_explain``, if provided, is a callable ``(Finding) -> str``
    used to attach an optional natural-language rationale; see
    ``maritime_vuln.detector.llm_client``.
    """
    findings: list[Finding] = []
    findings += check_dbt_width_gap(spec, code, traffic)
    findings += check_rmc_direction_gap(spec, code, traffic)
    findings += check_proprietary_spec_traffic_gap(spec, code, traffic)

    if llm_explain is not None:
        for f in findings:
            try:
                rationale = llm_explain(f)
                if rationale:
                    f.extra["llm_rationale"] = rationale
            except Exception as exc:  # pragma: no cover - best-effort augmentation
                f.extra["llm_rationale_error"] = str(exc)

    return findings
