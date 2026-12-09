"""
spec_parser.py -- "Specification normalization" (paper Sec. 5).

Loads a machine-readable protocol specification excerpt (YAML in this
reference implementation) into a structured constraint object the
detector can compare code and traffic against.

In a full implementation this stage would chunk a prose ICD/RFC-style
document (e.g. with an LLM indexing agent, as RFCAudit and iPanda do)
and emit the same structure produced here directly from YAML.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class FieldConstraint:
    sentence_type: str
    field_name: str
    attrs: dict[str, Any] = field(default_factory=dict)

    @property
    def rule_text(self) -> str:
        return str(self.attrs.get("rule") or self.attrs.get("description") or "").strip()


@dataclass
class ProtocolSpec:
    source_path: str
    sentences: dict[str, dict[str, Any]]
    proprietary: dict[str, Any]

    def constraint(self, sentence_type: str, field_name: str) -> FieldConstraint | None:
        sentence = self.sentences.get(sentence_type)
        if not sentence:
            return None
        attrs = sentence.get("fields", {}).get(field_name)
        if attrs is None:
            return None
        return FieldConstraint(sentence_type, field_name, attrs)

    def known_sentence_types(self) -> set[str]:
        return set(self.sentences.keys())


def load_spec(path: str | Path) -> ProtocolSpec:
    path = Path(path)
    with open(path, "r") as f:
        raw = yaml.safe_load(f)
    return ProtocolSpec(
        source_path=str(path),
        sentences=raw.get("sentences", {}),
        proprietary=raw.get("proprietary_sentences", {}),
    )
