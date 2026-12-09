"""
traffic_parser.py -- "Traffic normalization" (paper Sec. 5).

Reads a captured/replayed NMEA 0183 traffic log and, for each line,
records both the raw sentence and (via the code-under-test's own
``parse_sentence``) the implementation's parsed view of it. This dual
record is what lets Module I detect code-traffic gaps: the raw line is
the ground truth of "what happened on the wire"; the parsed dict is
"what the implementation believed happened."
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass
class TrafficRecord:
    index: int
    raw_line: str
    parsed: dict[str, Any] | None
    checksum_ok: bool


@dataclass
class TrafficSample:
    source_path: str
    records: list[TrafficRecord] = field(default_factory=list)

    def by_sentence(self, sentence_type: str) -> list[TrafficRecord]:
        return [r for r in self.records if r.parsed and r.parsed.get("sentence") == sentence_type]

    def unknown_or_proprietary(self) -> list[TrafficRecord]:
        return self.by_sentence("UNKNOWN_OR_PROPRIETARY")


def load_traffic(
    path: str | Path,
    parse_sentence: Callable[[str], dict[str, Any] | None],
    verify_checksum: Callable[[str], bool],
) -> TrafficSample:
    path = Path(path)
    records: list[TrafficRecord] = []
    with open(path, "r") as f:
        for idx, raw_line in enumerate(f):
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            ok = verify_checksum(raw_line)
            parsed = parse_sentence(raw_line) if ok else None
            records.append(TrafficRecord(index=idx, raw_line=raw_line, parsed=parsed, checksum_ok=ok))
    return TrafficSample(source_path=str(path), records=records)
