"""
nmea_parser.py

A small, deliberately imperfect NMEA 0183 sentence parser, used as the
"Implementation Code" input in Module I's case study (paper Sec. 8).

It stands in for a vendor gateway's parsing path. It contains three
intentional gaps, each marked with a ``VULNERABLE`` comment, matching
the three findings walked through in the paper:

  (i)   DBT  -- spec-code gap    (no width check on depth_feet)
  (ii)  RMC  -- code-traffic gap (unknown direction suffix silently zeroed)
  (iii) n/a  -- spec-traffic gap (proprietary sentences are passed through
                with no framing/cadence awareness at all -- this is the
                *absence* of handling, which is itself the finding)

This file is analyzed, not executed maliciously: the framework imports
it and feeds it NMEA sentences from a packet capture to observe its
real behavior (dynamic, traffic-informed analysis), exactly as
Module I's "code normalization" and "code-traffic gap" steps describe.
"""

from __future__ import annotations

from typing import Optional


def verify_checksum(raw_line: str) -> bool:
    """Validate the trailing '*hh' NMEA checksum. Returns False for a
    structurally invalid or checksum-mismatched sentence."""
    raw_line = raw_line.strip()
    if not raw_line.startswith("$") or "*" not in raw_line:
        return False
    body, _, checksum_hex = raw_line[1:].partition("*")
    if len(checksum_hex) < 2:
        return False
    computed = 0
    for ch in body:
        computed ^= ord(ch)
    try:
        expected = int(checksum_hex[:2], 16)
    except ValueError:
        return False
    return computed == expected


def parse_gga(fields: list[str]) -> dict:
    # Minimal GGA handling -- not part of the case-study findings.
    return {
        "sentence": "GGA",
        "latitude_raw": fields[2] if len(fields) > 2 else None,
        "longitude_raw": fields[4] if len(fields) > 4 else None,
    }


def parse_rmc(fields: list[str]) -> dict:
    # fields layout (0-indexed, checksum already stripped by the caller):
    #  0:tag 1:time 2:status 3:lat 4:ns 5:lon 6:ew 7:sog 8:cog 9:date 10:magvar 11:magvar_dir
    mag_var_value = fields[10] if len(fields) > 10 else ""
    mag_var_dir = fields[11].split("*")[0] if len(fields) > 11 else ""

    if mag_var_dir == "E":
        magnetic_variation = float(mag_var_value) if mag_var_value else 0.0
    elif mag_var_dir == "W":
        magnetic_variation = -float(mag_var_value) if mag_var_value else 0.0
    else:
        # VULNERABLE (code-traffic gap): the specification requires a
        # sentence with a direction suffix other than E/W to be
        # rejected or flagged. This implementation instead falls
        # through to a default branch that silently zeroes the field,
        # so downstream consumers (autopilot, ECDIS) see a *valid-
        # looking* zero variation instead of an error.
        magnetic_variation = 0.0

    return {
        "sentence": "RMC",
        "magnetic_variation": magnetic_variation,
        "mag_var_dir_raw": mag_var_dir,
    }


def parse_dbt(fields: list[str]) -> dict:
    # fields layout: $..DBT,depth_feet,f,depth_meters,M,depth_fathoms,F*cs
    depth_feet_raw = fields[1] if len(fields) > 1 else "0"

    # VULNERABLE (spec-code gap): the specification caps this field at
    # 4 significant digits. This parser performs *no* width or bounds
    # check at all before converting to float -- an arbitrarily long
    # (or malformed-but-float-parseable) value is accepted silently.
    depth_feet = float(depth_feet_raw)

    return {
        "sentence": "DBT",
        "depth_feet": depth_feet,
        "depth_feet_raw": depth_feet_raw,
    }


DISPATCH = {
    "GGA": parse_gga,
    "RMC": parse_rmc,
    "DBT": parse_dbt,
}


def parse_sentence(raw_line: str) -> Optional[dict]:
    """Parse one NMEA 0183 sentence line. Returns None for a
    structurally invalid / checksum-failed line, a dict tagged
    ``UNKNOWN_OR_PROPRIETARY`` for anything the dispatch table does not
    recognize (this includes vendor 'P'-prefixed sentences -- finding
    (iii) is precisely that this code path has no further handling),
    or the parsed-sentence dict otherwise.
    """
    raw_line = raw_line.strip()
    if not raw_line:
        return None
    if not verify_checksum(raw_line):
        return None

    body = raw_line.split("*", 1)[0]
    fields = body.split(",")
    talker_sentence = fields[0][1:]  # strip leading '$'
    sentence_type = talker_sentence[2:] if len(talker_sentence) > 2 else talker_sentence

    handler = DISPATCH.get(sentence_type)
    if handler is None:
        return {"sentence": "UNKNOWN_OR_PROPRIETARY", "raw": raw_line, "tag": talker_sentence}
    return handler(fields)
