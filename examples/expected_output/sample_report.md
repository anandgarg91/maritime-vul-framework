# Maritime Protocol Vulnerability Disclosure Report

- **Generated:** 2026-12-08T02:50:55.671065+00:00
- **Specification:** `/home/claude/maritime-vuln-framework/data/sample_spec/nmea0183_subset.yaml`
- **Implementation:** `/home/claude/maritime-vuln-framework/data/sample_code/nmea_parser.py`
- **Traffic capture:** `/home/claude/maritime-vuln-framework/data/sample_traffic/sample_capture.log`
- **Findings:** 3

> **For authorized testing and responsible disclosure only.** See the framework README, Ethics section, before acting on any finding below.

## F-DBT-WIDTH-8 -- spec-code (DBT.depth_feet)

**Description:** depth_feet field carries 7 significant digits ('00123456.7'), exceeding the specification's 4-digit cap, and the implementation converted it to float with no width or bounds check.

- **Specification citation:** /home/claude/maritime-vuln-framework/data/sample_spec/nmea0183_subset.yaml :: sentences.DBT.fields.depth_feet -- The depth-in-feet field SHALL NOT exceed 4 significant digits. A conforming implementation MUST reject or truncate (with a logged warning) a value that exceeds this width rather than accepting it unchecked.
- **Code citation:** /home/claude/maritime-vuln-framework/data/sample_code/nmea_parser.py:82 (function 'parse_dbt')
- **Confidence:** 0.9
- **Evidence:**
  - `$GPDBT,00123456.7,f,003.7,M,002.0,F*30`

**Novelty:** `known` (score=0.545, source=local_cache, matched=DEMO-CVE-2023-0001)

**Exploitability branch:** `attack_chain_generation`
- **Mapped ATT&CK (ICS) techniques:**
  - `T0836` Modify Parameter -- A parameter used by a control or monitoring process is altered from its intended value, including via a parsing gap that substitutes a default.

**Synthesized PoC:** A DBT sentence whose depth_feet field carries far more than the specification's 4-significant-digit cap. Feed this line to the target's parse_sentence() and confirm it is accepted (no exception / rejection) rather than rejected or truncated.
  - `$GPDBT,99999999.9,f,003.7,M,002.0,F*39`
  - Replay: `python -c "import sys; sys.path.insert(0,'<code_dir>'); import nmea_parser as m; print(m.parse_sentence('$GPDBT,99999999.9,f,003.7,M,002.0,F*39'))"`

---

## F-RMC-MAGVAR-6 -- code-traffic (RMC.magnetic_variation)

**Description:** magnetic_variation direction suffix observed on the wire was 'Q' (not in ['E', 'W']); the implementation's default branch silently set the field to 0.0 instead of rejecting or flagging the sentence, as the specification requires.

- **Specification citation:** /home/claude/maritime-vuln-framework/data/sample_spec/nmea0183_subset.yaml :: sentences.RMC.fields.magnetic_variation -- The direction field immediately following the magnetic variation value SHALL be either 'E' or 'W'. A conforming implementation MUST reject (or clearly flag) a sentence whose direction field is any other value; it MUST NOT silently substitute a default magnitude.
- **Code citation:** /home/claude/maritime-vuln-framework/data/sample_code/nmea_parser.py:56 (function 'parse_rmc')
- **Confidence:** 0.85
- **Evidence:**
  - `$GPRMC,123522,A,4807.041,N,01131.004,E,022.5,084.0,230394,003.1,Q*6B`

**Novelty:** `novel` (score=0.256, source=local_cache)

**Exploitability branch:** `attack_chain_generation`
- **Mapped ATT&CK (ICS) techniques:**
  - `T0861` Point & Tag Identification / Spoof Reporting Message -- Falsified process or navigational data is injected so operators or automated consumers (displays, autopilots) act on misleading information.
  - `T0836` Modify Parameter -- A parameter used by a control or monitoring process is altered from its intended value, including via a parsing gap that substitutes a default.

**Synthesized PoC:** An RMC sentence whose magnetic-variation direction suffix is 'Q' (neither E nor W). Feed this line to the target's parse_sentence() and confirm it returns magnetic_variation == 0.0 instead of rejecting the sentence -- a falsified-looking but 'valid' zero reading reaching downstream consumers.
  - `$GPRMC,120000,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,Q*62`
  - Replay: `python -c "import sys; sys.path.insert(0,'<code_dir>'); import nmea_parser as m; print(m.parse_sentence('$GPRMC,120000,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,Q*62'))"`

---

## F-PROPRIETARY-INTERLEAVE -- spec-traffic (UNKNOWN_OR_PROPRIETARY.-)

**Description:** 3 proprietary 'P'-prefixed sentence(s) observed interleaved with standard sentences (27% of traffic), with no corresponding handling in the implementation's dispatch table -- an undocumented attack surface invisible to anyone auditing the public specification alone.

- **Specification citation:** /home/claude/maritime-vuln-framework/data/sample_spec/nmea0183_subset.yaml :: proprietary_sentences -- Proprietary ('P'-prefixed) sentences are vendor-specific and fall outside this specification. A conforming implementation SHOULD recognize them as out-of-band and MUST NOT let their presence interfere with standard sentence framing or cadence assumptions.
- **Code citation:** /home/claude/maritime-vuln-framework/data/sample_code/nmea_parser.py:106 (function 'parse_sentence')
- **Confidence:** 0.6
- **Evidence:**
  - `$PGRMZ,123,f,3*1B`
  - `$PGRME,1.1,M,2.3,M,3.4,M*28`
  - `$PGRMZ,124,f,3*1C`

**Novelty:** `novel` (score=0.128, source=local_cache)

**Exploitability branch:** `attack_chain_generation`
- **Mapped ATT&CK (ICS) techniques:**
  - `T0829` Loss of View -- An operator or automated system loses an accurate real-time view of process/navigational state, e.g. because malformed input causes a display or consumer to drop or stall.
  - `T0855` Unauthorized Command Message -- An unauthenticated message is accepted and acted upon as if legitimate, due to the protocol's lack of authentication.

**Synthesized PoC:** A burst of proprietary 'P'-prefixed sentences interleaved with a standard RMC sentence, at a rate the specification does not model. Replay this sequence against the target's dispatch loop and observe whether sentence framing/cadence assumptions elsewhere in the stack (e.g. a rate-limiting or alarm-debounce routine) are disrupted.
  - `$PGRMZ,999,f,3*12`
  - `$GPRMC,120001,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*65`
  - `$PGRMZ,1000,f,3*2A`
  - Replay: `Replay the sequence in order with the implementation's normal ingestion loop.`

---
