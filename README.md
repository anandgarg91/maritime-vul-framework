# Maritime Protocol Vulnerability Framework (Reference Implementation)

A runnable reference implementation of the **Spec-Code-Traffic Fusion
Framework** proposed in *"A Specification-Code-Traffic Fusion
Framework for Vulnerability Detection and Exploitability Assessment in
Maritime Navigation Protocols: A Case Study on NMEA."* It reproduces
the paper's three-stage pipeline (Fig. 1) end to end, and its bundled
sample data reproduces the paper's NMEA 0183 case study (Sec. 8)
exactly: the pipeline detects the same three findings described there.

```
Protocol Spec ─┐
Implementation ─┼─► Module I: Multi-Source Vulnerability Detector
Traffic Capture─┘             │
                               ▼
                    Candidate Vulnerability Findings
                               │
                               ▼
              Module II: Novelty Checker (CVE/NVD match?)
                      │                      │
                  known                    novel
                      │                      │
           Public PoC available?             │
             │              │                │
            yes            no ───────────────┤
             │                                ▼
         Reuse/Adapt         Module III: CTI & ATT&CK-Guided
         Public Exploit      Attack-Chain Generation
             │                                │
             └──────────────┬─────────────────┘
                             ▼
     Validated PoC + ATT&CK-Mapped Attack Chain + Disclosure Report
```

> **This is a research/educational reference implementation**, built
> for authorized protocol auditing and responsible disclosure. See
> [Ethics and responsible use](#ethics-and-responsible-use) before
> using it against anything you do not own or have written permission
> to test.

---

## Table of contents

1. [What's actually implemented vs. simplified](#whats-actually-implemented-vs-simplified)
2. [Repository layout](#repository-layout)
3. [Installation](#installation)
4. [Quick start](#quick-start)
5. [Walking through the output](#walking-through-the-output)
6. [How each module works](#how-each-module-works)
7. [Configuration](#configuration)
8. [Running the tests](#running-the-tests)
9. [Pointing it at your own protocol / implementation](#pointing-it-at-your-own-protocol--implementation)
10. [Extending this framework](#extending-this-framework)
11. [Ethics and responsible use](#ethics-and-responsible-use)
12. [License](#license)

---

## What's actually implemented vs. simplified

Being upfront about this up front, so you know exactly what you're
running:

| Paper claim | This implementation |
|---|---|
| Spec/code/traffic normalization | Real: YAML spec constraints, dynamically-imported-and-executed target parser, line-by-line traffic replay. |
| Spec-code / code-traffic / spec-traffic cross-checks | Real, deterministic logic (`detector/differential.py`) — no LLM required to detect the three case-study findings. |
| LLM-guided differential reasoning (general case) | **Optional hook only.** The deterministic checks above cover the three sentence types in the bundled case study. Generalizing detection to arbitrary sentence types/fields is the pluggable extension point described in [Extending this framework](#extending-this-framework) — not implemented generically here. |
| CVE/NVD novelty checking | Real matching logic over a **synthetic, clearly-labeled** local CVE cache by default (no network needed). A real, opt-in live NVD REST API lookup is implemented in `novelty/cve_matcher.py` (`query_nvd_api`) for use in an environment with internet access. |
| Public-PoC lookup | Reads a flag off the matched cache/advisory entry. A production version would query Exploit-DB/Metasploit/vendor advisories live. |
| MITRE ATT&CK (ICS) mapping | Real keyword-scoring mapper over a small **local subset** of public ATT&CK-for-ICS technique IDs/names (`data/attack/attack_ics_subset.json`). Swap in the full ATT&CK STIX corpus for production coverage. |
| CTI grounding | Real keyword-scoring retrieval over a small **illustrative, paraphrased** local CTI corpus (`data/cti/sample_cti_corpus.json`), not a live feed. |
| Automated exploit/PoC synthesis | Template-based crafted-sentence generation per gap class (`exploit/poc_generator.py`), matching the paper's claim that protocol-logic bugs are best demonstrated with a crafted sentence/frame sequence rather than AEG-style memory-corruption synthesis. |
| Disclosure report | Real: generates both JSON and Markdown. |

In short: **the pipeline wiring, branch logic, and the three
case-study findings are fully real and runnable.** The CVE/ATT&CK/CTI
*datasets* are small local stand-ins you are expected to replace with
real feeds for an actual audit (see [Configuration](#configuration)).

---

## Repository layout

```
maritime-vuln-framework/
├── README.md                        <- you are here
├── requirements.txt                 <- runtime deps (PyYAML only, by default)
├── requirements-dev.txt             <- + pytest
├── pyproject.toml
├── config/
│   └── default_config.yaml          <- all file paths + feature flags
├── maritime_vuln/                   <- the installable package
│   ├── cli.py                       <- `python -m maritime_vuln.cli run ...`
│   ├── pipeline.py                  <- wires Modules I/II/III together
│   ├── normalize/
│   │   ├── spec_parser.py           <- "Specification normalization"
│   │   ├── code_parser.py           <- "Code normalization" (dynamic import)
│   │   └── traffic_parser.py        <- "Traffic normalization"
│   ├── detector/
│   │   ├── differential.py          <- Module I: the 3 cross-checks
│   │   ├── llm_client.py            <- optional Anthropic API wrapper
│   │   └── prompts.py               <- prompt templates for the hook above
│   ├── novelty/
│   │   └── cve_matcher.py           <- Module II: known/novel classification
│   ├── exploit/
│   │   ├── attack_mapper.py         <- ATT&CK (ICS) technique mapping
│   │   ├── cti_grounding.py         <- CTI note retrieval
│   │   ├── exploit_db_lookup.py     <- public-PoC check
│   │   ├── poc_generator.py         <- crafted-sentence PoC synthesis
│   │   └── assessment.py            <- Module III: ties the four above together
│   ├── report/
│   │   └── report_builder.py        <- JSON + Markdown disclosure report
│   └── utils/
│       └── config.py
├── data/                            <- the paper's case-study inputs
│   ├── sample_spec/nmea0183_subset.yaml
│   ├── sample_code/nmea_parser.py   <- the intentionally-imperfect target
│   ├── sample_traffic/sample_capture.log
│   ├── cve_cache/sample_cve_db.json         <- SYNTHETIC, clearly labeled
│   ├── attack/attack_ics_subset.json        <- small public-ATT&CK subset
│   └── cti/sample_cti_corpus.json           <- illustrative, paraphrased
├── scripts/
│   └── gen_sample_traffic.py        <- regenerates the sample capture file
├── tests/                           <- pytest suite, one file per module
└── examples/
    ├── run_demo.sh
    └── expected_output/             <- a saved reference run, for diffing
```

---

## Installation

Requires **Python 3.10+**.

```bash
git clone <this-repo-url> maritime-vuln-framework
cd maritime-vuln-framework
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
# for running the test suite too:
pip install -r requirements-dev.txt
```

No API keys or network access are required for the default run — the
whole pipeline operates offline against the bundled sample data.

---

## Quick start

Run the full pipeline against the bundled NMEA case-study data:

```bash
python3 -m maritime_vuln.cli run
```

You should see:

```
[maritime_vuln] 3 candidate finding(s) detected.
  - [spec-code] DBT.depth_feet: depth_feet field carries 7 significant digits ...
  - [code-traffic] RMC.magnetic_variation: magnetic_variation direction suffix observed on the wire was 'Q' ...
  - [spec-traffic] UNKNOWN_OR_PROPRIETARY.-: 3 proprietary 'P'-prefixed sentence(s) observed interleaved ...
[maritime_vuln] JSON report: output/report.json
[maritime_vuln] Markdown report: output/report.md
```

These three findings are exactly findings (i), (ii), and (iii) from
the paper's Sec. 8 walkthrough. Open `output/report.md` to see the
full disclosure report, or `output/report.json` for the machine-
readable version. A saved reference copy is at
`examples/expected_output/sample_report.md` if you want to diff your
run against it.

A convenience wrapper is also provided:

```bash
bash examples/run_demo.sh
```

---

## Walking through the output

For each finding, the Markdown report shows (matching Fig. 1's data
flow):

1. **Gap class** (`spec-code` / `code-traffic` / `spec-traffic`),
   sentence type and field, a description, and **citations** back to
   the exact specification clause (`data/sample_spec/...yaml`) and
   source line (`data/sample_code/nmea_parser.py:<line>`) involved —
   plus the raw evidence line(s) from the traffic capture.
2. **Novelty** — `known` or `novel`, with the match score and (if
   known) which cache entry it matched.
3. **Exploitability branch**:
   - `reuse_public_poc` — a known vulnerability with a public PoC on
     record; the reference is surfaced directly, no attack-chain
     generation needed.
   - `attack_chain_generation` — a novel finding, *or* a known one
     without a public PoC (exactly the paper's "falls through" case,
     Sec. 7) — shows the mapped MITRE ATT&CK (ICS) technique IDs, CTI
     grounding notes, and a synthesized crafted-sentence PoC with
     replay instructions.

In the bundled run, the DBT finding (i) matches a synthetic "known"
CVE entry that has *no* public PoC on record, so — exactly as the
paper's Sec. 8 describes — it still falls through to attack-chain
generation alongside the two novel findings (ii) and (iii). See
`tests/test_exploit.py` for a unit test that explicitly exercises the
`reuse_public_poc` branch too (using a different synthetic CVE entry
that *does* have a public PoC on record), since the bundled case study
doesn't happen to hit that branch itself.

---

## How each module works

### Module I — Multi-Source Vulnerability Detector (`maritime_vuln/detector/differential.py`)

Three deterministic cross-checks, each citing its source:

- `check_dbt_width_gap` — **spec-code gap**: compares the raw digit
  count of each observed `DBT.depth_feet` value against the spec's
  `max_significant_digits`, after actually running the target's
  `parse_dbt()` on the traffic.
- `check_rmc_direction_gap` — **code-traffic gap**: compares the raw
  `RMC` direction suffix against the spec's `allowed_suffix`, flagging
  cases where the implementation accepted and silently zeroed an
  out-of-spec value instead of rejecting it.
- `check_proprietary_spec_traffic_gap` — **spec-traffic gap**: flags
  proprietary (`P`-prefixed) sentences observed on the wire that the
  implementation's dispatch table has no handling for at all.

An optional `llm_explain` hook (wired through `pipeline.py`) can
attach a natural-language analyst rationale to each finding — see
[Configuration](#configuration) to enable it.

### Module II — Vulnerability Novelty Checker (`maritime_vuln/novelty/cve_matcher.py`)

Scores each finding's description against a local CVE/advisory cache
using a blend of text similarity (`difflib`) and keyword overlap, and
labels the finding `known` (score ≥ threshold) or `novel`. An opt-in
live NVD REST API lookup (`query_nvd_api`) is implemented for use with
real network access.

### Module III — Exploitability Assessment and Attack-Chain Generation (`maritime_vuln/exploit/`)

`assessment.py` implements exactly the branch logic in Fig. 1:

```python
if novelty == "known":
    poc = lookup_public_poc(matched_entry)
    if poc:
        return "reuse_public_poc"
    # else: fall through, same as "novel"

techniques = map_finding_to_techniques(...)   # attack_mapper.py
cti_notes  = ground_finding(...)              # cti_grounding.py
poc        = generate_poc(finding)            # poc_generator.py
return "attack_chain_generation"
```

### Report (`maritime_vuln/report/report_builder.py`)

Combines the above into `output/report.json` (machine-readable) and
`output/report.md` (the disclosure report a vendor/operator would
receive).

---

## Configuration

Everything is driven by `config/default_config.yaml`:

```yaml
inputs:
  spec_path: "data/sample_spec/nmea0183_subset.yaml"
  code_path: "data/sample_code/nmea_parser.py"
  traffic_path: "data/sample_traffic/sample_capture.log"

novelty:
  cve_cache_path: "data/cve_cache/sample_cve_db.json"
  match_threshold: 0.35
  online_lookup: false      # set true + `pip install requests` for live NVD
  nvd_api_key: null

exploit:
  attack_techniques_path: "data/attack/attack_ics_subset.json"
  cti_corpus_path: "data/cti/sample_cti_corpus.json"

llm:
  enabled: false            # set true + ANTHROPIC_API_KEY to enable
  model: "claude-sonnet-4-5"

output:
  out_dir: "output"
```

Override individual values from the CLI without editing the file:

```bash
python3 -m maritime_vuln.cli run \
  --spec     data/sample_spec/nmea0183_subset.yaml \
  --code     data/sample_code/nmea_parser.py \
  --traffic  data/sample_traffic/sample_capture.log \
  --out      output
```

**Enable the optional LLM-augmented rationale/narrative:**

```bash
export ANTHROPIC_API_KEY=sk-ant-...
python3 -m maritime_vuln.cli run --llm
```

When enabled, each finding's Markdown entry gains an "Analyst
rationale (LLM-augmented)" paragraph, and attack-chain-generation
entries gain an "Attack-chain narrative (LLM-augmented)" paragraph.
Both are purely additive — the detection and branch logic never depend
on the LLM being available (see `maritime_vuln/detector/llm_client.py`,
which returns `None` gracefully if no key/SDK is present).

**Enable the live NVD lookup** (requires network access and `pip
install requests`):

```bash
python3 -m maritime_vuln.cli run --online-cve-lookup
```

Or point `--config` at your own YAML file with the same keys, e.g. to
swap in real `data/cve_cache`, `data/attack`, `data/cti` exports.

---

## Running the tests

```bash
pip install -r requirements-dev.txt
pytest -v
```

The suite (`tests/`) covers, one file per module:

- `test_traffic_and_code.py` — checksum validation, field parsing,
  proprietary-sentence tagging, code citation.
- `test_detector.py` — asserts the detector finds **exactly** the
  three case-study gap classes against the bundled sample data (a
  regression test tying this code directly to the paper's Sec. 8).
- `test_novelty.py` — known-match and novel-no-match classification.
- `test_exploit.py` — ATT&CK mapping, and all three branch-logic paths
  (`reuse_public_poc`, known-without-PoC falling through, and
  novel-goes-straight-through).
- `test_pipeline_end_to_end.py` — the full CLI-equivalent run, writing
  both report files.

---

## Pointing it at your own protocol / implementation

1. **Specification** — write a YAML file following
   `data/sample_spec/nmea0183_subset.yaml`'s schema (`sentences.<TYPE>.fields.<name>`
   with whatever constraint attributes matter: `max_significant_digits`,
   `allowed_suffix`, or your own; `differential.py`'s checks read
   whichever attributes they need).
2. **Implementation** — your target module must expose
   `parse_sentence(raw_line: str) -> dict | None` and
   `verify_checksum(raw_line: str) -> bool` with the same shape as
   `data/sample_code/nmea_parser.py`. For a non-Python target (C
   firmware, a binary), wrap it with `ctypes`/`cffi`/a subprocess
   shim that exposes the same two functions — `code_parser.py` only
   needs that interface, not Python source specifically.
3. **Traffic** — any newline-delimited capture of raw sentences/frames
   your `parse_sentence` understands (export a `.pcap` to text with
   `tshark`/`Wireshark`, or replay from a vendor simulator).
4. **New cross-checks** — add functions to `detector/differential.py`
   following the three existing ones' shape (take `spec, code,
   traffic`, return `list[Finding]`), and call them from
   `run_detector`.
5. **Real CVE/ATT&CK/CTI data** — replace the files under
   `data/cve_cache/`, `data/attack/`, `data/cti/` with real exports in
   the same JSON schema (see the `_note` field in each file), or
   enable `novelty.online_lookup` for live NVD queries.

---

## Extending this framework

The paper's broader claim — LLM-guided differential reasoning over
*any* protocol sentence/field, not just the three hand-coded checks
here — is the natural next step. The cleanest extension point is
`detector/differential.py::run_detector`'s `llm_explain` hook: replace
the current three hard-coded `check_*` functions with a single
generic function that, for each `(sentence_type, field)` the spec
defines, prompts an LLM (via `detector/llm_client.py`) with the spec
constraint, the relevant code snippet (`code_parser.CodeUnderTest.cite`
already gives you the source location to slice), and the observed
traffic values, and asks it to judge consistency — mirroring
RFCAudit's indexing-agent/detection-agent split referenced in the
paper's Related Work (Sec. 2).

Other natural extensions:
- **NMEA 2000 / CAN-bus PGNs** — `traffic_parser.py` assumes
  newline-delimited ASCII sentences; a binary-frame variant needs its
  own normalization step but can reuse everything downstream.
- **AEG-style PoC synthesis** for bug classes that do reduce to a
  memory-safety primitive (`poc_generator.py` currently only handles
  the three protocol-logic templates from the case study).
- **Full ATT&CK STIX corpus** instead of the local JSON subset, via
  embedding-based retrieval instead of keyword scoring.

---

## Ethics and responsible use

This framework is intended for **manufacturers, class societies, flag-
state regulators, and authorized researchers** auditing systems they
own or have explicit permission to test — not for unauthorized action
against operational vessels. If you use this against a real
implementation and find a genuine novel vulnerability:

- Follow **coordinated disclosure** to the responsible vendor and
  relevant maritime cybersecurity information-sharing bodies before
  publishing technical detail.
- Keep synthesized PoCs (`exploit/poc_generator.py` output) inside your
  own authorized test environment.
- Do not point `novelty.online_lookup` or any live lookups at
  production infrastructure you do not control.

See the paper's Sec. 9 ("Discussion, Limitations, and Ethics") for the
full discussion this implementation follows.

---

## License

This reference implementation is provided for research and educational
use. Replace this section with your institution's / project's actual
license (e.g. MIT, Apache-2.0) before distribution.
