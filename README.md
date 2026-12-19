# MarVul • Offline traffic quality edition

This CPU-only Python package checks the supplied traffic against selected protocol rules, inventories the corresponding source files, and reports observed issue rates and statistical length outliers. It is a separate edition of the supplied project. It replaces the old run pipeline. The original ZIP remains unchanged.

## 1. Quick start

Extract the ZIP, enter the directory containing this README, and use Python 3.10 or newer. Tested with Python 3.12.16. No GPU, Node.js, API key, running server or database is required. Package installation needs PyPI or an existing wheel cache.

Linux or macOS

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m maritime_vuln.cli run --protocol all --out output
```

Windows PowerShell, without changing the activation policy

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m maritime_vuln.cli run --protocol all --out output
```

In later examples use the activated environment's Python, or replace python with the Windows executable above. Run from the extracted project root. Keep config and data beside the package. The default run is offline.

## 2. Select an input

Run one command per desired protocol. Each writes a separate subdirectory, even when all use the same output root.

```sh
python -m maritime_vuln.cli run --protocol nmea0183
python -m maritime_vuln.cli run --protocol signalk
python -m maritime_vuln.cli run --protocol nmea2000
```

The last command intentionally reports INPUT_MISMATCH with the original archive. The file named sample_capture_2000.log contains timestamped NMEA 0183 sentences. To audit it under its observed format while preserving the first report, use a different output root.

```sh
python -m maritime_vuln.cli run --protocol nmea0183 --traffic data/sample_traffic/sample_capture_2000.log --out output/reclassified
```

### Optional NMEA 2000 example

For a reproducible test with genuine NMEA 2000 CSV records, the optional downloader retrieves [aava-n2k.data](https://github.com/SignalK/signalk-server/blob/f74bb5d397000a694a5b5fbad6971f141bf91121/samples/aava-n2k.data) from the Signal K server repository. It verifies SHA-256 before saving. This external file is separate from the user's archive. The report summaries are included under examples/external. To use an offline copy, place the original file at external/aava-n2k.data and run the same commands. The script checks an existing file locally.

```sh
python scripts/fetch_example.py
python -m maritime_vuln.cli run --protocol nmea2000 --traffic external/aava-n2k.data --out output/external
```

A custom capture can also be supplied directly with --traffic. The CSV check covers the textual envelope. The supplied historical overview provides no numeric PGN definitions. It cannot establish payload conformance.

## 3. Command options

| Option | Default | Purpose |
|---|---|---|
| run | optional | Execute checks and write reports |
| --protocol | all | all, nmea0183, nmea2000 or signalk |
| --config | config/default_config.yaml | YAML or JSON mapping of protocol to spec, code and traffic paths |
| --data-dir | bundled data | Base directory for relative paths in the mapping |
| --spec | configured file | Replace the specification for a single protocol |
| --code | configured file | Replace the source file for static inventory |
| --traffic | configured file | Replace the capture for a single protocol |
| --alpha | 0.05 | Upper-tail target between zero and one. Smaller values require more calibration records |
| --level | 0.95 | Confidence level between zero and one for Wilson intervals |
| --out | output | Parent directory for protocol-specific results |
| --strict | off | Return exit code 3 for skipped, mismatched or empty inputs |
| --help | | Show usage |

CLI overrides resolve relative to your working directory. The configuration file's relative input paths resolve under --data-dir. Use a new output root per experiment. Rerunning with the same root replaces that protocol's three files. Check the exit code before using existing files, because an input error can leave an older report in place.

Example with all three paths supplied explicitly and a different statistical operating point

```sh
python -m maritime_vuln.cli run --protocol signalk --spec data/sample_spec/signalk_subset_delta_merged.json --code data/sample_code/signalk_index.js --traffic data/sample_traffic/sample_capture_signalkKeesLog.txt --alpha 0.10 --level 0.99 --strict --out output/sk99
```

Exit 0 means report generation completed, including a reported mismatch in normal mode. Exit 2 denotes argument or common input errors. Exit 3 means incomplete coverage under --strict. Rule failures are data results and do not themselves trigger exit 3.

## 4. Formats and scope

- Traffic is UTF-8 with optional BOM. LOG, TXT, JSONL and DATA are read by content. Blank lines are ignored. A JSON array of objects is supported and compactly reserialised per object. For JSONL use one object per line. Record numbers are physical line numbers or one-based array indices.
- NMEA 0183 accepts bare sentences or one leading whitespace-separated timestamp token. The prefix is discarded without validating the clock value. Checks include XOR, the encoded length limit with assumed CRLF, explicit constants, enumerations, lengths and fields explicitly marked non-null. One-based field positions come from the supplied schema. Proprietary, unknown and repeating layouts receive envelope checks only. Timing, inter-sentence conditions and all free-text annotations remain outside scope.
- NMEA 2000 accepts compact extended CAN frames such as "(time) can0 ID#HEX" with numeric time and eight hexadecimal identifier digits, or CANboat-style timestamp,priority,PGN,source,destination,length,hex-byte,... records. Checks cover identifier width and payload size for compact CAN, and basic header bounds, byte syntax and declared size for CSV. These formats may include other CAN data. The reader assumes the selected protocol. No binary PCAP decoder, CAN reassembly or PGN-level validation is included.
- Signal K uses a self-contained JSON Schema Draft 4 document with local references. Structural checks run via Python jsonschema without optional format checking. An NMEA2000 source tag inside a Delta object does not make it a CAN frame. Objects starting with an opening brace are considered candidates. Unsupported lines are skipped.
- Source files are inventoried using Python AST or JavaScript declaration matching. Reports include SHA-256, symbol lines and relative imports. There is no dynamic source execution. The supplied JavaScript references missing modules and schemas. The 2000 Python client also depends on missing package modules. No report establishes the behaviour of those parsers or the provenance of the logged records.
- The original data directory is retained. Auxiliary CTI, ATT&CK and synthetic CVE examples are not training labels. This edition excludes vulnerability discovery, CVE matching, exploit generation and LLM processing. The old threshold and confidence constants are retired. No vulnerability likelihood or identity classification is estimated.

## 5. Empirical analysis

**Rule outcomes.** Every recognised record receives the selected checks, regardless of statistical score. Each record counts once toward the issue share even if several rules fail. The estimate is k/n for k flagged records among n checked. Skipped records are excluded. Limited records contribute only their applicable checks. The JSON also gives separate per-group rates. With zero records the estimate is null.

**Confidence intervals.** With p = k/n and z the standard normal quantile at (1 + level)/2, the Wilson bounds are

    (p + z²/(2n) ± z sqrt(p(1-p)/n + z²/(4n²))) / (1 + z²/n)

The level is an analysis choice. Bounds vary with the data. They describe the observed rule-issue proportion under an independent Bernoulli model. Serial correlation and repeated measurements limit interpretation. The bounds do not measure the probability that a specific finding is correct.

**Length screening.** For n matching records in file order, m = floor(n/3). Use the first m records to estimate the median UTF-8 record length, excluding outer whitespace, line endings and the optional 0183 prefix. For CSV this includes the textual header. This measures record size, not physical bus payload size. Use the next m to calibrate absolute deviations from that median. The cutoff is the ascending order statistic at one-based rank ceil((m+1)(1-alpha)). If rank exceeds m, report insufficient data. At alpha 0.05 at least 57 matching records are needed. No fallback cutoff is used.

Only the final n-2m records are scored. The tail probability is (1 + number of calibration deviations at least as large as this one)/(m+1). The empirical percentile equals 1 minus this probability. Ties are conservative. Flag deviations strictly above the cutoff. This is a descriptive split-conformal screen. Exchangeability is unverified for time series. Protocol mix and text formatting can produce flags. A rare length alone never changes a rule verdict. Select alpha before reviewing test outcomes. File order and identical inputs determine results without random seeds.

## 6. Outputs and verification

Each output/<protocol>/ directory contains report.md for reading, report.json for machine processing and records.csv for row-level review. Empty score cells indicate an ineligible record or split. COMPLETED means all records were recognised, PARTIAL indicates some skipped records, EMPTY indicates no records, and INPUT_MISMATCH indicates zero matching records.

| Input | Checked | Records with rule issues | Size threshold in bytes of absolute deviation | Held-out flags |
|---|---:|---:|---:|---:|
| Bundled 0183 | 11 | 4 | insufficient | unavailable |
| Bundled 2000 under requested format | 0 of 2020 | unavailable | unavailable | unavailable |
| Bundled Signal K | 1000 | 37 | 182 | 12 of 334 |
| Reclassified 0183 | 2020 | 126 | 44 | 0 of 674 |
| External CANboat CSV | 21595 | 0 | 106 | 276 of 7199 |

The four bundled RMC records omit the required mode under the supplied schema. One also contains Q as magnetic-variation direction. E and W pass the direction check. The 126 reclassified records have a station ID length difference. The 37 Delta records lack a required path. Version differences and capture conventions need review before generalising these observations.

Run the regression suite and recreate the default reports with

```sh
python -m unittest discover -s tests -v
python -m maritime_vuln.cli run --protocol all --out output/recheck
```

Compare the result to examples/default. The tests cover file routing, rule counts, mixed inputs, empty data, the calibration split and CAN envelope checks. Keep the inputs and per-run configuration with the reports. Use only trusted local configurations and schemas.
