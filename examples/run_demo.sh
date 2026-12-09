#!/usr/bin/env bash
# run_demo.sh -- one-shot demo: run the pipeline against the bundled
# sample data and print where the reports were written.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m maritime_vuln.cli run
echo
echo "Compare output/report.md against examples/expected_output/sample_report.md"
