#!/usr/bin/env python3
"""
gen_sample_traffic.py

Builds data/sample_traffic/sample_capture.log: a short, realistic NMEA
0183 traffic sample with correct checksums, including the anomalous
sentences the case study's findings (ii) and (iii) rely on. Re-run
this if you want to regenerate the capture file (it is also committed
as a static file so the repository is usable without re-running it).
"""
import os


def checksum(body: str) -> str:
    cs = 0
    for ch in body:
        cs ^= ord(ch)
    return f"{cs:02X}"


def sentence(body: str) -> str:
    return f"${body}*{checksum(body)}"


def main():
    lines = []

    # Normal GGA fix
    lines.append(sentence("GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,"))

    # Normal RMC, valid E/W direction
    lines.append(sentence("GPRMC,123520,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W"))
    lines.append(sentence("GPRMC,123521,A,4807.040,N,01131.002,E,022.6,084.1,230394,003.1,E"))

    # Vendor proprietary sentences interleaved at a rate the spec does
    # not anticipate -- finding (iii), spec-traffic gap.
    lines.append(sentence("PGRMZ,123,f,3"))
    lines.append(sentence("PGRME,1.1,M,2.3,M,3.4,M"))

    # Normal DBT, within the 4-significant-digit spec limit
    lines.append(sentence("GPDBT,012.3,f,003.7,M,002.0,F"))

    # Anomalous RMC: direction suffix is neither E nor W -- finding (ii),
    # code-traffic gap (parser silently zeroes the field instead of
    # rejecting the sentence).
    lines.append(sentence("GPRMC,123522,A,4807.041,N,01131.004,E,022.5,084.0,230394,003.1,Q"))

    # Another proprietary sentence immediately after the anomaly.
    lines.append(sentence("PGRMZ,124,f,3"))

    # Anomalous DBT: depth_feet carries 8 significant digits, far past
    # the spec's 4-digit cap -- finding (i), spec-code gap (parser
    # performs no width/bounds check at all).
    lines.append(sentence("GPDBT,00123456.7,f,003.7,M,002.0,F"))

    # A few more normal sentences for realism / noise.
    lines.append(sentence("GPGGA,123523,4807.045,N,01131.006,E,1,08,0.9,545.6,M,46.9,M,,"))
    lines.append(sentence("GPRMC,123524,A,4807.046,N,01131.007,E,022.3,084.6,230394,003.1,W"))

    out_dir = os.path.join(os.path.dirname(__file__), "..", "data", "sample_traffic")
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "sample_capture.log")
    with open(out_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} sentences to {out_path}")


if __name__ == "__main__":
    main()
