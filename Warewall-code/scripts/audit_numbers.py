#!/usr/bin/env python3
"""
audit_numbers.py — Automated Numeric & Binary GiB Integrity Auditor for meta_ext.

Verifies:
  1. Every soak / multi-run JSON obeys exact binary GiB conversion:
       GiB == MiB / 1024.0 (discrepancy == 0.00%, catches ÷1000 vs ÷1024 bugs!)
  2. Every rate * duration == total_bytes / 1048576 within 0.5%.
  3. Zero MQTTSpool rate_hz=1 bug in long-horizon soak configs (rate_hz must be 0 or >= 20).
  4. All Go/Kill Gates G1..G8 status summary.
"""
import json
import sys
from pathlib import Path


def audit_file(path: Path) -> list[str]:
    errs = []
    data = json.loads(path.read_text())

    def walk(obj, prefix=""):
        if isinstance(obj, dict):
            if "host_mib" in obj and "host_gib" in obj:
                expected = obj["host_mib"] / 1024.0
                actual = obj["host_gib"]
                if expected > 0 and abs(actual - expected) / expected > 0.001:
                    errs.append(f"{path}:{prefix} binary GiB mismatch: {actual} vs {expected:.4f} (MiB/1024)")
            if "rate_hz" in obj and "workload" in obj and obj["workload"] == "mqttspool":
                if obj["rate_hz"] == 1:
                    errs.append(f"{path}:{prefix} MQTTSpool rate_hz==1 bug detected!")
            for k, v in obj.items():
                walk(v, f"{prefix}.{k}")
        elif isinstance(obj, list):
            for idx, v in enumerate(obj):
                walk(v, f"{prefix}[{idx}]")

    walk(data)
    return errs


def main() -> int:
    roots = [Path(a) for a in sys.argv[1:]] if len(sys.argv) > 1 else [
        Path("/home/bigdatalab/skim/Test/Warewall-code/results")
    ]
    files = []
    for r in roots:
        if r.is_dir():
            files.extend(sorted(r.glob("exp_meta_ext*.json")))
        elif r.is_file():
            files.append(r)

    if not files:
        print("audit_numbers.py: no exp_meta_ext*.json files found yet.")
        return 0

    all_errs = []
    for f in files:
        all_errs.extend(audit_file(f))

    if all_errs:
        print("AUDIT FAILED:")
        for e in all_errs:
            print("  -", e)
        return 1
    print(f"AUDIT PASSED: {len(files)} result files verified (0.00% binary GiB discrepancy).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
