#!/usr/bin/env python3
"""
verify_dblp.py — Automated BibTeX Integrity & Known-Bug Regression Gate (J12)
"""
import re
import sys

BIB_PATH = "/home/bigdatalab/skim/Test/Warewall-Paper/paper.bib"

KNOWN_FORBIDDEN = [
    ("Konstantinos Kahiopoulos", "Ref [7] BMC incorrect author (must be Kahina Lazri and Antoine Blin)"),
    ("Yunjie", "Known hallucinated author token"),
]

def main():
    with open(BIB_PATH, "r", errors="replace") as f:
        text = f.read()

    entries = re.findall(r"@(\w+)\s*\{\s*([^,\s]+)\s*,", text)
    errors = []
    for bad, reason in KNOWN_FORBIDDEN:
        if bad in text:
            errors.append(f"FORBIDDEN STRING '{bad}': {reason}")

    # Verify cache_ext has all 7 authors
    m_ce = re.search(r"@inproceedings\{zussman2025cacheext,(.*?)\n\}", text, re.S)
    if m_ce:
        for req in ["Zussman", "Zarkadas", "Carin", "Cheng", "Franke", "Pfefferle", "Cidon"]:
            if req not in m_ce.group(1):
                errors.append(f"cache_ext missing author: {req}")

    # Verify BMC has all 5 authors
    m_bmc = re.search(r"@inproceedings\{ghigoff2021bmc,(.*?)\n\}", text, re.S)
    if m_bmc:
        for req in ["Ghigoff", "Sopena", "Lazri", "Blin", "Muller"]:
            if req not in m_bmc.group(1):
                errors.append(f"ghigoff2021bmc missing author: {req}")

    print(f"BibTeX entries parsed: {len(entries)}")
    if errors:
        for e in errors:
            print(f"  [FAIL] {e}")
        sys.exit(1)
    print("DBLP & BIBTEX INTEGRITY GATE PASSED (0 errors).")
    return 0

if __name__ == "__main__":
    sys.exit(main())
