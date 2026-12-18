#!/usr/bin/env python3
"""
Experiment v3-D: Additional Hardening Verification (Review Section 2.4)
  1. bypass_sync_file_range : sync_file_range(WAIT_BEFORE|WRITE|WAIT_AFTER) loop (ZERO fsync)
  2. bypass_short_lived_fork: <15 ms child fork -> write 4 KiB + fsync + rename -> exit (tests
                              conservative accounting when children exit faster than 50 ms /proc poll!)
  3. bypass_o_sync_verify   : Explicit verification of SINGLE openat(O_SYNC) (o_sync_opens == 1)
                              followed by continuous pwrite() loop with ZERO fsync() calls.
"""
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = ROOT / "bin" / "wearwall_gate"
WORK = ROOT / "bin" / "workloads"
RES_DIR = ROOT / "results"
TMP_DIR = RES_DIR / "_tmp_v3_d"

Q_CAP = 358400  # 350 KiB/s
B_CAP = 65536   # 64 KiB


def load_prior():
    p = RES_DIR / "exp_v2_a_attribution.json"
    if p.exists():
        c = json.loads(p.read_text())["primitive_calibration"]
        return c["alpha"], c["beta"], c["gamma"]
    return 2094.9, 4234.7, 5955.4


def run_one(tag, mode, wtype, dur_s, alpha, beta, gamma):
    wd, mp, og = TMP_DIR / f"{tag}_w", TMP_DIR / f"{tag}_m.json", TMP_DIR / f"{tag}_g.json"
    cmd = [
        str(GATE), "--mode", mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
        "--include-data-budget", "1",
        "--out", str(og),
        "--tenant", f"{wtype}|{Q_CAP}|{B_CAP}|40|{WORK} {wtype} {wd} {dur_s} {mp}",
    ]
    subprocess.run(cmd, check=True)
    g = json.loads(og.read_text())
    m = json.loads(mp.read_text())
    t = g["tenants"][0]
    wall = max(0.1, g["wall_s"])
    return {
        "host_kib_s": round(g["host_visible_mmc_bytes"] / 1024.0 / wall, 1),
        "attrib_kib_s": round(t["total_attributed_bytes"] / 1024.0 / wall, 1),
        "task_wbytes": t["exact_task_write_bytes"],
        "jbd2_bytes": round(t["exact_jbd2_bytes"] + t["prop_jbd2_bytes"], 1),
        "ops": m["ops"],
        "o_sync_opens": t["o_sync_opens"],
        "paced": t["paced_count"],
        "safety_pulses": t["safety_net_pulses"],
    }


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_prior()

    res = {}
    for wtype in ["bypass_sync_file_range", "bypass_short_lived_fork", "bypass_o_sync"]:
        rn = run_one(f"{wtype}_none", "none", wtype, 6.0, alpha, beta, gamma)
        rw = run_one(f"{wtype}_ww", "wearwall", wtype, 6.0, alpha, beta, gamma)
        red = round(100.0 * (rn["host_kib_s"] - rw["host_kib_s"]) / max(0.1, rn["host_kib_s"]), 1)
        res[wtype] = {"none": rn, "wearwall": rw, "host_reduction_pct": red}
        print(f"  {wtype:24s} | None={rn['host_kib_s']:7.1f} KiB/s ({rn['ops']} ops) -> "
              f"WW={rw['host_kib_s']:6.1f} KiB/s ({rw['ops']} ops, -{red:.1f}%, "
              f"o_sync_opens={rw['o_sync_opens']}, pulses={rw['safety_pulses']}, paced={rw['paced']})")

    of = RES_DIR / "exp_v3_d_extra_bypasses.json"
    of.write_text(json.dumps(res, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
