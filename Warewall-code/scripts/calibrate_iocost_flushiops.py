#!/usr/bin/env python3
"""
calibrate_iocost_flushiops.py — Measure exact blk-iocost 6 coeffs + real flushiops (T7 / J7)

Upstream tools/cgroup/iocost_coef_gen.py outputs 6 coefficients (rbps, rseqiops,
rrandiops, wbps, wseqiops, wrandiops) and does NOT measure flushiops (default 0).
This script runs matched fio direct-I/O microbenchmarks + a dedicated
REQ_PREFLUSH/REQ_FUA flush benchmark (--direct=1 --fsync=1) to produce a complete,
transparent io.cost.model string for Linux 7.4 blk-iocost + flushiops.
"""
import json
import os
import subprocess
import sys

OUT_JSON = "/home/bigdatalab/skim/Test/Warewall-code/results/iocost_flushiops_calibration.json"
TEST_DIR = "/var/tmp/iocost_calib"

def run_fio(name, extra_args, runtime=5):
    os.makedirs(TEST_DIR, exist_ok=True)
    fpath = os.path.join(TEST_DIR, f"{name}.dat")
    cmd = (
        f"fio --name={name} --filename={fpath} --size=32M --direct=1 "
        f"--ioengine=sync --runtime={runtime} --time_based --output-format=json {extra_args}"
    )
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"fio failed for {name}: {p.stderr}")
    data = json.loads(p.stdout)
    job = data["jobs"][0]
    os.remove(fpath)
    return job

def main():
    dev_maj_min = "179:0"
    print("Calibrating physical flash (/var/tmp on /dev/mmcblk0p2) for Linux 7.4 blk-iocost...")
    j_rseq = run_fio("rseq", "--rw=read --bs=128k", runtime=4)
    j_rrand = run_fio("rrand", "--rw=randread --bs=4k", runtime=4)
    j_wseq = run_fio("wseq", "--rw=write --bs=128k", runtime=4)
    j_wrand = run_fio("wrand", "--rw=randwrite --bs=4k", runtime=4)
    j_flush = run_fio("flush", "--rw=randwrite --bs=4k --fsync=1", runtime=5)

    rbps = int(j_rseq["read"]["bw_bytes"])
    rseqiops = int(j_rseq["read"]["iops"])
    rrandiops = int(j_rrand["read"]["iops"])
    wbps = int(j_wseq["write"]["bw_bytes"])
    wseqiops = int(j_wseq["write"]["iops"])
    wrandiops = int(j_wrand["write"]["iops"])
    flushiops = max(1, int(j_flush["write"]["iops"]))

    model_str = (
        f"{dev_maj_min} model=linear ctrl=user "
        f"rbps={rbps} rseqiops={rseqiops} rrandiops={rrandiops} "
        f"wbps={wbps} wseqiops={wseqiops} wrandiops={wrandiops} "
        f"flushiops={flushiops}"
    )
    res = {
        "device": dev_maj_min,
        "rbps": rbps,
        "rseqiops": rseqiops,
        "rrandiops": rrandiops,
        "wbps": wbps,
        "wseqiops": wseqiops,
        "wrandiops": wrandiops,
        "flushiops": flushiops,
        "io_cost_model": model_str,
    }
    os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
    with open(OUT_JSON, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))
    print(f"Saved calibrated model to {OUT_JSON}")

if __name__ == "__main__":
    main()
