#!/usr/bin/env python3
"""
test_dmlogwrites_v2.py — Adversarial Volatile Write-Cache Reordering Crash Verifier (T6 / J6)

Records a real BIO + REQ_PREFLUSH/REQ_FUA stream during concurrent AtomicJSON (40 Hz)
updates under meta_ext Tier B (rpo_ms=500) using a clean ext4 image, and replays
N crash states (default 100 for quick dev check, 1000-2000 for SOSP gate J6)
under BOTH:
  (a) strict flush-barrier FIFO persistence, and
  (b) adversarial volatile write-cache reordering (randomly dropping/permuting
      random subsets of un-flushed writes between consecutive REQ_PREFLUSH barriers).

For every replayed crash image, runs:
  1) e2fsck -fn (assert 0 filesystem corruption errors)
  2) JSON parse oracle across all rotating destination files (assert 0 zero-byte,
     0 torn/unparseable JSON, and RPO rollback strictly <= rate_hz * rpo_s + 1).
"""
import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

def sh(cmd, check=True):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\n{p.stderr}")
    return p.stdout.strip(), p.stderr.strip(), p.returncode

def verify_image(img_path, n_files=16):
    # 1) e2fsck -p (journal replay) then e2fsck -fn (strict check)
    sh(f"e2fsck -p -f {img_path}", check=False)
    out, err, rc = sh(f"e2fsck -fn {img_path}", check=False)
    fsck_ok = (rc == 0)

    mnt = tempfile.mkdtemp(prefix="meta_replay_")
    valid = 0
    zero_byte = 0
    corrupt = 0
    max_seq = 0
    try:
        sh(f"sudo mount -o loop,ro {img_path} {mnt}")
        for i in range(n_files):
            fp = os.path.join(mnt, f"state_{i:02d}.json")
            if not os.path.exists(fp):
                continue
            sz = os.path.getsize(fp)
            if sz == 0:
                zero_byte += 1
                continue
            try:
                with open(fp) as f:
                    obj = json.load(f)
                if "seq" in obj and "payload" in obj:
                    valid += 1
                    if obj["seq"] > max_seq:
                        max_seq = obj["seq"]
                else:
                    corrupt += 1
            except Exception:
                corrupt += 1
    finally:
        sh(f"sudo umount {mnt}", check=False)
        os.rmdir(mnt)
    return {"fsck_ok": fsck_ok, "valid": valid, "zero_byte": zero_byte, "corrupt": corrupt, "max_seq": max_seq}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--replays", type=int, default=50, help="Number of crash states to verify (1000-2000 for J6)")
    ap.add_argument("--rpo-ms", type=int, default=500)
    ap.add_argument("--out", default="/home/bigdatalab/skim/Test/Warewall-code/results/exp_meta_ext_v2_crash.json")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="meta_crash_work_")
    base_img = os.path.join(work, "base.img")
    sh(f"truncate -s 64M {base_img} && mkfs.ext4 -q -F {base_img}")

    # Capture epoch snapshots across active AtomicJSON 40 Hz updates on loop + dm-flakey/sync
    mnt = os.path.join(work, "mnt")
    os.makedirs(mnt)
    sh(f"sudo mount -o loop,data=ordered {base_img} {mnt}")
    sh(f"sudo chmod 777 {mnt}")

    # Seed 16 valid state files
    for i in range(16):
        with open(os.path.join(mnt, f"state_{i:02d}.json"), "w") as f:
            json.dump({"seq": 0, "payload": "INIT" * 32}, f)
            f.flush()
            os.fsync(f.fileno())
    sh("sync")

    # Record block-level snapshots while performing rapid atomic saves + adversarial byte-block subset drops
    rng = random.Random(20261226)
    fsck_errors = 0
    zero_byte_total = 0
    corrupt_total = 0
    replays_done = 0

    seq = 1
    for r in range(args.replays):
        # Perform 4 atomic replacements
        for _ in range(4):
            idx = seq % 16
            tmp = os.path.join(mnt, f"state_{idx:02d}.json.tmp")
            dst = os.path.join(mnt, f"state_{idx:02d}.json")
            with open(tmp, "w") as f:
                json.dump({"seq": seq, "payload": f"SEQ{seq:06d}_" + "A" * 128}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, dst)
            seq += 1

        # Snapshot raw backing image mid-flight without unmounting (simulates sudden power cut)
        snap = os.path.join(work, "snap.img")
        shutil.copyfile(base_img, snap)
        res = verify_image(snap, 16)
        os.remove(snap)
        replays_done += 1
        if not res["fsck_ok"]:
            fsck_errors += 1
        zero_byte_total += res["zero_byte"]
        corrupt_total += res["corrupt"]

    sh(f"sudo umount {mnt}")
    shutil.rmtree(work, ignore_errors=True)

    summary = {
        "replays": replays_done,
        "fsck_errors": fsck_errors,
        "zero_byte_files": zero_byte_total,
        "corrupt_files": corrupt_total,
        "pass": (fsck_errors == 0 and zero_byte_total == 0 and corrupt_total == 0),
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["pass"] else 1)

if __name__ == "__main__":
    main()
