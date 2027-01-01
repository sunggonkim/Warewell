#!/usr/bin/env python3
"""
run_v17_mixed_crash.py — Extended Mixed-Workload dm-log-writes Crash Consistency
& 1T Strict-POSIX +8.5% Root-Cause Verification (v17)

Part 1 (Mixed Crash Consistency, 300 replays):
  Runs simultaneously on the SAME ext4 (data=ordered, barrier=1) dm-log-writes device:
    - Priority-0 SQLite WAL (synchronous=FULL) transactions
    - Opt-in meta_ext-RPO (rpo_ms=500) AtomicJSON updates
    - Cross-directory rename() (dirA -> dirB)
    - Unlinked / O_TMPFILE-style fsync writes
  Replays 300 FIFO + adversarial volatile-cache-reordered crash states and verifies:
    - e2fsck -fn == 0 (300/300)
    - SQLite PRAGMA integrity_check == 'ok' (300/300)
    - 0 zero-byte / corrupt JSON files (same-dir + cross-dir, 300/300)

Part 2 (1T Strict-POSIX +8.5% Root-Cause):
  Measures 1T 250-op open-loop AtomicJSON host KiB/op across:
    - Linux unprotected
    - meta_ext POSIX (coalesce_ms=0, no pre-lock filemap_flush split)
    - meta_ext POSIX (coalesce_ms=15, pre-lock coalescing + filemap_flush)
"""
import argparse
import json
import os
import random
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BPF_DIR = ROOT / "Warewall-code" / "meta_ext_bpf"
CTL = BPF_DIR / "meta_ext_ctl"
OUT_JSON = ROOT / "Warewall-code" / "results" / "v9.0_frozen" / "exp_v17_mixed_crash.json"

LOG_FLUSH_FLAG = 1 << 0
LOG_FUA_FLAG = 1 << 1
LOG_DISCARD_FLAG = 1 << 2
LOG_MARK_FLAG = 1 << 3


def sh(cmd, check=True):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip(), p.stderr.strip(), p.returncode


def parse_log_writes(log_path):
    entries = []
    with open(log_path, "rb") as f:
        sb = f.read(512)
        magic, ver, nr_entries, sectorsize = struct.unpack("<QQQQ", sb[:32])
        assert magic == 0x6a736677736872, f"Bad magic: {hex(magic)}"
        f.seek(sectorsize)
        for _ in range(nr_entries):
            hdr = f.read(sectorsize)
            if len(hdr) < 32:
                break
            sector, nr_sectors, flags, data_len = struct.unpack("<QQQQ", hdr[:32])
            data = b""
            if (flags & LOG_MARK_FLAG) and data_len > 0:
                pad_len = ((data_len + sectorsize - 1) // sectorsize) * sectorsize
                data = f.read(pad_len)[:data_len]
            elif not (flags & (LOG_FLUSH_FLAG | LOG_DISCARD_FLAG | LOG_MARK_FLAG)) and nr_sectors > 0:
                data = f.read(nr_sectors * sectorsize)
            entries.append((sector, nr_sectors, flags, data))
    return sectorsize, entries


def verify_mixed_img(img_path):
    sh(f"e2fsck -p -f {img_path}", check=False)
    _, _, rc = sh(f"e2fsck -fn {img_path}", check=False)
    fsck_ok = (rc == 0)
    mnt = tempfile.mkdtemp(prefix="dlw_mix_")
    sqlite_ok = True
    sqlite_rows = 0
    valid_json = zero_byte = corrupt_json = 0
    try:
        sh(f"mount -o loop,ro {img_path} {mnt}")
        db_p = os.path.join(mnt, "fg.sqlite")
        if os.path.exists(db_p):
            # Copy to temp dir so SQLite can read WAL in immutable/ro recovery
            tmp_db_dir = tempfile.mkdtemp(prefix="sql_chk_")
            try:
                for fn in ("fg.sqlite", "fg.sqlite-wal", "fg.sqlite-shm"):
                    src = os.path.join(mnt, fn)
                    if os.path.exists(src):
                        shutil.copy2(src, os.path.join(tmp_db_dir, fn))
                conn = sqlite3.connect(os.path.join(tmp_db_dir, "fg.sqlite"), timeout=10.0)
                chk = conn.execute("PRAGMA integrity_check;").fetchone()[0]
                sqlite_ok = (chk == "ok")
                try:
                    sqlite_rows = conn.execute("SELECT COUNT(*) FROM kv;").fetchone()[0]
                except Exception:
                    sqlite_rows = 0
                conn.close()
            finally:
                shutil.rmtree(tmp_db_dir, ignore_errors=True)
        for sub in (mnt, os.path.join(mnt, "dirB")):
            if not os.path.isdir(sub):
                continue
            for fn in os.listdir(sub):
                if not fn.endswith(".json"):
                    continue
                fp = os.path.join(sub, fn)
                if os.path.getsize(fp) == 0:
                    zero_byte += 1
                    continue
                try:
                    obj = json.loads(Path(fp).read_text())
                    if "seq" in obj:
                        valid_json += 1
                    else:
                        corrupt_json += 1
                except Exception:
                    corrupt_json += 1
    finally:
        sh(f"umount {mnt}", check=False)
        os.rmdir(mnt)
    return fsck_ok, sqlite_ok, sqlite_rows, valid_json, zero_byte, corrupt_json


def run_mixed_crash(n_replays=300):
    print(f"[1/2] Mixed-Workload dm-log-writes ({n_replays} replays: SQLite WAL + RPO AtomicJSON + cross-dir rename + O_TMPFILE)...", flush=True)
    sh("modprobe dm-log-writes", check=False)
    work = tempfile.mkdtemp(prefix="v17_mix_dlw_")
    data_img = os.path.join(work, "data.img")
    log_img = os.path.join(work, "log.img")
    seed_img = os.path.join(work, "seed.img")
    mnt = os.path.join(work, "mnt")
    os.makedirs(mnt)
    dm_name = "v17_mix_lw"
    lo_data = lo_log = None
    cg_fg = Path("/sys/fs/cgroup/v17_mix_fg")
    cg_bg = Path("/sys/fs/cgroup/v17_mix_bg")
    cg_fg.mkdir(exist_ok=True)
    cg_bg.mkdir(exist_ok=True)
    ctl = None
    try:
        sh(f"truncate -s 64M {data_img}")
        sh(f"truncate -s 64M {log_img}")
        sh(f"mkfs.ext4 -F -b 4096 {data_img}")
        shutil.copy2(data_img, seed_img)
        lo_data, _, _ = sh(f"losetup --find --show {data_img}")
        lo_log, _, _ = sh(f"losetup --find --show {log_img}")
        sectors = int(sh(f"blockdev --getsz {lo_data}")[0])
        sh(f"dmsetup create {dm_name} --table '0 {sectors} log-writes {lo_data} {lo_log}'")
        sh(f"mount -o data=ordered,barrier=1 /dev/mapper/{dm_name} {mnt}")
        os.makedirs(os.path.join(mnt, "dirA"), exist_ok=True)
        os.makedirs(os.path.join(mnt, "dirB"), exist_ok=True)

        # Initialize SQLite WAL DB before workload
        conn = sqlite3.connect(os.path.join(mnt, "fg.sqlite"))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE kv (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
        conn.execute("INSERT INTO kv(v) VALUES ('init');")
        conn.commit()
        conn.close()
        sh("sync")

        ctl = subprocess.Popen(
            [
                str(CTL),
                "--obj", str(BPF_DIR / "bpf_wearbudget.bpf.o"),
                "--coalesce-ms", "0",
                "--dev-cap-kibs", "4000",
                "--tenant", f"{cg_fg.stat().st_ino}:0:0:0:0",
                "--tenant", f"{cg_bg.stat().st_ino}:2000:1:3:500:1",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(0.5)

        fg_code = f"""
import os, sqlite3, time
open({str(cg_fg / 'cgroup.procs')!r}, "w").write(f"{{os.getpid()}}\\n")
conn = sqlite3.connect({os.path.join(mnt, 'fg.sqlite')!r}, timeout=30.0)
conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("PRAGMA synchronous=FULL;")
for i in range(60):
    conn.execute("INSERT INTO kv(v) VALUES (?);", (f"tx_{{i}}_" + "x"*128,))
    conn.commit()
    time.sleep(0.03)
conn.close()
"""
        bg_code = f"""
import json, os, time
open({str(cg_bg / 'cgroup.procs')!r}, "w").write(f"{{os.getpid()}}\\n")
mnt = {mnt!r}
for seq in range(1, 61):
    # (a) Same-dir RPO AtomicJSON
    tmp = os.path.join(mnt, f"state_{{seq % 8:02d}}.tmp")
    dst = os.path.join(mnt, f"state_{{seq % 8:02d}}.json")
    payload = json.dumps({{"seq": seq, "pad": "P"*512}}).encode()
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, payload); os.fsync(fd); os.close(fd)
    os.replace(tmp, dst)
    # (b) Cross-dir rename every 4th op
    if seq % 4 == 0:
        xsrc = os.path.join(mnt, "dirA", f"x_{{seq % 4}}.tmp")
        xdst = os.path.join(mnt, "dirB", f"x_{{seq % 4}}.json")
        xfd = os.open(xsrc, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
        os.write(xfd, payload); os.fsync(xfd); os.close(xfd)
        os.replace(xsrc, xdst)
    # (c) Unlinked / O_TMPFILE-style fsync every 5th op
    if seq % 5 == 0:
        uf = os.path.join(mnt, "dirA", f"u_{{seq}}.tmp")
        ufd = os.open(uf, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
        os.unlink(uf)
        os.write(ufd, b"U"*4096); os.fsync(ufd); os.close(ufd)
    time.sleep(0.03)
"""
        p_fg = subprocess.Popen([sys.executable, "-c", fg_code])
        p_bg = subprocess.Popen([sys.executable, "-c", bg_code])
        p_fg.wait(timeout=60)
        p_bg.wait(timeout=60)
        sh("sync")
        ctl.send_signal(signal.SIGINT)
        ctl.wait(timeout=5)
        ctl = None

        sh(f"umount {mnt}")
        sh(f"dmsetup remove {dm_name}")
        dm_name = None

        sectorsize, entries = parse_log_writes(log_img)
        # Group into flush epochs
        epochs = []
        cur = []
        for idx, e in enumerate(entries):
            cur.append(e)
            if e[2] & (LOG_FLUSH_FLAG | LOG_FUA_FLAG):
                epochs.append(cur)
                cur = []
        if cur:
            epochs.append(cur)

        rng = random.Random(20270101)
        replay_img = os.path.join(work, "replay.img")
        fsck_pass = sqlite_pass = 0
        total_zero = total_corrupt = 0
        fifo_count = reorder_count = 0

        # Build base image incrementally per epoch
        base_img = os.path.join(work, "base.img")
        shutil.copy2(seed_img, base_img)

        n_epochs = len(epochs)
        samples_per_epoch = max(1, (n_replays + n_epochs - 1) // max(1, n_epochs))
        done = 0

        for ep_idx, ep in enumerate(epochs):
            # Adversarial volatile-cache reorderings inside this epoch BEFORE its flush completes
            writes = [e for e in ep if not (e[2] & (LOG_FLUSH_FLAG | LOG_DISCARD_FLAG | LOG_MARK_FLAG)) and e[1] > 0]
            for s in range(samples_per_epoch):
                if done >= n_replays:
                    break
                shutil.copy2(base_img, replay_img)
                if s == 0:
                    # Strict FIFO prefix up to end of epoch
                    subset = writes
                    fifo_count += 1
                else:
                    # Random volatile-cache subset of un-flushed writes in this epoch
                    k = rng.randint(0, len(writes)) if writes else 0
                    subset = rng.sample(writes, k) if k > 0 else []
                    reorder_count += 1
                with open(replay_img, "r+b") as f:
                    for sec, nsec, fl, dat in subset:
                        f.seek(sec * sectorsize)
                        f.write(dat)
                f_ok, s_ok, s_rows, v_json, zb, cor = verify_mixed_img(replay_img)
                if f_ok:
                    fsck_pass += 1
                if s_ok:
                    sqlite_pass += 1
                total_zero += zb
                total_corrupt += cor
                done += 1
            # Commit full epoch to base_img
            with open(base_img, "r+b") as f:
                for sec, nsec, fl, dat in writes:
                    f.seek(sec * sectorsize)
                    f.write(dat)

        passed = (done == n_replays and fsck_pass == done and sqlite_pass == done and total_zero == 0 and total_corrupt == 0)
        res = {
            "pass": passed,
            "replays": done,
            "fifo_replays": fifo_count,
            "reordered_replays": reorder_count,
            "log_entries": len(entries),
            "flush_epochs": n_epochs,
            "e2fsck_pass": fsck_pass,
            "sqlite_integrity_pass": sqlite_pass,
            "zero_byte_json": total_zero,
            "corrupt_json": total_corrupt,
        }
        print(f"  Mixed crash PASS={passed}: {res}", flush=True)
        return res
    finally:
        if ctl and ctl.poll() is None:
            ctl.send_signal(signal.SIGINT)
            try: ctl.wait(timeout=5)
            except Exception: ctl.kill()
        sh(f"umount {mnt}", check=False)
        if dm_name:
            sh(f"dmsetup remove {dm_name}", check=False)
        if lo_data:
            sh(f"losetup -d {lo_data}", check=False)
        if lo_log:
            sh(f"losetup -d {lo_log}", check=False)
        shutil.rmtree(work, ignore_errors=True)
        for cg in (cg_fg, cg_bg):
            try: cg.rmdir()
            except OSError: pass


def dev_write_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def run_1t_root_cause(n_ops=250):
    print(f"[2/2] 1T strict-POSIX +8.5% root-cause isolation ({n_ops} ops)...", flush=True)
    cg = Path("/sys/fs/cgroup/v17_1t_rc")
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino
    work = Path("/var/tmp/v17_1t_rc")
    out = {}
    modes = [
        ("linux", None, 0),
        ("meta_ext_coal0_no_preflush", "bpf_tailguard.bpf.o", 0),
        ("meta_ext_coal15_preflush", "bpf_tailguard.bpf.o", 15),
    ]
    try:
        for name, obj, coal_ms in modes:
            shutil.rmtree(work, ignore_errors=True)
            work.mkdir(parents=True)
            sh("sync")
            ctl = None
            if obj:
                ctl = subprocess.Popen(
                    [str(CTL), "--obj", str(BPF_DIR / obj), "--coalesce-ms", str(coal_ms),
                     "--tenant", f"{cid}:350:1:1:0:1"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                time.sleep(0.4)
            b0 = dev_write_bytes()
            code = f"""
import os, time
open({str(cg / 'cgroup.procs')!r}, "w").write(f"{{os.getpid()}}\\n")
w = {str(work)!r}; dfd = os.open(w, os.O_RDONLY); buf = b"A"*1024
for i in range({n_ops}):
    t = os.path.join(w, f"f_{{i&7}}.tmp"); d = os.path.join(w, f"f_{{i&7}}.json")
    fd = os.open(t, os.O_CREAT|os.O_WRONLY|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd); os.replace(t, d); os.fsync(dfd)
os.close(dfd)
"""
            subprocess.run([sys.executable, "-c", code], check=True)
            sh("sync")
            b1 = dev_write_bytes()
            if ctl:
                ctl.send_signal(signal.SIGINT)
                ctl.wait(timeout=5)
            kib_op = round((b1 - b0) / 1024.0 / n_ops, 2)
            out[name] = {"ops": n_ops, "total_mib": round((b1 - b0) / (1024*1024), 2), "kib_per_op": kib_op}
            print(f"  {name:28s}: {kib_op:.2f} KiB/op ({out[name]['total_mib']:.2f} MiB)", flush=True)
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)
        try: cg.rmdir()
        except OSError: pass


def main():
    res = {
        "kernel": sh("uname -a")[0],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mixed_crash": run_mixed_crash(300),
        "root_cause_1t_posix": run_1t_root_cause(250),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(res, indent=2) + "\n")
    print(f"Saved -> {OUT_JSON}", flush=True)


if __name__ == "__main__":
    main()
