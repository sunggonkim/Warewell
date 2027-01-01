#!/usr/bin/env python3
"""
test_v18_x86_lockdep.py — Full Lockdep (PROVE_LOCKING+DEBUG_ATOMIC_SLEEP+PROVE_RCU)
Verification of v18 K1 (XFS + F2FS kworker delalloc) and K2 (AppAware parent_ino
dynamic directory bypass across live SQLite VACUUM & pg_wal rotation).

SAFETY: Operates strictly inside /mnt_ssd_hint/meta_ext_v18_tmp.
"""
import argparse
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

BASE_DIR = Path("/home/bigdatalab/meta_ext_phase2")
BPF_DIR = BASE_DIR / "meta_ext_bpf"
CTL = BPF_DIR / "meta_ext_ctl"
WORK = Path("/mnt_ssd_hint/meta_ext_v18_tmp/lockdep")
DEFAULT_OUT = BASE_DIR / "results" / "exp_v18_x86_lockdep.json"

META_CFG_F_DIR_EXEMPT = 16  # 1U << 4


def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()


def read_kstats():
    out = Path("/sys/kernel/meta_ext/stats").read_text()
    d = {}
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            try:
                d[k] = int(v)
            except ValueError:
                d[k] = v
    return d


def dmesg_splats():
    out = sh(
        "dmesg | grep -iE 'BUG:|WARNING:|possible circular|possible recursive|inconsistent lock|"
        "sleeping function called from invalid context|suspicious RCU|KASAN|UBSAN|Call Trace' || true",
        check=False,
    )
    lines = [l for l in out.splitlines() if l.strip()]
    return lines


def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return str(p), p.stat().st_ino


def remove_cg(p):
    try:
        os.rmdir(p)
    except OSError:
        pass


def start_ctl(obj, tenants, coalesce_ms=0, dev_cap_kibs=0, dump=None):
    cmd = [str(CTL), "--obj", str(BPF_DIR / obj)]
    if coalesce_ms:
        cmd += ["--coalesce-ms", str(coalesce_ms)]
    if dev_cap_kibs:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if dump:
        cmd += ["--dump-json", str(dump)]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.7)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"meta_ext_ctl failed ({obj}): {o}\n{e}")
    return p


def stop_ctl(p):
    if p is None:
        return
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def test_fs_kworker_delalloc(fstype: str):
    print(f"\n=== [K1] {fstype.upper()} Asynchronous kworker delalloc Attribution (Lockdep) ===", flush=True)
    img = WORK / f"kworker_{fstype}.img"
    mnt = WORK / f"mnt_{fstype}"
    dump = WORK / f"dump_{fstype}.json"
    mnt.mkdir(parents=True, exist_ok=True)
    cg_path, cgid = ensure_cg(f"v18_ld_{fstype}")

    loop_dev = None
    mounted = False
    ctl = None
    try:
        size_mb = 384 if fstype in ("f2fs", "xfs") else 256
        sh(f"dd if=/dev/zero of={img} bs=1M count={size_mb} status=none")
        if fstype == "xfs":
            sh(f"mkfs.xfs -f -q {img}")
        elif fstype == "f2fs":
            sh(f"mkfs.f2fs -f -q {img}")
        else:
            raise ValueError(fstype)

        loop_dev = sh(f"losetup -f --show --direct-io=on {img}")
        sh(f"mount -t {fstype} {loop_dev} {mnt}")
        mounted = True
        sh("sync")
        time.sleep(0.3)

        st0 = read_kstats()
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cgid}:10000:1:0:0:1"], dump=dump)

        # Write 32 MiB buffered (NO fsync!) across 128 files -> forces delalloc kworker writeback on sync
        writer_code = f"""
import os
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
mnt = {str(mnt)!r}
buf = b"D" * (256 * 1024)
for i in range(128):
    fd = os.open(os.path.join(mnt, f"del_{{i}}.bin"), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, buf)
    os.close(fd)
"""
        subprocess.run([sys.executable, "-c", writer_code], check=True, timeout=60)
        # Trigger asynchronous kworker writeback (sync from root cgroup!)
        sh("sync")
        time.sleep(0.8)
        sh("sync")
        time.sleep(0.5)

        stop_ctl(ctl)
        ctl = None
        st1 = read_kstats()

        dj = json.loads(dump.read_text()) if dump.exists() else {}
        t_rec = next((t for t in dj.get("tenants", []) if t.get("cgid") == cgid), {})
        kw_re = st1.get("kworker_reattributed", 0) - st0.get("kworker_reattributed", 0)
        ld_v = st1.get("lockdep_violations", 0) - st0.get("lockdep_violations", 0)

        passed = (
            t_rec.get("kworker_bytes", 0) > 0
            and t_rec.get("dirty_bytes", 0) > 0
            and t_rec.get("committed_bytes", 0) > 0
            and kw_re > 0
            and ld_v == 0
        )
        res = {
            "fstype": fstype,
            "cgid": cgid,
            "kworker_reattributed_delta": kw_re,
            "kworker_bytes": t_rec.get("kworker_bytes", 0),
            "dirty_bytes": t_rec.get("dirty_bytes", 0),
            "committed_bytes": t_rec.get("committed_bytes", 0),
            "lockdep_violations": ld_v,
            "global": dj.get("global", {}),
            "pass": passed,
        }
        print(f"  [{fstype.upper()}] {res}", flush=True)
        return res
    finally:
        stop_ctl(ctl)
        if mounted:
            sh(f"umount {mnt}", check=False)
        if loop_dev:
            sh(f"losetup -d {loop_dev}", check=False)
        img.unlink(missing_ok=True)
        shutil.rmtree(mnt, ignore_errors=True)
        dump.unlink(missing_ok=True)
        remove_cg(cg_path)


def test_appaware_dir_exempt_vacuum_and_rotation():
    print("\n=== [K2] AppAware META_CFG_F_DIR_EXEMPT (parent_ino): SQLite VACUUM + pg_wal Rotation + Sibling Throttle ===", flush=True)
    root = WORK / "appaware_dir_test"
    shutil.rmtree(root, ignore_errors=True)
    db_dir = root / "sqlite_dir"
    wal_dir = root / "pg_wal"
    bg_dir = root / "bg_compaction"
    for d in (db_dir, wal_dir, bg_dir):
        d.mkdir(parents=True, exist_ok=True)

    db_dir_ino = db_dir.stat().st_ino
    wal_dir_ino = wal_dir.stat().st_ino
    cg_path, cgid = ensure_cg("v18_ld_appaware")
    dump_fg = WORK / "dump_aa_fg.json"
    dump_bg = WORK / "dump_aa_bg.json"

    ctl = None
    try:
        # Phase 1: Only DB VACUUM + pg_wal rotation inside cgroup -> MUST observe 0 delayed_calls!
        st0 = read_kstats()
        ctl = start_ctl(
            "bpf_appaware.bpf.o",
            [f"{cgid}:20:1:{META_CFG_F_DIR_EXEMPT}:0:1:{wal_dir_ino}:{db_dir_ino}"],
            coalesce_ms=20,
            dump=dump_fg,
        )

        fg_code = f"""
import json, os, sqlite3
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")

db_path = os.path.join({str(db_dir)!r}, "app.sqlite")
conn = sqlite3.connect(db_path)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT);")
conn.commit()
old_ino = os.stat(db_path).st_ino
wal_path = db_path + "-wal"
wal_ino_before = os.stat(wal_path).st_ino if os.path.exists(wal_path) else 0

for i in range(60):
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, "X" * 1024))
    conn.commit()

# Live VACUUM rewrites DB via temp file and replaces inode!
conn.execute("DELETE FROM kv WHERE k < 30;")
conn.commit()
conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
conn.execute("VACUUM;")
new_ino = os.stat(db_path).st_ino

for i in range(60, 120):
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, "Y" * 1024))
    conn.commit()
conn.close()

# Simulate PostgreSQL pg_wal segment rotation (8 brand-new files inside pg_wal/)
wal_inos = []
payload = b"W" * 16384
for seg in range(1, 9):
    p = os.path.join({str(wal_dir)!r}, f"0000000100000000000000{{seg:02x}}")
    fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, payload)
    os.fdatasync(fd)
    os.write(fd, payload)
    os.fdatasync(fd)
    os.close(fd)
    wal_inos.append(os.stat(p).st_ino)

print(json.dumps({{
    "old_db_ino": old_ino,
    "new_db_ino": new_ino,
    "vacuum_changed_ino": (old_ino != new_ino),
    "wal_ino_before": wal_ino_before,
    "rotated_wal_count": len(set(wal_inos)),
}}))
"""
        p1 = subprocess.run([sys.executable, "-c", fg_code], check=True, text=True, capture_output=True, timeout=60)
        fg_info = json.loads(p1.stdout.strip().splitlines()[-1])
        stop_ctl(ctl)
        ctl = None
        st1 = read_kstats()

        dj_fg = json.loads(dump_fg.read_text()) if dump_fg.exists() else {}
        t_fg = next((t for t in dj_fg.get("tenants", []) if t.get("cgid") == cgid), {})

        # Phase 2: Sibling noisy compaction writer in bg_dir/ in the EXACT SAME cgroup -> MUST be throttled!
        ctl = start_ctl(
            "bpf_appaware.bpf.o",
            [f"{cgid}:20:1:{META_CFG_F_DIR_EXEMPT}:0:1:{wal_dir_ino}:{db_dir_ino}"],
            coalesce_ms=20,
            dump=dump_bg,
        )
        bg_code = f"""
import os, time
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
payload = b"B" * 4096
t0 = time.monotonic()
for i in range(40):
    p = os.path.join({str(bg_dir)!r}, f"sst_{{i & 7}}.tmp")
    fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, payload)
    os.fdatasync(fd)
    os.close(fd)
print(round(time.monotonic() - t0, 3))
"""
        p2 = subprocess.run([sys.executable, "-c", bg_code], check=True, text=True, capture_output=True, timeout=60)
        bg_el = float(p2.stdout.strip().splitlines()[-1])
        stop_ctl(ctl)
        ctl = None
        st2 = read_kstats()

        dj_bg = json.loads(dump_bg.read_text()) if dump_bg.exists() else {}
        t_bg = next((t for t in dj_bg.get("tenants", []) if t.get("cgid") == cgid), {})

        ld_v = st2.get("lockdep_violations", 0) - st0.get("lockdep_violations", 0)
        passed = (
            fg_info["vacuum_changed_ino"]
            and fg_info["rotated_wal_count"] == 8
            and t_fg.get("admit_calls", 0) >= 120
            and t_fg.get("delayed_calls", 0) == 0
            and t_bg.get("delayed_calls", 0) >= 30
            and ld_v == 0
        )
        res = {
            "cgid": cgid,
            "db_dir_ino": db_dir_ino,
            "wal_dir_ino": wal_dir_ino,
            "fg_phase": {
                **fg_info,
                "admit_calls": t_fg.get("admit_calls", 0),
                "delayed_calls": t_fg.get("delayed_calls", 0),
                "delay_ns_total": t_fg.get("delay_ns_total", 0),
            },
            "bg_sibling_phase": {
                "elapsed_s": bg_el,
                "admit_calls": t_bg.get("admit_calls", 0),
                "delayed_calls": t_bg.get("delayed_calls", 0),
                "delay_ms_total": round(t_bg.get("delay_ns_total", 0) / 1e6, 2),
            },
            "lockdep_violations": ld_v,
            "pass": passed,
        }
        print(f"  [AppAware DIR_EXEMPT] {res}", flush=True)
        return res
    finally:
        stop_ctl(ctl)
        shutil.rmtree(root, ignore_errors=True)
        dump_fg.unlink(missing_ok=True)
        dump_bg.unlink(missing_ok=True)
        remove_cg(cg_path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    kernel = sh("uname -r")
    lockdep_active = Path("/proc/lockdep").exists()
    print(f"Running v18 Lockdep Verification on {kernel} (proc_lockdep={lockdep_active})", flush=True)
    splats_before = len(dmesg_splats())

    try:
        r_xfs = test_fs_kworker_delalloc("xfs")
        r_f2fs = test_fs_kworker_delalloc("f2fs")
        r_aa = test_appaware_dir_exempt_vacuum_and_rotation()
    finally:
        shutil.rmtree(WORK, ignore_errors=True)

    splats_after = dmesg_splats()
    new_splats = max(0, len(splats_after) - splats_before)
    all_pass = lockdep_active and r_xfs["pass"] and r_f2fs["pass"] and r_aa["pass"] and (new_splats == 0)

    out = {
        "meta": {
            "kernel": kernel,
            "uname": sh("uname -a"),
            "proc_lockdep": lockdep_active,
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "k1_xfs_kworker_delalloc": r_xfs,
        "k1_f2fs_kworker_delalloc": r_f2fs,
        "k2_appaware_dir_exempt": r_aa,
        "dmesg_new_splats": new_splats,
        "all_pass": all_pass,
    }
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(out, indent=2) + "\n")
    print(f"\nALL_PASS={all_pass} (new_splats={new_splats}) -> {out_p}", flush=True)
    if not all_pass:
        sys.exit(1)


if __name__ == "__main__":
    main()
