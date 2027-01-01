#!/usr/bin/env python3
"""
test_v18_arm64_kvm_lockdep.py — Real ARM64 Kernel Verification of v18 K1 & K2
(Runs under native ARM64 KVM on Cortex-A76 with Full Lockdep or Prod kernel)

Verifies:
  1. K1: Unified meta_ext_wb_enter()/exit() kworker delalloc attribution across
         ext4, XFS, AND F2FS (kworker_reattributed > 0, kworker_bytes > 0,
         dirty_bytes > 0, committed_bytes > 0, 0 lockdep violations, 0 splats).
  2. K2: AppAware META_CFG_F_DIR_EXEMPT (parent_ino, 0 B map/SLUB bloat) inside
         a single cgroup:
         (a) live SQLite VACUUM changes db inode (old_ino != new_ino) yet
             pre- & post-VACUUM commits incur 0 delayed_calls;
         (b) pg_wal-style rotation creates 8 brand-new segment files -> 0 delays;
         (c) sibling compaction writer in bg_dir/ inside the SAME cgroup is
             heavily throttled (delayed_calls >= 30).
  3. K2-Perf: Live intra-container SQLite WAL + VACUUM + sibling compaction storm
         comparing unprotected vs appaware_static_ino (breaks after VACUUM!)
         vs appaware_dir_exempt (survives VACUUM cleanly!).
"""
import argparse
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

BPF_DIR = Path("/opt/meta_ext_bpf")
CTL = BPF_DIR / "meta_ext_ctl"
WORK = Path("/work/v18_run")
META_CFG_F_DIR_EXEMPT = 16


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
    return [l for l in out.splitlines() if l.strip()]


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
    time.sleep(0.8)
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
    print(f"\n=== [K1] {fstype.upper()} Asynchronous kworker delalloc Attribution ===", flush=True)
    img = WORK / f"kw_{fstype}.img"
    mnt = WORK / f"mnt_{fstype}"
    dump = WORK / f"dump_{fstype}.json"
    mnt.mkdir(parents=True, exist_ok=True)
    cg_path, cgid = ensure_cg(f"v18_kw_{fstype}")

    loop_dev = None
    mounted = False
    ctl = None
    try:
        size_mb = 384 if fstype in ("f2fs", "xfs") else 256
        sh(f"dd if=/dev/zero of={img} bs=1M count={size_mb} status=none")
        if fstype == "ext4":
            sh(f"mkfs.ext4 -F -q {img}")
        elif fstype == "xfs":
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

        writer_code = f"""
import os
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
mnt = {str(mnt)!r}
buf = b"D" * (256 * 1024)
for i in range(96):
    fd = os.open(os.path.join(mnt, f"del_{{i}}.bin"), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, buf)
    os.close(fd)
"""
        subprocess.run([sys.executable, "-c", writer_code], check=True, timeout=90)
        # Flush asynchronously via kworker (sync issued from root cgroup!)
        sh("sync")
        time.sleep(1.0)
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


def test_appaware_dir_exempt():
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
    cg_path, cgid = ensure_cg("v18_aa_dir")
    dump_fg = WORK / "dump_aa_fg.json"
    dump_bg = WORK / "dump_aa_bg.json"

    ctl = None
    try:
        st0 = read_kstats()
        ctl = start_ctl(
            "bpf_appaware.bpf.o",
            [f"{cgid}:20:1:{META_CFG_F_DIR_EXEMPT}:0:1:{wal_dir_ino}:{db_dir_ino}"],
            coalesce_ms=20,
            dump=dump_fg,
        )

        fg_code = f"""
import json, os, sqlite3
os.environ["TMPDIR"] = "/tmp"
os.environ["SQLITE_TMPDIR"] = "/tmp"
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")

db_path = os.path.join({str(db_dir)!r}, "app.sqlite")
conn = sqlite3.connect(db_path)
conn.execute("PRAGMA temp_store=MEMORY;")
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT);")
conn.commit()
old_ino = os.stat(db_path).st_ino

for i in range(60):
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, "X" * 1024))
    conn.commit()
wal_path = db_path + "-wal"
old_wal_ino = os.stat(wal_path).st_ino if os.path.exists(wal_path) else 0

# Live online VACUUM INTO + atomic replace swaps DB inode & rotates WAL inode!
conn.execute("DELETE FROM kv WHERE k < 30;")
conn.commit()
vac_tmp = os.path.join({str(db_dir)!r}, "app.sqlite.vac")
conn.execute(f"VACUUM INTO '{{vac_tmp}}';")
conn.close()
os.replace(vac_tmp, db_path)
if os.path.exists(wal_path):
    os.unlink(wal_path)
# Hold a sibling marker so ext4 allocates a fresh WAL inode rather than recycling old_db_ino
marker = os.path.join({str(db_dir)!r}, ".rot_marker")
with open(marker, "wb") as mf:
    mf.write(b"m")
conn = sqlite3.connect(db_path)
conn.execute("PRAGMA temp_store=MEMORY;")
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
for i in range(60, 120):
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, "Y" * 1024))
    conn.commit()
new_wal_ino = os.stat(wal_path).st_ino if os.path.exists(wal_path) else 0
new_ino = os.stat(db_path).st_ino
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
    "db_rotated_ino": (old_ino != new_ino),
    "old_wal_ino": old_wal_ino,
    "new_wal_ino": new_wal_ino,
    "rotated_wal_count": len(set(wal_inos)),
}}))
"""
        p1 = subprocess.run([sys.executable, "-c", fg_code], check=True, text=True, capture_output=True, timeout=90)
        fg_info = json.loads(p1.stdout.strip().splitlines()[-1])
        stop_ctl(ctl)
        ctl = None

        dj_fg = json.loads(dump_fg.read_text()) if dump_fg.exists() else {}
        t_fg = next((t for t in dj_fg.get("tenants", []) if t.get("cgid") == cgid), {})

        # Phase 2: Sibling compaction writer in bg_dir/ in the EXACT SAME cgroup -> throttled!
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
        p2 = subprocess.run([sys.executable, "-c", bg_code], check=True, text=True, capture_output=True, timeout=90)
        bg_el = float(p2.stdout.strip().splitlines()[-1])
        stop_ctl(ctl)
        ctl = None
        st2 = read_kstats()

        dj_bg = json.loads(dump_bg.read_text()) if dump_bg.exists() else {}
        t_bg = next((t for t in dj_bg.get("tenants", []) if t.get("cgid") == cgid), {})

        ld_v = st2.get("lockdep_violations", 0) - st0.get("lockdep_violations", 0)
        passed = (
            fg_info["db_rotated_ino"]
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


def test_appaware_static_vs_dir_after_vacuum(dur_s: int = 12):
    print(f"\n=== [K2-Perf] Static Inode vs DIR_EXEMPT Across Live SQLite VACUUM ({dur_s}s) ===", flush=True)
    cg_path, cgid = ensure_cg("v18_aa_perf")
    results = {}
    try:
        for mode in ("unprotected", "appaware_static_ino", "appaware_dir_exempt"):
            wroot = WORK / f"aa_perf_{mode}"
            shutil.rmtree(wroot, ignore_errors=True)
            db_dir = wroot / "db_dir"
            bg_dir = wroot / "bg_dir"
            db_dir.mkdir(parents=True)
            bg_dir.mkdir(parents=True)
            db_path = db_dir / "app.sqlite"

            conn = sqlite3.connect(str(db_path))
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT);")
            for i in range(64):
                conn.execute("INSERT INTO kv VALUES (?, ?)", (i, "X" * 512))
            conn.commit()
            conn.close()

            init_db_ino = db_path.stat().st_ino
            wal_p = Path(str(db_path) + "-wal")
            init_wal_ino = wal_p.stat().st_ino if wal_p.exists() else init_db_ino
            db_dir_ino = db_dir.stat().st_ino

            ctl = None
            try:
                if mode == "appaware_static_ino":
                    ctl = start_ctl("bpf_appaware.bpf.o", [f"{cgid}:120:1:0:0:1:{init_wal_ino}:{init_db_ino}"], coalesce_ms=15)
                elif mode == "appaware_dir_exempt":
                    ctl = start_ctl("bpf_appaware.bpf.o", [f"{cgid}:120:1:{META_CFG_F_DIR_EXEMPT}:0:1:{db_dir_ino}:{db_dir_ino}"], coalesce_ms=15)

                bg_code = f"""
import os, threading, time
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
stop_at = time.monotonic() + {dur_s + 2}
payload = b"C" * 1024
cnt = [0] * 2
def w(tid):
    c = 0
    dfd = os.open({str(bg_dir)!r}, os.O_RDONLY)
    while time.monotonic() < stop_at:
        tmp = os.path.join({str(bg_dir)!r}, f"b{{tid}}_{{c&7}}.tmp")
        dst = os.path.join({str(bg_dir)!r}, f"b{{tid}}_{{c&7}}.json")
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
        os.write(fd, payload); os.fsync(fd); os.close(fd)
        os.replace(tmp, dst); os.fsync(dfd)
        c += 1
    os.close(dfd)
    cnt[tid] = c
ts = [threading.Thread(target=w, args=(i,)) for i in range(2)]
for t in ts: t.start()
for t in ts: t.join()
print(sum(cnt))
"""
                fg_code = f"""
import json, os, sqlite3, time
os.environ["TMPDIR"] = "/tmp"
os.environ["SQLITE_TMPDIR"] = "/tmp"
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()) + "\\n")
dbp = {str(db_path)!r}
conn = sqlite3.connect(dbp, timeout=60.0)
conn.execute("PRAGMA temp_store=MEMORY;")
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
old_ino = os.stat(dbp).st_ino
conn.execute("DELETE FROM kv WHERE k < 32;")
conn.commit()
vac_tmp = dbp + ".vac"
conn.execute(f"VACUUM INTO '{{vac_tmp}}';")
conn.close()
os.replace(vac_tmp, dbp)
if os.path.exists(dbp + "-wal"):
    os.unlink(dbp + "-wal")
# Occupy freed inodes before reopening WAL so static ino cannot accidentally recycle
for k_m in range(4):
    with open(os.path.join({str(db_dir)!r}, f".hold_{{k_m}}"), "wb") as hf:
        hf.write(b"h")
new_ino = os.stat(dbp).st_ino
conn = sqlite3.connect(dbp, timeout=60.0)
conn.execute("PRAGMA temp_store=MEMORY;")
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
lats = []
t0 = time.monotonic()
end = t0 + {dur_s}
idx = 0
while True:
    now = time.monotonic()
    if now >= end:
        break
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (idx & 255, "V" * 256))
    conn.commit()
    lats.append((time.monotonic() - now) * 1000.0)
    idx += 1
el = time.monotonic() - t0
conn.close()
lats.sort()
n = len(lats)
p99 = lats[min(n - 1, int(0.99 * n))] if n else 0.0
print(json.dumps({{"tps": round(n/max(el,1e-6), 2), "p99_ms": round(p99, 2), "tx": n, "vacuum_changed_ino": (old_ino != new_ino)}}))
"""
                p_bg = subprocess.Popen([sys.executable, "-c", bg_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                p_fg = subprocess.Popen([sys.executable, "-c", fg_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                fg_o, fg_e = p_fg.communicate(timeout=dur_s + 60)
                bg_o, bg_e = p_bg.communicate(timeout=dur_s + 60)
                if p_fg.returncode != 0:
                    raise RuntimeError(f"FG failed ({mode}): {fg_e}")
                rec = json.loads(fg_o.strip().splitlines()[-1])
                rec["bg_ops_s"] = round(int(bg_o.strip().splitlines()[-1]) / float(dur_s + 2), 2)
                results[mode] = rec
                print(f"  [K2-Perf] {mode:20s}: {rec}", flush=True)
            finally:
                stop_ctl(ctl)
                shutil.rmtree(wroot, ignore_errors=True)
    finally:
        remove_cg(cg_path)
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/work/exp_v18_arm64_lockdep.json")
    ap.add_argument("--skip-perf", action="store_true")
    args = ap.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    kernel = sh("uname -r")
    lockdep_active = Path("/proc/lockdep").exists()
    slab_info = {}
    if Path("/proc/slabinfo").exists():
        for ln in Path("/proc/slabinfo").read_text().splitlines():
            for nm in ("io_kiocb", "jbd2_journal_head"):
                if ln.startswith(nm + " "):
                    slab_info[nm] = int(ln.split()[3])

    print(f"=== Running v18 ARM64 KVM Verification on {kernel} (proc_lockdep={lockdep_active}) ===", flush=True)
    splats_before = len(dmesg_splats())

    try:
        r_ext4 = test_fs_kworker_delalloc("ext4")
        r_xfs = test_fs_kworker_delalloc("xfs")
        r_f2fs = test_fs_kworker_delalloc("f2fs")
        r_aa = test_appaware_dir_exempt()
        r_perf = {} if args.skip_perf else test_appaware_static_vs_dir_after_vacuum(dur_s=12)
    finally:
        shutil.rmtree(WORK, ignore_errors=True)

    splats_after = dmesg_splats()
    new_splats = max(0, len(splats_after) - splats_before)
    all_pass = (
        r_ext4["pass"]
        and r_xfs["pass"]
        and r_f2fs["pass"]
        and r_aa["pass"]
        and (new_splats == 0)
    )
    if r_perf:
        all_pass = all_pass and (
            r_perf["appaware_dir_exempt"]["tps"] > r_perf["appaware_static_ino"]["tps"] * 1.5
            and r_perf["appaware_dir_exempt"]["tps"] > r_perf["unprotected"]["tps"] * 1.5
        )

    out = {
        "meta": {
            "kernel": kernel,
            "uname": sh("uname -a"),
            "proc_lockdep": lockdep_active,
            "slabinfo_objsize": slab_info,
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "k1_ext4_kworker_delalloc": r_ext4,
        "k1_xfs_kworker_delalloc": r_xfs,
        "k1_f2fs_kworker_delalloc": r_f2fs,
        "k2_appaware_dir_exempt": r_aa,
        "k2_appaware_vacuum_perf": r_perf,
        "dmesg_new_splats": new_splats,
        "dmesg_splats_tail": splats_after[-10:],
        "all_pass": all_pass,
    }
    Path(args.out).write_text(json.dumps(out, indent=2) + "\n")
    print(f"\nALL_PASS={all_pass} (lockdep={lockdep_active}, new_splats={new_splats}) -> {args.out}", flush=True)
    if not all_pass:
        sys.exit(1)


if __name__ == "__main__":
    main()
