#!/usr/bin/env python3
"""
verify_v16_arm64_prod.py — v16 ARM64 #40 Prod Hardware Verification

Verifies on the running ARM64 #40 Prod (7.4.0-meta_ext+) kernel:
  (a) appaware_db_ino_only_fix (P1-1):
      priority=0, wal_ino=0, db_ino=<real_db_ino>, db_dev_id=<real_kdev>:
        - 20x fdatasync on db_ino -> delayed_calls == 0 (exempt)
        - 20x fdatasync on non-db_ino in same cgroup -> delayed_calls > 0 (throttled)
  (b) arm64_v16_ext4_rpo_30s:
      30s continuous 4-thread AtomicJSON RPO storm on native ARM64 ext4 (/var/tmp/v16_arm64_rpo)
      under bpf_wearbudget.bpf.o (rpo_ms=500):
        - rpo_suppressed > 1000
        - prov_outstanding_bytes == 0
        - dmesg_warnings_delta == 0
        - /proc/slabinfo io_kiocb == 256 and jbd2_journal_head == 128
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BPF_DIR = ROOT / "Warewall-code" / "meta_ext_bpf"
CTL_BIN = BPF_DIR / "meta_ext_ctl"
OUT_JSON = ROOT / "Warewall-code" / "results" / "v9.0_frozen" / "exp_v16_arm64_prod_verify.json"


def sh(cmd, check=True):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\n{p.stdout}\n{p.stderr}")
    return p.stdout.strip()


def dmesg_warn_count():
    out = sh("dmesg | grep -iE 'WARNING:|BUG:|Oops:|lockdep|sleeping function' | wc -l", check=False)
    return int(out.strip() or "0")


def read_slab_sizes():
    res = {}
    for line in Path("/proc/slabinfo").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] in ("io_kiocb", "jbd2_journal_head"):
            res[parts[0]] = int(parts[3])
    return res


def start_ctl(obj, tenants, coalesce_ms=0, dev_cap_kibs=0, dump=None):
    cmd = [
        str(CTL_BIN),
        "--obj", str(BPF_DIR / obj),
        "--coalesce-ms", str(coalesce_ms),
    ]
    if dev_cap_kibs > 0:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if dump:
        cmd += ["--dump-json", str(dump)]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"meta_ext_ctl failed ({obj}): {o}\n{e}")
    return p


def stop_ctl(p):
    if p is None:
        return "", ""
    if p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    return p.communicate()


def find_tenant(dump_path: Path, cgid: int):
    data = json.loads(dump_path.read_text())
    for t in data.get("tenants", []):
        if int(t.get("cgid", 0)) == cgid:
            return t
    return {}


def run_fdatasync_worker(cg_path: Path, target_file: Path, count: int):
    code = f"""
import os
with open({str(cg_path / 'cgroup.procs')!r}, "w") as f:
    f.write(str(os.getpid()) + "\\n")
fd = os.open({str(target_file)!r}, os.O_RDWR)
buf = b"D" * 4096
try:
    for i in range({count}):
        os.pwrite(fd, buf, 0)
        os.fdatasync(fd)
finally:
    os.close(fd)
"""
    subprocess.run([sys.executable, "-c", code], check=True)


def test_appaware_db_ino_only_fix():
    print("[1/2] appaware_db_ino_only_fix (P1-1) ...", flush=True)
    work = Path("/var/tmp/v16_appaware_db_only")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    db_file = work / "db.sqlite"
    other_file = work / "compaction.sst"
    db_file.write_bytes(b"\x00" * 4096)
    other_file.write_bytes(b"\x00" * 4096)

    st_db = os.stat(db_file)
    db_ino = st_db.st_ino
    kdev = (os.major(st_db.st_dev) << 20) | os.minor(st_db.st_dev)

    cg = Path("/sys/fs/cgroup/v16_appaware_db_only")
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino

    dump_db = Path("/tmp/v16_appaware_db.json")
    dump_other = Path("/tmp/v16_appaware_other.json")
    for p in (dump_db, dump_other):
        p.unlink(missing_ok=True)

    # priority=0, rate=10 KiB/s, wal_ino=0, db_ino=<db_ino>, wal_dev_id=0, db_dev_id=<kdev>
    tenant_spec = f"{cid}:10:0:1:0:0:0:{db_ino}:0:{kdev}"

    try:
        # Phase A: 20x fdatasync on db_ino -> must be exempt (delayed_calls == 0)
        ctl = start_ctl("bpf_appaware.bpf.o", [tenant_spec], coalesce_ms=5, dump=dump_db)
        try:
            run_fdatasync_worker(cg, db_file, 20)
        finally:
            stop_ctl(ctl)
        t_db = find_tenant(dump_db, cid)
        db_admits = int(t_db.get("admit_calls", 0))
        db_delayed = int(t_db.get("delayed_calls", -1))

        # Phase B: 20x fdatasync on other_file (non-db_ino, same cgroup) -> must be throttled (> 0)
        ctl = start_ctl("bpf_appaware.bpf.o", [tenant_spec], coalesce_ms=5, dump=dump_other)
        try:
            run_fdatasync_worker(cg, other_file, 20)
        finally:
            stop_ctl(ctl)
        t_other = find_tenant(dump_other, cid)
        other_admits = int(t_other.get("admit_calls", 0))
        other_delayed = int(t_other.get("delayed_calls", -1))

        passed = (db_admits >= 20 and db_delayed == 0 and other_admits >= 20 and other_delayed > 0)
        res = {
            "pass": passed,
            "db_ino": db_ino,
            "other_ino": os.stat(other_file).st_ino,
            "db_dev_id": kdev,
            "db_file_admit_calls": db_admits,
            "db_file_delayed_calls": db_delayed,
            "other_file_admit_calls": other_admits,
            "other_file_delayed_calls": other_delayed,
        }
        print(
            f"  PASS={passed} | db_ino(admit={db_admits}, delayed={db_delayed}) | "
            f"other_ino(admit={other_admits}, delayed={other_delayed})",
            flush=True,
        )
        return res
    finally:
        for p in (dump_db, dump_other):
            p.unlink(missing_ok=True)
        shutil.rmtree(work, ignore_errors=True)
        try:
            cg.rmdir()
        except OSError:
            pass


def test_arm64_ext4_rpo_30s(dur_s=30):
    print(f"[2/2] arm64_v16_ext4_rpo_30s ({dur_s}s, 4 threads) ...", flush=True)
    work = Path("/var/tmp/v16_arm64_rpo")
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    cg = Path("/sys/fs/cgroup/v16_arm64_rpo")
    cg.mkdir(exist_ok=True)
    cid = cg.stat().st_ino
    dump_p = Path("/tmp/v16_arm64_rpo_dump.json")
    dump_p.unlink(missing_ok=True)

    worker_code = f"""
import json, os, threading, time
with open({str(cg / 'cgroup.procs')!r}, "w") as f:
    f.write(str(os.getpid()) + "\\n")
wdir = {str(work)!r}
stop_at = time.monotonic() + {dur_s}
counts = [0] * 4
payload = b"R" * 1024
def w(tid):
    c = 0
    dfd = os.open(wdir, os.O_RDONLY)
    try:
        while time.monotonic() < stop_at:
            tmp = os.path.join(wdir, f"t{{tid}}_{{c & 7}}.tmp")
            dst = os.path.join(wdir, f"t{{tid}}_{{c & 7}}.json")
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
            os.write(fd, payload)
            os.fsync(fd)
            os.close(fd)
            os.replace(tmp, dst)
            os.fsync(dfd)
            c += 1
    finally:
        os.close(dfd)
    counts[tid] = c
ts = [threading.Thread(target=w, args=(i,)) for i in range(4)]
for t in ts: t.start()
for t in ts: t.join()
print(json.dumps({{"ops": sum(counts)}}))
"""

    ctl = start_ctl(
        "bpf_wearbudget.bpf.o",
        [f"{cid}:2000:1:3:500:2"],
        coalesce_ms=0,
        dev_cap_kibs=4000,
        dump=dump_p,
    )
    try:
        p = subprocess.run([sys.executable, "-c", worker_code], capture_output=True, text=True, check=True, timeout=dur_s + 60)
        ops = json.loads(p.stdout.strip().splitlines()[-1])["ops"]
        # Allow final 100ms epoch decay tick to settle any in-flight provisional debit
        time.sleep(0.25)
    finally:
        stop_ctl(ctl)

    try:
        t = find_tenant(dump_p, cid)
        rpo_sup = int(t.get("rpo_suppressed", 0))
        prov_out = int(t.get("prov_outstanding", -1))
        slabs = read_slab_sizes()
        passed = (
            rpo_sup > 1000
            and prov_out == 0
            and slabs.get("io_kiocb") == 256
            and slabs.get("jbd2_journal_head") == 128
        )
        res = {
            "pass": passed,
            "duration_s": dur_s,
            "total_ops": ops,
            "rpo_suppressed": rpo_sup,
            "prov_outstanding_bytes": prov_out,
            "prov_outstanding_kib": round(prov_out / 1024.0, 2),
            "dirty_bytes": int(t.get("dirty_bytes", 0)),
            "committed_bytes": int(t.get("committed_bytes", 0)),
            "ckpt_home_bytes": int(t.get("ckpt_home_bytes", 0)),
            "slabinfo": slabs,
        }
        print(
            f"  PASS={passed} | ops={ops}, rpo_sup={rpo_sup}, prov_out={prov_out} B, slabs={slabs}",
            flush=True,
        )
        return res
    finally:
        dump_p.unlink(missing_ok=True)
        shutil.rmtree(work, ignore_errors=True)
        try:
            cg.rmdir()
        except OSError:
            pass


def main():
    d0 = dmesg_warn_count()
    c1 = test_appaware_db_ino_only_fix()
    c2 = test_arm64_ext4_rpo_30s(30)
    d1 = dmesg_warn_count()
    dw = max(0, d1 - d0)

    out = {
        "all_pass": bool(c1["pass"] and c2["pass"] and dw == 0),
        "kernel": sh("uname -a", check=False),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dmesg_warnings_delta": dw,
        "appaware_db_ino_only_fix": c1,
        "arm64_v16_ext4_rpo_30s": c2,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(out, indent=2) + "\n")
    print(f"\nSaved -> {OUT_JSON} (all_pass={out['all_pass']}, dmesg_delta={dw})", flush=True)
    if not out["all_pass"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
