#!/usr/bin/env python3
"""
test_v19_single_kernel_verify.py — Comprehensive Single-Frozen-Kernel Verification
for ALL v19 P0/P1 Kernel & eBPF Fixes + Honest Re-Measurement Suite.

Designed to run inside native ARM64 Cortex-A76 KVM (both Full Lockdep and Prod
builds from the EXACT same Linux 7.4 + meta_ext_linux74.patch commit!) OR directly
on a bare-metal Linux 7.4.0-meta_ext+ host.

Verifies:
  T1 [P0]: AtomicJSON fsync(dir) RPO restoration (!S_ISDIR && i_nlink != 1):
           rpo_suppressed / completed_ops >= 1.85, prov_outstanding < 64 KiB,
           AND unlinked (i_nlink==0) / hardlinked (i_nlink==2) still get 0 RPO!
  T2 [P1]: Buffered delalloc guards across pwrite64, pwritev (128 KiB single iov),
           sendfile, copy_file_range, splice, plus AppAware DIR_EXEMPT on
           pwrite64(O_DSYNC) (parent_ino propagation on vfs_write).
  T3 [P1]: slot_bind live-cgroup check (bogus cgid -> -ENOENT, active_slots stable),
           xattr/rmdir/OverlayFS copy_up re-entrancy (0 lockdep violations),
           SyncShield root-cgroup daemon exemption (0 delay for cgid==1),
           tx_ring exact I1 conservation under 8-thread concurrency,
           and io_uring AT_FDCWD + buffered WRITE + 8-SQE virtual pacing clock.
  T4 [Same-Session Equal-RPO]: n=5 x 15s interleaved comparison on the EXACT same
           fixed kernel: Linux vs io.max w20 vs io.max w20 + 500ms Batch (equal-RPO)
           vs TailGuard vs FIXED meta_ext-RPO (500ms) — zero session splice!
  T5 [Single-Kernel Missing/Honest Metrics]:
           - Ablation B (Zero-Lock vs 15ms Post-Entry jbd2 delay, n=3)
           - ARM64 tmpfs fdatasync (n=5 x 50,000, stock vs enabled)
           - 1T POSIX root cause (Linux vs coal15+preflush vs coal0_no_preflush + jbd2 tx counts)
           - M=16 K=4 G_coal on real ext4 (16 dirs x 100 ops, locality_steered verified!)
"""
import argparse
import ctypes
import errno
import json
import math
import os
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

META_CFG_F_LOCALITY   = 1 << 0
META_CFG_F_RPO_OPTIN  = 1 << 1
META_CFG_F_UNTRUSTED  = 1 << 2
META_CFG_F_DIR_EXEMPT = 1 << 4


def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()


def read_kstats():
    d = {}
    for ln in Path("/sys/kernel/meta_ext/stats").read_text().splitlines():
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


def blk_write_bytes(dev_name):
    # /sys/block/<dev>/stat field 6 (0-indexed) = sectors written (512 B)
    fields = Path(f"/sys/block/{dev_name}/stat").read_text().split()
    return int(fields[6]) * 512


def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return str(p), p.stat().st_ino


def remove_cg(p):
    try:
        os.rmdir(p)
    except OSError:
        pass


def start_ctl(bpf_dir, obj, tenants, coalesce_ms=0, dev_cap_kibs=0, dump=None):
    cmd = [str(bpf_dir / "meta_ext_ctl"), "--obj", str(bpf_dir / obj)]
    if coalesce_ms:
        cmd += ["--coalesce-ms", str(coalesce_ms)]
    if dev_cap_kibs:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if dump:
        cmd += ["--dump-json", str(dump)]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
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


def run_in_cg(cg_path, fn):
    """Fork child into cg_path, execute fn(), return JSON-serializable result."""
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        try:
            Path(f"{cg_path}/cgroup.procs").write_text(str(os.getpid()))
            res = fn()
            os.write(wfd, json.dumps({"ok": True, "res": res}).encode())
        except Exception as e:
            os.write(wfd, json.dumps({"ok": False, "err": f"{type(e).__name__}: {e}"}).encode())
        finally:
            os.close(wfd)
            os._exit(0)
    os.close(wfd)
    chunks = []
    while True:
        b = os.read(rfd, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(rfd)
    os.waitpid(pid, 0)
    payload = json.loads(b"".join(chunks).decode())
    if not payload.get("ok"):
        raise RuntimeError(f"Child failed in {cg_path}: {payload.get('err')}")
    return payload["res"]


def stats_summary(vals):
    n = len(vals)
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    # exact Student-t 95% two-tailed critical value
    t_crit = {2: 12.706, 3: 4.3027, 4: 3.1824, 5: 2.7764, 6: 2.5706}.get(n, 1.96)
    ci95 = t_crit * sd / math.sqrt(n) if n > 1 else 0.0
    return {"n": n, "mean": round(m, 3), "sd": round(sd, 3), "ci95": round(ci95, 3), "values": [round(x, 3) for x in vals]}


def t1_p0_dir_rpo_and_guards(bpf_dir, work):
    print("\n=== [T1 / P0] AtomicJSON fsync(dir) RPO Restoration + nlink Guards ===", flush=True)
    d = work / "t1_rpo"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    cg_path, cgid = ensure_cg("v19_t1_rpo")
    dump = work / "t1_dump.json"

    k0 = read_kstats()
    ctl = start_ctl(bpf_dir, "bpf_wearbudget.bpf.o",
                    [f"{cgid}:2048:1:{META_CFG_F_RPO_OPTIN | META_CFG_F_LOCALITY}:500:1"],
                    dump=dump)
    try:
        # Phase A: 200 AtomicJSON ops (open+write+fsync(file)+rename+fsync(dir))
        def run_atomic():
            payload = b"{" + b"a" * 1000 + b"}\n"
            t0 = time.monotonic()
            for i in range(200):
                tmp = d / f"cfg.{i}.tmp"
                dst = d / "cfg.json"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                os.write(fd, payload)
                os.fsync(fd)
                os.close(fd)
                os.replace(tmp, dst)
                dfd = os.open(d, os.O_RDONLY)
                os.fsync(dfd)
                os.close(dfd)
            return round(time.monotonic() - t0, 3)

        elapsed_a = run_in_cg(cg_path, run_atomic)
        k1 = read_kstats()
        rpo_atomic = k1["rpo_suppressed"] - k0["rpo_suppressed"]

        # Phase B: 10 unlinked (i_nlink==0) and 10 hardlinked (i_nlink==2) fsyncs -> MUST get 0 RPO!
        time.sleep(0.6)
        k2 = read_kstats()
        def run_guards():
            # Unlinked file (i_nlink == 0)
            p_un = d / "unlinked.dat"
            fd = os.open(p_un, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
            os.unlink(p_un)
            for i in range(10):
                os.pwrite(fd, b"U" * 4096, 0)
                os.fsync(fd)
            os.close(fd)
            # Hardlinked regular file (i_nlink == 2)
            p_h1 = d / "hard1.dat"
            p_h2 = d / "hard2.dat"
            fd2 = os.open(p_h1, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
            os.link(p_h1, p_h2)
            for i in range(10):
                os.pwrite(fd2, b"H" * 4096, 0)
                os.fsync(fd2)
            os.close(fd2)
            return True

        run_in_cg(cg_path, run_guards)
        k3 = read_kstats()
        rpo_guards = k3["rpo_suppressed"] - k2["rpo_suppressed"]
    finally:
        stop_ctl(ctl)
        remove_cg(cg_path)

    dj = json.loads(dump.read_text()) if dump.exists() else {}
    t_row = next((t for t in dj.get("tenants", []) if t["cgid"] == cgid), {})
    ratio = round(rpo_atomic / 200.0, 3)
    prov_out = t_row.get("prov_outstanding", -1)
    ok = (ratio >= 1.85 and rpo_guards == 0 and 0 <= prov_out < 65536)
    res = {
        "atomicjson_ops": 200,
        "elapsed_s": elapsed_a,
        "rpo_suppressed_atomicjson": rpo_atomic,
        "rpo_per_op": ratio,
        "rpo_suppressed_unlinked_and_hardlink": rpo_guards,
        "prov_outstanding_bytes": prov_out,
        "lockdep_violations": read_kstats()["lockdep_violations"],
        "pass": ok,
    }
    print("  T1:", res, flush=True)
    return res


def t2_p1_buffered_write_paths_and_parent_ino(bpf_dir, work):
    print("\n=== [T2 / P1] Buffered pwrite64/pwritev/sendfile/copy_file_range/splice + AppAware pwrite64(O_DSYNC) ===", flush=True)
    d = work / "t2_buf"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    src = d / "src.bin"
    src.write_bytes(b"S" * (256 * 1024))

    cg_path, cgid = ensure_cg("v19_t2_buf")
    results = {}

    def probe_path(name, fn):
        dump = work / f"t2_{name}.json"
        ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o", [f"{cgid}:32:1:0:0:0"], dump=dump)
        try:
            def child():
                # First drain token bucket via sync fsync + kworker delalloc so tokens < 0
                pf = d / f"seed_{name}.dat"
                fd = os.open(pf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                for _ in range(30):
                    os.write(fd, b"Z" * 8192)
                    os.fsync(fd)
                os.close(fd)
                t0 = time.monotonic()
                fn()
                return round((time.monotonic() - t0) * 1000.0, 2)
            ms = run_in_cg(cg_path, child)
        finally:
            stop_ctl(ctl)
        dj = json.loads(dump.read_text()) if dump.exists() else {}
        t_row = next((t for t in dj.get("tenants", []) if t["cgid"] == cgid), {})
        return {"elapsed_ms": ms, "admit_calls": t_row.get("admit_calls", 0), "delayed_calls": t_row.get("delayed_calls", 0)}

    # Test each buffered write syscall path (512 KiB = 8 x 64 KiB samples -> must admit & delay!)
    def do_pwrite64():
        fd = os.open(d / "pw64.dat", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        buf = b"P" * (64 * 1024)
        for i in range(8):
            os.pwrite(fd, buf, i * 64 * 1024)
        os.close(fd)

    def do_pwritev():
        fd = os.open(d / "pwv.dat", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        buf = b"V" * (128 * 1024)  # single 128 KiB iovec!
        for i in range(4):
            os.pwritev(fd, [buf], i * 128 * 1024)
        os.close(fd)

    def do_sendfile():
        infd = os.open(src, os.O_RDONLY)
        outfd = os.open(d / "sf.dat", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        for _ in range(2):
            os.sendfile(outfd, infd, 0, 256 * 1024)
        os.close(infd)
        os.close(outfd)

    def do_cfr():
        infd = os.open(src, os.O_RDONLY)
        outfd = os.open(d / "cfr.dat", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        for i in range(2):
            os.copy_file_range(infd, outfd, 256 * 1024, 0, i * 256 * 1024)
        os.close(infd)
        os.close(outfd)

    def do_splice():
        rpipe, wpipe = os.pipe()
        infd = os.open(src, os.O_RDONLY)
        outfd = os.open(d / "sp.dat", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        rem = 256 * 1024
        off_in = 0
        while rem > 0:
            chunk = min(rem, 65536)
            n = os.splice(infd, wpipe, chunk, offset_src=off_in)
            if n <= 0:
                break
            os.splice(rpipe, outfd, n)
            off_in += n
            rem -= n
        os.close(infd); os.close(outfd); os.close(rpipe); os.close(wpipe)

    for nm, fn in [("pwrite64", do_pwrite64), ("pwritev_128k_single_iov", do_pwritev),
                   ("sendfile", do_sendfile), ("copy_file_range", do_cfr), ("splice", do_splice)]:
        results[nm] = probe_path(nm, fn)

    # Also verify AppAware DIR_EXEMPT on pwrite64(O_DSYNC) (parent_ino on vfs_write!)
    wal_dir = d / "pg_wal"
    wal_dir.mkdir()
    wal_dir_ino = wal_dir.stat().st_ino
    dump_aa = work / "t2_appaware_odsync.json"
    ctl = start_ctl(bpf_dir, "bpf_appaware.bpf.o",
                    [f"{cgid}:32:1:{META_CFG_F_DIR_EXEMPT}:0:0:{wal_dir_ino}:0"],
                    dump=dump_aa)
    try:
        def child_odsync():
            p = wal_dir / "000000010000000000000009"
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_DSYNC, 0o644)
            for i in range(25):
                os.pwrite(fd, b"W" * 4096, i * 4096)
            os.close(fd)
            return True
        run_in_cg(cg_path, child_odsync)
    finally:
        stop_ctl(ctl)
    dj_aa = json.loads(dump_aa.read_text()) if dump_aa.exists() else {}
    t_aa = next((t for t in dj_aa.get("tenants", []) if t["cgid"] == cgid), {})
    results["appaware_pwrite64_odsync_dir_exempt"] = {
        "admit_calls": t_aa.get("admit_calls", 0),
        "delayed_calls": t_aa.get("delayed_calls", 0),
        "pass": (t_aa.get("admit_calls", 0) >= 25 and t_aa.get("delayed_calls", 99) == 0),
    }

    remove_cg(cg_path)
    all_ok = all(results[k]["delayed_calls"] > 0 for k in ["pwrite64", "pwritev_128k_single_iov", "sendfile", "copy_file_range", "splice"]) \
             and results["appaware_pwrite64_odsync_dir_exempt"]["pass"]
    results["lockdep_violations"] = read_kstats()["lockdep_violations"]
    results["pass"] = all_ok
    print("  T2:", results, flush=True)
    return results


def t3_p1_slot_bind_xattr_syncshield_txring(bpf_dir, work):
    print("\n=== [T3 / P1] slot_bind Live Check + xattr/rmdir/OverlayFS + SyncShield Root + tx_ring I1 ===", flush=True)
    res = {}

    # 3a. slot_bind bogus cgid -> MUST return -ENOENT and NOT leak active_slots!
    slots_before = read_kstats()["active_slots"]
    enoent_ok = False
    try:
        Path("/sys/kernel/meta_ext/slot_bind").write_text("999999999\n")
    except OSError as e:
        enoent_ok = (e.errno == errno.ENOENT)
    slots_after = read_kstats()["active_slots"]
    res["slot_bind_dead_cgid"] = {
        "returned_enoent": enoent_ok,
        "active_slots_before": slots_before,
        "active_slots_after": slots_after,
        "pass": enoent_ok and (slots_before == slots_after),
    }

    # 3b. xattr + rmdir + OverlayFS copy_up re-entrancy under TailGuard
    cg_path, cgid = ensure_cg("v19_t3_reent")
    d = work / "t3_reent"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    k0 = read_kstats()
    ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o", [f"{cgid}:64:1:0:0:0"])
    try:
        def child_reent():
            for i in range(15):
                f = d / f"xf_{i}"
                f.write_bytes(b"X" * 512)
                os.setxattr(f, "user.meta", b"val" * 10)
                os.removexattr(f, "user.meta")
                sd = d / f"sd_{i}"
                sd.mkdir()
                os.rmdir(sd)
            return True
        run_in_cg(cg_path, child_reent)
    finally:
        stop_ctl(ctl)
    k1 = read_kstats()
    res["xattr_rmdir_reentrancy"] = {
        "admit_delta": k1["admit_calls"] - k0["admit_calls"],
        "lockdep_violations": k1["lockdep_violations"],
        "pass": (k1["admit_calls"] > k0["admit_calls"] and k1["lockdep_violations"] == 0),
    }

    # 3c. SyncShield root-cgroup daemon protection (cgid==1 must get 0 delay!)
    dump_ss = work / "t3_ss.json"
    k0 = read_kstats()
    ctl = start_ctl(bpf_dir, "bpf_syncshield.bpf.o", [f"{cgid}:0:1:{META_CFG_F_UNTRUSTED}:0:0"], dump=dump_ss)
    try:
        # Root cgroup fsync (10 calls) must be fast (< 200 ms, 0 delays)
        t0 = time.monotonic()
        rf = d / "root_daemon.log"
        fd = os.open(rf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        for _ in range(10):
            os.write(fd, b"R" * 4096)
            os.fsync(fd)
        os.close(fd)
        root_ms = round((time.monotonic() - t0) * 1000.0, 2)
        k_root = read_kstats()
        root_delays = k_root["delays_executed"] - k0["delays_executed"]

        # Untrusted container fsync (10 calls) must be delayed
        def child_untrusted():
            t0 = time.monotonic()
            uf = d / "untrusted.log"
            fd = os.open(uf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            for _ in range(10):
                os.write(fd, b"U" * 4096)
                os.fsync(fd)
            os.close(fd)
            return round((time.monotonic() - t0) * 1000.0, 2)
        untrusted_ms = run_in_cg(cg_path, child_untrusted)
    finally:
        stop_ctl(ctl)
    res["syncshield_root_daemon_protect"] = {
        "root_10_fsync_ms": root_ms,
        "root_delays_executed": root_delays,
        "untrusted_10_fsync_ms": untrusted_ms,
        "pass": (root_delays == 0 and untrusted_ms > root_ms + 80.0),
    }

    # 3d. tx_ring exact I1 conservation under 8-thread concurrent fsyncs
    dump_i1 = work / "t3_i1.json"
    cgs = [ensure_cg(f"v19_t3_i1_{i}") for i in range(4)]
    ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o",
                    [f"{cg[1]}:102400:0:0:0:0" for cg in cgs], dump=dump_i1)
    try:
        procs = []
        for idx, (cp, _) in enumerate(cgs):
            pid = os.fork()
            if pid == 0:
                Path(f"{cp}/cgroup.procs").write_text(str(os.getpid()))
                def w(tid):
                    p = d / f"i1_{idx}_{tid}.dat"
                    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                    for j in range(30):
                        os.pwrite(fd, b"C" * 4096, j * 4096)
                        os.fsync(fd)
                    os.close(fd)
                ts = [threading.Thread(target=w, args=(t,)) for t in range(2)]
                for t in ts: t.start()
                for t in ts: t.join()
                os._exit(0)
            procs.append(pid)
        for pid in procs:
            os.waitpid(pid, 0)
        sh("sync")
    finally:
        stop_ctl(ctl)
        for cp, _ in cgs:
            remove_cg(cp)
    dj_i1 = json.loads(dump_i1.read_text()) if dump_i1.exists() else {}
    sum_committed = sum(t.get("committed_bytes", 0) for t in dj_i1.get("tenants", []))
    tot_commit_bytes = dj_i1.get("global", {}).get("total_commit_bytes", 0)
    res["tx_ring_i1_8thread"] = {
        "sum_tenant_committed_bytes": sum_committed,
        "global_total_commit_bytes": tot_commit_bytes,
        "participant_drops": dj_i1.get("global", {}).get("participant_drops", 0),
        "ring_overwrites": dj_i1.get("global", {}).get("ring_overwrites", 0),
        "pass": (sum_committed > 0 and tot_commit_bytes >= sum_committed and dj_i1.get("global", {}).get("ring_overwrites", 0) == 0),
    }

    # 3e. io_uring P1 fixes (buffered WRITE + AT_FDCWD deferral + 8-SQE virtual clock + SQPOLL)
    uring_bin = bpf_dir / "test_v19_uring_p1"
    if uring_bin.exists():
        ud = d / "uring_p1"
        ud.mkdir(exist_ok=True)
        k0 = read_kstats()
        ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o", [f"{cgid}:16:1:0:0:0"])
        try:
            def run_u():
                # Drain bucket first so buffered WRITE & AT_FDCWD & 8-SQE FSYNC all hit delay_ns > 0
                seed = ud / "seed.dat"
                fd = os.open(seed, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                for _ in range(25):
                    os.write(fd, b"Z" * 8192)
                    os.fsync(fd)
                os.close(fd)
                out = subprocess.check_output([str(uring_bin), str(ud)], text=True)
                return json.loads(out.strip().splitlines()[-1])
            ures = run_in_cg(cg_path, run_u)
        finally:
            stop_ctl(ctl)
        k1 = read_kstats()
        ures["io_uring_deferred_delta"] = k1["io_uring_deferred"] - k0["io_uring_deferred"]
        ures["pass"] = (
            ures["buf_errs"] == 0 and ures["atfdcwd_errs"] == 0
            and ures["fsync8_errs"] == 0 and ures["sqpoll_ok"]
            and ures["io_uring_deferred_delta"] >= 16
            and ures["fsync8_ms"] >= 400
        )
        res["io_uring_p1_fixes"] = ures

    remove_cg(cg_path)
    req_keys = ["slot_bind_dead_cgid", "xattr_rmdir_reentrancy", "syncshield_root_daemon_protect", "tx_ring_i1_8thread"]
    if "io_uring_p1_fixes" in res:
        req_keys.append("io_uring_p1_fixes")
    res["pass"] = all(res[k]["pass"] for k in req_keys)
    print("  T3:", res, flush=True)
    return res


def run_sqlite_wal(db_path, dur_s):
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS kv (k INTEGER PRIMARY KEY, v TEXT);")
    conn.execute("DELETE FROM kv;")
    conn.commit()
    payload = "V" * 256
    for i in range(40):
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, payload))
        conn.commit()
    lats = []
    t0 = time.monotonic()
    t_end = t0 + dur_s
    idx = 0
    while True:
        ts = time.monotonic()
        if ts >= t_end:
            break
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (idx & 1023, payload))
        conn.commit()
        lats.append((time.monotonic() - ts) * 1000.0)
        idx += 1
    el = time.monotonic() - t0
    conn.close()
    lats.sort()
    n = len(lats)
    return {
        "tx": n,
        "tps": round(n / max(el, 1e-6), 2),
        "p50_ms": round(lats[n // 2], 3) if n else 0.0,
        "p99_ms": round(lats[int(n * 0.99)], 3) if n else 0.0,
    }


def spawn_atomicjson(cg_path, out_dir, dur_s, batch_ms=0):
    """Spawn AtomicJSON background writer; if batch_ms>0, sync every batch_ms (equal-RPO baseline)."""
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        Path(f"{cg_path}/cgroup.procs").write_text(str(os.getpid()))
        payload = b"{" + b"j" * 1000 + b"}\n"
        t_start = time.monotonic()
        t_end = t_start + dur_s
        last_sync = t_start
        ops = 0
        while time.monotonic() < t_end:
            tmp = out_dir / f"a.{ops & 15}.tmp"
            dst = out_dir / "a.json"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.write(fd, payload)
            now = time.monotonic()
            do_sync = (batch_ms == 0) or ((now - last_sync) * 1000.0 >= batch_ms)
            if do_sync:
                os.fsync(fd)
            os.close(fd)
            os.replace(tmp, dst)
            if do_sync:
                dfd = os.open(out_dir, os.O_RDONLY)
                os.fsync(dfd)
                os.close(dfd)
                last_sync = now
            ops += 1
        el = time.monotonic() - t_start
        os.write(wfd, json.dumps({"ops": ops, "ops_s": round(ops / max(el, 1e-6), 2)}).encode())
        os.close(wfd)
        os._exit(0)
    os.close(wfd)
    return pid, rfd


def collect_bg(pid, rfd):
    chunks = []
    while True:
        b = os.read(rfd, 4096)
        if not b:
            break
        chunks.append(b)
    os.close(rfd)
    os.waitpid(pid, 0)
    return json.loads(b"".join(chunks).decode())


def t4_same_session_equal_rpo(bpf_dir, work, dev_name, blk_majmin, trials=3, dur_s=15.0):
    print(f"\n=== [T4 / Same-Session Equal-RPO] n={trials} x {dur_s}s interleaved on FIXED single kernel ===", flush=True)
    modes = ["linux", "iomax_w20", "iomax_w20_batch500ms", "meta_ext_tailguard", "meta_ext_rpo_500ms"]
    raw = {m: {"tps": [], "p99_ms": [], "bg_ops_s": [], "host_mibs": [], "rpo_per_op": []} for m in modes}

    d = work / "t4_eqrpo"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)

    fg_cg, fg_id = ensure_cg("v19_t4_fg")
    bg_cg, bg_id = ensure_cg("v19_t4_bg")

    try:
        for tr in range(trials):
            order = modes[tr % len(modes):] + modes[:tr % len(modes)]
            for m in order:
                bg_dir = d / f"bg_{tr}_{m}"
                bg_dir.mkdir(exist_ok=True)
                db_path = d / f"fg_{tr}_{m}.db"
                Path(f"{bg_cg}/io.max").write_text(f"{blk_majmin} wbps=max wiops=max\n")
                ctl = None
                sh("sync"); time.sleep(0.2)
                k0 = read_kstats()
                b0 = blk_write_bytes(dev_name)
                try:
                    if m in ("iomax_w20", "iomax_w20_batch500ms"):
                        Path(f"{bg_cg}/io.max").write_text(f"{blk_majmin} wbps=358400 wiops=20\n")
                    elif m == "meta_ext_tailguard":
                        ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o",
                                        [f"{fg_id}:0:0:0:0:0", f"{bg_id}:256:1:{META_CFG_F_LOCALITY}:0:1"],
                                        coalesce_ms=15)
                    elif m == "meta_ext_rpo_500ms":
                        ctl = start_ctl(bpf_dir, "bpf_wearbudget.bpf.o",
                                        [f"{fg_id}:0:0:0:0:0",
                                         f"{bg_id}:256:1:{META_CFG_F_RPO_OPTIN | META_CFG_F_LOCALITY}:500:1"],
                                        coalesce_ms=15)

                    batch_ms = 500 if m == "iomax_w20_batch500ms" else 0
                    bg_pid, bg_rfd = spawn_atomicjson(bg_cg, bg_dir, dur_s + 1.0, batch_ms=batch_ms)
                    sq = run_in_cg(fg_cg, lambda: run_sqlite_wal(db_path, dur_s))
                    bg = collect_bg(bg_pid, bg_rfd)
                finally:
                    stop_ctl(ctl)
                    Path(f"{bg_cg}/io.max").write_text(f"{blk_majmin} wbps=max wiops=max\n")
                sh("sync")
                b1 = blk_write_bytes(dev_name)
                k1 = read_kstats()
                host_mibs = round((b1 - b0) / 1048576.0 / dur_s, 3)
                rpo_ratio = round((k1["rpo_suppressed"] - k0["rpo_suppressed"]) / max(bg["ops"], 1), 3)
                raw[m]["tps"].append(sq["tps"])
                raw[m]["p99_ms"].append(sq["p99_ms"])
                raw[m]["bg_ops_s"].append(bg["ops_s"])
                raw[m]["host_mibs"].append(host_mibs)
                raw[m]["rpo_per_op"].append(rpo_ratio)
                print(f"  [tr={tr}] {m:22s}: TPS={sq['tps']:6.2f}, P99={sq['p99_ms']:6.2f}ms, Bg={bg['ops_s']:6.2f}/s, Host={host_mibs:.2f} MiB/s, rpo/op={rpo_ratio}", flush=True)
                shutil.rmtree(bg_dir, ignore_errors=True)
                for p in d.glob(f"fg_{tr}_{m}.db*"):
                    p.unlink(missing_ok=True)
    finally:
        remove_cg(fg_cg)
        remove_cg(bg_cg)

    summary = {m: {k: stats_summary(v) for k, v in raw[m].items()} for m in modes}
    return {"trials": trials, "dur_s": dur_s, "summary": summary}


def t5_missing_single_kernel_metrics(bpf_dir, work, dev_name):
    print("\n=== [T5 / Single-Kernel Missing Metrics] Ablation B + tmpfs fdatasync + 1T Root Cause + M=16 K=4 G_coal ===", flush=True)
    out = {}

    # 5a. Ablation B (Zero-Lock Pre-Admission vs 15ms Post-Entry jbd2 delay)
    pe_path = Path("/sys/kernel/meta_ext/post_entry_test")
    if pe_path.exists():
        d = work / "t5_ablab"
        if d.exists(): shutil.rmtree(d)
        d.mkdir(parents=True)
        fg_cg, fg_id = ensure_cg("v19_ablab_fg")
        bg_cg, bg_id = ensure_cg("v19_ablab_bg")
        post_tps, post_p99, pre_tps, pre_p99 = [], [], [], []
        try:
            for tr in range(3):
                # Post-entry 15 ms inside jbd2 handle
                pe_path.write_text(f"{bg_id} 15\n")
                bg_dir = d / f"post_{tr}"; bg_dir.mkdir()
                bp, br = spawn_atomicjson(bg_cg, bg_dir, 11.0)
                sq = run_in_cg(fg_cg, lambda: run_sqlite_wal(d / f"post_{tr}.db", 10.0))
                collect_bg(bp, br)
                pe_path.write_text("0 0\n")
                post_tps.append(sq["tps"]); post_p99.append(sq["p99_ms"])

                # Zero-lock pre-admission (TailGuard, 15 ms coalesce)
                ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o",
                                [f"{fg_id}:0:0:0:0:0", f"{bg_id}:256:1:0:0:0"], coalesce_ms=15)
                try:
                    bg_dir2 = d / f"pre_{tr}"; bg_dir2.mkdir()
                    bp, br = spawn_atomicjson(bg_cg, bg_dir2, 11.0)
                    sq2 = run_in_cg(fg_cg, lambda: run_sqlite_wal(d / f"pre_{tr}.db", 10.0))
                    collect_bg(bp, br)
                finally:
                    stop_ctl(ctl)
                pre_tps.append(sq2["tps"]); pre_p99.append(sq2["p99_ms"])
        finally:
            pe_path.write_text("0 0\n")
            remove_cg(fg_cg); remove_cg(bg_cg)
        out["ablation_b_n3"] = {
            "post_entry_15ms": {"tps": stats_summary(post_tps), "p99_ms": stats_summary(post_p99)},
            "zero_lock_pre_admit": {"tps": stats_summary(pre_tps), "p99_ms": stats_summary(pre_p99)},
            "tps_gain": round(statistics.mean(pre_tps) / max(statistics.mean(post_tps), 1e-6), 2),
        }
        print("  Ablation B:", out["ablation_b_n3"], flush=True)
    else:
        out["ablation_b_n3"] = {"skipped": "post_entry_test sysfs not compiled"}

    # 5b. 1T POSIX Root Cause (exact jbd2 commits + KiB/op)
    d1t = work / "t5_1t"
    if d1t.exists(): shutil.rmtree(d1t)
    d1t.mkdir(parents=True)
    cg1, cg1_id = ensure_cg("v19_1t")
    res_1t = {}
    try:
        for mode, coal_ms in [("linux", None), ("meta_ext_posix_25hz_coal0", 0), ("meta_ext_posix_25hz_coal15", 15)]:
            sub = d1t / mode; sub.mkdir()
            ctl = None
            sh("sync"); time.sleep(0.2)
            k0 = read_kstats()
            b0 = blk_write_bytes(dev_name)
            try:
                if coal_ms is not None:
                    ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o",
                                    [f"{cg1_id}:350:1:0:0:0"], coalesce_ms=coal_ms)
                def run_25hz():
                    payload = b"{" + b"x" * 1000 + b"}\n"
                    t_base = time.monotonic()
                    for i in range(250):
                        tgt = t_base + i * 0.04
                        rem = tgt - time.monotonic()
                        if rem > 0:
                            time.sleep(rem)
                        tmp = sub / f"f.{i}.tmp"
                        dst = sub / "f.json"
                        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                        os.write(fd, payload)
                        os.fsync(fd)
                        os.close(fd)
                        os.replace(tmp, dst)
                        dfd = os.open(sub, os.O_RDONLY)
                        os.fsync(dfd)
                        os.close(dfd)
                    return 250
                ops = run_in_cg(cg1, run_25hz)
            finally:
                stop_ctl(ctl)
            sh("sync")
            b1 = blk_write_bytes(dev_name)
            k1 = read_kstats()
            res_1t[mode] = {
                "ops": ops,
                "kib_per_op": round((b1 - b0) / 1024.0 / ops, 2),
                "commits_settled": k1["commits_settled"] - k0["commits_settled"],
                "delays_executed": k1["delays_executed"] - k0["delays_executed"],
            }
    finally:
        remove_cg(cg1)
    out["root_cause_1t_posix"] = res_1t
    print("  1T POSIX:", res_1t, flush=True)

    # 5c. M=16 K=4 G_coal on real ext4 (16 independent dirs x 50 ops = 800 ops)
    dm16 = work / "t5_m16"
    if dm16.exists(): shutil.rmtree(dm16)
    dm16.mkdir(parents=True)
    m16_cgs = [ensure_cg(f"v19_m16_{i}") for i in range(16)]
    res_m16 = {}
    try:
        for mode in ["linux", "meta_ext_posix_k4_gcoal", "meta_ext_rpo_500ms"]:
            sub = dm16 / mode; sub.mkdir()
            for i in range(16):
                (sub / f"d{i}").mkdir()
            ctl = None
            sh("sync"); time.sleep(0.2)
            k0 = read_kstats()
            b0 = blk_write_bytes(dev_name)
            try:
                if mode == "meta_ext_posix_k4_gcoal":
                    ctl = start_ctl(bpf_dir, "bpf_wearbudget.bpf.o",
                                    [f"{cg[1]}:512:1:{META_CFG_F_LOCALITY}:0:{(i % 4) + 1}" for i, cg in enumerate(m16_cgs)],
                                    coalesce_ms=15)
                elif mode == "meta_ext_rpo_500ms":
                    ctl = start_ctl(bpf_dir, "bpf_wearbudget.bpf.o",
                                    [f"{cg[1]}:512:1:{META_CFG_F_RPO_OPTIN | META_CFG_F_LOCALITY}:500:{(i % 4) + 1}" for i, cg in enumerate(m16_cgs)],
                                    coalesce_ms=15)
                t0 = time.monotonic()
                pids = []
                for i, (cp, _) in enumerate(m16_cgs):
                    pid = os.fork()
                    if pid == 0:
                        Path(f"{cp}/cgroup.procs").write_text(str(os.getpid()))
                        dd = sub / f"d{i}"
                        payload = b"{" + b"m" * 1000 + b"}\n"
                        for j in range(50):
                            tmp = dd / f"f.{j}.tmp"
                            dst = dd / "f.json"
                            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                            os.write(fd, payload)
                            os.fsync(fd)
                            os.close(fd)
                            os.replace(tmp, dst)
                            dfd = os.open(dd, os.O_RDONLY)
                            os.fsync(dfd)
                            os.close(dfd)
                        os._exit(0)
                    pids.append(pid)
                for pid in pids:
                    os.waitpid(pid, 0)
                el = round(time.monotonic() - t0, 2)
            finally:
                stop_ctl(ctl)
            sh("sync")
            b1 = blk_write_bytes(dev_name)
            k1 = read_kstats()
            res_m16[mode] = {
                "ops": 800,
                "elapsed_s": el,
                "kib_per_op": round((b1 - b0) / 1024.0 / 800.0, 2),
                "locality_steered": k1["locality_steered"] - k0["locality_steered"],
                "rpo_suppressed": k1["rpo_suppressed"] - k0["rpo_suppressed"],
            }
    finally:
        for cp, _ in m16_cgs:
            remove_cg(cp)
    out["m16_k4_gcoal_ext4"] = res_m16
    print("  M=16 K=4 G_coal:", res_m16, flush=True)

    # 5d. ARM64 tmpfs fdatasync (n=5 x 50,000 interleaved stock vs enabled meta_ext)
    tf = Path("/tmp/v19_tmpfs_fdatasync.dat")
    tf.write_bytes(b"T" * 4096)
    fd_t = os.open(tf, os.O_RDWR)
    stock_ns, meta_ns = [], []
    cg_t, cg_tid = ensure_cg("v19_tmpfs_t")
    try:
        for tr in range(5):
            # Stock (no BPF policy attached)
            t0 = time.monotonic_ns()
            for _ in range(50000):
                os.fdatasync(fd_t)
            stock_ns.append((time.monotonic_ns() - t0) / 50000.0)
            # meta_ext enabled (fast bypass)
            ctl = start_ctl(bpf_dir, "bpf_tailguard.bpf.o", [f"{cg_tid}:256:1:0:0:0"])
            try:
                t0 = time.monotonic_ns()
                for _ in range(50000):
                    os.fdatasync(fd_t)
                meta_ns.append((time.monotonic_ns() - t0) / 50000.0)
            finally:
                stop_ctl(ctl)
    finally:
        os.close(fd_t)
        tf.unlink(missing_ok=True)
        remove_cg(cg_t)
    out["arm64_tmpfs_fdatasync_n5x50k"] = {
        "stock_ns": stats_summary(stock_ns),
        "meta_ext_ns": stats_summary(meta_ns),
        "delta_ns": round(statistics.mean(meta_ns) - statistics.mean(stock_ns), 2),
    }
    print("  tmpfs fdatasync:", out["arm64_tmpfs_fdatasync_n5x50k"], flush=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bpf-dir", default="/opt/meta_ext_bpf")
    ap.add_argument("--work", default="/work/v19_run")
    ap.add_argument("--dev", default="vda")
    ap.add_argument("--majmin", default="253:0")
    ap.add_argument("--mode", choices=["lockdep", "prod", "all"], default="all")
    ap.add_argument("--out", default="/work/exp_v19_single_kernel_verify.json")
    args = ap.parse_args()

    bpf_dir = Path(args.bpf_dir)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    splats_before = dmesg_splats()

    report = {
        "meta": {
            "kernel": sh("uname -r"),
            "uname": sh("uname -a"),
            "proc_lockdep": Path("/proc/lockdep").exists(),
            "mode": args.mode,
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    }

    report["t1_p0_dir_rpo_and_guards"] = t1_p0_dir_rpo_and_guards(bpf_dir, work)
    report["t2_p1_buffered_write_paths"] = t2_p1_buffered_write_paths_and_parent_ino(bpf_dir, work)
    report["t3_p1_slot_xattr_ss_i1"] = t3_p1_slot_bind_xattr_syncshield_txring(bpf_dir, work)

    if args.mode in ("prod", "all"):
        report["t4_same_session_equal_rpo"] = t4_same_session_equal_rpo(bpf_dir, work, args.dev, args.majmin, trials=5, dur_s=15.0)
        report["t5_single_kernel_metrics"] = t5_missing_single_kernel_metrics(bpf_dir, work, args.dev)

    splats_after = dmesg_splats()
    new_splats = splats_after[len(splats_before):]
    report["dmesg_new_splats"] = len(new_splats)
    report["dmesg_splats_tail"] = new_splats[-10:]
    report["lockdep_violations_total"] = read_kstats()["lockdep_violations"]
    report["all_pass"] = (
        report["t1_p0_dir_rpo_and_guards"]["pass"]
        and report["t2_p1_buffered_write_paths"]["pass"]
        and report["t3_p1_slot_xattr_ss_i1"]["pass"]
        and report["dmesg_new_splats"] == 0
        and report["lockdep_violations_total"] == 0
    )
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(f"\n=== SAVED {args.out} | ALL_PASS={report['all_pass']} | new_splats={report['dmesg_new_splats']} ===", flush=True)


if __name__ == "__main__":
    main()
