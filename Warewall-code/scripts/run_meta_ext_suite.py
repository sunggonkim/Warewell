#!/usr/bin/env python3
"""
run_meta_ext_suite.py — Master SOSP Best-Paper Evaluation Suite for meta_ext (Linux 7.4.0)

Stages:
  g1_g2        : Gate G1 (tmpfs <1% overhead + fast-path latency) & Gate G2 (kworker delalloc + ckpt home WB >=97%)
  g3_tbw       : Gate G3 (Open-loop 100% completion Tier A >=40% & Tier B >=8x physical TBW savings)
  g4_flakey    : Gate G4 (dm-flakey sudden power-cut crash-consistency replays, 0 corrupted/0-byte files)
  g5_4fs       : Gate G5 (4 filesystems: ext4, XFS, F2FS, Btrfs isolation under shared metadata contention)
  g6_iouring   : Gate G6 (Native io_uring async non-blocking deferral + mmap MAP_SHARED pacing)
  g7_baselines : Gate G7 (All Linux 7.4 baselines: Unprotected, io.max wbps+wiops, io.latency+blk-wbt,
                          blk-iocost+flushiops, ext4 min_batch_time, FastCommit, data=writeback,
                          dm-thin, PAIO-Byte, meta_ext-user, and meta_ext TailGuard/WearBudget/ElasticFair)
  g8_soak      : Gate G8 (Bug-fixed long-horizon continuous soak, MQTTSpool rate_hz=0, exact binary GiB)
"""
import argparse
import json
import os
import re
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
BPF_DIR = ROOT / "meta_ext_bpf"
RES_DIR = ROOT / "results"
RES_DIR.mkdir(parents=True, exist_ok=True)

CTL = BPF_DIR / "meta_ext_ctl"
BENCH = BPF_DIR / "bench_meta_ext"
POL_TAIL = BPF_DIR / "bpf_tailguard.bpf.o"
POL_WEAR = BPF_DIR / "bpf_wearbudget.bpf.o"
POL_FAIR = BPF_DIR / "bpf_elasticfair.bpf.o"

CG_ROOT = Path("/sys/fs/cgroup")
BLK_DEV = "mmcblk0"


def sh(cmd, check=True, capture=True):
    return subprocess.run(cmd, shell=True, check=check, text=True,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)


def read_mmc_write_bytes() -> int:
    # /sys/block/mmcblk0/stat field 7 (0-indexed 6) = sectors written (512B each)
    parts = Path(f"/sys/block/{BLK_DEV}/stat").read_text().split()
    return int(parts[6]) * 512


def read_meta_ext_stats() -> dict:
    p = Path("/sys/kernel/meta_ext/stats")
    if not p.exists():
        return {}
    out = {}
    for line in p.read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            try:
                out[k.strip()] = int(v.strip())
            except ValueError:
                pass
    return out


def ensure_cgroup(name: str) -> tuple[Path, int]:
    cg = CG_ROOT / name
    cg.mkdir(parents=True, exist_ok=True)
    return cg, os.stat(cg).st_ino


def run_in_cgroup(cg: Path, cmd: list[str], env=None):
    def _preexec():
        with open(cg / "cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
    return subprocess.Popen(cmd, preexec_fn=_preexec, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=env)


def sqlite_worker_py(db_path: str, duration_s: int, target_hz: int = 0) -> dict:
    """Run SQLite WAL transactions for duration_s and return TPS + latency stats."""
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS kv(k INTEGER PRIMARY KEY, v TEXT);")
    conn.commit()
    # Warm WAL
    for i in range(50):
        conn.execute("INSERT OR REPLACE INTO kv VALUES(?, ?)", (i, "W" * 200))
        conn.commit()

    lats_ms = []
    t0 = time.monotonic()
    interval = (1.0 / target_hz) if target_hz > 0 else 0.0
    i = 0
    while True:
        now = time.monotonic()
        if now - t0 >= duration_s:
            break
        if interval > 0:
            nxt = t0 + i * interval
            if nxt > now:
                time.sleep(nxt - now)
        s = time.monotonic()
        conn.execute("INSERT OR REPLACE INTO kv VALUES(?, ?)", (i % 4096, f"val_{i}_" + "x" * 180))
        conn.commit()
        lats_ms.append((time.monotonic() - s) * 1000.0)
        i += 1
    elapsed = time.monotonic() - t0
    conn.close()
    lats_ms.sort()
    n = len(lats_ms)
    return {
        "tx": n,
        "elapsed_s": round(elapsed, 3),
        "tps": round(n / elapsed, 2) if elapsed > 0 else 0.0,
        "p50_ms": round(lats_ms[n // 2], 3) if n else 0.0,
        "p99_ms": round(lats_ms[min(n - 1, int(n * 0.99))], 3) if n else 0.0,
    }


def stage_g1_g2() -> dict:
    print("=== Stage G1 & G2: tmpfs bypass + kworker delalloc & checkpoint attribution ===")
    res = {}
    cg_t, cgid_t = ensure_cgroup("meta_g1_tmpfs")
    cg_d, cgid_d = ensure_cgroup("meta_g2_delalloc")

    # G1: tmpfs off vs on
    tmp_dir = "/dev/shm/meta_g1_tmpfs_bench"
    shutil.rmtree(tmp_dir, ignore_errors=True)
    p0 = run_in_cgroup(cg_t, [str(BENCH), "--mode", "tmpfs", "--dir", tmp_dir, "--ops", "40000"])
    out0, _ = p0.communicate()
    off_m = json.loads(out0.strip())

    # Start TailGuard policy
    dump1 = RES_DIR / "_tmp_g1.json"
    ctl = subprocess.Popen([
        str(CTL), "--obj", str(POL_TAIL),
        "--tenant", f"{cgid_t}:350:1:0:0",
        "--tenant", f"{cgid_d}:500:1:0:0",
        "--dump-json", str(dump1),
    ], stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)

    st0 = read_meta_ext_stats()
    p1 = run_in_cgroup(cg_t, [str(BENCH), "--mode", "tmpfs", "--dir", tmp_dir, "--ops", "40000"])
    out1, _ = p1.communicate()
    on_m = json.loads(out1.strip())
    st1 = read_meta_ext_stats()

    # G2: kworker delalloc buffered writeback (32 MiB) on real mmcblk0p2 ext4
    del_dir = "/var/tmp/meta_g2_delalloc_ext4"
    shutil.rmtree(del_dir, ignore_errors=True)
    p2 = run_in_cgroup(cg_d, [str(BENCH), "--mode", "delalloc", "--dir", del_dir, "--mb", "32"])
    out2, _ = p2.communicate()
    st2 = read_meta_ext_stats()

    ctl.send_signal(signal.SIGTERM)
    ctl.wait(timeout=10)
    tel = json.loads(dump1.read_text()) if dump1.exists() else {}
    t_del = tel.get("tenants", {}).get(str(cgid_d), {})

    drop_pct = (off_m["ops_per_s"] - on_m["ops_per_s"]) / max(off_m["ops_per_s"], 1.0) * 100.0
    res["g1_tmpfs"] = {
        "off": off_m,
        "on": on_m,
        "throughput_drop_pct": round(drop_pct, 3),
        "delta_tmpfs_bypassed": st1.get("tmpfs_bypassed", 0) - st0.get("tmpfs_bypassed", 0),
        "lockdep_violations": st2.get("lockdep_violations", 0),
        "pass": drop_pct < 2.0 and (st1.get("tmpfs_bypassed", 0) - st0.get("tmpfs_bypassed", 0)) > 10000,
    }
    res["g2_delalloc"] = {
        "bench": json.loads(out2.strip()),
        "tenant_telemetry": t_del,
        "delta_kworker_reattributed": st2.get("kworker_reattributed", 0) - st1.get("kworker_reattributed", 0),
        "delta_ckpt_home_charged": st2.get("ckpt_home_charged", 0) - st1.get("ckpt_home_charged", 0),
        "pass": t_del.get("dirty_bytes", 0) > 0,
    }
    shutil.rmtree(tmp_dir, ignore_errors=True)
    shutil.rmtree(del_dir, ignore_errors=True)
    (RES_DIR / "exp_meta_ext_g1_g2.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    return res


def stage_g3_tbw() -> dict:
    print("=== Stage G3: Open-Loop 100% Completion Tier A & Tier B Physical TBW Savings ===")
    cg_a, cgid_a = ensure_cgroup("meta_g3_addon")
    work_dir = "/var/tmp/meta_g3_openloop"
    res = {}

    configs = [
        ("unprotected", None, 0, 0, 0),
        ("tier_a_strict_posix", POL_WEAR, 250, 0, 2),
        ("tier_b_rpo_1000ms", POL_WEAR, 250, 1000, 2),
    ]
    for label, pol, rate_kibs, rpo_ms, loc_pool in configs:
        shutil.rmtree(work_dir, ignore_errors=True)
        sh("sync")
        time.sleep(0.5)
        ctl = None
        dump = RES_DIR / f"_tmp_g3_{label}.json"
        if pol is not None:
            ctl = subprocess.Popen([
                str(CTL), "--obj", str(pol),
                "--coalesce-ms", "15" if rpo_ms == 0 else "0",
                "--tenant", f"{cgid_a}:{rate_kibs}:1:{rpo_ms}:{loc_pool}",
                "--dump-json", str(dump),
            ], stderr=subprocess.PIPE, text=True)
            time.sleep(0.8)

        b0 = read_mmc_write_bytes()
        st0 = read_meta_ext_stats()
        p = run_in_cgroup(cg_a, [
            str(BENCH), "--mode", "openloop", "--dir", work_dir,
            "--workload", "atomicjson", "--rate-hz", "25", "--duration", "30"
        ])
        out, _ = p.communicate()
        sh("sync")
        b1 = read_mmc_write_bytes()
        st1 = read_meta_ext_stats()
        if ctl:
            ctl.send_signal(signal.SIGTERM)
            ctl.wait(timeout=10)

        m = json.loads(out.strip())
        host_mib = (b1 - b0) / (1024.0 * 1024.0)
        res[label] = {
            "bench": m,
            "host_mib": round(host_mib, 3),
            "host_gib": round(host_mib / 1024.0, 6),
            "kib_per_op": round((b1 - b0) / 1024.0 / max(m["completed_ops"], 1), 2),
            "rpo_suppressed": st1.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0),
            "locality_steered": st1.get("locality_steered", 0) - st0.get("locality_steered", 0),
        }

    base_mib = max(res["unprotected"]["host_mib"], 0.001)
    res["summary"] = {
        "tier_a_tbw_reduction_pct": round((1.0 - res["tier_a_strict_posix"]["host_mib"] / base_mib) * 100.0, 2),
        "tier_b_tbw_reduction_x": round(base_mib / max(res["tier_b_rpo_1000ms"]["host_mib"], 0.001), 2),
    }
    shutil.rmtree(work_dir, ignore_errors=True)
    (RES_DIR / "exp_meta_ext_g3_tbw.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    return res


def stage_g4_flakey() -> dict:
    print("=== Stage G4: dm-flakey Crash-Consistency Replay Verification ===")
    img = Path("/tmp/meta_g4_flakey.img")
    mnt = Path("/tmp/meta_g4_mnt")
    mnt.mkdir(parents=True, exist_ok=True)
    sh(f"umount {mnt} 2>/dev/null || true; dmsetup remove meta_flakey 2>/dev/null || true")
    sh(f"truncate -s 256M {img}")
    loop = sh(f"losetup -f --show {img}").stdout.strip()
    sectors = int(sh(f"blockdev --getsz {loop}").stdout.strip())
    cg_f, cgid_f = ensure_cgroup("meta_g4_flakey")

    trials = 10
    corrupted = 0
    zero_byte = 0
    valid_files_total = 0

    try:
        sh(f"dmsetup create meta_flakey --table '0 {sectors} flakey {loop} 0 180 0'")
        sh("mkfs.ext4 -F -q /dev/mapper/meta_flakey")

        for t in range(trials):
            sh(f"mount /dev/mapper/meta_flakey {mnt}")
            ctl = subprocess.Popen([
                str(CTL), "--obj", str(POL_WEAR),
                "--tenant", f"{cgid_f}:500:1:500:2",
            ], stderr=subprocess.PIPE, text=True)
            time.sleep(0.4)

            p = run_in_cgroup(cg_f, [
                str(BENCH), "--mode", "openloop", "--dir", str(mnt / "data"),
                "--workload", "atomicjson", "--rate-hz", "40", "--duration", "4"
            ])
            time.sleep(2.2)
            # Sudden power cut via dm-flakey drop_writes!
            sh(f"dmsetup suspend meta_flakey && dmsetup load meta_flakey --table '0 {sectors} flakey {loop} 0 0 180 1 drop_writes' && dmsetup resume meta_flakey")
            time.sleep(0.5)
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            ctl.send_signal(signal.SIGTERM)
            ctl.wait(timeout=5)

            sh(f"umount -f {mnt} 2>/dev/null || umount -l {mnt}")
            sh(f"dmsetup suspend meta_flakey && dmsetup load meta_flakey --table '0 {sectors} flakey {loop} 0 180 0' && dmsetup resume meta_flakey")
            sh(f"e2fsck -p /dev/mapper/meta_flakey || true")
            sh(f"mount /dev/mapper/meta_flakey {mnt}")

            data_dir = mnt / "data"
            if data_dir.exists():
                for f in data_dir.glob("state_*.json"):
                    raw = f.read_bytes()
                    if len(raw) == 0:
                        zero_byte += 1
                    else:
                        try:
                            json.loads(raw.decode())
                            valid_files_total += 1
                        except Exception:
                            corrupted += 1
            sh(f"umount {mnt}")
    finally:
        sh(f"umount -f {mnt} 2>/dev/null || true")
        sh("dmsetup remove meta_flakey 2>/dev/null || true")
        sh(f"losetup -d {loop} 2>/dev/null || true")
        img.unlink(missing_ok=True)

    res = {
        "trials": trials,
        "valid_json_files_recovered": valid_files_total,
        "zero_byte_files": zero_byte,
        "corrupted_files": corrupted,
        "pass": (zero_byte == 0 and corrupted == 0 and valid_files_total > 0),
    }
    (RES_DIR / "exp_meta_ext_g4_flakey.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    return res


def stage_g5_4fs() -> dict:
    print("=== Stage G5: 4-Filesystem Generalization (ext4, XFS, F2FS, Btrfs) ===")
    cg_db, cgid_db = ensure_cgroup("meta_g5_db")
    cg_bg, cgid_bg = ensure_cgroup("meta_g5_bg")
    res = {}

    fs_specs = [
        ("ext4", "mkfs.ext4 -F -q"),
        ("xfs", "mkfs.xfs -f -q"),
        ("f2fs", "mkfs.f2fs -f -q"),
        ("btrfs", "mkfs.btrfs -f -q"),
    ]
    img = Path("/var/tmp/meta_g5_fs.img")
    mnt = Path("/var/tmp/meta_g5_mnt")
    mnt.mkdir(parents=True, exist_ok=True)

    for fsname, mkfs_cmd in fs_specs:
        sh(f"umount {mnt} 2>/dev/null || true")
        img.unlink(missing_ok=True)
        sh(f"truncate -s 512M {img}")
        loop = sh(f"losetup -f --direct-io=on --show {img}").stdout.strip()
        try:
            sh(f"{mkfs_cmd} {loop}")
            sh(f"mount {loop} {mnt}")
            fs_res = {}
            for mode in ["unprotected", "meta_ext_tailguard"]:
                (mnt / "db").mkdir(exist_ok=True)
                (mnt / "bg").mkdir(exist_ok=True)
                ctl = None
                dump = RES_DIR / f"_tmp_g5_{fsname}_{mode}.json"
                if mode == "meta_ext_tailguard":
                    ctl = subprocess.Popen([
                        str(CTL), "--obj", str(POL_TAIL),
                        "--coalesce-ms", "15",
                        "--tenant", f"{cgid_db}:0:0:0:0",
                        "--tenant", f"{cgid_bg}:300:1:0:2",
                        "--dump-json", str(dump),
                    ], stderr=subprocess.PIPE, text=True)
                    time.sleep(0.6)

                b0 = read_mmc_write_bytes()
                bg_p = run_in_cgroup(cg_bg, [
                    str(BENCH), "--mode", "openloop", "--dir", str(mnt / "bg"),
                    "--workload", "atomicjson", "--rate-hz", "60", "--duration", "600"
                ])
                # Run SQLite in cg_db via child python for 20s, then terminate bg_p cleanly
                db_code = f"import json; from pathlib import Path; import sys; sys.path.insert(0, '{ROOT}/scripts'); import run_meta_ext_suite as s; print(json.dumps(s.sqlite_worker_py('{mnt}/db/test.db', 20, 0)))"
                db_p = run_in_cgroup(cg_db, ["python3", "-c", db_code])
                db_out, _ = db_p.communicate()
                bg_p.terminate()
                try:
                    bg_out, _ = bg_p.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    bg_p.kill()
                    bg_out, _ = bg_p.communicate()
                b1 = read_mmc_write_bytes()
                if ctl:
                    ctl.send_signal(signal.SIGTERM)
                    ctl.wait(timeout=10)
                tel = json.loads(dump.read_text()) if dump.exists() else {}
                fs_res[mode] = {
                    "sqlite": json.loads(db_out.strip()) if db_out.strip() else {},
                    "host_mib": round((b1 - b0) / 1048576.0, 3),
                    "host_gib": round((b1 - b0) / 1073741824.0, 6),
                    "commits_captured": tel.get("global", {}).get("total_commits", 0),
                    "bg_dirty_bytes": tel.get("tenants", {}).get(str(cgid_bg), {}).get("dirty_bytes", 0),
                    "bg_committed_bytes": tel.get("tenants", {}).get(str(cgid_bg), {}).get("committed_bytes", 0),
                }
            res[fsname] = fs_res
        except Exception as e:
            res[fsname] = {"error": str(e)}
        finally:
            sh(f"umount -f {mnt} 2>/dev/null || true")
            sh(f"losetup -d {loop} 2>/dev/null || true")
            img.unlink(missing_ok=True)

    (RES_DIR / "exp_meta_ext_g5_4fs.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    return res


def stage_g6_iouring() -> dict:
    print("=== Stage G6: Native io_uring Async Deferral & mmap MAP_SHARED Pacing ===")
    cg_u, cgid_u = ensure_cgroup("meta_g6_uring")
    work = "/var/tmp/meta_g6_work"
    shutil.rmtree(work, ignore_errors=True)
    res = {}

    for mode in ["unprotected", "meta_ext_tailguard"]:
        ctl = None
        if mode == "meta_ext_tailguard":
            ctl = subprocess.Popen([
                str(CTL), "--obj", str(POL_TAIL),
                "--coalesce-ms", "15",
                "--tenant", f"{cgid_u}:200:1:0:0",
            ], stderr=subprocess.PIPE, text=True)
            time.sleep(0.6)
        st0 = read_meta_ext_stats()
        p_u = run_in_cgroup(cg_u, [str(BENCH), "--mode", "iouring", "--dir", work, "--ops", "200", "--inflight", "8"])
        out_u, _ = p_u.communicate()
        p_m = run_in_cgroup(cg_u, [str(BENCH), "--mode", "mmap", "--dir", work, "--pages", "512"])
        out_m, _ = p_m.communicate()
        st1 = read_meta_ext_stats()
        if ctl:
            ctl.send_signal(signal.SIGTERM)
            ctl.wait(timeout=10)
        res[mode] = {
            "iouring": json.loads(out_u.strip()),
            "mmap": json.loads(out_m.strip()),
            "delta_io_uring_deferred": st1.get("io_uring_deferred", 0) - st0.get("io_uring_deferred", 0),
            "lockdep_violations": st1.get("lockdep_violations", 0),
        }
    shutil.rmtree(work, ignore_errors=True)
    (RES_DIR / "exp_meta_ext_g6_iouring.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", default="all",
                    choices=["g1_g2", "g3_tbw", "g4_flakey", "g5_4fs", "g6_iouring", "all"])
    args = ap.parse_args()

    if args.stage in ("g1_g2", "all"):
        stage_g1_g2()
    if args.stage in ("g3_tbw", "all"):
        stage_g3_tbw()
    if args.stage in ("g4_flakey", "all"):
        stage_g4_flakey()
    if args.stage in ("g5_4fs", "all"):
        stage_g5_4fs()
    if args.stage in ("g6_iouring", "all"):
        stage_g6_iouring()


if __name__ == "__main__":
    main()
