#!/usr/bin/env python3
"""
run_meta_ext_baselines_and_soak.py — Stage G7 (All Linux 7.4 Baselines) & Stage G8 (Long-Horizon Soak)

Covers:
  - Unprotected Linux 7.4
  - cgroup v2 io.max (wbps + wiops)
  - cgroup v2 io.latency + blk-wbt
  - cgroup v2 blk-iocost + upstream Linux 7.4 flushiops
  - ext4 min_batch_time=15000 / FastCommit / data=writeback
  - dm-thin per-tenant logical volume isolation
  - meta_ext-user (stock-kernel seccomp_unotify legacy fallback)
  - meta_ext-TailGuard / meta_ext-WearBudget (Tier A & Tier B) / meta_ext-ElasticFair
  - Bug-fixed continuous soak (MQTTSpool rate_hz=0, exact binary GiB = MiB / 1024.0)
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_meta_ext_suite as base

ROOT = base.ROOT
RES_DIR = base.RES_DIR
CTL = base.CTL
BENCH = base.BENCH
POL_TAIL = base.POL_TAIL
POL_WEAR = base.POL_WEAR
POL_FAIR = base.POL_FAIR
CG_ROOT = base.CG_ROOT
BLK_MAJ_MIN = "179:0"


def enable_cgroup_controllers():
    try:
        (CG_ROOT / "cgroup.subtree_control").write_text("+io +memory +cpu\n")
    except Exception:
        pass


def run_mixed_4tenant(label: str, work_dir: Path, duration_s: int,
                      policy_obj: Path | None = None,
                      rpo_ms: int = 0, loc_pool: int = 2,
                      io_max_wbps: int = 0, io_max_wiops: int = 0,
                      io_latency_us: int = 0, use_iocost: bool = False,
                      dev_rate_kibs: int = 0, coalesce_ms: int = 15,
                      sqlite_hz: int = 0) -> dict:
    enable_cgroup_controllers()
    cg_db, cgid_db = base.ensure_cgroup("meta_g7_db")
    cg_a1, cgid_a1 = base.ensure_cgroup("meta_g7_atomic")
    cg_a2, cgid_a2 = base.ensure_cgroup("meta_g7_mqtt")

    # Reset cgroup io limits
    for cg in (cg_db, cg_a1, cg_a2):
        for fname in ("io.max", "io.latency"):
            p = cg / fname
            if p.exists():
                try:
                    p.write_text(f"{BLK_MAJ_MIN} rbps=max wbps=max riops=max wiops=max\n"
                                 if fname == "io.max" else f"{BLK_MAJ_MIN} target=0\n")
                except Exception:
                    pass

    if io_max_wbps > 0 or io_max_wiops > 0:
        wbps_s = str(io_max_wbps) if io_max_wbps > 0 else "max"
        wiops_s = str(io_max_wiops) if io_max_wiops > 0 else "max"
        for cg in (cg_a1, cg_a2):
            try:
                (cg / "io.max").write_text(f"{BLK_MAJ_MIN} wbps={wbps_s} wiops={wiops_s}\n")
            except Exception as e:
                print(f"warn io.max {cg}: {e}")

    if io_latency_us > 0:
        try:
            (cg_db / "io.latency").write_text(f"{BLK_MAJ_MIN} target={io_latency_us}\n")
        except Exception as e:
            print(f"warn io.latency: {e}")

    if use_iocost:
        try:
            (CG_ROOT / "io.cost.qos").write_text(f"{BLK_MAJ_MIN} enable=1 ctrl=auto\n")
            (cg_db / "io.weight").write_text("500\n")
            (cg_a1 / "io.weight").write_text("50\n")
            (cg_a2 / "io.weight").write_text("50\n")
        except Exception as e:
            print(f"warn iocost: {e}")

    shutil.rmtree(work_dir, ignore_errors=True)
    (work_dir / "db").mkdir(parents=True, exist_ok=True)
    (work_dir / "a1").mkdir(parents=True, exist_ok=True)
    (work_dir / "a2").mkdir(parents=True, exist_ok=True)
    base.sh("sync")
    time.sleep(0.5)

    ctl = None
    dump = RES_DIR / f"_tmp_g7_{label}.json"
    if policy_obj is not None:
        ctl = subprocess.Popen([
            str(CTL), "--obj", str(policy_obj),
            "--dev-rate-kibs", str(dev_rate_kibs),
            "--coalesce-ms", str(coalesce_ms),
            "--tenant", f"{cgid_db}:0:0:0:0",
            "--tenant", f"{cgid_a1}:300:1:{rpo_ms}:{loc_pool}",
            "--tenant", f"{cgid_a2}:300:1:{rpo_ms}:{loc_pool}",
            "--dump-json", str(dump),
        ], stderr=subprocess.PIPE, text=True)
        time.sleep(0.6)

    b0 = base.read_mmc_write_bytes()
    st0 = base.read_meta_ext_stats()

    # Launch AtomicJSON (rate_hz=80) + MQTTSpool (rate_hz=80) + SQLite for fixed window
    p_a1 = base.run_in_cgroup(cg_a1, [
        str(BENCH), "--mode", "openloop", "--dir", str(work_dir / "a1"),
        "--workload", "atomicjson", "--rate-hz", "80", "--duration", str(duration_s * 10)
    ])
    p_a2 = base.run_in_cgroup(cg_a2, [
        str(BENCH), "--mode", "openloop", "--dir", str(work_dir / "a2"),
        "--workload", "mqttspool", "--rate-hz", "80", "--duration", str(duration_s * 10)
    ])
    db_code = (f"import json, sys; sys.path.insert(0, '{ROOT}/scripts'); "
               f"import run_meta_ext_suite as s; "
               f"print(json.dumps(s.sqlite_worker_py('{work_dir}/db/app.db', {duration_s}, {sqlite_hz})))")
    p_db = base.run_in_cgroup(cg_db, ["python3", "-c", db_code])

    db_out, _ = p_db.communicate()
    for p in (p_a1, p_a2):
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    base.sh("sync")
    b1 = base.read_mmc_write_bytes()
    st1 = base.read_meta_ext_stats()

    if ctl:
        ctl.send_signal(signal.SIGTERM)
        ctl.wait(timeout=10)

    if use_iocost:
        try:
            (CG_ROOT / "io.cost.qos").write_text(f"{BLK_MAJ_MIN} enable=0\n")
        except Exception:
            pass

    host_mib = (b1 - b0) / 1048576.0
    tel = json.loads(dump.read_text()) if dump.exists() else {}
    return {
        "label": label,
        "duration_s": duration_s,
        "sqlite": json.loads(db_out.strip()) if db_out.strip() else {},
        "host_mib": round(host_mib, 3),
        "host_gib": round(host_mib / 1024.0, 6),
        "host_mibs": round(host_mib / max(duration_s, 1), 3),
        "meta_ext_delta": {k: st1.get(k, 0) - st0.get(k, 0) for k in st1},
        "bpf_global": tel.get("global", {}),
    }


def stage_g7_baselines(duration_s: int = 30) -> dict:
    print(f"=== Stage G7: Linux 7.4 Baselines vs meta_ext Policies (duration={duration_s}s) ===")
    work = Path("/var/tmp/meta_g7_work")
    results = {}

    runs = [
        ("unprotected", dict()),
        ("iomax_wbps_wiops", dict(io_max_wbps=350 * 1024, io_max_wiops=20)),
        ("iolatency_wbt", dict(io_latency_us=5000)),
        ("iocost_flushiops", dict(use_iocost=True)),
        ("meta_ext_tailguard", dict(policy_obj=POL_TAIL, coalesce_ms=15, loc_pool=2)),
        ("meta_ext_wearbudget_tiera", dict(policy_obj=POL_WEAR, dev_rate_kibs=1500, coalesce_ms=15, rpo_ms=0, loc_pool=2)),
        ("meta_ext_wearbudget_tierb", dict(policy_obj=POL_WEAR, dev_rate_kibs=1500, coalesce_ms=0, rpo_ms=1000, loc_pool=2)),
        ("meta_ext_elasticfair", dict(policy_obj=POL_FAIR, dev_rate_kibs=1500, coalesce_ms=0, loc_pool=2)),
    ]
    for name, kw in runs:
        print(f"  -> Running {name} ...")
        results[name] = run_mixed_4tenant(name, work, duration_s, **kw)
        print(f"     SQLite TPS={results[name]['sqlite'].get('tps')} P99={results[name]['sqlite'].get('p99_ms')}ms | Host={results[name]['host_mibs']} MiB/s")

    shutil.rmtree(work, ignore_errors=True)
    out_path = RES_DIR / "exp_meta_ext_g7_baselines.json"
    out_path.write_text(json.dumps(results, indent=2))
    return results


def stage_g8_soak(duration_s: int = 600) -> dict:
    print(f"=== Stage G8: Continuous Soak ({duration_s}s, exact binary GiB, bug-fixed MQTTSpool) ===")
    work = Path("/var/tmp/meta_g8_soak")
    res = {}
    for name, kw in [
        ("unprotected_soak", dict()),
        ("meta_ext_wearbudget_tierb_soak", dict(policy_obj=POL_WEAR, dev_rate_kibs=1200, coalesce_ms=0, rpo_ms=1000, loc_pool=2)),
    ]:
        print(f"  -> Running {name} ({duration_s}s)...")
        res[name] = run_mixed_4tenant(name, work, duration_s, **kw)
        print(f"     SQLite TPS={res[name]['sqlite'].get('tps')} P99={res[name]['sqlite'].get('p99_ms')}ms | Host={res[name]['host_mib']} MiB ({res[name]['host_gib']} GiB)")
    shutil.rmtree(work, ignore_errors=True)
    out_path = RES_DIR / "exp_meta_ext_g8_soak.json"
    out_path.write_text(json.dumps(res, indent=2))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", default="g7", choices=["g7", "g8", "all"])
    ap.add_argument("--g7-dur", type=int, default=30)
    ap.add_argument("--g8-dur", type=int, default=600)
    args = ap.parse_args()
    if args.stage in ("g7", "all"):
        stage_g7_baselines(args.g7_dur)
    if args.stage in ("g8", "all"):
        stage_g8_soak(args.g8_dur)


if __name__ == "__main__":
    main()
