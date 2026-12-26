#!/usr/bin/env python3
"""
run_meta_ext_extra.py — Intermittent SQLite (20 Hz), ext4 mount-option baselines
(min_batch_time=15000, fast_commit, data=writeback), dm-thin per-tenant isolation,
and 5-trial tmpfs fast-path latency audit.
"""
import json
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_meta_ext_suite as base
import run_meta_ext_baselines_and_soak as g7

RES_DIR = base.RES_DIR


def run_tmpfs_5trial() -> dict:
    cg_t, cgid_t = base.ensure_cgroup("meta_extra_tmpfs")
    tmp_dir = "/dev/shm/meta_extra_tmpfs"
    off_ops, on_ops, off_p50, on_p50 = [], [], [], []
    for _ in range(5):
        shutil.rmtree(tmp_dir, ignore_errors=True)
        out0, _ = base.run_in_cgroup(cg_t, [str(base.BENCH), "--mode", "tmpfs", "--dir", tmp_dir, "--ops", "50000"]).communicate()
        m0 = json.loads(out0.strip())
        off_ops.append(m0["ops_per_s"])
        off_p50.append(m0["p50_ns"])

    ctl = subprocess.Popen([
        str(base.CTL), "--obj", str(base.POL_TAIL),
        "--tenant", f"{cgid_t}:350:1:0:0",
    ], stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
    for _ in range(5):
        shutil.rmtree(tmp_dir, ignore_errors=True)
        out1, _ = base.run_in_cgroup(cg_t, [str(base.BENCH), "--mode", "tmpfs", "--dir", tmp_dir, "--ops", "50000"]).communicate()
        m1 = json.loads(out1.strip())
        on_ops.append(m1["ops_per_s"])
        on_p50.append(m1["p50_ns"])
    ctl.terminate()
    ctl.wait(timeout=5)
    shutil.rmtree(tmp_dir, ignore_errors=True)

    m_off = statistics.mean(off_ops)
    m_on = statistics.mean(on_ops)
    drop = (m_off - m_on) / m_off * 100.0
    p50_delta_per_vfs_call = (statistics.mean(on_p50) - statistics.mean(off_p50)) / 3.0
    return {
        "trials": 5,
        "off_ops_s_mean": round(m_off, 1),
        "on_ops_s_mean": round(m_on, 1),
        "drop_pct": round(drop, 3),
        "off_p50_ns": round(statistics.mean(off_p50), 1),
        "on_p50_ns": round(statistics.mean(on_p50), 1),
        "per_vfs_call_delta_ns": round(p50_delta_per_vfs_call, 1),
    }


def run_intermittent_20hz() -> dict:
    work = Path("/var/tmp/meta_extra_intermittent")
    out = {}
    for name, kw in [
        ("unprotected_20hz", dict(sqlite_hz=20)),
        ("iomax_wiops_20hz", dict(sqlite_hz=20, io_max_wbps=350 * 1024, io_max_wiops=20)),
        ("iocost_flushiops_20hz", dict(sqlite_hz=20, use_iocost=True)),
        ("meta_ext_tailguard_20hz", dict(sqlite_hz=20, policy_obj=base.POL_TAIL, coalesce_ms=15, loc_pool=2)),
        ("meta_ext_wearbudget_tierb_20hz", dict(sqlite_hz=20, policy_obj=base.POL_WEAR, dev_rate_kibs=1200, coalesce_ms=0, rpo_ms=1000, loc_pool=2)),
    ]:
        print(f"  -> Intermittent 20Hz: {name}")
        out[name] = g7.run_mixed_4tenant(name, work, 30, **kw)
    shutil.rmtree(work, ignore_errors=True)
    return out


def run_ext4_mounts() -> dict:
    img = Path("/var/tmp/meta_extra_ext4.img")
    mnt = Path("/var/tmp/meta_extra_mnt")
    mnt.mkdir(parents=True, exist_ok=True)
    cg_db, _ = base.ensure_cgroup("meta_ex_db")
    cg_bg, _ = base.ensure_cgroup("meta_ex_bg")
    out = {}

    specs = [
        ("ext4_default", "-F -q", "defaults"),
        ("ext4_min_batch_15ms", "-F -q", "min_batch_time=15000"),
        ("ext4_fast_commit", "-F -q -O fast_commit", "defaults"),
        ("ext4_data_writeback", "-F -q", "data=writeback"),
    ]
    for name, mkopts, mntopts in specs:
        base.sh(f"umount {mnt} 2>/dev/null || true")
        img.unlink(missing_ok=True)
        base.sh(f"truncate -s 512M {img}")
        loop = base.sh(f"losetup -f --direct-io=on --show {img}").stdout.strip()
        try:
            base.sh(f"mkfs.ext4 {mkopts} {loop}")
            base.sh(f"mount -o {mntopts} {loop} {mnt}")
            (mnt / "db").mkdir()
            (mnt / "bg").mkdir()
            base.sh("sync")
            b0 = base.read_mmc_write_bytes()
            p_bg = base.run_in_cgroup(cg_bg, [
                str(base.BENCH), "--mode", "openloop", "--dir", str(mnt / "bg"),
                "--workload", "atomicjson", "--rate-hz", "60", "--duration", "300"
            ])
            db_code = f"import json, sys; sys.path.insert(0, '{base.ROOT}/scripts'); import run_meta_ext_suite as s; print(json.dumps(s.sqlite_worker_py('{mnt}/db/app.db', 20, 0)))"
            p_db = base.run_in_cgroup(cg_db, ["python3", "-c", db_code])
            db_out, _ = p_db.communicate()
            p_bg.terminate()
            try:
                p_bg.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p_bg.kill()
            base.sh("sync")
            b1 = base.read_mmc_write_bytes()
            host_mib = (b1 - b0) / 1048576.0
            out[name] = {
                "sqlite": json.loads(db_out.strip()) if db_out.strip() else {},
                "host_mib": round(host_mib, 3),
                "host_gib": round(host_mib / 1024.0, 6),
                "host_mibs": round(host_mib / 20.0, 3),
            }
            print(f"  -> {name}: SQLite TPS={out[name]['sqlite'].get('tps')} P99={out[name]['sqlite'].get('p99_ms')}ms Host={out[name]['host_mibs']} MiB/s")
        except Exception as e:
            out[name] = {"error": str(e)}
        finally:
            base.sh(f"umount -f {mnt} 2>/dev/null || true")
            base.sh(f"losetup -d {loop} 2>/dev/null || true")
            img.unlink(missing_ok=True)
    return out


def main():
    res = {
        "tmpfs_5trial": run_tmpfs_5trial(),
        "intermittent_20hz": run_intermittent_20hz(),
        "ext4_mount_baselines": run_ext4_mounts(),
    }
    p = RES_DIR / "exp_meta_ext_extra.json"
    p.write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
