#!/usr/bin/env python3
"""
run_sosp_bestpaper_x86.py — SOSP Best-Paper Steady-State x86_64 Verification Suite (v15)

SAFETY:
  - Operates strictly inside /nvme_ssd_hint/meta_ext_v15_tmp and /mnt_ssd_hint/meta_ext_v15_tmp.
  - Restores CPU0 scaling_governor, unmounts all temporary loop mounts, detaches loop devices,
    and removes all temporary directories inside try/finally blocks.
  - Reuses verified helpers from run_x86_v10_symmetry.py when present on the x86_64 host,
    with identical self-contained fallbacks.

Sections:
  Sec 1: 60s SLC-exhaustion preconditioning + n=5 x 30s interleaved Native Zero-Loop SATA
         (/dev/sda, Samsung 870 EVO) across linux, iomax_w20, meta_ext_tailguard, meta_ext_rpo_500ms
         with mean/SD/95% CI, Shapiro-Wilk normality, Welch t-test, and exact Mann-Whitney U.
  Sec 2: scaling_governor=performance pinned P-core 0 (taskset -c 0) tmpfs fdatasync (n=5 x 50,000),
         pass oracle: sd < 25 ns AND |delta_ns| < 15 ns.
  Sec 3: 30s continuous 4-thread ext4 AtomicJSON RPO storm (rpo_ms=500, rate=2000, dev_cap=4000),
         pass oracle: rpo_suppressed > 1000 AND prov_outstanding_bytes < 262144 (< 256 KiB).
  Sec 4: Unsupported mount telemetry guard (ext4 -o data=writeback and ext2), 50 fsyncs each
         under bpf_wearbudget.bpf.o (rpo_ms=500), pass oracle: rpo_suppressed == 0 on both mounts.
"""
import argparse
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

from scipy import stats as sp_stats

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
BPF_DIR = REPO_ROOT / "Warewall-code" / "meta_ext_bpf"
CTL_BIN = BPF_DIR / "meta_ext_ctl"

NVME_TMP = Path("/nvme_ssd_hint/meta_ext_v15_tmp")
SATA_TMP = Path("/mnt_ssd_hint/meta_ext_v15_tmp")
OUT_JSON = REPO_ROOT / "Warewall-code" / "results" / "v9.0_frozen" / "exp_sosp_bestpaper_x86_v15.json"

# Reuse verified helpers from run_x86_v10_symmetry.py if present on the x86_64 host
sys.path.insert(0, str(SCRIPT_DIR))
try:
    import run_x86_v10_symmetry as sym_helpers
except ImportError:
    sym_helpers = None


def sh(cmd, check=True, timeout=600):
    if sym_helpers is not None and hasattr(sym_helpers, "sh"):
        return sym_helpers.sh(cmd, check=check, timeout=timeout)
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()


def ensure_cg(name):
    if sym_helpers is not None and hasattr(sym_helpers, "ensure_cg"):
        return sym_helpers.ensure_cg(name)
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return str(p), p.stat().st_ino


def remove_cg(cg_path):
    try:
        os.rmdir(cg_path)
    except OSError:
        pass


def set_iomax(cg_path, dev_maj_min, wiops=0, wbps=0):
    if sym_helpers is not None and hasattr(sym_helpers, "set_iomax"):
        return sym_helpers.set_iomax(cg_path, dev_maj_min, wiops=wiops, wbps=wbps)
    if wiops == 0 and wbps == 0:
        val = f"{dev_maj_min} rbps=max wbps=max riops=max wiops=max"
    else:
        w_s = str(wbps) if wbps > 0 else "max"
        i_s = str(wiops) if wiops > 0 else "max"
        val = f"{dev_maj_min} wbps={w_s} wiops={i_s}"
    with open(f"{cg_path}/io.max", "w") as f:
        f.write(val + "\n")


def dev_maj_min(dev_path="/dev/sda"):
    rdev = os.stat(dev_path).st_rdev
    return f"{os.major(rdev)}:{os.minor(rdev)}"


def dev_write_bytes(dev_name="sda"):
    with open(f"/sys/block/{dev_name}/stat") as f:
        return int(f.read().split()[6]) * 512


def start_ctl(obj, tenants, coalesce_ms=1, slo_ms=1, dev_cap_kibs=0, dump=None):
    cmd = [
        str(CTL_BIN),
        "--obj", str(BPF_DIR / obj),
        "--coalesce-ms", str(coalesce_ms),
        "--target-slo-ms", str(slo_ms),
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
        raise RuntimeError(f"meta_ext_ctl exited early ({obj}): {o}\n{e}")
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


def dmesg_warn_count():
    out = sh("dmesg | grep -iE 'WARNING:|BUG:|Oops:|lockdep|sleeping function' | wc -l", check=False)
    return int(out.strip() or "0")


def summarize_samples(vals):
    n = len(vals)
    mean = statistics.mean(vals) if n else 0.0
    sd = statistics.stdev(vals) if n > 1 else 0.0
    ci95 = float(sp_stats.t.ppf(0.975, df=n - 1) * sd / math.sqrt(n)) if n > 1 else 0.0
    shapiro_p = None
    if n >= 3:
        try:
            if sd == 0.0:
                shapiro_p = 1.0
            else:
                _, sp_p = sp_stats.shapiro(vals)
                shapiro_p = round(float(sp_p), 6)
        except Exception:
            shapiro_p = None
    return {
        "n": n,
        "mean": round(mean, 3),
        "sd": round(sd, 3),
        "ci95": round(ci95, 3),
        "shapiro_wilk_p": shapiro_p,
        "raw": [round(float(x), 3) for x in vals],
    }


def compare_pair(a_vals, b_vals):
    wt = sp_stats.ttest_ind(a_vals, b_vals, equal_var=False)
    mw = sp_stats.mannwhitneyu(a_vals, b_vals, alternative="two-sided", method="exact")
    return {
        "welch_t": round(float(wt.statistic), 4),
        "welch_p": float(wt.pvalue),
        "mann_whitney_u": float(mw.statistic),
        "mann_whitney_exact_p": float(mw.pvalue),
        "mann_whitney_method": "exact",
    }


def spawn_sqlite_wal(db_path, cg_path, dur_s):
    code = f"""
import json, os, sqlite3, time
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()))
conn = sqlite3.connect({str(db_path)!r}, timeout=30.0)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE IF NOT EXISTS kv (k INTEGER PRIMARY KEY, v TEXT);")
conn.commit()
payload = "S" * 256
for i in range(64):
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (i, payload))
    conn.commit()
lats = []
t0_all = time.monotonic()
end_t = t0_all + {float(dur_s)}
idx = 0
while True:
    t0 = time.monotonic()
    if t0 >= end_t:
        break
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (idx & 1023, payload))
    conn.commit()
    lats.append((time.monotonic() - t0) * 1000.0)
    idx += 1
elapsed = time.monotonic() - t0_all
conn.close()
lats.sort()
n = len(lats)
print(json.dumps({{
    "tx": n,
    "tps": round(n / max(elapsed, 1e-6), 2),
    "p50_ms": round(lats[n // 2], 3) if n else 0.0,
    "p99_ms": round(lats[int(n * 0.99)], 3) if n else 0.0,
}}))
"""
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def spawn_bg_storm(work_dir, cg_path, kind, dur_s, n_threads=1):
    code = f"""
import json, os, threading, time
with open({cg_path!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()))
stop_at = time.monotonic() + {float(dur_s)}
counts = [0] * {int(n_threads)}
payload = b'{{"ts":1234567890,"val":42,"pad":"' + b'A'*960 + b'"}}'
mqtt_payload = b'M' * 256

def run_t(tid):
    d = os.path.join({str(work_dir)!r}, f"t{{tid}}")
    os.makedirs(d, exist_ok=True)
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    n = 0
    if {kind!r} == "atomicjson":
        tmp_p = os.path.join(d, "state.tmp")
        dst_p = os.path.join(d, "state.json")
        while time.monotonic() < stop_at:
            fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.write(fd, payload)
            os.fsync(fd)
            os.close(fd)
            os.replace(tmp_p, dst_p)
            os.fsync(dfd)
            n += 1
    else:
        while time.monotonic() < stop_at:
            fp = os.path.join(d, f"msg_{{n & 63}}.q")
            fd = os.open(fp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.write(fd, mqtt_payload)
            os.fsync(fd)
            os.close(fd)
            os.unlink(fp)
            n += 1
    os.close(dfd)
    counts[tid] = n

ts = [threading.Thread(target=run_t, args=(i,)) for i in range({int(n_threads)})]
for t in ts: t.start()
for t in ts: t.join()
print(json.dumps({{"ops": sum(counts), "per_thread": counts}}))
"""
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


# =====================================================================
# Sec 1: 60s SLC Exhaustion + n=5 x 30s Interleaved Native Zero-Loop SATA
# =====================================================================
def run_sec1_sata_steady_state(precond_s=60, trials=5, dur_s=30):
    print(f"\n=== [Sec 1] {precond_s}s SLC Exhaustion + n={trials} x {dur_s}s Interleaved Native Zero-Loop SATA ===")
    sec_dir = SATA_TMP / "sec1_sata"
    cg_fg, cid_fg = ensure_cg("v15_s1_fg")
    cg_b1, cid_b1 = ensure_cg("v15_s1_bg1")
    cg_b2, cid_b2 = ensure_cg("v15_s1_bg2")
    sda_mm = dev_maj_min("/dev/sda")
    modes = ["linux", "iomax_w20", "meta_ext_tailguard", "meta_ext_rpo_500ms"]
    raw = {m: {"tps": [], "p99_ms": [], "bg_ops_s": [], "host_mibs": []} for m in modes}

    try:
        shutil.rmtree(sec_dir, ignore_errors=True)
        (sec_dir / "precond").mkdir(parents=True)
        (sec_dir / "bg1").mkdir(parents=True)
        (sec_dir / "bg2").mkdir(parents=True)

        # 60s 4-thread SLC exhaustion preconditioning + SQLite warm-up
        print(f"  Preconditioning Samsung 870 EVO (/dev/sda) for {precond_s}s (4-thread storm + SQLite)...")
        p_pre_bg = spawn_bg_storm(sec_dir / "precond", cg_b1, "atomicjson", precond_s, n_threads=4)
        p_pre_db = spawn_sqlite_wal(sec_dir / "precond_wal.db", cg_fg, precond_s)
        p_pre_bg.communicate(timeout=precond_s + 60)
        p_pre_db.communicate(timeout=precond_s + 60)
        sh("sync")
        shutil.rmtree(sec_dir / "precond", ignore_errors=True)
        time.sleep(1.0)

        for tr in range(trials):
            order = modes[tr % len(modes):] + modes[:tr % len(modes)]
            for mode in order:
                set_iomax(cg_b1, sda_mm, 0, 0)
                set_iomax(cg_b2, sda_mm, 0, 0)
                shutil.rmtree(sec_dir / "bg1", ignore_errors=True)
                shutil.rmtree(sec_dir / "bg2", ignore_errors=True)
                (sec_dir / "bg1").mkdir(parents=True)
                (sec_dir / "bg2").mkdir(parents=True)

                ctl = None
                if mode == "iomax_w20":
                    set_iomax(cg_b1, sda_mm, wiops=20, wbps=358400)
                    set_iomax(cg_b2, sda_mm, wiops=20, wbps=358400)
                elif mode == "meta_ext_tailguard":
                    ctl = start_ctl(
                        "bpf_tailguard.bpf.o",
                        [f"{cid_fg}:0:0:0:0", f"{cid_b1}:350:1:1:0:2", f"{cid_b2}:350:1:1:0:2"],
                        coalesce_ms=2,
                    )
                elif mode == "meta_ext_rpo_500ms":
                    ctl = start_ctl(
                        "bpf_wearbudget.bpf.o",
                        [f"{cid_fg}:0:0:0:0", f"{cid_b1}:350:1:3:500:2", f"{cid_b2}:350:1:3:500:2"],
                        coalesce_ms=0,
                        dev_cap_kibs=2000,
                    )

                sh("sync")
                b0 = dev_write_bytes("sda")
                p_b1 = spawn_bg_storm(sec_dir / "bg1", cg_b1, "atomicjson", dur_s, n_threads=1)
                p_b2 = spawn_bg_storm(sec_dir / "bg2", cg_b2, "mqttspool", dur_s, n_threads=1)
                p_db = spawn_sqlite_wal(sec_dir / f"sata_{mode}.db", cg_fg, dur_s)

                o_db, _ = p_db.communicate(timeout=dur_s + 60)
                o_b1, _ = p_b1.communicate(timeout=dur_s + 60)
                o_b2, _ = p_b2.communicate(timeout=dur_s + 60)
                sh("sync")
                b1 = dev_write_bytes("sda")
                stop_ctl(ctl)

                db_j = json.loads(o_db.strip().splitlines()[-1])
                bg_ops = json.loads(o_b1.strip().splitlines()[-1])["ops"] + json.loads(o_b2.strip().splitlines()[-1])["ops"]
                bg_s = round(bg_ops / dur_s, 2)
                host_mibs = round((b1 - b0) / 1048576.0 / dur_s, 3)

                raw[mode]["tps"].append(db_j["tps"])
                raw[mode]["p99_ms"].append(db_j["p99_ms"])
                raw[mode]["bg_ops_s"].append(bg_s)
                raw[mode]["host_mibs"].append(host_mibs)
                print(f"  [tr={tr}] {mode:20s}: TPS={db_j['tps']:6.1f}, P99={db_j['p99_ms']:5.2f}ms, bg={bg_s:6.1f}/s, host={host_mibs:.2f} MiB/s")
    finally:
        set_iomax(cg_b1, sda_mm, 0, 0)
        set_iomax(cg_b2, sda_mm, 0, 0)
        shutil.rmtree(sec_dir, ignore_errors=True)
        for c in (cg_fg, cg_b1, cg_b2):
            remove_cg(c)

    summary = {m: {k: summarize_samples(raw[m][k]) for k in ("tps", "p99_ms", "bg_ops_s", "host_mibs")} for m in modes}
    stats_tests = {
        "tailguard_vs_linux_tps": compare_pair(raw["meta_ext_tailguard"]["tps"], raw["linux"]["tps"]),
        "tailguard_vs_linux_p99": compare_pair(raw["meta_ext_tailguard"]["p99_ms"], raw["linux"]["p99_ms"]),
        "rpo_vs_linux_tps": compare_pair(raw["meta_ext_rpo_500ms"]["tps"], raw["linux"]["tps"]),
        "rpo_vs_linux_p99": compare_pair(raw["meta_ext_rpo_500ms"]["p99_ms"], raw["linux"]["p99_ms"]),
        "rpo_vs_iomax_bg_ops_s": compare_pair(raw["meta_ext_rpo_500ms"]["bg_ops_s"], raw["iomax_w20"]["bg_ops_s"]),
    }
    return {"precond_s": precond_s, "trials": trials, "dur_s": dur_s, "summary": summary, "statistical_tests": stats_tests}


# =====================================================================
# Sec 2: scaling_governor=performance Pinned P-Core 0 tmpfs fdatasync
# =====================================================================
def run_sec2_pcore_tmpfs(trials=5, n_calls=50000):
    print(f"\n=== [Sec 2] P-Core 0 (performance governor) tmpfs fdatasync (n={trials} x {n_calls}) ===")
    gov_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    orig_gov = gov_path.read_text().strip() if gov_path.exists() else None
    tmpfs_file = Path("/dev/shm/meta_ext_v15_pcore_fdatasync.dat")
    c_src = Path("/tmp/v15_tmpfs_fdatasync.c")
    c_bin = Path("/tmp/v15_tmpfs_fdatasync")
    cg, cid = ensure_cg("v15_s2_tmpfs")

    c_src.write_text(r"""
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int n = (argc > 2) ? atoi(argv[2]) : 50000;
    int fd = open(argv[1], O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    if (write(fd, "x", 1) != 1) return 3;
    for (int i = 0; i < 1000; i++) fdatasync(fd);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
    for (int i = 0; i < n; i++) fdatasync(fd);
    clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
    close(fd);
    double ns = ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / (double)n;
    printf("%.3f\n", ns);
    return 0;
}
""")
    sh(f"gcc -O2 {c_src} -o {c_bin}")

    base_ns = []
    meta_ns = []
    try:
        if orig_gov is not None:
            gov_path.write_text("performance\n")
            time.sleep(0.2)

        for tr in range(trials):
            # Interleave order
            pair = [("base", False), ("meta", True)] if (tr % 2 == 0) else [("meta", True), ("base", False)]
            for tag, with_meta in pair:
                ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:0:0:0:0"]) if with_meta else None
                try:
                    out = sh(f"taskset -c 0 {c_bin} {tmpfs_file} {n_calls}")
                    val = float(out.strip())
                    if with_meta:
                        meta_ns.append(val)
                    else:
                        base_ns.append(val)
                finally:
                    stop_ctl(ctl)
            print(f"  [tr={tr}] base={base_ns[-1]:.2f} ns, meta_ext={meta_ns[-1]:.2f} ns, delta={meta_ns[-1]-base_ns[-1]:+.2f} ns")
    finally:
        if orig_gov is not None:
            try:
                gov_path.write_text(orig_gov + "\n")
            except OSError:
                pass
        tmpfs_file.unlink(missing_ok=True)
        c_src.unlink(missing_ok=True)
        c_bin.unlink(missing_ok=True)
        remove_cg(cg)

    b_sum = summarize_samples(base_ns)
    m_sum = summarize_samples(meta_ns)
    delta_ns = round(m_sum["mean"] - b_sum["mean"], 3)
    passed = (b_sum["sd"] < 25.0 and m_sum["sd"] < 25.0 and abs(delta_ns) < 15.0)
    res = {
        "orig_governor": orig_gov,
        "base_ns": b_sum,
        "meta_ext_ns": m_sum,
        "delta_ns": delta_ns,
        "statistical_tests": compare_pair(meta_ns, base_ns),
        "pass": passed,
    }
    print(f"  Sec 2 PASS={passed} (base_sd={b_sum['sd']}, meta_sd={m_sum['sd']}, delta={delta_ns:+.2f} ns)")
    return res


# =====================================================================
# Sec 3: 30s Continuous ext4 RPO prov_outstanding Verification
# =====================================================================
def run_sec3_ext4_rpo_30s(dur_s=30):
    print(f"\n=== [Sec 3] {dur_s}s Continuous 4-Thread ext4 RPO prov_outstanding Check ===")
    sec_dir = SATA_TMP / "sec3_rpo"
    dump_p = SATA_TMP / "sec3_rpo_dump.json"
    cg, cid = ensure_cg("v15_s3_rpo")
    ctl = None
    try:
        shutil.rmtree(sec_dir, ignore_errors=True)
        sec_dir.mkdir(parents=True)
        dump_p.unlink(missing_ok=True)

        ctl = start_ctl(
            "bpf_wearbudget.bpf.o",
            [f"{cid}:2000:1:3:500:2"],
            coalesce_ms=0,
            dev_cap_kibs=4000,
            dump=dump_p,
        )
        p_bg = spawn_bg_storm(sec_dir, cg, "atomicjson", dur_s, n_threads=4)
        o_bg, _ = p_bg.communicate(timeout=dur_s + 60)
        ops_info = json.loads(o_bg.strip().splitlines()[-1])
        stop_ctl(ctl)
        ctl = None

        dump = json.loads(dump_p.read_text())
        t = [x for x in dump.get("tenants", []) if int(x.get("cgid", 0)) == cid][0]
        rpo_sup = int(t.get("rpo_suppressed", 0))
        prov_out = int(t.get("prov_outstanding", 0))
        passed = (rpo_sup > 1000 and prov_out < 262144)
        res = {
            "duration_s": dur_s,
            "total_ops": ops_info["ops"],
            "rpo_suppressed": rpo_sup,
            "prov_outstanding_bytes": prov_out,
            "prov_outstanding_kib": round(prov_out / 1024.0, 2),
            "dirty_bytes": int(t.get("dirty_bytes", 0)),
            "committed_bytes": int(t.get("committed_bytes", 0)),
            "ckpt_home_bytes": int(t.get("ckpt_home_bytes", 0)),
            "pass": passed,
        }
        print(f"  Sec 3 PASS={passed} (ops={ops_info['ops']}, rpo_sup={rpo_sup}, prov_out={prov_out} B / {prov_out/1024.0:.2f} KiB)")
        return res
    finally:
        stop_ctl(ctl)
        shutil.rmtree(sec_dir, ignore_errors=True)
        dump_p.unlink(missing_ok=True)
        remove_cg(cg)


# =====================================================================
# Sec 4: Unsupported Mounts (ext4 data=writeback & ext2) RPO Guard
# =====================================================================
def run_sec4_unsupported_rpo_mounts():
    print("\n=== [Sec 4] Unsupported Mounts (ext4 data=writeback & ext2) META_FL_RPO_UNSUPPORTED Guard ===")
    sec_dir = NVME_TMP / "sec4_unsupported"
    cg, cid = ensure_cg("v15_s4_unsup")
    results = {}

    cases = [
        ("ext4_writeback", "mkfs.ext4 -q -F", "data=writeback"),
        ("ext2", "mkfs.ext2 -q -F", "defaults"),
    ]
    try:
        shutil.rmtree(sec_dir, ignore_errors=True)
        sec_dir.mkdir(parents=True)

        for name, mkfs_cmd, mount_opts in cases:
            img = sec_dir / f"{name}.img"
            mnt = sec_dir / f"mnt_{name}"
            dump_p = sec_dir / f"dump_{name}.json"
            mnt.mkdir(parents=True, exist_ok=True)
            loop_dev = None
            mounted = False
            ctl = None
            try:
                sh(f"dd if=/dev/zero of={img} bs=1M count=64 status=none")
                sh(f"{mkfs_cmd} {img}")
                loop_dev = sh(f"losetup -f --show {img}").strip()
                sh(f"mount -o {mount_opts} {loop_dev} {mnt}")
                mounted = True

                ctl = start_ctl(
                    "bpf_wearbudget.bpf.o",
                    [f"{cid}:2000:1:3:500:2"],
                    coalesce_ms=0,
                    dev_cap_kibs=4000,
                    dump=dump_p,
                )
                worker = f"""
import os
with open({cg!r} + "/cgroup.procs", "w") as f:
    f.write(str(os.getpid()))
fd = os.open({str(mnt / 'test.dat')!r}, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
buf = b'U' * 4096
for _ in range(50):
    os.pwrite(fd, buf, 0)
    os.fsync(fd)
os.close(fd)
"""
                subprocess.check_call([sys.executable, "-c", worker])
                stop_ctl(ctl)
                ctl = None

                dump = json.loads(dump_p.read_text())
                tenants = [x for x in dump.get("tenants", []) if int(x.get("cgid", 0)) == cid]
                t = tenants[0] if tenants else {}
                rpo_sup = int(t.get("rpo_suppressed", 0))
                admits = int(t.get("admit_calls", 0))
                ok = (rpo_sup == 0 and admits >= 50)
                results[name] = {
                    "mount_opts": mount_opts,
                    "admit_calls": admits,
                    "rpo_suppressed": rpo_sup,
                    "pass": ok,
                }
                print(f"  [{name:14s}] admits={admits}, rpo_suppressed={rpo_sup}, PASS={ok}")
            finally:
                stop_ctl(ctl)
                if mounted:
                    sh(f"umount {mnt}", check=False)
                if loop_dev:
                    sh(f"losetup -d {loop_dev}", check=False)
                img.unlink(missing_ok=True)
    finally:
        shutil.rmtree(sec_dir, ignore_errors=True)
        remove_cg(cg)

    results["all_pass"] = all(v.get("pass") for k, v in results.items() if isinstance(v, dict))
    return results


def main():
    ap = argparse.ArgumentParser(description="SOSP Best-Paper Steady-State x86_64 Verification Suite (v15)")
    ap.add_argument("--sec", choices=["1", "2", "3", "4", "all"], default="all")
    ap.add_argument("--precond-s", type=int, default=60)
    ap.add_argument("--sata-trials", type=int, default=5)
    ap.add_argument("--sata-dur", type=int, default=30)
    ap.add_argument("--rpo-dur", type=int, default=30)
    ap.add_argument("--out", type=str, default=str(OUT_JSON))
    args = ap.parse_args()

    if os.geteuid() != 0:
        print("ERROR: Must run as root (sudo).", file=sys.stderr)
        sys.exit(2)

    NVME_TMP.mkdir(parents=True, exist_ok=True)
    SATA_TMP.mkdir(parents=True, exist_ok=True)
    w0 = dmesg_warn_count()
    out_data = {
        "kernel": sh("uname -a"),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        if args.sec in ("1", "all"):
            out_data["sec1_sata_steady_state"] = run_sec1_sata_steady_state(
                precond_s=args.precond_s, trials=args.sata_trials, dur_s=args.sata_dur
            )
        if args.sec in ("2", "all"):
            out_data["sec2_pcore_tmpfs_fdatasync"] = run_sec2_pcore_tmpfs()
        if args.sec in ("3", "all"):
            out_data["sec3_ext4_rpo_30s"] = run_sec3_ext4_rpo_30s(dur_s=args.rpo_dur)
        if args.sec in ("4", "all"):
            out_data["sec4_unsupported_rpo_mounts"] = run_sec4_unsupported_rpo_mounts()
    finally:
        shutil.rmtree(NVME_TMP, ignore_errors=True)
        shutil.rmtree(SATA_TMP, ignore_errors=True)

    out_data["dmesg_warnings_delta"] = dmesg_warn_count() - w0
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(out_data, indent=2) + "\n")
    print(f"\nSaved SOSP Best-Paper x86_64 verification report to {out_p}")


if __name__ == "__main__":
    main()
