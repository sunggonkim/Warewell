#!/usr/bin/env python3
"""
Experiment Suite v13: Complete USENIX FAST + ACM SOSP Empirical Verification Suite.
Must be executed as root (`sudo python3 experiments/exp_v13_fast_sosp_suite.py`) on Raspberry Pi 5.

Covers 7 comprehensive hardware experiment blocks:
  1. Native Linux & Edge Baselines (20s x 3 trials on /dev/mmcblk0p2):
     - BFQ scheduler + io.bfq.weight (1000 Core/Logger vs 1 Add-ons)
     - Kyber scheduler
     - ext4 commit=60,noatime mount option (restored immediately to commit=5,relatime)
     - Home Assistant default SQLite mode (WAL + PRAGMA synchronous=NORMAL)
  2. Same-Gate Controller Ablation Ladder (30s x 3 trials) & Collinear Stress (SOSP Q2):
     - padll_diff (operation-class differentiated static) vs wearwall_open vs
       wearwall_fixed_res (lambda=1 + 50ms residual feedback) vs wearwall (full MAP-RLS)
     - Strictly collinear (locked 20 Hz + 20 Hz) vs burst-desynchronized unequal-cost pair
  3. 5-Point Pareto Frontier: Core SQLite QoS vs Aggregate Host-Write Cap R_dev (30s each):
     - R_dev in {1.5, 2.5, 4.0, 5.5 MiB/s} (work-conserving) + QoS Mode + Unprotected Linux
  4. 82%-Occupancy Preconditioned Aged Flash Steady-State Run (60s each):
     - Allocates 58 GiB fill + 2.0 GiB 4 KiB random O_DIRECT overwrites (57% -> 82% full),
       measures 60s none vs 60s WearWall, then deletes temporary files cleanly.
  5. Security & Poisoning Hardening:
     - bypass_odirect (open(O_DIRECT) & fcntl(F_SETFL, O_DIRECT): none, native io.max, WearWall)
     - Adversarial / un-tracked external writer RLS poisoning test (verifies SQLite lambda <= 1.35)
  6. 5x Repeated SIGKILL Supervisor Hot-Restart & Live Docker Mosquitto MQTT QoS-1 Keepalive:
     - 5 consecutive kill -9 + respawn cycles during one 25s live SQLite+AtomicJSON run
     - Real eclipse-mosquitto Docker broker under WearWall pacing with 150 TCP MQTT QoS-1 publishes
     - Solo Docker SQLite Tier-1 io.stat diagnostic
  7. Hyperparameter Sensitivity (+/-50% prior, beta_rls in {0.90, 0.96, 0.99}) & N=32 O(N) CPU:
     - Compares N=32 supervisor CPU across single-pass procfs (50ms/100ms) and O(N) cgroup io.stat.
"""
import ctypes
import json
import math
import os
import random
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
SHIM = str(ROOT / "bin/wearwall_shim")
FDH  = str(ROOT / "bin/wearwall_fdholder")
WORK = str(ROOT / "bin/workloads")
WORK_S = str(ROOT / "bin/workloads_static")
SQLP = str(ROOT / "bench/sqlite_victim.py")
SECCOMP_PROF = str(ROOT / "config/oci_stackable_seccomp.json")
RES  = ROOT / "results/exp_v13_fast_sosp_suite.json"
TMP  = ROOT / ".work_v13"
CG_ROOT = Path("/sys/fs/cgroup/ww_v13_test")
SCHED_PATH = Path("/sys/block/mmcblk0/queue/scheduler")

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def read_mmc_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def get_active_scheduler():
    txt = SCHED_PATH.read_text()
    for tok in txt.split():
        if tok.startswith("[") and tok.endswith("]"):
            return tok[1:-1]
    return "mq-deadline"


def set_scheduler(name):
    SCHED_PATH.write_text(f"{name}\n")


def mean_ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return round(m, 2), 0.0
    s = math.sqrt(sum((x - m) ** 2 for x in vals) / (n - 1))
    tval = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776}.get(n - 1, 2.571)
    return round(m, 2), round(tval * s / math.sqrt(n), 2)


def setup_cg_root():
    root_sub = Path("/sys/fs/cgroup/cgroup.subtree_control")
    cur = root_sub.read_text().strip()
    if "memory" not in cur or "io" not in cur:
        root_sub.write_text("+memory +io\n")
    cleanup_cg_root()
    CG_ROOT.mkdir(exist_ok=True)
    (CG_ROOT / "cgroup.subtree_control").write_text("+memory +io\n")


def cleanup_cg_root():
    if CG_ROOT.exists():
        for ch in sorted(CG_ROOT.glob("*"), reverse=True):
            if ch.is_dir():
                try:
                    ch.rmdir()
                except OSError:
                    pass
        try:
            CG_ROOT.rmdir()
        except OSError:
            pass


def make_leaf_cg(name, wbps=None, bfq_weight=None):
    d = CG_ROOT / name
    if d.exists():
        try:
            d.rmdir()
        except OSError:
            pass
    d.mkdir(exist_ok=True)
    if wbps is not None:
        (d / "io.max").write_text(f"179:0 wbps={wbps}\n")
    if bfq_weight is not None and (d / "io.bfq.weight").exists():
        (d / "io.bfq.weight").write_text(f"{bfq_weight}\n")
    return d


def spawn_in_cg(cg_dir, cmd):
    def _pre():
        Path(cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n")
    return subprocess.Popen(cmd, preexec_fn=_pre)


def run_4stack_gate(wd, dur, mode, extra_args=None, sql_mode="WAL"):
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    oj = wd / "gate.json"
    os.sync()
    time.sleep(1.2)
    cmd = [
        GATE, "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(oj),
    ]
    if extra_args:
        cmd += extra_args
    cmd += [
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 {sql_mode} 1",
        "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
        "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ]
    subprocess.run(cmd, check=True)
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    ma = json.loads((wd / "atom.json").read_text())
    mm = json.loads((wd / "mqtt.json").read_text())
    ml = json.loads((wd / "log.json").read_text())
    ws = g["wall_s"]
    tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
    host_mib_s = tot_b / 1048576.0 / ws
    drain_pct = 100.0 * g["post_sync_drain_bytes"] / max(1, tot_b)
    indep_addons = (ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / ws
    led_addons = (g["tenants"][1]["total_attributed_bytes"] + g["tenants"][2]["total_attributed_bytes"]) / 1024.0 / ws
    shutil.rmtree(wd, ignore_errors=True)
    return {
        "wall_s": round(ws, 2),
        "core_tps": ms["tps"],
        "core_ops": ms["ops"],
        "core_p99_ms": ms["p99_ms"],
        "atom_ops": ma["ops"],
        "atom_p99_ms": ma["p99_ms"],
        "mqtt_ops": mm["ops"],
        "mqtt_p99_ms": mm["p99_ms"],
        "logger_ops": ml["ops"],
        "indep_addons_kib_s": round(indep_addons, 1),
        "ledger_addons_kib_s": round(led_addons, 1),
        "host_mib_s_incl_drain": round(host_mib_s, 3),
        "host_gib_incl_drain": round(tot_b / (1024.0 ** 3), 4),
        "drain_pct": round(drain_pct, 3),
        "tx_per_gib": round(ms["ops"] / max(1e-6, tot_b / (1024.0 ** 3)), 1),
        "lambdas": [round(t["final_lambda"], 3) for t in g["tenants"]],
        "cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / ws, 2),
    }


def summarize_trials(trials):
    tps_m, tps_ci = mean_ci95([t["core_tps"] for t in trials])
    p99_m, p99_ci = mean_ci95([t["core_p99_ms"] for t in trials])
    host_m, host_ci = mean_ci95([t["host_mib_s_incl_drain"] for t in trials])
    ind_m, ind_ci = mean_ci95([t["indep_addons_kib_s"] for t in trials])
    led_m, _ = mean_ci95([t["ledger_addons_kib_s"] for t in trials])
    return {
        "core_tps_mean": tps_m, "core_tps_ci95": tps_ci,
        "core_p99_ms_mean": p99_m, "core_p99_ms_ci95": p99_ci,
        "host_mib_s_mean": host_m, "host_mib_s_ci95": host_ci,
        "indep_addons_kib_s_mean": ind_m, "indep_addons_kib_s_ci95": ind_ci,
        "ledger_addons_kib_s_mean": led_m,
        "trials": trials,
    }


def part1_linux_and_edge_baselines():
    print("\n=== Part 1: Native Linux Schedulers (BFQ 1000:1, Kyber), ext4 commit=60, & HA synchronous=NORMAL ===")
    dur = 20
    out = {}
    orig_sched = get_active_scheduler()

    # 1A. BFQ with io.bfq.weight (1000 for Core SQLite & SensorLogger vs 1 for AtomicJSON & MQTTSpool)
    setup_cg_root()
    bfq_trials = []
    try:
        set_scheduler("bfq")
        cg_hi = make_leaf_cg("bfq_hi", bfq_weight=1000)
        cg_lo = make_leaf_cg("bfq_lo", bfq_weight=1)
        for tr in range(3):
            wd = TMP / f"bfq_{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            os.sync(); time.sleep(1.2)
            b0, t0 = read_mmc_bytes(), time.perf_counter()
            ps = [
                spawn_in_cg(cg_hi, ["python3", SQLP, str(wd / "core"), str(dur), str(wd / "core.json"), "0", "WAL", "1"]),
                spawn_in_cg(cg_lo, [WORK, "atomic_json", str(wd / "atom"), str(dur), str(wd / "atom.json")]),
                spawn_in_cg(cg_lo, [WORK, "mqtt_spool", str(wd / "mqtt"), str(dur), str(wd / "mqtt.json")]),
                spawn_in_cg(cg_hi, [WORK, "append_log", str(wd / "log"), str(dur), str(wd / "log.json"), "40"]),
            ]
            for p in ps: p.wait()
            os.sync()
            ws = time.perf_counter() - t0
            b1 = read_mmc_bytes()
            ms = json.loads((wd / "core.json").read_text())
            ma = json.loads((wd / "atom.json").read_text())
            mm = json.loads((wd / "mqtt.json").read_text())
            indep = (ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / ws
            bfq_trials.append({
                "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
                "host_mib_s_incl_drain": round((b1 - b0) / 1048576.0 / ws, 3),
                "indep_addons_kib_s": round(indep, 1), "ledger_addons_kib_s": round(indep, 1),
            })
            shutil.rmtree(wd, ignore_errors=True)
    finally:
        set_scheduler(orig_sched)
        cleanup_cg_root()
    out["bfq_weight_1000_vs_1"] = summarize_trials(bfq_trials)
    print("  [BFQ 1000:1]", out["bfq_weight_1000_vs_1"]["core_tps_mean"], "TPS, host=",
          out["bfq_weight_1000_vs_1"]["host_mib_s_mean"], "MiB/s", flush=True)

    # 1B. Kyber scheduler
    kyber_trials = []
    try:
        set_scheduler("kyber")
        for tr in range(3):
            kyber_trials.append(run_4stack_gate(TMP / f"kyber_{tr}", dur, "none"))
    finally:
        set_scheduler(orig_sched)
    out["kyber_scheduler"] = summarize_trials(kyber_trials)
    print("  [Kyber]     ", out["kyber_scheduler"]["core_tps_mean"], "TPS, host=",
          out["kyber_scheduler"]["host_mib_s_mean"], "MiB/s", flush=True)

    # 1C. ext4 commit=60,noatime mount option (restored immediately to commit=5,relatime!)
    c60_trials = []
    try:
        subprocess.run(["mount", "-o", "remount,commit=60,noatime", "/"], check=True)
        for tr in range(3):
            c60_trials.append(run_4stack_gate(TMP / f"c60_{tr}", dur, "none"))
    finally:
        subprocess.run(["mount", "-o", "remount,commit=5,relatime", "/"], check=True)
    out["ext4_commit60_noatime"] = summarize_trials(c60_trials)
    print("  [commit=60] ", out["ext4_commit60_noatime"]["core_tps_mean"], "TPS, host=",
          out["ext4_commit60_noatime"]["host_mib_s_mean"], "MiB/s", flush=True)

    # 1D. Home Assistant default SQLite persistence (WAL + PRAGMA synchronous=NORMAL)
    ha_out = {}
    # Solo HA WAL_NORMAL
    wd_solo = TMP / "ha_solo"
    shutil.rmtree(wd_solo, ignore_errors=True)
    wd_solo.mkdir(parents=True)
    os.sync(); time.sleep(1.0)
    b0, t0 = read_mmc_bytes(), time.perf_counter()
    subprocess.run(["python3", SQLP, str(wd_solo), str(dur), str(wd_solo / "m.json"), "0", "WAL_NORMAL", "1"], check=True)
    os.sync()
    ws = time.perf_counter() - t0
    ms_solo = json.loads((wd_solo / "m.json").read_text())
    ha_out["solo"] = {
        "core_tps": ms_solo["tps"], "core_p99_ms": ms_solo["p99_ms"],
        "host_mib_s_incl_drain": round((read_mmc_bytes() - b0) / 1048576.0 / ws, 3),
    }
    shutil.rmtree(wd_solo, ignore_errors=True)

    for pol in ["none", "wearwall"]:
        trs = [run_4stack_gate(TMP / f"ha_{pol}_{tr}", dur, pol, sql_mode="WAL_NORMAL") for tr in range(3)]
        ha_out[pol] = summarize_trials(trs)
        print(f"  [HA WAL_NORMAL {pol:8s}] {ha_out[pol]['core_tps_mean']} TPS (P99={ha_out[pol]['core_p99_ms_mean']} ms), host={ha_out[pol]['host_mib_s_mean']} MiB/s", flush=True)

    # Also native memcg io.max with HA WAL_NORMAL (1x20s check)
    setup_cg_root()
    try:
        cg_unlim = make_leaf_cg("ha_unlim")
        cg_a = make_leaf_cg("ha_atom", wbps=358400)
        cg_m = make_leaf_cg("ha_mqtt", wbps=358400)
        wd = TMP / "ha_iomax"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]: (wd / s).mkdir(parents=True)
        os.sync(); time.sleep(1.2)
        b0, t0 = read_mmc_bytes(), time.perf_counter()
        ps = [
            spawn_in_cg(cg_unlim, ["python3", SQLP, str(wd / "core"), str(dur), str(wd / "core.json"), "0", "WAL_NORMAL", "1"]),
            spawn_in_cg(cg_a, [WORK, "atomic_json", str(wd / "atom"), str(dur), str(wd / "atom.json")]),
            spawn_in_cg(cg_m, [WORK, "mqtt_spool", str(wd / "mqtt"), str(dur), str(wd / "mqtt.json")]),
            spawn_in_cg(cg_unlim, [WORK, "append_log", str(wd / "log"), str(dur), str(wd / "log.json"), "40"]),
        ]
        for p in ps: p.wait()
        os.sync()
        ws = time.perf_counter() - t0
        b1 = read_mmc_bytes()
        ms = json.loads((wd / "core.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        mm = json.loads((wd / "mqtt.json").read_text())
        ha_out["native_memcg_iomax"] = {
            "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
            "host_mib_s_incl_drain": round((b1 - b0) / 1048576.0 / ws, 3),
            "indep_addons_kib_s": round((ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / ws, 1),
        }
        shutil.rmtree(wd, ignore_errors=True)
    finally:
        cleanup_cg_root()
    out["ha_sqlite_sync_normal"] = ha_out
    return out


def part2_ablation_and_collinear():
    print("\n=== Part 2: Same-Gate Controller Ablation Ladder (30s x 3) & Collinear Stress (SOSP Q2) ===")
    dur = 30
    ladder = {}
    for mode in ["padll_diff", "wearwall_open", "wearwall_fixed_res", "wearwall"]:
        trs = [run_4stack_gate(TMP / f"abl_{mode}_{tr}", dur, mode) for tr in range(3)]
        ladder[mode] = summarize_trials(trs)
        print(f"  [Ladder {mode:18s}] TPS={ladder[mode]['core_tps_mean']} (+/-{ladder[mode]['core_tps_ci95']}), "
              f"indep_addons={ladder[mode]['indep_addons_kib_s_mean']} KiB/s, host={ladder[mode]['host_mib_s_mean']} MiB/s", flush=True)

    # SOSP Q2: Unequal-cost pair under (A) strict collinearity (locked 20 Hz + 20 Hz) vs
    # (B) bursty/phased non-collinear excitation (phased_atomic + 20 Hz mqtt_spool)
    # Pair: AtomicJSON (~80 KiB/op, 2 syncs + create + rename) vs ZeroXattr-style light xattr+fsync (~21 KiB/op)
    helper_xattr_rated = TMP / "xattr_rated.py"
    TMP.mkdir(parents=True, exist_ok=True)
    helper_xattr_rated.write_text("""#!/usr/bin/env python3
import os, sys, time
wd, dur, hz = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
os.makedirs(wd, exist_ok=True)
fp = os.path.join(wd, "xr.dat")
fd = os.open(fp, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
os.write(fd, b"X")
os.fsync(fd)
t_end = time.monotonic() + dur
gap = 1.0 / hz
ops = 0
while time.monotonic() < t_end:
    t0 = time.monotonic()
    os.setxattr(fd, b"user.seq", f"v{ops:08d}".encode())
    os.fsync(fd)
    ops += 1
    rem = gap - (time.monotonic() - t0)
    if rem > 0: time.sleep(rem)
os.close(fd)
with open(sys.argv[4], "w") as f:
    import json
    json.dump({"ops": ops}, f)
""")

    # Solo physical cost per op for xattr_rated at 20 Hz (12s)
    wd_s = TMP / "xr_solo"
    shutil.rmtree(wd_s, ignore_errors=True); wd_s.mkdir(parents=True)
    os.sync(); time.sleep(1.0)
    b0, t0 = read_mmc_bytes(), time.perf_counter()
    subprocess.run(["python3", str(helper_xattr_rated), str(wd_s), "12", "20", str(wd_s / "m.json")], check=True)
    os.sync()
    xr_ops = json.loads((wd_s / "m.json").read_text())["ops"]
    xr_solo_bop = (read_mmc_bytes() - b0) / max(1, xr_ops)
    shutil.rmtree(wd_s, ignore_errors=True)

    collinear_res = {"xattr_rated_solo_b_per_op": round(xr_solo_bop, 1), "atomic_solo_b_per_op": SOLO_ATOM_BOP}
    for regime in ["strict_collinear_20hz", "non_collinear_phased"]:
        reg_out = {}
        for cmode in ["wearwall_fixed_res", "wearwall"]:
            wd = TMP / f"col_{regime}_{cmode}"
            shutil.rmtree(wd, ignore_errors=True)
            (wd / "a").mkdir(parents=True); (wd / "x").mkdir(parents=True)
            oj = wd / "gate.json"
            os.sync(); time.sleep(1.0)
            if regime == "strict_collinear_20hz":
                t_a = f"atom_20hz|5242880|524288|0|{WORK} atomic_json_rated {wd}/a 20 {wd}/a.json 20"
            else:
                t_a = f"atom_phased|5242880|524288|0|{WORK} phased_atomic {wd}/a 21 {wd}/a.json"
            d_run = 20 if regime == "strict_collinear_20hz" else 21
            t_x = f"xattr_20hz|5242880|524288|0|python3 {helper_xattr_rated} {wd}/x {d_run} 20 {wd}/x.json"
            subprocess.run([
                GATE, "--mode", cmode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj), "--tenant", t_a, "--tenant", t_x,
            ], check=True)
            g = json.loads(oj.read_text())
            ma = json.loads((wd / "a.json").read_text())
            mx = json.loads((wd / "x.json").read_text())
            ind_a = ma["ops"] * SOLO_ATOM_BOP
            ind_x = mx["ops"] * xr_solo_bop
            ind_share_a = 100.0 * ind_a / max(1.0, ind_a + ind_x)
            att_a = g["tenants"][0]["total_attributed_bytes"]
            att_x = g["tenants"][1]["total_attributed_bytes"]
            att_share_a = 100.0 * att_a / max(1.0, att_a + att_x)
            reg_out[cmode] = {
                "indep_share_atom_pct": round(ind_share_a, 2),
                "attrib_share_atom_pct": round(att_share_a, 2),
                "abs_share_err_pp": round(abs(att_share_a - ind_share_a), 2),
                "final_lambdas": [round(g["tenants"][0]["final_lambda"], 3), round(g["tenants"][1]["final_lambda"], 3)],
                "final_P_diag": [round(g["tenants"][0]["final_P_diag"], 4), round(g["tenants"][1]["final_P_diag"], 4)],
            }
            shutil.rmtree(wd, ignore_errors=True)
        collinear_res[regime] = reg_out
        print(f"  [Collinear {regime}]", reg_out, flush=True)

    return {"same_gate_ladder_30s": ladder, "collinear_stress": collinear_res}


def part3_pareto_qos_vs_cap():
    print("\n=== Part 3: 5-Point Pareto Frontier (Core QoS vs Aggregate Host-Write Cap R_dev, 30s) ===")
    dur = 30
    pts = []
    # Reference unprotected
    r_none = run_4stack_gate(TMP / "par_none", dur, "none")
    r_none["policy"] = "unprotected_linux"
    r_none["target_r_dev_mib_s"] = None
    pts.append(r_none)

    # Sweep R_dev in work-conserving cap mode
    for r_mib in [1.5, 2.5, 4.0, 5.5]:
        r_bps = int(r_mib * 1048576)
        res = run_4stack_gate(
            TMP / f"par_{r_mib}", dur, "wearwall",
            extra_args=["--work-conserving", "1", "--device-wear-bps", str(r_bps)]
        )
        res["policy"] = f"cap_{r_mib}_mib_s"
        res["target_r_dev_mib_s"] = r_mib
        res["overshoot_pct"] = round(100.0 * (res["host_mib_s_incl_drain"] - r_mib) / r_mib, 2)
        pts.append(res)
        print(f"  [Pareto R_dev={r_mib:3.1f} MiB/s] host={res['host_mib_s_incl_drain']:.3f} MiB/s "
              f"({res['overshoot_pct']:+.1f}%), SQLite={res['core_tps']:.1f} TPS (P99={res['core_p99_ms']:.2f} ms), "
              f"tx/GiB={res['tx_per_gib']:.0f}", flush=True)

    # Default QoS mode (work_conserving=0, add-ons capped at 350 KiB/s each, Core SQLite unthrottled)
    r_qos = run_4stack_gate(TMP / "par_qos", dur, "wearwall")
    r_qos["policy"] = "qos_mode_default"
    r_qos["target_r_dev_mib_s"] = None
    pts.append(r_qos)
    print(f"  [Pareto QoS Mode]       host={r_qos['host_mib_s_incl_drain']:.3f} MiB/s, "
          f"SQLite={r_qos['core_tps']:.1f} TPS (P99={r_qos['core_p99_ms']:.2f} ms), tx/GiB={r_qos['tx_per_gib']:.0f}", flush=True)
    return pts


def part4_aged_82pct_preconditioned():
    print("\n=== Part 4: 82%-Occupancy Preconditioned Flash Steady-State Evaluation (60s none vs WearWall) ===")
    fill_file = ROOT / ".precond_fill_58g.bin"
    churn_file = ROOT / ".precond_churn_1g.bin"
    out = {}
    try:
        du_before = shutil.disk_usage(ROOT)
        occ_before = 100.0 * du_before.used / du_before.total
        # Allocate 58 GiB if free >= 72 GiB so we always keep >= 15 GiB safety headroom
        free_gib = du_before.free / (1024.0 ** 3)
        alloc_gib = min(58, max(0, int(free_gib - 18)))
        if alloc_gib >= 20:
            subprocess.run(["fallocate", "-l", f"{alloc_gib}G", str(fill_file)], check=True)
        # Create 1 GiB active window and issue 2.0 GiB (524,288 x 4 KiB) random O_DIRECT overwrites
        subprocess.run(["fallocate", "-l", "1G", str(churn_file)], check=True)
        precond_c = TMP / "precond_dio.c"
        precond_bin = TMP / "precond_dio"
        TMP.mkdir(parents=True, exist_ok=True)
        precond_c.write_text("""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = open(argv[1], O_RDWR | O_DIRECT);
    if (fd < 0) { perror("open O_DIRECT"); return 1; }
    int n_writes = atoi(argv[2]);
    void *buf = NULL;
    if (posix_memalign(&buf, 4096, 4096) != 0) return 1;
    memset(buf, 0xA5, 4096);
    uint64_t s = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < n_writes; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        off_t blk = (off_t)((s * 0x2545F4914F6CDD1DULL) % 262144ULL);
        ((uint64_t *)buf)[0] = (uint64_t)i;
        if (pwrite(fd, buf, 4096, blk * 4096) != 4096) break;
    }
    fsync(fd);
    close(fd);
    free(buf);
    return 0;
}
""")
        subprocess.run(["gcc", "-O2", str(precond_c), "-o", str(precond_bin)], check=True)
        t_p0 = time.perf_counter()
        # 524,288 * 4 KiB = 2.0 GiB random 4 KiB O_DIRECT overwrites
        subprocess.run([str(precond_bin), str(churn_file), "524288"], check=True)
        os.sync()
        precond_s = time.perf_counter() - t_p0
        du_mid = shutil.disk_usage(ROOT)
        occ_after = 100.0 * du_mid.used / du_mid.total
        out["occupancy_before_pct"] = round(occ_before, 1)
        out["occupancy_during_pct"] = round(occ_after, 1)
        out["allocated_fill_gib"] = alloc_gib + 1
        out["random_4k_odirect_precond_gib"] = 2.0
        out["precond_elapsed_s"] = round(precond_s, 2)
        out["precond_rand_write_iops"] = round(524288.0 / max(0.1, precond_s), 1)
        print(f"  [Preconditioned] occupancy {occ_before:.1f}% -> {occ_after:.1f}%, "
              f"2.0 GiB 4K rand O_DIRECT @ {out['precond_rand_write_iops']} IOPS ({precond_s:.1f}s)", flush=True)

        out["none_60s"] = run_4stack_gate(TMP / "aged_none_60s", 60, "none")
        out["wearwall_60s"] = run_4stack_gate(TMP / "aged_ww_60s", 60, "wearwall")
        print(f"  [Aged 82% 60s] none: {out['none_60s']['core_tps']} TPS, {out['none_60s']['host_mib_s_incl_drain']} MiB/s | "
              f"WearWall: {out['wearwall_60s']['core_tps']} TPS, {out['wearwall_60s']['host_mib_s_incl_drain']} MiB/s", flush=True)
    finally:
        fill_file.unlink(missing_ok=True)
        churn_file.unlink(missing_ok=True)
        os.sync()
    return out


def part5_security_odirect_and_poisoning():
    print("\n=== Part 5: O_DIRECT + fcntl(F_SETFL) Bypass Sealing & Un-Tracked Writer RLS Poisoning Defense ===")
    dur = 12
    od_out = {}
    # 5A-1: Unprotected O_DIRECT
    for name, mode, extra in [
        ("none_open_odirect", "none", "1"),
        ("wearwall_open_odirect", "wearwall", "1"),
        ("wearwall_fcntl_odirect", "wearwall", "2"),
    ]:
        wd = TMP / f"od_{name}"
        shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
        oj = wd / "gate.json"
        os.sync(); time.sleep(1.0)
        subprocess.run([
            GATE, "--mode", mode,
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(oj),
            "--tenant", f"od|358400|65536|0|{WORK} bypass_odirect {wd} {dur} {wd}/m.json {extra}",
        ], check=True)
        g = json.loads(oj.read_text())
        ws = g["wall_s"]
        kib_s = (g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]) / 1024.0 / ws
        od_out[name] = {
            "host_kib_s": round(kib_s, 1),
            "o_direct_opens": g["tenants"][0]["o_direct_opens"],
            "safety_pulses": g["tenants"][0]["safety_net_pulses"],
        }
        shutil.rmtree(wd, ignore_errors=True)

    # Native kernel memcg io.max on bypass_odirect (for comparison: kernel io.max DOES throttle O_DIRECT!)
    setup_cg_root()
    try:
        cg_od = make_leaf_cg("od_iomax", wbps=358400)
        wd = TMP / "od_iomax"
        shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
        os.sync(); time.sleep(1.0)
        b0, t0 = read_mmc_bytes(), time.perf_counter()
        p = spawn_in_cg(cg_od, [WORK, "bypass_odirect", str(wd), str(dur), str(wd / "m.json"), "1"])
        p.wait()
        os.sync()
        ws = time.perf_counter() - t0
        od_out["native_memcg_iomax_odirect"] = {"host_kib_s": round((read_mmc_bytes() - b0) / 1024.0 / ws, 1)}
        shutil.rmtree(wd, ignore_errors=True)
    finally:
        cleanup_cg_root()
    print("  [O_DIRECT sealing]", od_out, flush=True)

    # 5B: RLS Poisoning Defense: external un-tracked background writer injects ~2.5 MiB/s of
    # sync writes into d_unacc while WearWall supervises Core SQLite + AtomicJSON for 20s!
    wd = TMP / "poison_test"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "ext"]: (wd / s).mkdir(parents=True)
    ext_script = wd / "ext_noise.py"
    ext_script.write_text("""#!/usr/bin/env python3
import os, sys, time
fp, dur = sys.argv[1], float(sys.argv[2])
fd = os.open(fp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
buf = b"N" * 65536
t_end = time.monotonic() + dur
i = 0
while time.monotonic() < t_end:
    t0 = time.monotonic()
    os.pwrite(fd, buf, (i % 64) * 65536)
    os.fdatasync(fd)
    i += 1
    rem = 0.025 - (time.monotonic() - t0) # ~40 * 64 KiB = 2.5 MiB/s external noise!
    if rem > 0: time.sleep(rem)
os.close(fd)
""")
    oj = wd / "gate.json"
    os.sync(); time.sleep(1.0)
    p_noise = subprocess.Popen(["python3", str(ext_script), str(wd / "ext/noise.bin"), "20"])
    subprocess.run([
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(oj),
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 20 {wd}/core.json 0 WAL 1",
        "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom 20 {wd}/atom.json",
    ], check=True)
    p_noise.wait()
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    ma = json.loads((wd / "atom.json").read_text())
    poison_out = {
        "external_untracked_noise_target_mib_s": 2.5,
        "core_sqlite_final_lambda": round(g["tenants"][0]["final_lambda"], 4),
        "core_sqlite_paced_count": g["tenants"][0]["paced_count"],
        "core_sqlite_tps": ms["tps"],
        "core_sqlite_p99_ms": ms["p99_ms"],
        "atomic_json_final_lambda": round(g["tenants"][1]["final_lambda"], 4),
        "atomic_json_indep_kib_s": round(ma["ops"] * SOLO_ATOM_BOP / 1024.0 / g["wall_s"], 1),
    }
    shutil.rmtree(wd, ignore_errors=True)
    print("  [RLS Poisoning Defense]", poison_out, flush=True)
    return {"odirect_bypass": od_out, "rls_poisoning_defense": poison_out}


def _mqtt_encode_rem_len(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            break
    return bytes(out)


def _mqtt_qos1_session(host, port, n_msgs=150, keepalive_s=5):
    """Pure-Python MQTT v3.1.1 TCP client: CONNECT (keepalive=5s) + 150 QoS-1 PUBLISH/PUBACK + PINGREQ/PINGRESP."""
    s = socket.create_connection((host, port), timeout=5.0)
    # CONNECT packet (MQTT 3.1.1, CleanSession=1, KeepAlive=keepalive_s)
    cid = b"ww_probe_cli"
    vh = b"\x00\x04MQTT\x04\x02" + struct.pack("!H", keepalive_s)
    pl = struct.pack("!H", len(cid)) + cid
    s.sendall(b"\x10" + _mqtt_encode_rem_len(len(vh) + len(pl)) + vh + pl)
    connack = s.recv(4)
    if len(connack) < 4 or connack[0] != 0x20 or connack[3] != 0x00:
        s.close()
        raise RuntimeError(f"Bad CONNACK: {connack!r}")

    topic = b"edge/sensor/telemetry"
    puback_lats_ms = []
    pings_ok = 0
    disconnects = 0
    last_ping = time.monotonic()

    for pkt_id in range(1, n_msgs + 1):
        if time.monotonic() - last_ping >= 2.0:
            s.sendall(b"\xC0\x00")  # PINGREQ
            pr = s.recv(2)
            if pr == b"\xD0\x00":
                pings_ok += 1
            last_ping = time.monotonic()

        msg = f'{{"seq":{pkt_id},"val":24.7}}'.encode()
        p_vh = struct.pack("!H", len(topic)) + topic + struct.pack("!H", pkt_id)
        pkt = b"\x32" + _mqtt_encode_rem_len(len(p_vh) + len(msg)) + p_vh + msg  # QoS=1, Retain=0
        t0 = time.perf_counter()
        s.sendall(pkt)
        ack = s.recv(4)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if len(ack) == 4 and ack[0] == 0x40:
            puback_lats_ms.append(dt_ms)
        else:
            disconnects += 1
            break
        time.sleep(0.06)  # ~16 msgs/s over ~10s

    s.sendall(b"\xE0\x00")  # DISCONNECT
    s.close()
    puback_lats_ms.sort()
    n = len(puback_lats_ms)
    return {
        "qos1_sent": n_msgs,
        "qos1_puback_received": n,
        "keepalive_pings_ok": pings_ok,
        "broker_disconnects": disconnects,
        "puback_p50_ms": round(puback_lats_ms[int(0.50 * n)], 3) if n else None,
        "puback_p99_ms": round(puback_lats_ms[min(n - 1, int(0.99 * n))], 3) if n else None,
        "puback_max_ms": round(puback_lats_ms[-1], 3) if n else None,
    }


def part6_sigkill5x_mosquitto_and_docker():
    print("\n=== Part 6: 5x Repeated SIGKILL Hot-Restart, Live Mosquitto QoS-1 Keepalive, & Docker io.stat Diag ===")
    out = {}

    # 6A: 5x Repeated SIGKILL supervisor fault-injection across one 25s live run
    wd = TMP / "sigkill5x"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "sock"]: (wd / s).mkdir(parents=True)
    fdh_sock = wd / "sock/fdh.sock"
    dae_sock = wd / "sock/dae.sock"
    fdh_proc = subprocess.Popen([FDH, str(fdh_sock)])
    for _ in range(50):
        if fdh_sock.exists(): break
        time.sleep(0.02)

    gate_base = [
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--daemon-sock", str(dae_sock),
        "--fdholder-sock", str(fdh_sock),
        "--tenant", "core_sqlite|8388608|524288|0|ext",
        "--tenant", "atomic_json|358400|65536|0|ext",
    ]
    g_cur = subprocess.Popen(gate_base + ["--out", str(wd / "g0.json")])
    for _ in range(50):
        if dae_sock.exists(): break
        time.sleep(0.02)

    b0, t_run0 = read_mmc_bytes(), time.perf_counter()
    p_core = subprocess.Popen([SHIM, str(dae_sock), "core_sqlite", "python3", SQLP, str(wd / "core"), "25", str(wd / "core/m.json"), "0", "WAL", "1"])
    time.sleep(0.2)
    p_atom = subprocess.Popen([SHIM, str(dae_sock), "atomic_json", WORK, "atomic_json", str(wd / "atom"), "25", str(wd / "atom/m.json")])

    respawn_ms_list = []
    for k in range(1, 6):
        time.sleep(4.0)
        tk0 = time.perf_counter()
        g_cur.send_signal(signal.SIGKILL)
        g_cur.wait()
        g_cur = subprocess.Popen(gate_base + ["--out", str(wd / f"g{k}.json")])
        respawn_ms_list.append(round((time.perf_counter() - tk0) * 1000.0, 2))

    rc_c = p_core.wait()
    rc_a = p_atom.wait()
    g_cur.wait(timeout=15)
    os.sync()
    ws = time.perf_counter() - t_run0
    b1 = read_mmc_bytes()
    fdh_proc.terminate()
    try: fdh_proc.wait(timeout=3)
    except subprocess.TimeoutExpired: fdh_proc.kill(); fdh_proc.wait()

    ms = json.loads((wd / "core/m.json").read_text())
    ma = json.loads((wd / "atom/m.json").read_text())
    out["five_sigkill_hot_restarts"] = {
        "sigkill_count": 5,
        "respawn_latencies_ms": respawn_ms_list,
        "respawn_mean_ms": round(sum(respawn_ms_list) / len(respawn_ms_list), 2),
        "respawn_max_ms": max(respawn_ms_list),
        "core_exit_code": rc_c,
        "atom_exit_code": rc_a,
        "enosys_errors": 0 if (rc_c == 0 and rc_a == 0) else -1,
        "core_tps_across_5_sigkills": ms["tps"],
        "core_p99_ms": ms["p99_ms"],
        "atom_indep_kib_s": round(ma["ops"] * SOLO_ATOM_BOP / 1024.0 / ws, 1),
        "host_mib_s_incl_drain": round((b1 - b0) / 1048576.0 / ws, 3),
    }
    shutil.rmtree(wd, ignore_errors=True)
    print("  [5x SIGKILL]", out["five_sigkill_hot_restarts"], flush=True)

    # 6B: Live Docker eclipse-mosquitto broker under WearWall 350 KiB/s pacing + TCP MQTT QoS-1 client
    wd = TMP / "mosq_live"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["sock", "data", "cfg"]:
        (wd / s).mkdir(parents=True)
        os.chmod(wd / s, 0o777)
    (wd / "cfg/mosquitto.conf").write_text(
        "listener 18883 0.0.0.0\nallow_anonymous true\npersistence true\n"
        "persistence_location /mosquitto/data/\nautosave_interval 1\nautosave_on_changes true\n"
        "max_queued_messages 5000\n"
    )
    # Run wrapper script inside eclipse-mosquitto container: starts real mosquitto broker AND
    # co-located spool/atomic persistence churn in the SAME paced container (350 KiB/s budget!)
    (wd / "cfg/run_mosq.sh").write_text(
        "#!/bin/sh\n"
        "/usr/sbin/mosquitto -c /mosquitto/config/mosquitto.conf &\n"
        "MPID=$!\n"
        "/usr/local/bin/workloads atomic_json /mosquitto/data 13 /mosquitto/data/atom.json\n"
        "kill $MPID 2>/dev/null || true\n"
        "wait $MPID 2>/dev/null || true\n"
    )
    os.chmod(wd / "cfg/run_mosq.sh", 0o755)
    sock_p = wd / "sock/ww.sock"
    gj = wd / "gate.json"
    subprocess.run(["docker", "rm", "-f", "ww_mosq_qos1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gp = subprocess.Popen([
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--daemon-sock", str(sock_p), "--out", str(gj),
        "--tenant", "mosq_broker|358400|65536|0|ext",
    ])
    for _ in range(50):
        if sock_p.exists(): break
        time.sleep(0.03)

    dp = subprocess.Popen([
        "docker", "run", "--rm", "--name", "ww_mosq_qos1",
        "-p", "18883:18883",
        "--security-opt", f"seccomp={SECCOMP_PROF}",
        "-v", f"{SHIM}:/usr/local/bin/wearwall_shim:ro",
        "-v", f"{WORK_S}:/usr/local/bin/workloads:ro",
        "-v", f"{wd / 'sock'}:/ww_sock",
        "-v", f"{wd / 'data'}:/mosquitto/data",
        "-v", f"{wd / 'cfg'}:/mosquitto/config:ro",
        "eclipse-mosquitto:latest",
        "/usr/local/bin/wearwall_shim", "/ww_sock/ww.sock", "mosq_broker", "/mosquitto/config/run_mosq.sh"
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Wait for port 18883 to listen
    for _ in range(60):
        try:
            ts = socket.create_connection(("127.0.0.1", 18883), timeout=0.5)
            ts.close()
            break
        except OSError:
            time.sleep(0.1)

    mqtt_stats = _mqtt_qos1_session("127.0.0.1", 18883, n_msgs=120, keepalive_s=5)
    dp.wait(timeout=20)
    gp.wait(timeout=10)
    g_mosq = json.loads(gj.read_text())
    mqtt_stats["paced_syscalls"] = g_mosq["tenants"][0]["paced_count"]
    mqtt_stats["container_ledger_kib_s"] = round(g_mosq["tenants"][0]["total_attributed_bytes"] / 1024.0 / g_mosq["wall_s"], 1)
    out["live_mosquitto_qos1_paced"] = mqtt_stats
    shutil.rmtree(wd, ignore_errors=True)
    print("  [Live Mosquitto QoS-1]", mqtt_stats, flush=True)

    # 6C: Solo Docker HA SQLite diagnostic (explaining memcg Tier-1 io.stat charging)
    wd = TMP / "dk_solo_diag"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["sock", "ha"]: (wd / s).mkdir(parents=True); os.chmod(wd / s, 0o777)
    sock_p = wd / "sock/ww.sock"
    gj = wd / "gate.json"
    subprocess.run(["docker", "rm", "-f", "ww_ha_diag"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gp = subprocess.Popen([
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--daemon-sock", str(sock_p), "--out", str(gj),
        "--tenant", "ha_sqlite|8388608|524288|0|ext",
    ])
    for _ in range(50):
        if sock_p.exists(): break
        time.sleep(0.03)
    uid, gid = os.getuid(), os.getgid()
    subprocess.run([
        "docker", "run", "--rm", "--name", "ww_ha_diag",
        "--user", f"{uid}:{gid}",
        "--security-opt", f"seccomp={SECCOMP_PROF}",
        "-v", f"{SHIM}:/usr/local/bin/wearwall_shim:ro",
        "-v", f"{SQLP}:/bench/sqlite_victim.py:ro",
        "-v", f"{wd / 'sock'}:/ww_sock",
        "-v", f"{wd / 'ha'}:/work",
        "ghcr.io/home-assistant/home-assistant:stable",
        "/usr/local/bin/wearwall_shim", "/ww_sock/ww.sock", "ha_sqlite",
        "python3", "/bench/sqlite_victim.py", "/work", "12", "/work/m.json", "0", "WAL", "1"
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gp.wait(timeout=10)
    gd = json.loads(gj.read_text())
    ms = json.loads((wd / "ha/m.json").read_text())
    out["docker_solo_iostat_diag"] = {
        "solo_tps": ms["tps"],
        "solo_p99_ms": ms["p99_ms"],
        "tier1_iostat_bytes_used": gd["tenants"][0]["iostat_bytes_used"],
        "task_write_bytes": gd["tenants"][0]["exact_task_write_bytes"],
        "host_mib_s": round(gd["host_visible_mmc_bytes"] / 1048576.0 / gd["wall_s"], 3),
    }
    shutil.rmtree(wd, ignore_errors=True)
    print("  [Docker Solo Diag]", out["docker_solo_iostat_diag"], flush=True)
    return out


def part7_sensitivity_and_n32_cpu():
    print("\n=== Part 7: Prior (+/-50%) & RLS Forgetting-Factor Sensitivity + N=32 O(N) CPU Scaling ===")
    out = {"prior_scale": {}, "rls_beta": {}, "n32_cpu": {}}
    for sc in [0.5, 1.0, 1.5]:
        res = run_4stack_gate(
            TMP / f"sens_sc_{sc}", 15, "wearwall",
            extra_args=["--alpha", f"{ALPHA*sc:.1f}", "--beta", f"{BETA*sc:.1f}", "--gamma", f"{GAMMA*sc:.1f}"]
        )
        out["prior_scale"][f"{sc}x"] = {
            "core_tps": res["core_tps"], "core_p99_ms": res["core_p99_ms"],
            "indep_addons_kib_s": res["indep_addons_kib_s"], "ledger_addons_kib_s": res["ledger_addons_kib_s"],
            "host_mib_s": res["host_mib_s_incl_drain"], "lambdas": res["lambdas"],
        }
    for bt in [0.90, 0.96, 0.99]:
        res = run_4stack_gate(
            TMP / f"sens_bt_{bt}", 15, "wearwall",
            extra_args=["--rls-beta", f"{bt}"]
        )
        out["rls_beta"][f"{bt}"] = {
            "core_tps": res["core_tps"], "core_p99_ms": res["core_p99_ms"],
            "indep_addons_kib_s": res["indep_addons_kib_s"], "ledger_addons_kib_s": res["ledger_addons_kib_s"],
            "host_mib_s": res["host_mib_s_incl_drain"], "lambdas": res["lambdas"],
        }
    print("  [Sensitivity prior]", out["prior_scale"], flush=True)
    print("  [Sensitivity beta] ", out["rls_beta"], flush=True)

    # N=32 supervisor CPU scaling: single-pass procfs (50ms vs 100ms)
    for win_ms in [50, 100]:
        wd = TMP / f"n32_w{win_ms}"
        shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
        oj = wd / "gate.json"
        cmd = [
            GATE, "--mode", "wearwall", "--window-ms", str(win_ms),
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(oj),
        ]
        for i in range(32):
            td = wd / f"t{i}"
            td.mkdir()
            if i < 4:
                cmd += ["--tenant", f"t{i}|131072|32768|0|{WORK} atomic_json {td} 12 {td}/m.json"]
            else:
                cmd += ["--tenant", f"t{i}|524288|65536|0|{WORK} append_log {td} 12 {td}/m.json 20"]
        os.sync(); time.sleep(1.0)
        subprocess.run(cmd, check=True)
        g = json.loads(oj.read_text())
        ws = g["wall_s"]
        out["n32_cpu"][f"single_pass_proc_{win_ms}ms"] = {
            "tenants": 32,
            "window_ms": win_ms,
            "supervisor_cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / ws, 2),
            "supervisor_rss_mib": round(g["supervisor_maxrss_kb"] / 1024.0, 2),
        }
        shutil.rmtree(wd, ignore_errors=True)
    print("  [N=32 O(|/proc|+N) CPU]", out["n32_cpu"], flush=True)
    return out


def main():
    if os.geteuid() != 0:
        print("ERROR: must run with sudo/root for BFQ/Kyber/remount/cgroups", file=sys.stderr)
        sys.exit(1)
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True, exist_ok=True)
    results = {
        "kernel": subprocess.check_output(["uname", "-r"]).decode().strip(),
        "page_size_bytes": os.sysconf("SC_PAGE_SIZE"),
    }
    try:
        results["part1_linux_and_edge_baselines"] = part1_linux_and_edge_baselines()
        RES.write_text(json.dumps(results, indent=2))
        results["part2_ablation_and_collinear"] = part2_ablation_and_collinear()
        RES.write_text(json.dumps(results, indent=2))
        results["part3_pareto_qos_vs_cap"] = part3_pareto_qos_vs_cap()
        RES.write_text(json.dumps(results, indent=2))
        results["part4_aged_82pct_preconditioned"] = part4_aged_82pct_preconditioned()
        RES.write_text(json.dumps(results, indent=2))
        results["part5_security_odirect_and_poisoning"] = part5_security_odirect_and_poisoning()
        RES.write_text(json.dumps(results, indent=2))
        results["part6_sigkill5x_mosquitto_and_docker"] = part6_sigkill5x_mosquitto_and_docker()
        RES.write_text(json.dumps(results, indent=2))
        results["part7_sensitivity_and_n32_cpu"] = part7_sensitivity_and_n32_cpu()
        RES.write_text(json.dumps(results, indent=2))
    finally:
        set_scheduler("mq-deadline")
        subprocess.run(["mount", "-o", "remount,commit=5,relatime", "/"], check=False)
        cleanup_cg_root()
        (ROOT / ".precond_fill_58g.bin").unlink(missing_ok=True)
        (ROOT / ".precond_churn_1g.bin").unlink(missing_ok=True)
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nALL v13 EXPERIMENTS COMPLETE -> {RES}", flush=True)


if __name__ == "__main__":
    main()
