#!/usr/bin/env python3
"""
WearWall v14 Hardware Evaluation Suite — Part 2:
  1. Block A2 — Frozen-Tuning Held-Out Mix B (60s x 3 interleaved trials, ZERO retuning):
     - Core SQLite (warm WAL) + real /usr/bin/fio (--bs=32k --fsync=1, 350 KiB/s cap) +
       unseen ZeroXattr (0B setxattr+fsync, 350 KiB/s cap) + SensorLogger (1.5 MiB/s)
     - Compares frozen PADLL-Diff (using frozen scale from Part 1 Mix A!),
       WearWall-FixedRes (lambda=1 + residual), and WearWall (full online RLS).
  2. Block A3 — 90-Second 3-Phase Non-Stationary Regime Shift (90s x 3 interleaved trials,
     Z-LFS Fig. 12 style):
     - Core SQLite + 2x regime_shift_3phase ([0,30s) 4 KiB append+fdatasync ->
       [30,60s) AtomicJSON -> [60,90s] 64 KiB SSTable compaction+rename+dir fsync,
       350 KiB/s cap each = 700 KiB/s combined) + SensorLogger.
     - Saves 1-second --timeseries CSVs for Figure 5(a) + per-phase quota tracking error.
  3. Block B2 — Realistic Intermittent Foreground SQLite (20 Hz & 5 Hz, 60s x 3 trials)
     & Aggregate Device Cap R_dev (2.5 & 4.0 MiB/s, 60s x 3 trials with 1-second
     sliding-window host-write P50/P95/P99 overshoot and SQLite P99 trade-off).
"""
import csv
import json
import math
import os
import shutil
import subprocess
import time
from pathlib import Path

from exp_v14_part1_controllers_baselines import (
    ALPHA, BETA, GAMMA, GATE, ROOT, SQLP, WORK,
    cleanup_cg_root, get_active_scheduler, make_leaf_cg, mean_ci95,
    paired_ttest_p, read_mmc_bytes, set_scheduler, setup_cg_root, spawn_in_cg,
)

TMP = ROOT / ".work_v14_p2"
P1_JSON = ROOT / "results/exp_v14_part1.json"
SHM_CKPT = Path("/dev/shm/ww_v14_part2_ckpt.json")
OUT_JSON = ROOT / "results/exp_v14_part2.json"


def measure_regime_phase_solo_bop():
    print("=== [Part 2.0] Measuring Solo Bytes/Op for 3-Phase Regime-Shift Phases ===", flush=True)
    # Run regime_shift_3phase solo for 24s (8s per phase) with 1s timeseries to measure solo B/op per phase
    out = {}
    # Phase 1: 4 KiB append + fdatasync (8s)
    for pname, helper_code in [
        ("p1_append4k", """
import json, os, sys, time
wd, dur, outp = sys.argv[1], float(sys.argv[2]), sys.argv[3]
os.makedirs(wd, exist_ok=True)
fd = os.open(os.path.join(wd, "p1.log"), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
buf = b"A" * 4096
t_end = time.monotonic() + dur
ops = 0
while time.monotonic() < t_end:
    os.write(fd, buf)
    os.fdatasync(fd)
    ops += 1
os.close(fd)
json.dump({"ops": ops}, open(outp, "w"))
"""),
        ("p3_sst64k", """
import json, os, sys, time
wd, dur, outp = sys.argv[1], float(sys.argv[2]), sys.argv[3]
os.makedirs(wd, exist_ok=True)
dfd = os.open(wd, os.O_RDONLY)
buf = b"S" * 65536
t_end = time.monotonic() + dur
ops = 0
while time.monotonic() < t_end:
    tp = os.path.join(wd, "s.tmp")
    fp = os.path.join(wd, f"s_{ops % 4}.sst")
    fd = os.open(tp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, buf)
    os.fsync(fd)
    os.close(fd)
    os.replace(tp, fp)
    os.fsync(dfd)
    ops += 1
os.close(dfd)
json.dump({"ops": ops}, open(outp, "w"))
"""),
    ]:
        wd = TMP / f"solo_{pname}"
        shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
        scr = wd / "run.py"; scr.write_text(helper_code)
        os.sync(); time.sleep(0.8)
        b0, t0 = read_mmc_bytes(), time.perf_counter()
        subprocess.run(["python3", str(scr), str(wd / "d"), "10", str(wd / "m.json")], check=True)
        os.sync()
        ws = time.perf_counter() - t0
        b1 = read_mmc_bytes()
        ops = json.loads((wd / "m.json").read_text())["ops"]
        out[pname] = {"ops": ops, "wall_s": round(ws, 2), "bytes_per_op": round((b1 - b0) / max(1, ops), 1)}
        shutil.rmtree(wd, ignore_errors=True)
        print(f"  [Solo {pname}] {out[pname]['bytes_per_op']:.1f} B/op", flush=True)
    return out


def run_heldout_mix_b(wd, dur, mode, fio_bop, xattr_bop, extra_args=None):
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "fio", "xattr", "log"]:
        (wd / s).mkdir(parents=True)
    oj = wd / "gate.json"
    os.sync(); time.sleep(1.2)
    cmd = [
        GATE, "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(oj),
    ]
    if extra_args:
        cmd += extra_args
    cmd += [
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
        "--tenant", f"fio_32k|358400|65536|0|/usr/bin/fio --ioengine=psync --name=w --directory={wd}/fio --rw=write --bs=32k --size=16m --fsync=1 --time_based --runtime={dur} --output-format=json --output={wd}/fio.json",
        "--tenant", f"xattr_zero|358400|65536|0|{WORK} xattr_zero {wd}/xattr {dur} {wd}/xattr.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    fj = json.loads((wd / "fio.json").read_text())
    mx = json.loads((wd / "xattr.json").read_text())
    ws = g["wall_s"]
    tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
    fio_ops = fj["jobs"][0]["write"]["total_ios"]
    fio_p99_ms = fj["jobs"][0]["sync"]["lat_ns"]["percentile"]["99.000000"] / 1e6
    fio_ind_kib_s = (fio_ops * fio_bop) / 1024.0 / ws
    xat_ind_kib_s = (mx["ops"] * xattr_bop) / 1024.0 / ws
    comb_ind_kib_s = fio_ind_kib_s + xat_ind_kib_s
    fio_led_kib_s = g["tenants"][1]["total_attributed_bytes"] / 1024.0 / ws
    xat_led_kib_s = g["tenants"][2]["total_attributed_bytes"] / 1024.0 / ws
    fio_err = 100.0 * (fio_ind_kib_s - 350.0) / 350.0
    xat_err = 100.0 * (xat_ind_kib_s - 350.0) / 350.0
    shutil.rmtree(wd, ignore_errors=True)
    return {
        "wall_s": round(ws, 2),
        "core_tps": ms["tps"],
        "core_p99_ms": ms["p99_ms"],
        "fio_ops": fio_ops,
        "fio_sync_p99_ms": round(fio_p99_ms, 2),
        "fio_indep_kib_s": round(fio_ind_kib_s, 1),
        "fio_ledger_kib_s": round(fio_led_kib_s, 1),
        "fio_quota_err_pct": round(fio_err, 2),
        "xattr_ops": mx["ops"],
        "xattr_p99_ms": mx["p99_ms"],
        "xattr_indep_kib_s": round(xat_ind_kib_s, 1),
        "xattr_ledger_kib_s": round(xat_led_kib_s, 1),
        "xattr_quota_err_pct": round(xat_err, 2),
        "combined_indep_kib_s": round(comb_ind_kib_s, 1),
        "combined_ledger_kib_s": round(fio_led_kib_s + xat_led_kib_s, 1),
        "combined_quota_err_pct": round(100.0 * (comb_ind_kib_s - 700.0) / 700.0, 2),
        "mean_abs_tenant_quota_err_pct": round(0.5 * (abs(fio_err) + abs(xat_err)), 2),
        "host_mib_s_incl_drain": round(tot_b / 1048576.0 / ws, 3),
        "lambdas": [round(t["final_lambda"], 3) for t in g["tenants"]],
    }


def parse_ts_phases(ts_path):
    """Parse 1-second --timeseries CSV: sec,host_mib_s,jbd2_tps,t0_mib,t0_lam,t0_q,t1_mib,..."""
    p_host = {1: [], 2: [], 3: []}
    p_add_led = {1: [], 2: [], 3: []}
    all_1s_host = []
    with open(ts_path) as f:
        rd = csv.reader(f)
        for row in rd:
            if not row or not row[0][0].isdigit():
                continue
            sec = float(row[0])
            hm = float(row[1])
            all_1s_host.append(hm)
            # tenants 1 & 2 are the two regime_shift_3phase containers (col 6 and col 9)
            if len(row) >= 10:
                add_kib = (float(row[6]) + float(row[9])) * 1024.0
            else:
                add_kib = 0.0
            ph = 1 if sec <= 30.0 else (2 if sec <= 60.0 else 3)
            # Exclude 1s transition edge at 0..2s
            if sec >= 2.0:
                p_host[ph].append(hm)
                p_add_led[ph].append(add_kib)
    return p_host, p_add_led, all_1s_host


def run_regime_shift_90s(wd, mode, p1_bop, p2_bop, p3_bop, ts_shm_path, extra_args=None):
    dur = 90
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "rs1", "rs2", "log"]:
        (wd / s).mkdir(parents=True)
    oj = wd / "gate.json"
    os.sync(); time.sleep(1.2)
    cmd = [
        GATE, "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--timeseries", str(ts_shm_path),
        "--out", str(oj),
    ]
    if extra_args:
        cmd += extra_args
    cmd += [
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
        "--tenant", f"regime_a|358400|65536|0|{WORK} regime_shift_3phase {wd}/rs1 {dur} {wd}/rs1.json",
        "--tenant", f"regime_b|358400|65536|0|{WORK} regime_shift_3phase {wd}/rs2 {dur} {wd}/rs2.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ]
    subprocess.run(cmd, check=True)
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    r1 = json.loads((wd / "rs1.json").read_text())
    r2 = json.loads((wd / "rs2.json").read_text())
    ws = g["wall_s"]
    tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
    ph_dur = ws / 3.0
    p1_ind_kib_s = ((r1["p1_ops"] + r2["p1_ops"]) * p1_bop) / 1024.0 / ph_dur
    p2_ind_kib_s = ((r1["p2_ops"] + r2["p2_ops"]) * p2_bop) / 1024.0 / ph_dur
    p3_ind_kib_s = ((r1["p3_ops"] + r2["p3_ops"]) * p3_bop) / 1024.0 / ph_dur
    p_host, p_led, _ = parse_ts_phases(ts_shm_path)
    e1 = 100.0 * (p1_ind_kib_s - 700.0) / 700.0
    e2 = 100.0 * (p2_ind_kib_s - 700.0) / 700.0
    e3 = 100.0 * (p3_ind_kib_s - 700.0) / 700.0
    shutil.rmtree(wd, ignore_errors=True)
    return {
        "wall_s": round(ws, 2),
        "core_tps": ms["tps"],
        "core_p99_ms": ms["p99_ms"],
        "host_mib_s_incl_drain": round(tot_b / 1048576.0 / ws, 3),
        "p1_indep_kib_s": round(p1_ind_kib_s, 1),
        "p2_indep_kib_s": round(p2_ind_kib_s, 1),
        "p3_indep_kib_s": round(p3_ind_kib_s, 1),
        "p1_quota_err_pct": round(e1, 2),
        "p2_quota_err_pct": round(e2, 2),
        "p3_quota_err_pct": round(e3, 2),
        "mean_abs_phase_quota_err_pct": round((abs(e1) + abs(e2) + abs(e3)) / 3.0, 2),
        "p1_host_mib_s": round(sum(p_host[1]) / max(1, len(p_host[1])), 3),
        "p2_host_mib_s": round(sum(p_host[2]) / max(1, len(p_host[2])), 3),
        "p3_host_mib_s": round(sum(p_host[3]) / max(1, len(p_host[3])), 3),
        "p1_ledger_kib_s": round(sum(p_led[1]) / max(1, len(p_led[1])), 1),
        "p2_ledger_kib_s": round(sum(p_led[2]) / max(1, len(p_led[2])), 1),
        "p3_ledger_kib_s": round(sum(p_led[3]) / max(1, len(p_led[3])), 1),
        "final_lambdas": [round(t["final_lambda"], 3) for t in g["tenants"]],
    }


def run_intermittent_sqlite(wd, dur, rate_hz, policy, s_atom, s_mqtt):
    orig_sched = get_active_scheduler()
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    try:
        if policy in ("unprotected", "wearwall_qos"):
            mode = "none" if policy == "unprotected" else "wearwall"
            oj = wd / "gate.json"
            os.sync(); time.sleep(1.2)
            subprocess.run([
                GATE, "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
                "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json {rate_hz} WAL 1",
                "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
            ], check=True)
            g = json.loads(oj.read_text())
            ws = g["wall_s"]
            tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
        else:
            # bfq_1000_1_plus_iomax
            setup_cg_root()
            set_scheduler("bfq")
            cg_core = make_leaf_cg("core", wbps=None, bfq_weight=1000)
            cg_log  = make_leaf_cg("log",  wbps=None, bfq_weight=1000)
            cg_atom = make_leaf_cg("atom", wbps=358400, bfq_weight=1)
            cg_mqtt = make_leaf_cg("mqtt", wbps=358400, bfq_weight=1)
            os.sync(); time.sleep(1.2)
            b0, t0 = read_mmc_bytes(), time.perf_counter()
            ps = [
                spawn_in_cg(cg_core, ["python3", SQLP, str(wd / "core"), str(dur), str(wd / "core.json"), str(rate_hz), "WAL", "1"]),
                spawn_in_cg(cg_atom, [WORK, "atomic_json", str(wd / "atom"), str(dur), str(wd / "atom.json")]),
                spawn_in_cg(cg_mqtt, [WORK, "mqtt_spool", str(wd / "mqtt"), str(dur), str(wd / "mqtt.json")]),
                spawn_in_cg(cg_log,  [WORK, "append_log", str(wd / "log"), str(dur), str(wd / "log.json"), "40"]),
            ]
            for p in ps:
                p.wait()
            os.sync(); time.sleep(0.1)
            ws = time.perf_counter() - t0
            tot_b = read_mmc_bytes() - b0
        ms = json.loads((wd / "core.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        mm = json.loads((wd / "mqtt.json").read_text())
        indep = (ma["ops"] * s_atom + mm["ops"] * s_mqtt) / 1024.0 / ws
        return {
            "core_tps": ms["tps"],
            "core_p50_ms": ms["p50_ms"],
            "core_p99_ms": ms["p99_ms"],
            "addons_total_ops": ma["ops"] + mm["ops"],
            "indep_addons_kib_s": round(indep, 1),
            "host_mib_s_incl_drain": round(tot_b / 1048576.0 / ws, 3),
        }
    finally:
        set_scheduler(orig_sched)
        cleanup_cg_root()
        shutil.rmtree(wd, ignore_errors=True)


def run_rdev_cap_60s(wd, r_mib, s_atom, s_mqtt, ts_shm_path):
    dur = 60
    r_bps = int(r_mib * 1048576)
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    oj = wd / "gate.json"
    os.sync(); time.sleep(1.2)
    subprocess.run([
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--work-conserving", "1", "--device-wear-bps", str(r_bps),
        "--timeseries", str(ts_shm_path),
        "--out", str(oj),
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
        "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
        "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ], check=True)
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    ma = json.loads((wd / "atom.json").read_text())
    mm = json.loads((wd / "mqtt.json").read_text())
    ws = g["wall_s"]
    tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
    host_mib_s = tot_b / 1048576.0 / ws
    _, _, hs_1s = parse_ts_phases(ts_shm_path)
    hs_steady = sorted(hs_1s[2:]) if len(hs_1s) > 4 else sorted(hs_1s)
    n1 = len(hs_steady)
    shutil.rmtree(wd, ignore_errors=True)
    return {
        "target_r_dev_mib_s": r_mib,
        "host_mib_s_incl_drain": round(host_mib_s, 3),
        "mean_overshoot_pct": round(100.0 * (host_mib_s - r_mib) / r_mib, 2),
        "win1s_p50_mib_s": round(hs_steady[int(0.50 * n1)], 3) if n1 else host_mib_s,
        "win1s_p95_mib_s": round(hs_steady[min(n1 - 1, int(0.95 * n1))], 3) if n1 else host_mib_s,
        "win1s_p99_mib_s": round(hs_steady[min(n1 - 1, int(0.99 * n1))], 3) if n1 else host_mib_s,
        "core_tps": ms["tps"],
        "core_p50_ms": ms["p50_ms"],
        "core_p99_ms": ms["p99_ms"],
        "addons_total_ops": ma["ops"] + mm["ops"],
        "indep_addons_kib_s": round((ma["ops"] * s_atom + mm["ops"] * s_mqtt) / 1024.0 / ws, 1),
        "tx_per_gib": round(ms["ops"] / max(1e-6, tot_b / (1024.0 ** 3)), 1),
    }


def summarize_dict_list(trials, keys):
    out = {"n_trials": len(trials)}
    for k in keys:
        m, ci = mean_ci95([t[k] for t in trials])
        out[f"{k}_mean"] = m
        out[f"{k}_ci95"] = ci
    out["trials"] = trials
    return out


def main():
    orig_sched = get_active_scheduler()
    p1 = json.loads(P1_JSON.read_text())
    frozen_scale = p1["frozen_padll_diff_calibration"]["frozen_padll_diff_scale"]
    s_atom = p1["solo_refs"]["atomic_json"]["bytes_per_op"]
    s_mqtt = p1["solo_refs"]["mqtt_spool"]["bytes_per_op"]
    s_fio  = p1["solo_refs"]["fio_32k_fsync"]["bytes_per_op"]
    s_xat  = p1["solo_refs"]["xattr_zero"]["bytes_per_op"]

    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True, exist_ok=True)
    state = {"frozen_padll_diff_scale_used": frozen_scale}

    try:
        ph_refs = measure_regime_phase_solo_bop()
        state["regime_phase_solo_refs"] = ph_refs
        SHM_CKPT.write_text(json.dumps(state, indent=2))

        # Block A2: Frozen-Tuning Held-Out Mix B (60s x 3 interleaved rounds)
        print("\n=== [Block A2] Frozen-Tuning Held-Out Mix B (fio 32K + ZeroXattr, 60s x 3) ===", flush=True)
        hb_raw = {"padll_diff_frozen": [], "wearwall_fixed_res": [], "wearwall_qos": []}
        for r in range(3):
            print(f"  --- Held-Out Round {r + 1}/3 ---", flush=True)
            for key, mode, ex in [
                ("padll_diff_frozen", "padll_diff", ["--padll-diff-scale", str(frozen_scale)]),
                ("wearwall_fixed_res", "wearwall_fixed_res", None),
                ("wearwall_qos", "wearwall", None),
            ]:
                tr = run_heldout_mix_b(TMP / f"hb_{key}_{r}", 60, mode, s_fio, s_xat, ex)
                hb_raw[key].append(tr)
                print(f"    {key:18s}: fio={tr['fio_indep_kib_s']:5.1f} KiB/s ({tr['fio_quota_err_pct']:+5.1f}%), "
                      f"xattr={tr['xattr_indep_kib_s']:5.1f} KiB/s ({tr['xattr_quota_err_pct']:+5.1f}%), "
                      f"SQLite={tr['core_tps']:.1f} TPS (P99={tr['core_p99_ms']:.2f} ms)", flush=True)
        hb_keys = [
            "core_tps", "core_p99_ms", "fio_ops", "fio_sync_p99_ms", "fio_indep_kib_s",
            "fio_ledger_kib_s", "fio_quota_err_pct", "xattr_ops", "xattr_p99_ms",
            "xattr_indep_kib_s", "xattr_ledger_kib_s", "xattr_quota_err_pct",
            "combined_indep_kib_s", "combined_quota_err_pct",
            "mean_abs_tenant_quota_err_pct", "host_mib_s_incl_drain",
        ]
        state["heldout_mix_b_60s"] = {k: summarize_dict_list(v, hb_keys) for k, v in hb_raw.items()}
        state["heldout_mix_b_pvalues"] = {
            "ww_vs_padll_abs_err_p": paired_ttest_p(
                [t["mean_abs_tenant_quota_err_pct"] for t in hb_raw["wearwall_qos"]],
                [t["mean_abs_tenant_quota_err_pct"] for t in hb_raw["padll_diff_frozen"]],
            ),
            "ww_vs_fixedres_abs_err_p": paired_ttest_p(
                [t["mean_abs_tenant_quota_err_pct"] for t in hb_raw["wearwall_qos"]],
                [t["mean_abs_tenant_quota_err_pct"] for t in hb_raw["wearwall_fixed_res"]],
            ),
        }
        SHM_CKPT.write_text(json.dumps(state, indent=2))

        # Block A3: 90-Second 3-Phase Dynamic Regime Shift (90s x 3 interleaved rounds)
        print("\n=== [Block A3] 90-Second 3-Phase Dynamic Regime Shift (90s x 3) ===", flush=True)
        rs_raw = {"padll_diff_frozen": [], "wearwall_fixed_res": [], "wearwall_qos": []}
        p1_bop = ph_refs["p1_append4k"]["bytes_per_op"]
        p2_bop = s_atom
        p3_bop = ph_refs["p3_sst64k"]["bytes_per_op"]
        shm_ts_saved = {}
        for r in range(3):
            print(f"  --- Regime-Shift Round {r + 1}/3 (90s each) ---", flush=True)
            for key, mode, ex in [
                ("padll_diff_frozen", "padll_diff", ["--padll-diff-scale", str(frozen_scale)]),
                ("wearwall_fixed_res", "wearwall_fixed_res", None),
                ("wearwall_qos", "wearwall", None),
            ]:
                ts_p = Path(f"/dev/shm/ww_ts_regime_{key}_r{r}.csv")
                tr = run_regime_shift_90s(TMP / f"rs_{key}_{r}", mode, p1_bop, p2_bop, p3_bop, ts_p, ex)
                rs_raw[key].append(tr)
                if r == 0:
                    shm_ts_saved[key] = ts_p
                else:
                    ts_p.unlink(missing_ok=True)
                print(f"    {key:18s}: P1={tr['p1_indep_kib_s']:.0f}, P2={tr['p2_indep_kib_s']:.0f}, "
                      f"P3={tr['p3_indep_kib_s']:.0f} KiB/s (MAE={tr['mean_abs_phase_quota_err_pct']:.1f}%), "
                      f"SQLite={tr['core_tps']:.1f} TPS", flush=True)
        rs_keys = [
            "core_tps", "core_p99_ms", "host_mib_s_incl_drain",
            "p1_indep_kib_s", "p2_indep_kib_s", "p3_indep_kib_s",
            "p1_quota_err_pct", "p2_quota_err_pct", "p3_quota_err_pct",
            "mean_abs_phase_quota_err_pct",
            "p1_host_mib_s", "p2_host_mib_s", "p3_host_mib_s",
            "p1_ledger_kib_s", "p2_ledger_kib_s", "p3_ledger_kib_s",
        ]
        state["regime_shift_90s"] = {k: summarize_dict_list(v, rs_keys) for k, v in rs_raw.items()}
        state["regime_shift_pvalues"] = {
            "ww_vs_padll_phase_mae_p": paired_ttest_p(
                [t["mean_abs_phase_quota_err_pct"] for t in rs_raw["wearwall_qos"]],
                [t["mean_abs_phase_quota_err_pct"] for t in rs_raw["padll_diff_frozen"]],
            ),
            "ww_vs_padll_p3_kib_p": paired_ttest_p(
                [t["p3_indep_kib_s"] for t in rs_raw["wearwall_qos"]],
                [t["p3_indep_kib_s"] for t in rs_raw["padll_diff_frozen"]],
            ),
        }
        SHM_CKPT.write_text(json.dumps(state, indent=2))

        # Block B2-1: Realistic Intermittent Foreground SQLite (20 Hz & 5 Hz, 60s x 3)
        print("\n=== [Block B2-1] Realistic Intermittent Foreground SQLite (20 Hz & 5 Hz, 60s x 3) ===", flush=True)
        inter_out = {}
        for hz in [20, 5]:
            hz_raw = {"unprotected": [], "bfq_1000_1_plus_iomax": [], "wearwall_qos": []}
            for r in range(3):
                for pol in ["unprotected", "bfq_1000_1_plus_iomax", "wearwall_qos"]:
                    tr = run_intermittent_sqlite(TMP / f"int_{hz}_{pol}_{r}", 60, hz, pol, s_atom, s_mqtt)
                    hz_raw[pol].append(tr)
                    print(f"    [{hz:2d} Hz r{r} {pol:21s}] TPS={tr['core_tps']:5.2f}, P99={tr['core_p99_ms']:5.2f} ms, host={tr['host_mib_s_incl_drain']:.3f} MiB/s", flush=True)
            ik = ["core_tps", "core_p50_ms", "core_p99_ms", "addons_total_ops", "indep_addons_kib_s", "host_mib_s_incl_drain"]
            inter_out[f"sqlite_{hz}hz"] = {k: summarize_dict_list(v, ik) for k, v in hz_raw.items()}
            inter_out[f"sqlite_{hz}hz"]["pvalues_ww_vs_bfq"] = {
                "p_host_mib_s": paired_ttest_p(
                    [t["host_mib_s_incl_drain"] for t in hz_raw["wearwall_qos"]],
                    [t["host_mib_s_incl_drain"] for t in hz_raw["bfq_1000_1_plus_iomax"]],
                ),
                "p_core_p99_ms": paired_ttest_p(
                    [t["core_p99_ms"] for t in hz_raw["wearwall_qos"]],
                    [t["core_p99_ms"] for t in hz_raw["bfq_1000_1_plus_iomax"]],
                ),
            }
        state["intermittent_foreground_60s"] = inter_out
        SHM_CKPT.write_text(json.dumps(state, indent=2))

        # Block B2-2: Replicated Aggregate Device Cap R_dev (2.5 & 4.0 MiB/s, 60s x 3)
        print("\n=== [Block B2-2] Replicated Aggregate Cap R_dev (2.5 & 4.0 MiB/s, 60s x 3) ===", flush=True)
        rdev_out = {}
        for r_mib in [2.5, 4.0]:
            trs = []
            for r in range(3):
                tsp = Path(f"/dev/shm/ww_ts_rdev_{r_mib}_{r}.csv")
                tr = run_rdev_cap_60s(TMP / f"rdev_{r_mib}_{r}", r_mib, s_atom, s_mqtt, tsp)
                tsp.unlink(missing_ok=True)
                trs.append(tr)
                print(f"    [R_dev={r_mib} r{r}] host={tr['host_mib_s_incl_drain']:.3f} MiB/s ({tr['mean_overshoot_pct']:+.1f}%, 1s P95={tr['win1s_p95_mib_s']:.2f}), SQLite={tr['core_tps']:.1f} TPS (P99={tr['core_p99_ms']:.1f} ms)", flush=True)
            rk = [
                "host_mib_s_incl_drain", "mean_overshoot_pct", "win1s_p50_mib_s",
                "win1s_p95_mib_s", "win1s_p99_mib_s", "core_tps", "core_p50_ms",
                "core_p99_ms", "addons_total_ops", "indep_addons_kib_s", "tx_per_gib",
            ]
            rdev_out[f"cap_{r_mib}_mib_s"] = summarize_dict_list(trs, rk)
        state["rdev_aggregate_caps_60s"] = rdev_out

        # Flush saved 1s regime-shift CSVs from /dev/shm to results/
        for key, tsp in shm_ts_saved.items():
            if tsp.exists():
                shutil.copyfile(tsp, ROOT / f"results/ts_v14_regime_{key}.csv")
                tsp.unlink(missing_ok=True)

        OUT_JSON.write_text(json.dumps(state, indent=2))
        print("\n=== [Part 2 Complete] Saved to", OUT_JSON, "===", flush=True)
    finally:
        set_scheduler(orig_sched)
        cleanup_cg_root()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
