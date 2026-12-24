#!/usr/bin/env python3
"""
WearWall v15 Targeted SOSP/FAST Closing Suite (~24 min):
  1. Exp V15-1 — Complete Byte-Balance & Windowed Settling-Time Audit (WearWall-FixedRes primary):
     - Mix A QoS (60s x 3)
     - Mix A QoS + 2.5 MiB/s unrelated external host writer (60s x 2)
     - 90s 3-Phase Regime Shift with exact settling time after t=30s and t=60s (90s x 1)
     - Aggregate Cap R_dev = 2.5 & 4.0 MiB/s (60s x 3) with exact Byte Balance
       (Direct io.stat %, Allocated Residual %, Unapportioned %, Clipped Debt %) &
       1-second signed overshoot/deficit percentiles (P10/P50/P90/P95/P99).
  2. Exp V15-2 — Matched Useful Work (Fixed Offered Add-on Rate, 60s x 2):
     - Realistic fixed offered add-on rates: 4 Hz + 4 Hz (8 ops/s, within 700 KiB/s cap)
       and 8 Hz + 8 Hz (16 ops/s, burst above cap) alongside Core SQLite.
     - Compares Unprotected, BFQ 1000:1 + io.max, Static-Diff (PADLL-inspired), and
       WearWall-FixedRes on offered vs completed ops, add-on P50/P99, SQLite TPS/P99, host MiB/s.
  3. Exp V15-3 — Same-Aggregate-Rate R_dev = 4.0 MiB/s Decomposition (60s x 3):
     - Phased-idle add-ons (idle [0,20s) & [40,60s], simultaneous resume at t=20s!)
     - Compares Device-Wide Global Pacing (global_stall), Fixed Reservation (work-conserving=0),
       and Elastic Refill Sharing (work-conserving=1) at identical R_dev = 4.0 MiB/s,
       measuring SQLite TPS/P99, 1s P95/P99, and simultaneous-resume window overshoot (t=20..25s).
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
from exp_v14_part2_transfer_regime_intermittent import summarize_dict_list

P1_JSON = ROOT / "results/exp_v14_part1.json"
TMP = ROOT / ".work_v15"
SHM_CKPT = Path("/dev/shm/ww_v15_ckpt.json")
OUT_JSON = ROOT / "results/exp_v15_sosp_closing_suite.json"


def extract_byte_balance(g):
    host_b = max(1.0, float(g["host_visible_mmc_bytes"]))
    direct_b = sum(float(t["total_attributed_bytes"]) - float(t["exact_jbd2_bytes"]) - float(t["prop_jbd2_bytes"]) for t in g["tenants"])
    iostat_b = sum(float(t["iostat_bytes_used"]) for t in g["tenants"])
    resid_b  = sum(float(t["exact_jbd2_bytes"]) + float(t["prop_jbd2_bytes"]) for t in g["tenants"])
    unapp_b  = float(g["shared_bg_overhead_bytes"])
    clip_b   = sum(float(t["clipped_debt_bytes"]) for t in g["tenants"])
    forced_b = sum(float(t["forced_release_bytes"]) for t in g["tenants"])
    forced_n = sum(int(t["forced_release_count"]) for t in g["tenants"])
    return {
        "host_mib": round(host_b / 1048576.0, 3),
        "direct_pct": round(100.0 * direct_b / host_b, 2),
        "iostat_pct": round(100.0 * iostat_b / host_b, 2),
        "allocated_residual_pct": round(100.0 * resid_b / host_b, 2),
        "unapportioned_pct": round(100.0 * unapp_b / host_b, 2),
        "accounted_sum_pct": round(100.0 * (direct_b + resid_b + unapp_b) / host_b, 2),
        "clipped_debt_pct_of_host": round(100.0 * clip_b / host_b, 3),
        "forced_releases": forced_n,
        "forced_release_pct_of_host": round(100.0 * forced_b / host_b, 3),
    }


def parse_1s_timeseries(ts_path):
    rows = []
    with open(ts_path) as f:
        for r in csv.reader(f):
            if not r or not r[0][0].isdigit():
                continue
            sec = float(r[0])
            host = float(r[1])
            add_kib = (float(r[6]) + float(r[9])) * 1024.0 if len(r) >= 10 else 0.0
            rows.append((sec, host, add_kib))
    return rows


def pct_val(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(q * len(sorted_vals))))
    return sorted_vals[idx]


def run_v15_block1_byte_balance(s_atom, s_mqtt):
    print("=== [V15-1] Complete Byte-Balance & Windowed Settling-Time Audit (WearWall-FixedRes Primary) ===", flush=True)
    out = {}

    # 1A: Mix A QoS (60s x 3)
    mix_trs = []
    for r in range(3):
        wd = TMP / f"bb_qos_{r}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]: (wd / s).mkdir(parents=True)
        oj = wd / "g.json"
        tsp = Path(f"/dev/shm/ww_v15_qos_{r}.csv")
        os.sync(); time.sleep(1.0)
        subprocess.run([
            GATE, "--mode", "wearwall_fixed_res",
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--timeseries", str(tsp), "--out", str(oj),
            "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 60 {wd}/core.json 0 WAL 1",
            "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom 60 {wd}/atom.json",
            "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt 60 {wd}/mqtt.json",
            "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log 60 {wd}/log.json 40",
        ], check=True)
        g = json.loads(oj.read_text())
        ms = json.loads((wd / "core.json").read_text())
        bb = extract_byte_balance(g)
        rows = parse_1s_timeseries(tsp); tsp.unlink(missing_ok=True)
        add_1s = sorted([x[2] for x in rows if x[0] >= 3.0])
        bb.update({
            "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
            "addon_1s_p10_kib": round(pct_val(add_1s, 0.10), 1),
            "addon_1s_p50_kib": round(pct_val(add_1s, 0.50), 1),
            "addon_1s_p95_kib": round(pct_val(add_1s, 0.95), 1),
        })
        mix_trs.append(bb)
        shutil.rmtree(wd, ignore_errors=True)
        print(f"  [BB MixA QoS r{r}] direct={bb['direct_pct']}%, resid={bb['allocated_residual_pct']}%, unapp={bb['unapportioned_pct']}%, clip={bb['clipped_debt_pct_of_host']}%, TPS={bb['core_tps']}", flush=True)
    out["mix_a_qos_60s"] = summarize_dict_list(mix_trs, ["direct_pct", "allocated_residual_pct", "unapportioned_pct", "clipped_debt_pct_of_host", "forced_release_pct_of_host", "core_tps", "core_p99_ms", "addon_1s_p10_kib", "addon_1s_p50_kib", "addon_1s_p95_kib"])

    # 1B: Mix A QoS + 2.5 MiB/s Unrelated External Host Writer (60s x 2)
    ext_trs = []
    ext_py = TMP / "ext_bg.py"
    TMP.mkdir(parents=True, exist_ok=True)
    ext_py.write_text("""#!/usr/bin/env python3
import os, sys, time
fp, dur = sys.argv[1], float(sys.argv[2])
fd = os.open(fp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
buf = b"E" * 65536
t_end = time.monotonic() + dur
i = 0
while time.monotonic() < t_end:
    t0 = time.monotonic()
    os.pwrite(fd, buf, (i % 64) * 65536)
    os.fdatasync(fd)
    i += 1
    rem = 0.025 - (time.monotonic() - t0)
    if rem > 0: time.sleep(rem)
os.close(fd)
""")
    for r in range(2):
        wd = TMP / f"bb_ext_{r}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log", "ext"]: (wd / s).mkdir(parents=True)
        oj = wd / "g.json"
        os.sync(); time.sleep(1.0)
        pe = subprocess.Popen(["python3", str(ext_py), str(wd / "ext/bg.bin"), "60"])
        subprocess.run([
            GATE, "--mode", "wearwall_fixed_res",
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(oj),
            "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 60 {wd}/core.json 0 WAL 1",
            "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom 60 {wd}/atom.json",
            "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt 60 {wd}/mqtt.json",
            "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log 60 {wd}/log.json 40",
        ], check=True)
        pe.wait()
        g = json.loads(oj.read_text())
        ms = json.loads((wd / "core.json").read_text())
        bb = extract_byte_balance(g)
        bb.update({"core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"], "core_paced": g["tenants"][0]["paced_count"]})
        ext_trs.append(bb)
        shutil.rmtree(wd, ignore_errors=True)
        print(f"  [BB +2.5M Ext r{r}] direct={bb['direct_pct']}%, resid={bb['allocated_residual_pct']}%, unapp={bb['unapportioned_pct']}%, TPS={bb['core_tps']}, db_paced={bb['core_paced']}", flush=True)
    out["mix_a_plus_external_2.5m_60s"] = summarize_dict_list(ext_trs, ["direct_pct", "allocated_residual_pct", "unapportioned_pct", "clipped_debt_pct_of_host", "core_tps", "core_p99_ms", "core_paced"])

    # 1C: Aggregate Cap R_dev = 2.5 & 4.0 MiB/s (60s x 2 each) with Byte Balance + Signed 1s Overshoot/Deficit
    for r_mib in [2.5, 4.0]:
        r_bps = int(r_mib * 1048576)
        trs = []
        for r in range(2):
            wd = TMP / f"bb_cap_{r_mib}_{r}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]: (wd / s).mkdir(parents=True)
            oj = wd / "g.json"
            tsp = Path(f"/dev/shm/ww_v15_cap_{r_mib}_{r}.csv")
            os.sync(); time.sleep(1.0)
            subprocess.run([
                GATE, "--mode", "wearwall_fixed_res",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--work-conserving", "1", "--device-wear-bps", str(r_bps),
                "--timeseries", str(tsp), "--out", str(oj),
                "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 60 {wd}/core.json 0 WAL 1",
                "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom 60 {wd}/atom.json",
                "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt 60 {wd}/mqtt.json",
                "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log 60 {wd}/log.json 40",
            ], check=True)
            g = json.loads(oj.read_text())
            ms = json.loads((wd / "core.json").read_text())
            bb = extract_byte_balance(g)
            rows = parse_1s_timeseries(tsp); tsp.unlink(missing_ok=True)
            errs = sorted([100.0 * (x[1] - r_mib) / r_mib for x in rows if x[0] >= 3.0])
            bb.update({
                "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
                "host_mib_s": round((g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]) / 1048576.0 / g["wall_s"], 3),
                "win1s_err_p10_pct": round(pct_val(errs, 0.10), 2),
                "win1s_err_p50_pct": round(pct_val(errs, 0.50), 2),
                "win1s_err_p90_pct": round(pct_val(errs, 0.90), 2),
                "win1s_err_p95_pct": round(pct_val(errs, 0.95), 2),
                "win1s_err_p99_pct": round(pct_val(errs, 0.99), 2),
            })
            trs.append(bb)
            shutil.rmtree(wd, ignore_errors=True)
            print(f"  [BB R_dev={r_mib} r{r}] direct={bb['direct_pct']}%, resid={bb['allocated_residual_pct']}%, unapp={bb['unapportioned_pct']}%, 1s err P10/P50/P95={bb['win1s_err_p10_pct']}/{bb['win1s_err_p50_pct']}/{bb['win1s_err_p95_pct']}%", flush=True)
        out[f"cap_{r_mib}_mib_s_60s"] = summarize_dict_list(trs, ["direct_pct", "allocated_residual_pct", "unapportioned_pct", "clipped_debt_pct_of_host", "host_mib_s", "core_tps", "core_p99_ms", "win1s_err_p10_pct", "win1s_err_p50_pct", "win1s_err_p90_pct", "win1s_err_p95_pct", "win1s_err_p99_pct"])

    # 1D: Settling time & Byte Balance from 90s Regime Shift (FixedRes)
    wd = TMP / "bb_rs90"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "rs1", "rs2", "log"]: (wd / s).mkdir(parents=True)
    oj = wd / "g.json"; tsp = Path("/dev/shm/ww_v15_rs90.csv")
    os.sync(); time.sleep(1.0)
    subprocess.run([
        GATE, "--mode", "wearwall_fixed_res",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--timeseries", str(tsp), "--out", str(oj),
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 90 {wd}/core.json 0 WAL 1",
        "--tenant", f"regime_a|358400|65536|0|{WORK} regime_shift_3phase {wd}/rs1 90 {wd}/rs1.json",
        "--tenant", f"regime_b|358400|65536|0|{WORK} regime_shift_3phase {wd}/rs2 90 {wd}/rs2.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log 90 {wd}/log.json 40",
    ], check=True)
    g = json.loads(oj.read_text())
    rows = parse_1s_timeseries(tsp); tsp.unlink(missing_ok=True)
    bb_rs = extract_byte_balance(g)
    # Compute settling time after t=30s and t=60s: first second where |add_kib - 700| <= 15% (105 KiB/s)
    def settling_s(t_edge):
        for sec, _, ak in rows:
            if sec >= t_edge and abs(ak - 700.0) <= 105.0:
                return round(sec - t_edge, 1)
        return -1.0
    bb_rs["settling_after_p1_p2_s"] = settling_s(30.0)
    bb_rs["settling_after_p2_p3_s"] = settling_s(60.0)
    add_all = sorted([100.0 * (x[2] - 700.0) / 700.0 for x in rows if x[0] >= 3.0])
    bb_rs["addon_1s_err_p10_pct"] = round(pct_val(add_all, 0.10), 2)
    bb_rs["addon_1s_err_p50_pct"] = round(pct_val(add_all, 0.50), 2)
    bb_rs["addon_1s_err_p95_pct"] = round(pct_val(add_all, 0.95), 2)
    out["regime_shift_90s_byte_balance"] = bb_rs
    shutil.rmtree(wd, ignore_errors=True)
    print("  [BB Regime90]", bb_rs, flush=True)
    return out


def run_v15_block2_matched_service(s_atom, frozen_scale):
    print("\n=== [V15-2] Matched Useful Work (Fixed Offered Add-on Rate: 4+4 Hz & 8+8 Hz, 60s x 2) ===", flush=True)
    orig_sched = get_active_scheduler()
    out = {}
    for hz in [4, 8]:
        offered_total = 2 * hz * 60
        hz_out = {}
        for pol in ["unprotected", "bfq_1000_1_plus_iomax", "static_diff", "wearwall_fixed_res"]:
            trs = []
            for r in range(2):
                wd = TMP / f"ms_{hz}_{pol}_{r}"
                shutil.rmtree(wd, ignore_errors=True)
                for s in ["core", "a1", "a2", "log"]: (wd / s).mkdir(parents=True)
                try:
                    if pol == "bfq_1000_1_plus_iomax":
                        setup_cg_root(); set_scheduler("bfq")
                        cg_hi = make_leaf_cg("hi", wbps=None, bfq_weight=1000)
                        cg_a1 = make_leaf_cg("a1", wbps=358400, bfq_weight=1)
                        cg_a2 = make_leaf_cg("a2", wbps=358400, bfq_weight=1)
                        os.sync(); time.sleep(1.0)
                        b0, t0 = read_mmc_bytes(), time.perf_counter()
                        ps = [
                            spawn_in_cg(cg_hi, ["python3", SQLP, str(wd / "core"), "60", str(wd / "core.json"), "0", "WAL", "1"]),
                            spawn_in_cg(cg_a1, [WORK, "atomic_json_rated", str(wd / "a1"), "60", str(wd / "a1.json"), str(hz)]),
                            spawn_in_cg(cg_a2, [WORK, "atomic_json_rated", str(wd / "a2"), "60", str(wd / "a2.json"), str(hz)]),
                            spawn_in_cg(cg_hi, [WORK, "append_log", str(wd / "log"), "60", str(wd / "log.json"), "40"]),
                        ]
                        for p in ps: p.wait()
                        os.sync(); time.sleep(0.1)
                        ws = time.perf_counter() - t0
                        tot_b = read_mmc_bytes() - b0
                    else:
                        gmode = "none" if pol == "unprotected" else ("padll_diff" if pol == "static_diff" else "wearwall_fixed_res")
                        cmd = [GATE, "--mode", gmode, "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA), "--out", str(wd / "g.json")]
                        if pol == "static_diff":
                            cmd += ["--padll-diff-scale", str(frozen_scale)]
                        cmd += [
                            "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 60 {wd}/core.json 0 WAL 1",
                            "--tenant", f"atom1|358400|65536|0|{WORK} atomic_json_rated {wd}/a1 60 {wd}/a1.json {hz}",
                            "--tenant", f"atom2|358400|65536|0|{WORK} atomic_json_rated {wd}/a2 60 {wd}/a2.json {hz}",
                            "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log 60 {wd}/log.json 40",
                        ]
                        os.sync(); time.sleep(1.0)
                        subprocess.run(cmd, check=True)
                        g = json.loads((wd / "g.json").read_text())
                        ws = g["wall_s"]
                        tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
                    ms = json.loads((wd / "core.json").read_text())
                    m1 = json.loads((wd / "a1.json").read_text())
                    m2 = json.loads((wd / "a2.json").read_text())
                    comp = m1["ops"] + m2["ops"]
                    trs.append({
                        "offered_ops": offered_total,
                        "completed_ops": comp,
                        "completion_pct": round(100.0 * comp / offered_total, 2),
                        "addon_p50_ms": round(0.5 * (m1["p50_ms"] + m2["p50_ms"]), 2),
                        "addon_p99_ms": round(0.5 * (m1["p99_ms"] + m2["p99_ms"]), 2),
                        "core_tps": ms["tps"],
                        "core_p99_ms": ms["p99_ms"],
                        "host_mib_s": round(tot_b / 1048576.0 / ws, 3),
                        "indep_addons_kib_s": round((comp * s_atom) / 1024.0 / ws, 1),
                    })
                    print(f"  [Matched {hz}+{hz}Hz {pol:21s} r{r}] comp={comp}/{offered_total} ({trs[-1]['completion_pct']}%), addP99={trs[-1]['addon_p99_ms']}ms, SQLite={ms['tps']}TPS (P99={ms['p99_ms']}ms), host={trs[-1]['host_mib_s']}MiB/s", flush=True)
                finally:
                    set_scheduler(orig_sched); cleanup_cg_root()
                    shutil.rmtree(wd, ignore_errors=True)
            hz_out[pol] = summarize_dict_list(trs, ["completed_ops", "completion_pct", "addon_p50_ms", "addon_p99_ms", "core_tps", "core_p99_ms", "host_mib_s", "indep_addons_kib_s"])
        out[f"offered_{hz}plus{hz}hz"] = hz_out
    return out


def run_v15_block3_rdev_decomposition():
    print("\n=== [V15-3] Same-Aggregate-Rate R_dev=4.0 MiB/s Decomposition (Phased-Idle + Simultaneous Resume, 60s x 3) ===", flush=True)
    # 3 policies at identical R_dev = 4.0 MiB/s (4,194,304 B/s) with phased_atomic add-ons
    # (idle [0,20s) & [40,60s], BOTH resume simultaneously at t=20s!):
    #   1. global_device_pacing: --mode global_stall --global-budget-bps 4194304
    #   2. fixed_reservation   : --mode wearwall_fixed_res --work-conserving 0
    #                            (SQLite 2.5M + atom1 350K + atom2 350K + log 800K = 4.0M fixed!)
    #   3. elastic_sharing     : --mode wearwall_fixed_res --work-conserving 1 --device-wear-bps 4194304
    #                            (same base weights summing to 4.0M, borrowing idle add-on quota during [0,20) & [40,60]!)
    out = {}
    configs = [
        ("global_device_pacing", ["--mode", "global_stall", "--global-budget-bps", "4194304", "--global-burst", "262144"]),
        ("fixed_reservation",    ["--mode", "wearwall_fixed_res", "--work-conserving", "0"]),
        ("elastic_sharing",      ["--mode", "wearwall_fixed_res", "--work-conserving", "1", "--device-wear-bps", "4194304"]),
    ]
    for cname, extra in configs:
        trs = []
        for r in range(3):
            wd = TMP / f"rd4_{cname}_{r}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "a1", "a2", "log"]: (wd / s).mkdir(parents=True)
            oj = wd / "g.json"; tsp = Path(f"/dev/shm/ww_v15_rd4_{cname}_{r}.csv")
            os.sync(); time.sleep(1.0)
            subprocess.run([
                GATE, "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--timeseries", str(tsp), "--out", str(oj),
            ] + extra + [
                "--tenant", f"core_sqlite|2621440|262144|0|python3 {SQLP} {wd}/core 60 {wd}/core.json 0 WAL 1",
                "--tenant", f"phased1|358400|65536|0|{WORK} phased_atomic {wd}/a1 60 {wd}/a1.json",
                "--tenant", f"phased2|358400|65536|0|{WORK} phased_atomic {wd}/a2 60 {wd}/a2.json",
                "--tenant", f"sensor_log|856064|131072|0|{WORK} append_log {wd}/log 60 {wd}/log.json 20",
            ], check=True)
            g = json.loads(oj.read_text())
            ms = json.loads((wd / "core.json").read_text())
            m1 = json.loads((wd / "a1.json").read_text())
            m2 = json.loads((wd / "a2.json").read_text())
            rows = parse_1s_timeseries(tsp); tsp.unlink(missing_ok=True)
            h_all = sorted([x[1] for x in rows if x[0] >= 3.0])
            resume_win = [x[1] for x in rows if 20.0 <= x[0] <= 26.0]
            host_mib_s = (g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]) / 1048576.0 / g["wall_s"]
            trs.append({
                "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
                "phased_addon_ops": m1["ops"] + m2["ops"],
                "host_mib_s": round(host_mib_s, 3),
                "win1s_p95_mib_s": round(pct_val(h_all, 0.95), 3),
                "resume_peak_1s_mib_s": round(max(resume_win), 3) if resume_win else round(host_mib_s, 3),
                "max_sum_q_eff_kib_s": g["max_epoch_sum_q_eff_kib_s"],
            })
            shutil.rmtree(wd, ignore_errors=True)
            print(f"  [R_dev=4M {cname:20s} r{r}] TPS={ms['tps']:.1f} (P99={ms['p99_ms']:.1f}ms), host={host_mib_s:.3f}MiB/s, 1sP95={trs[-1]['win1s_p95_mib_s']}, resumePeak={trs[-1]['resume_peak_1s_mib_s']}", flush=True)
        out[cname] = summarize_dict_list(trs, ["core_tps", "core_p99_ms", "phased_addon_ops", "host_mib_s", "win1s_p95_mib_s", "resume_peak_1s_mib_s"])
    out["p_elastic_vs_fixed_tps"] = paired_ttest_p(
        [t["core_tps"] for t in out["elastic_sharing"]["trials"]],
        [t["core_tps"] for t in out["fixed_reservation"]["trials"]],
    )
    return out


def main():
    p1 = json.loads(P1_JSON.read_text())
    s_atom = p1["solo_refs"]["atomic_json"]["bytes_per_op"]
    s_mqtt = p1["solo_refs"]["mqtt_spool"]["bytes_per_op"]
    frozen_scale = p1["frozen_padll_diff_calibration"]["frozen_padll_diff_scale"]

    shutil.rmtree(TMP, ignore_errors=True); TMP.mkdir(parents=True, exist_ok=True)
    state = {}
    try:
        state["byte_balance_and_settling"] = run_v15_block1_byte_balance(s_atom, s_mqtt)
        SHM_CKPT.write_text(json.dumps(state, indent=2))

        state["matched_useful_work_60s"] = run_v15_block2_matched_service(s_atom, frozen_scale)
        SHM_CKPT.write_text(json.dumps(state, indent=2))

        state["rdev_4m_decomposition_60s"] = run_v15_block3_rdev_decomposition()
        OUT_JSON.write_text(json.dumps(state, indent=2))
        print("\n=== [v15 Closing Suite Complete] Saved to", OUT_JSON, "===", flush=True)
    finally:
        cleanup_cg_root()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
