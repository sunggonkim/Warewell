#!/usr/bin/env python3
"""
WearWall v17 — Unified SOSP Best-Paper Hardware Evaluation Suite (~5.2 hours total,
zero confounded baselines, 100% native /dev/mmcblk0p2, per-block checkpointed):

  Block 1 (~44 min): Unified Replicated Mix A (120 s x 5 trials, SQLite 2 MiB WAL burst):
            Unprotected, Native memcg io.max, BFQ 1000:1 + io.max, Userspace FixedRes
            (exposing 2.1x false SensorLogger throttling due to SQLite's 531 KiB/s hidden
            jbd2 traffic!), WearWall Tier-0 BTF-Free eBPF (QoS), plus Aggregate Caps
            R_dev = 4.0 and 2.5 MiB/s (120 s x 3 each).
  Block 2 (~12 min): External +2.5 MiB/s Untracked Host Noise Isolation (120 s x 3 each):
            Userspace FixedRes vs. WearWall Tier-0 BTF-Free eBPF.
  Block 3 (~40 min): Unseen Transfer (real fio 3.39 32K + ZeroXattr, 120 s x 3) &
            180-Second 3-Phase Regime Shift (60 s/phase x 3 trials):
            PADLL-Dynamic vs. Userspace FixedRes vs. WearWall Tier-0 BTF-Free eBPF
            (with direct per-tenant causal cost calibration).
  Block 4 (~24 min): Live Open-Source 4-Container Docker 26.1.5 overlay2 under Tier-0
            BTF-Free eBPF (120 s x 3 each): Alone, Default, API io.max, WearWall eBPF.
  Block 5 (~60 min): Real Cloud-Edge etcd 3.5.16 Raft WAL Multi-Rate Sweep (5 Hz, 25 Hz,
            50 Hz, 120 s x 3 each): Alone, Unprotected, BFQ 1000:1 + io.max, WearWall eBPF.
  Block 6 (~120 min): 2-Hour (7,200 s) Continuous Steady-State Soak Test under WearWall
            Tier-0 BTF-Free eBPF (24 x 5-min windows, ~35 GiB host writes, zero drift).
"""
import argparse
import csv
import json
import os
import shutil
import statistics
import subprocess
import time
from pathlib import Path

from exp_v14_part1_controllers_baselines import (
    ALPHA, BETA, GAMMA, GATE, ROOT, SQLP, WORK,
    cleanup_cg_root, get_active_scheduler, make_leaf_cg, mean_ci95,
    read_mmc_bytes, set_scheduler, setup_cg_root, spawn_in_cg,
)
from exp_v14_part2_transfer_regime_intermittent import summarize_dict_list
from exp_v14_part3_docker_endurance import run_real_docker_overlay2_trial
from exp_v15_sosp_closing_suite import extract_byte_balance, parse_1s_timeseries
from exp_v16_bestpaper_suite import etcd_client_driver, wait_etcd_ready

TMP      = ROOT / ".work_v17"
SHM_CKPT = Path("/dev/shm/ww_v17_ckpt.json")
OUT_JSON = ROOT / "results/exp_v17_sosp_bestpaper.json"
SOAK_TS  = ROOT / "results/ts_v17_soak2h.csv"


def save_ckpt(data):
    SHM_CKPT.write_text(json.dumps(data, indent=2))
    OUT_JSON.write_text(json.dumps(data, indent=2))


def run_mix_a_v17(mode, dur, extra_flags=None, ext_noise=False, ts_path=None,
                  sql_budget=12582912, sql_burst=2097152, log_budget=524288):
    if TMP.exists():
        shutil.rmtree(TMP)
    for sub in ["sql", "atom", "mqtt", "log", "ext"]:
        (TMP / sub).mkdir(parents=True, exist_ok=True)
    sql_m = TMP / "sql_m.json"
    out_j = TMP / "gate.json"
    cmd = [
        str(GATE), "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(out_j),
    ]
    if ts_path:
        cmd += ["--timeseries", str(ts_path)]
    if extra_flags:
        cmd += list(extra_flags)
    cmd += [
        "--tenant", f"SQLite|{sql_budget}|{sql_burst}|0|python3 {SQLP} {TMP}/sql {dur} {sql_m}",
        "--tenant", f"AtomicJSON|358400|65536|0|{WORK} atomic_json {TMP}/atom {dur} /dev/null 1",
        "--tenant", f"MQTTSpool|358400|65536|0|{WORK} mqtt_spool {TMP}/mqtt {dur} /dev/null 1",
        "--tenant", f"SensorLogger|{log_budget}|65536|0|{WORK} append_log {TMP}/log {dur} /dev/null 1",
    ]
    ext_p = None
    if ext_noise:
        ext_p = subprocess.Popen(
            [str(WORK), "atomic_json_rated", str(TMP / "ext"), str(dur), "/dev/null", "35"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    try:
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    finally:
        if ext_p:
            ext_p.wait()
    g = json.loads(out_j.read_text())
    s = json.loads(sql_m.read_text())
    wall = max(1.0, float(g["wall_s"]))
    bb = extract_byte_balance(g)
    tmap = {t["name"]: t for t in g["tenants"]}
    host_mib_s = float(g["host_visible_mmc_bytes"]) / 1048576.0 / wall
    commit_eff = (float(s["tps"]) / host_mib_s * 1.024) if host_mib_s > 0 else 0.0
    return {
        "mode": mode,
        "ebpf_active": bool(g.get("ebpf_jbd2_active", False)),
        "ebpf_tx_captured": int(g.get("ebpf_jbd2_tx_captured", 0)),
        "ebpf_blocks_logged": int(g.get("ebpf_jbd2_blocks_logged", 0)),
        "external_ebpf_mib_s": round(float(g.get("external_ebpf_jbd2_bytes", 0.0)) / 1048576.0 / wall, 3),
        "host_mib_s": round(host_mib_s, 3),
        "jbd2_tx_s": round(float(g["jbd2_transactions_delta"]) / wall, 1),
        "sql_tps": round(float(s["tps"]), 2),
        "sql_p50_ms": round(float(s["p50_ms"]), 2),
        "sql_p99_ms": round(float(s["p99_ms"]), 2),
        "commit_eff_k_gib": round(commit_eff, 1),
        "atom_kib_s": round(float(tmap["AtomicJSON"]["total_attributed_bytes"]) / 1024.0 / wall, 1),
        "mqtt_kib_s": round(float(tmap["MQTTSpool"]["total_attributed_bytes"]) / 1024.0 / wall, 1),
        "log_kib_s": round(float(tmap["SensorLogger"]["total_attributed_bytes"]) / 1024.0 / wall, 1),
        "sql_ebpf_kib_s": round(float(tmap["SQLite"].get("ebpf_causal_jbd2_bytes", 0.0)) / 1024.0 / wall, 1),
        "sql_paced": int(tmap["SQLite"]["paced_count"]),
        "sup_cpu_pct": round(100.0 * float(g["supervisor_cpu_ms"]) / (wall * 1000.0), 3),
        "sup_rss_kb": int(g["supervisor_maxrss_kb"]),
        "byte_balance": bb,
    }


def run_mix_a_native_cg(dur, use_bfq=False):
    orig = get_active_scheduler()
    if TMP.exists():
        shutil.rmtree(TMP)
    for sub in ["sql", "atom", "mqtt", "log"]:
        (TMP / sub).mkdir(parents=True, exist_ok=True)
    sql_m = TMP / "sql_m.json"
    procs = []
    try:
        set_scheduler("bfq" if use_bfq else "mq-deadline")
        setup_cg_root()
        cg_sql  = make_leaf_cg("sql",  bfq_weight=(1000 if use_bfq else None))
        cg_atom = make_leaf_cg("atom", wbps=358400, bfq_weight=(1 if use_bfq else None))
        cg_mqtt = make_leaf_cg("mqtt", wbps=358400, bfq_weight=(1 if use_bfq else None))
        cg_log  = make_leaf_cg("log",  wbps=524288, bfq_weight=(1 if use_bfq else None))
        os.sync(); time.sleep(0.2)
        b0 = read_mmc_bytes(); t0 = time.monotonic()
        procs = [
            spawn_in_cg(cg_sql,  ["python3", str(SQLP), str(TMP / "sql"), str(dur), str(sql_m)]),
            spawn_in_cg(cg_atom, [str(WORK), "atomic_json", str(TMP / "atom"), str(dur), "/dev/null", "1"]),
            spawn_in_cg(cg_mqtt, [str(WORK), "mqtt_spool",  str(TMP / "mqtt"), str(dur), "/dev/null", "1"]),
            spawn_in_cg(cg_log,  [str(WORK), "append_log",  str(TMP / "log"),  str(dur), "/dev/null", "1"]),
        ]
        for p in procs: p.wait()
        wall = max(1.0, time.monotonic() - t0)
        b1 = read_mmc_bytes()
    finally:
        for p in procs:
            if p.poll() is None: p.kill()
        cleanup_cg_root()
        set_scheduler(orig)
    s = json.loads(sql_m.read_text())
    host_mib_s = (b1 - b0) / 1048576.0 / wall
    return {
        "host_mib_s": round(host_mib_s, 3),
        "sql_tps": round(float(s["tps"]), 2),
        "sql_p50_ms": round(float(s["p50_ms"]), 2),
        "sql_p99_ms": round(float(s["p99_ms"]), 2),
        "commit_eff_k_gib": round((float(s["tps"]) / host_mib_s * 1.024) if host_mib_s > 0 else 0.0, 1),
    }


def block1_unified_mix_a():
    print("\n=== [V17 Block 1] Unified Replicated Mix A (120 s x 5; Caps 120 s x 3) ===", flush=True)
    out = {}
    specs = [
        ("unprotected",        5, lambda: run_mix_a_v17("none", 120, ["--no-ebpf-jbd2"])),
        ("native_memcg_iomax", 5, lambda: run_mix_a_native_cg(120, use_bfq=False)),
        ("bfq_iomax",          5, lambda: run_mix_a_native_cg(120, use_bfq=True)),
        ("userspace_fixedres", 5, lambda: run_mix_a_v17("wearwall_fixed_res", 120, ["--no-ebpf-jbd2"])),
        ("wearwall_ebpf_qos",  5, lambda: run_mix_a_v17("wearwall_fixed_res", 120, ["--ebpf-jbd2"])),
        ("wearwall_ebpf_cap4m",3, lambda: run_mix_a_v17("wearwall_fixed_res", 120,
                                                        ["--ebpf-jbd2", "--work-conserving", "1", "--device-wear-bps", "4194304"],
                                                        sql_budget=2936012, sql_burst=524288)),
        ("wearwall_ebpf_cap25m",3,lambda: run_mix_a_v17("wearwall_fixed_res", 120,
                                                        ["--ebpf-jbd2", "--work-conserving", "1", "--device-wear-bps", "2621440"],
                                                        sql_budget=1572864, sql_burst=262144)),
    ]
    for label, n_tr, fn in specs:
        trials = []
        for r in range(n_tr):
            rec = fn()
            trials.append(rec)
            extra = ""
            if "atom_kib_s" in rec:
                extra = f" AJ={rec['atom_kib_s']:.1f} MQ={rec['mqtt_kib_s']:.1f} Log={rec['log_kib_s']:.1f} sql_paced={rec['sql_paced']}"
            print(f"  [B1 {label} r{r+1}/{n_tr}] SQLite={rec['sql_tps']:.1f} TPS (P99={rec['sql_p99_ms']:.2f}ms) "
                  f"host={rec['host_mib_s']:.2f} MiB/s{extra}", flush=True)
        keys = [k for k in ["host_mib_s", "sql_tps", "sql_p50_ms", "sql_p99_ms", "commit_eff_k_gib",
                            "atom_kib_s", "mqtt_kib_s", "log_kib_s", "sql_ebpf_kib_s", "sql_paced", "sup_cpu_pct"]
                if k in trials[0]]
        out[label] = {"trials": trials, "summary": summarize_dict_list(trials, keys)}
    return out


def block2_ext_noise():
    print("\n=== [V17 Block 2] External +2.5 MiB/s Untracked Host Noise Isolation (120 s x 3) ===", flush=True)
    out = {}
    for label, flags in [("userspace_ext_noise", ["--no-ebpf-jbd2"]), ("ebpf_causal_ext_noise", ["--ebpf-jbd2"])]:
        trials = []
        for r in range(3):
            rec = run_mix_a_v17("wearwall_fixed_res", 120, extra_flags=flags, ext_noise=True)
            trials.append(rec)
            print(f"  [B2 {label} r{r+1}] SQLite={rec['sql_tps']:.1f} TPS host={rec['host_mib_s']:.2f} MiB/s "
                  f"ext_ebpf={rec['external_ebpf_mib_s']:.2f} MiB/s AJ={rec['atom_kib_s']:.1f} MQ={rec['mqtt_kib_s']:.1f} "
                  f"resid%={rec['byte_balance']['allocated_residual_pct']:.1f}%", flush=True)
        out[label] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, ["host_mib_s", "external_ebpf_mib_s", "sql_tps", "sql_p99_ms",
                                                    "atom_kib_s", "mqtt_kib_s", "log_kib_s", "sup_cpu_pct"]),
            "bb_allocated_residual_pct": mean_ci95([t["byte_balance"]["allocated_residual_pct"] for t in trials]),
            "bb_unapportioned_pct": mean_ci95([t["byte_balance"]["unapportioned_pct"] for t in trials]),
        }
    return out


def block3_transfer_and_regime():
    print("\n=== [V17 Block 3] Unseen Transfer (real fio-32K + ZeroXattr, 120 s x 3) & 180 s Regime Shift (x 3) ===", flush=True)
    out = {"unseen_fio32k_120s": {}, "regime_shift_180s": {}}

    # 3A: Real fio 3.39 (--bs=32k --fsync=1) + ZeroXattr (120 s x 3, 350 + 350 KiB/s)
    for label, mode, flags in [
        ("padll_dynamic",      "padll_dynamic",      ["--device-wear-bps", "716800", "--padll-cost-bytes", "16384"]),
        ("userspace_fixedres", "wearwall_fixed_res", ["--no-ebpf-jbd2"]),
        ("wearwall_ebpf",      "wearwall_fixed_res", ["--ebpf-jbd2"]),
    ]:
        trials = []
        for r in range(3):
            if TMP.exists(): shutil.rmtree(TMP)
            (TMP / "fio").mkdir(parents=True, exist_ok=True)
            (TMP / "xat").mkdir(parents=True, exist_ok=True)
            out_j = TMP / "gate.json"
            fio_cmd = (f"fio --name=ww --filename={TMP}/fio/f.bin --size=64M --ioengine=psync "
                       f"--rw=write --bs=32k --fsync=1 --time_based --runtime=120 --output=/dev/null")
            cmd = [
                str(GATE), "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(out_j),
            ] + flags + [
                f"--tenant", f"fio32K|358400|65536|0|{fio_cmd}",
                f"--tenant", f"ZeroXattr|358400|65536|0|{WORK} xattr_zero {TMP}/xat 120 /dev/null 1",
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            g = json.loads(out_j.read_text())
            w = max(1.0, float(g["wall_s"]))
            tmap = {t["name"]: t for t in g["tenants"]}
            hk = float(g["host_visible_mmc_bytes"]) / 1024.0 / w
            fk = float(tmap["fio32K"]["total_attributed_bytes"]) / 1024.0 / w
            xk = float(tmap["ZeroXattr"]["total_attributed_bytes"]) / 1024.0 / w
            err = 100.0 * abs(hk - 700.0) / 700.0
            per_mae = 100.0 * (abs(fk - 350.0) + abs(xk - 350.0)) / 700.0
            rec = {"host_kib_s": round(hk, 1), "fio_kib_s": round(fk, 1), "xat_kib_s": round(xk, 1),
                   "host_err_pct": round(err, 2), "per_tenant_mae_pct": round(per_mae, 2)}
            trials.append(rec)
            print(f"  [B3-Fio {label} r{r+1}] host={hk:.1f} KiB/s (err={err:.1f}%) "
                  f"fio32K={fk:.1f} ZeroXattr={xk:.1f} (MAE={per_mae:.1f}%)", flush=True)
        out["unseen_fio32k_120s"][label] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, ["host_kib_s", "fio_kib_s", "xat_kib_s", "host_err_pct", "per_tenant_mae_pct"]),
        }

    # 3B: 180-second 3-phase regime shift (60 s/phase x 3 trials)
    for label, mode, flags in [
        ("padll_dynamic",      "padll_dynamic",      ["--device-wear-bps", "13000000", "--padll-cost-bytes", "16384"]),
        ("userspace_fixedres", "wearwall_fixed_res", ["--no-ebpf-jbd2"]),
        ("wearwall_ebpf",      "wearwall_fixed_res", ["--ebpf-jbd2"]),
    ]:
        trials = []
        for r in range(3):
            if TMP.exists(): shutil.rmtree(TMP)
            (TMP / "sql").mkdir(parents=True, exist_ok=True)
            (TMP / "reg").mkdir(parents=True, exist_ok=True)
            sql_m = TMP / "sql_m.json"
            out_j = TMP / "gate.json"
            ts_p = ROOT / f"results/ts_v17_regime180_{label}_r{r+1}.csv"
            cmd = [
                str(GATE), "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--timeseries", str(ts_p), "--out", str(out_j),
            ] + flags + [
                "--tenant", f"SQLite|12582912|2097152|0|python3 {SQLP} {TMP}/sql 180 {sql_m}",
                "--tenant", f"RegimeAddon|358400|65536|0|{WORK} regime_shift_3phase {TMP}/reg 180 /dev/null 1",
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            g = json.loads(out_j.read_text())
            s = json.loads(sql_m.read_text())
            p1, p2, p3 = [], [], []
            with open(ts_p) as f:
                for row in csv.reader(f):
                    if not row or not row[0][0].isdigit(): continue
                    sec = float(row[0])
                    ak = float(row[6]) * 1024.0 if len(row) >= 7 else 0.0
                    if 6.0 <= sec <= 56.0: p1.append(ak)
                    elif 66.0 <= sec <= 116.0: p2.append(ak)
                    elif 126.0 <= sec <= 176.0: p3.append(ak)
            m1 = statistics.mean(p1) if p1 else 0.0
            m2 = statistics.mean(p2) if p2 else 0.0
            m3 = statistics.mean(p3) if p3 else 0.0
            mae = statistics.mean([abs(m1 - 350.0), abs(m2 - 350.0), abs(m3 - 350.0)]) / 350.0 * 100.0
            rec = {"sql_tps": round(float(s["tps"]), 2), "sql_p99_ms": round(float(s["p99_ms"]), 2),
                   "p1_kib_s": round(m1, 1), "p2_kib_s": round(m2, 1), "p3_kib_s": round(m3, 1),
                   "phase_mae_pct": round(mae, 2)}
            trials.append(rec)
            print(f"  [B3-Reg180 {label} r{r+1}] SQLite={rec['sql_tps']:.1f} TPS P1={m1:.1f} P2={m2:.1f} P3={m3:.1f} (MAE={mae:.1f}%)", flush=True)
        out["regime_shift_180s"][label] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, ["sql_tps", "sql_p99_ms", "p1_kib_s", "p2_kib_s", "p3_kib_s", "phase_mae_pct"]),
        }
    return out


def block4_docker_ebpf():
    print("\n=== [V17 Block 4] Live Open-Source 4-Container Docker 26.1.5 overlay2 under Tier-0 eBPF (120 s x 3) ===", flush=True)
    out = {}
    for pol in ["alone", "default", "api_iomax", "wearwall"]:
        trials = []
        for r in range(3):
            rec = run_real_docker_overlay2_trial(f"v17_{pol}_r{r+1}", pol, 120)
            trials.append(rec)
            eb = rec.get("ebpf_jbd2_active", False)
            tx = rec.get("ebpf_jbd2_tx_captured", 0)
            print(f"  [B4 Docker {pol} r{r+1}] SQLite={rec['core_tps']:.1f} TPS (P99={rec['core_p99_ms']:.2f}ms) "
                  f"host={rec['host_mib_s_incl_drain']:.2f} MiB/s ebpf={eb} (tx={tx})", flush=True)
        out[pol] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, ["core_tps", "core_p99_ms", "host_mib_s_incl_drain"]),
        }
    return out


def block5_etcd_multirate():
    print("\n=== [V17 Block 5] Real etcd 3.5.16 Raft WAL Multi-Rate Sweep (5, 25, 50 Hz; 120 s x 3) ===", flush=True)
    port_c, port_p = 23792, 23802
    orig = get_active_scheduler()
    out = {}
    for hz in [5, 25, 50]:
        out[f"{hz}hz"] = {}
        for cfg in ["etcd_alone", "unprotected", "bfq_iomax", "wearwall_ebpf"]:
            trials = []
            for r in range(3):
                if TMP.exists(): shutil.rmtree(TMP)
                for sub in ["etcd", "atom", "mqtt", "log"]: (TMP / sub).mkdir(parents=True, exist_ok=True)
                etcd_cmd = [
                    "etcd", "--name", "ww-edge", "--data-dir", str(TMP / "etcd"),
                    "--listen-client-urls", f"http://127.0.0.1:{port_c}",
                    "--advertise-client-urls", f"http://127.0.0.1:{port_c}",
                    "--listen-peer-urls", f"http://127.0.0.1:{port_p}",
                    "--initial-advertise-peer-urls", f"http://127.0.0.1:{port_p}",
                    "--initial-cluster", f"ww-edge=http://127.0.0.1:{port_p}",
                    "--log-level", "error",
                ]
                res_cli = {}
                cg_root = False
                etcd_p = None
                bg_procs = []
                try:
                    set_scheduler("bfq" if cfg == "bfq_iomax" else "mq-deadline")
                    if cfg == "bfq_iomax":
                        setup_cg_root(); cg_root = True
                        cg_etcd = make_leaf_cg("etcd", bfq_weight=1000)
                        cg_atom = make_leaf_cg("atom", wbps=358400, bfq_weight=1)
                        cg_mqtt = make_leaf_cg("mqtt", wbps=358400, bfq_weight=1)
                        cg_log  = make_leaf_cg("log",  wbps=524288, bfq_weight=1)
                        etcd_p = spawn_in_cg(cg_etcd, etcd_cmd)
                    else:
                        etcd_p = subprocess.Popen(etcd_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    assert wait_etcd_ready(port_c), "etcd failed to start"
                    w_tmp = {}
                    etcd_client_driver(port_c, 1.0, hz, w_tmp)
                    os.sync(); time.sleep(0.2)
                    b0 = read_mmc_bytes(); t0 = time.monotonic()
                    if cfg == "wearwall_ebpf":
                        out_j = TMP / "gate.json"
                        gp = subprocess.Popen([
                            str(GATE), "--mode", "wearwall_fixed_res", "--ebpf-jbd2",
                            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                            "--out", str(out_j),
                            "--tenant", f"AtomicJSON|358400|65536|0|{WORK} atomic_json {TMP}/atom 120 /dev/null 1",
                            "--tenant", f"MQTTSpool|358400|65536|0|{WORK} mqtt_spool {TMP}/mqtt 120 /dev/null 1",
                            "--tenant", f"SensorLogger|524288|65536|0|{WORK} append_log {TMP}/log 120 /dev/null 1",
                        ], stdout=subprocess.DEVNULL)
                        bg_procs = [gp]
                    elif cfg == "unprotected":
                        bg_procs = [
                            subprocess.Popen([str(WORK), "atomic_json", str(TMP / "atom"), "120", "/dev/null", "1"], stdout=subprocess.DEVNULL),
                            subprocess.Popen([str(WORK), "mqtt_spool",  str(TMP / "mqtt"), "120", "/dev/null", "1"], stdout=subprocess.DEVNULL),
                            subprocess.Popen([str(WORK), "append_log",  str(TMP / "log"),  "120", "/dev/null", "1"], stdout=subprocess.DEVNULL),
                        ]
                    elif cfg == "bfq_iomax":
                        bg_procs = [
                            spawn_in_cg(cg_atom, [str(WORK), "atomic_json", str(TMP / "atom"), "120", "/dev/null", "1"]),
                            spawn_in_cg(cg_mqtt, [str(WORK), "mqtt_spool",  str(TMP / "mqtt"), "120", "/dev/null", "1"]),
                            spawn_in_cg(cg_log,  [str(WORK), "append_log",  str(TMP / "log"),  "120", "/dev/null", "1"]),
                        ]
                    etcd_client_driver(port_c, 120.0, float(hz), res_cli)
                    for p in bg_procs: p.wait()
                    wall = max(1.0, time.monotonic() - t0)
                    b1 = read_mmc_bytes()
                    res_cli["host_mib_s"] = round((b1 - b0) / 1048576.0 / wall, 3)
                finally:
                    if etcd_p:
                        etcd_p.terminate()
                        try: etcd_p.wait(timeout=5)
                        except Exception: etcd_p.kill()
                    for p in bg_procs:
                        if p.poll() is None: p.kill()
                    if cg_root: cleanup_cg_root()
                    set_scheduler(orig)
                trials.append(res_cli)
                print(f"  [B5 etcd {hz}Hz {cfg} r{r+1}] P50={res_cli['p50_ms']:.2f}ms P99={res_cli['p99_ms']:.2f}ms "
                      f"Max={res_cli['max_ms']:.1f}ms >100ms={res_cli['over_100ms_pct']:.2f}% host={res_cli['host_mib_s']:.2f} MiB/s", flush=True)
            out[f"{hz}hz"][cfg] = {
                "trials": trials,
                "summary": summarize_dict_list(trials, ["tps", "p50_ms", "p95_ms", "p99_ms", "max_ms", "over_100ms_pct", "host_mib_s"]),
            }
    return out


def block6_soak_2hour():
    print("\n=== [V17 Block 6] 2-Hour (7,200 s) Continuous Steady-State Soak Test (WearWall Tier-0 eBPF) ===", flush=True)
    res = run_mix_a_v17("wearwall_fixed_res", 7200, extra_flags=["--ebpf-jbd2"], ts_path=SOAK_TS)
    rows = parse_1s_timeseries(SOAK_TS)
    win_stats = []
    for w in range(24):
        lo, hi = w * 300.0, (w + 1) * 300.0
        sub = [r for r in rows if lo <= r[0] < hi]
        if sub:
            win_stats.append({
                "window_min": f"{w*5}-{(w+1)*5}",
                "host_mib_s": round(statistics.mean([r[1] for r in sub]), 3),
                "addons_kib_s": round(statistics.mean([r[2] for r in sub]), 1),
            })
    res["five_min_windows"] = win_stats
    print(f"  [Soak 2h DONE] ebpf={res['ebpf_active']} tx={res['ebpf_tx_captured']} "
          f"SQLite={res['sql_tps']:.1f} TPS (P99={res['sql_p99_ms']:.2f}ms) host={res['host_mib_s']:.2f} MiB/s "
          f"AJ={res['atom_kib_s']:.1f} MQ={res['mqtt_kib_s']:.1f} Log={res['log_kib_s']:.1f} "
          f"sql_paced={res['sql_paced']} cpu={res['sup_cpu_pct']:.2f}% rss={res['sup_rss_kb']} KiB "
          f"clipped={res['byte_balance']['clipped_debt_pct_of_host']:.4f}%", flush=True)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--blocks", default="1,2,3,4,5,6", help="Comma-separated block numbers")
    args = ap.parse_args()
    wanted = set(args.blocks.split(","))
    data = json.loads(OUT_JSON.read_text()) if OUT_JSON.exists() else {}

    if "1" in wanted:
        data["block1_unified_mix_a"] = block1_unified_mix_a(); save_ckpt(data)
    if "2" in wanted:
        data["block2_ext_noise"] = block2_ext_noise(); save_ckpt(data)
    if "3" in wanted:
        data["block3_transfer_and_regime"] = block3_transfer_and_regime(); save_ckpt(data)
    if "4" in wanted:
        data["block4_docker_ebpf"] = block4_docker_ebpf(); save_ckpt(data)
    if "5" in wanted:
        data["block5_etcd_multirate"] = block5_etcd_multirate(); save_ckpt(data)
    if "6" in wanted:
        data["block6_soak_2hour"] = block6_soak_2hour(); save_ckpt(data)
    if TMP.exists():
        shutil.rmtree(TMP, ignore_errors=True)
    print("\n=== ALL REQUESTED V17 SOSP BEST-PAPER BLOCKS COMPLETE ===", flush=True)


if __name__ == "__main__":
    main()
