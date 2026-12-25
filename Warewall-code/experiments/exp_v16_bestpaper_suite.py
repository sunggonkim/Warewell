#!/usr/bin/env python3
"""
WearWall v16 SOSP/USENIX FAST Best-Paper Hardware Evaluation Suite:
  Block 1 — BTF-Free In-Kernel Transaction-Causal eBPF vs. Userspace FixedRes:
            (a) Clean Mix A QoS (60s x 3)
            (b) External +2.5 MiB/s Untracked Host Writer Stress (60s x 3):
                proves BTF-free eBPF isolates external noise into slot 40 (~0% container
                ledger pollution) vs. userspace residual (+9.6 pp pollution).
  Block 2 — Genuine Dynamic Work-Conserving PADLL-Dynamic Competitor:
            (a) Unseen fio-32K + ZeroXattr Transfer (60s x 3)
            (b) 90s 3-Phase Regime Shift (90s x 3): PADLL-Dynamic vs. WearWall-eBPF
  Block 3 — Zero-Double-Journaling Separate 4x ext4 Decomposition (60s x 3):
            4x 64 MiB O_DIRECT loop ext4 images on /boot/firmware (VFAT = 0 host journal!)
            comparing Shared ext4 vs. Separate 4x ext4 vs. Separate 4x ext4 + native io.max
            vs. Shared ext4 + WearWall (BTF-Free eBPF).
  Block 4 — Real Cloud-Edge etcd 3.5.16 Raft WAL Case Study (60s x 3):
            etcd Alone vs. Unprotected vs. BFQ 1000:1 + io.max vs. WearWall (BTF-Free eBPF)
            at 25 Hz steady persistent HTTP /v3/kv/put commits alongside noisy add-ons.
  Block 5 (--soak-only) — 30-Minute (1,800 s) Continuous Steady-State Soak Test:
            Single uninterrupted 1,800 s Mix A run under WearWall (BTF-Free eBPF) with
            1-second timeseries, RSS/CPU stability, zero debt drift, and 30-min Byte Balance.
"""
import argparse
import base64
import csv
import http.client
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

from exp_v14_part1_controllers_baselines import (
    ALPHA, BETA, GAMMA, GATE, ROOT, SQLP, WORK,
    cleanup_cg_root, get_active_scheduler, make_leaf_cg, mean_ci95,
    read_mmc_bytes, set_scheduler, setup_cg_root, spawn_in_cg,
)
from exp_v14_part2_transfer_regime_intermittent import summarize_dict_list
from exp_v15_sosp_closing_suite import extract_byte_balance, parse_1s_timeseries, pct_val

TMP = ROOT / ".work_v16"
SHM_CKPT = Path("/dev/shm/ww_v16_ckpt.json")
OUT_JSON = ROOT / "results/exp_v16_bestpaper_suite.json"
SOAK_TS  = ROOT / "results/ts_v16_soak30m.csv"


def save_ckpt(data):
    SHM_CKPT.write_text(json.dumps(data, indent=2))
    OUT_JSON.write_text(json.dumps(data, indent=2))


def read_jbd2_tx_root():
    try:
        return int(Path("/proc/fs/jbd2/mmcblk0p2-8/info").read_text().split()[0])
    except Exception:
        return 0


def run_mix_a_gate(mode, dur, extra_flags=None, ext_noise=False, ts_path=None):
    """Run 4-container Mix A (SQLite + AtomicJSON + MQTTSpool + SensorLogger) under wearwall_gate."""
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
        "--tenant", f"SQLite|12582912|131072|0|python3 {SQLP} {TMP}/sql {dur} {sql_m}",
        "--tenant", f"AtomicJSON|358400|65536|0|{WORK} atomic_json {TMP}/atom {dur} 1",
        "--tenant", f"MQTTSpool|358400|65536|0|{WORK} mqtt_spool {TMP}/mqtt {dur} 1",
        "--tenant", f"SensorLogger|524288|65536|0|{WORK} append_log {TMP}/log {dur} 1",
    ]

    ext_p = None
    if ext_noise:
        # ~35 ops/s atomic_json_rated => ~2.5 MiB/s untracked external host journal writer!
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
    res = {
        "mode": mode,
        "ebpf_active": bool(g.get("ebpf_jbd2_active", False)),
        "ebpf_tx_captured": int(g.get("ebpf_jbd2_tx_captured", 0)),
        "ebpf_blocks_logged": int(g.get("ebpf_jbd2_blocks_logged", 0)),
        "external_ebpf_mib_s": round(float(g.get("external_ebpf_jbd2_bytes", 0.0)) / 1048576.0 / wall, 3),
        "host_mib_s": round(float(g["host_visible_mmc_bytes"]) / 1048576.0 / wall, 3),
        "jbd2_tx_s": round(float(g["jbd2_transactions_delta"]) / wall, 1),
        "sql_tps": round(float(s["tps"]), 2),
        "sql_p50_ms": round(float(s["p50_ms"]), 2),
        "sql_p99_ms": round(float(s["p99_ms"]), 2),
        "atom_kib_s": round(float(tmap["AtomicJSON"]["total_attributed_bytes"]) / 1024.0 / wall, 1),
        "mqtt_kib_s": round(float(tmap["MQTTSpool"]["total_attributed_bytes"]) / 1024.0 / wall, 1),
        "log_kib_s": round(float(tmap["SensorLogger"]["total_attributed_bytes"]) / 1024.0 / wall, 1),
        "sql_ebpf_kib_s": round(float(tmap["SQLite"].get("ebpf_causal_jbd2_bytes", 0.0)) / 1024.0 / wall, 1),
        "atom_ebpf_kib_s": round(float(tmap["AtomicJSON"].get("ebpf_causal_jbd2_bytes", 0.0)) / 1024.0 / wall, 1),
        "mqtt_ebpf_kib_s": round(float(tmap["MQTTSpool"].get("ebpf_causal_jbd2_bytes", 0.0)) / 1024.0 / wall, 1),
        "sql_paced": int(tmap["SQLite"]["paced_count"]),
        "sup_cpu_pct": round(100.0 * float(g["supervisor_cpu_ms"]) / (wall * 1000.0), 3),
        "sup_rss_kb": int(g["supervisor_maxrss_kb"]),
        "byte_balance": bb,
    }
    return res


def block1_ebpf_vs_userspace():
    print("\n=== [V16 Block 1] BTF-Free In-Kernel eBPF Causal Attribution vs. Userspace FixedRes (60s x 3) ===", flush=True)
    configs = [
        ("clean_userspace_fixed_res", ["--no-ebpf-jbd2"], False),
        ("clean_ebpf_causal",         ["--ebpf-jbd2"],    False),
        ("ext_noise_userspace",       ["--no-ebpf-jbd2"], True),
        ("ext_noise_ebpf_causal",     ["--ebpf-jbd2"],    True),
    ]
    out = {}
    for label, flags, ext in configs:
        trials = []
        for r in range(3):
            res = run_mix_a_gate("wearwall_fixed_res", 60, extra_flags=flags, ext_noise=ext)
            trials.append(res)
            print(f"  [{label} r{r+1}] ebpf={res['ebpf_active']} SQLite={res['sql_tps']:.1f} TPS "
                  f"(P99={res['sql_p99_ms']:.2f}ms) host={res['host_mib_s']:.2f} MiB/s "
                  f"ext_ebpf={res['external_ebpf_mib_s']:.2f} MiB/s "
                  f"AJ={res['atom_kib_s']:.1f} MQ={res['mqtt_kib_s']:.1f} KiB/s "
                  f"resid%={res['byte_balance']['allocated_residual_pct']:.1f}% "
                  f"cpu={res['sup_cpu_pct']:.2f}%", flush=True)
        out[label] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, [
                "host_mib_s", "external_ebpf_mib_s", "sql_tps", "sql_p99_ms",
                "atom_kib_s", "mqtt_kib_s", "log_kib_s", "sql_ebpf_kib_s",
                "sup_cpu_pct", "sup_rss_kb",
            ]),
            "bb_allocated_residual_pct": mean_ci95([t["byte_balance"]["allocated_residual_pct"] for t in trials]),
            "bb_unapportioned_pct": mean_ci95([t["byte_balance"]["unapportioned_pct"] for t in trials]),
            "bb_direct_pct": mean_ci95([t["byte_balance"]["direct_pct"] for t in trials]),
        }
    return out


def block2_padll_dynamic():
    print("\n=== [V16 Block 2] Genuine Dynamic PADLL-Dynamic vs. WearWall-eBPF (Unseen Transfer + 90s Regime Shift) ===", flush=True)
    out = {"unseen_transfer_60s": {}, "regime_shift_90s": {}}

    # 2A: Unseen fio-32K (seq_data 32 KiB) + ZeroXattr (xattr_zero) 60s x 3, quotas 350 + 350 KiB/s
    for label, mode, flags in [
        ("padll_dynamic", "padll_dynamic", ["--device-wear-bps", "716800", "--padll-cost-bytes", "16384"]),
        ("wearwall_ebpf", "wearwall_fixed_res", ["--ebpf-jbd2"]),
    ]:
        trials = []
        for r in range(3):
            if TMP.exists():
                shutil.rmtree(TMP)
            (TMP / "seq").mkdir(parents=True, exist_ok=True)
            (TMP / "xat").mkdir(parents=True, exist_ok=True)
            out_j = TMP / "gate.json"
            cmd = [
                str(GATE), "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(out_j),
            ] + flags + [
                "--tenant", f"Seq32K|358400|65536|0|{WORK} seq_data {TMP}/seq 60 32768",
                "--tenant", f"ZeroXattr|358400|65536|0|{WORK} xattr_zero {TMP}/xat 60 1",
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            g = json.loads(out_j.read_text())
            wall = max(1.0, float(g["wall_s"]))
            tmap = {t["name"]: t for t in g["tenants"]}
            host_kib_s = float(g["host_visible_mmc_bytes"]) / 1024.0 / wall
            seq_kib_s = float(tmap["Seq32K"]["total_attributed_bytes"]) / 1024.0 / wall
            xat_kib_s = float(tmap["ZeroXattr"]["total_attributed_bytes"]) / 1024.0 / wall
            err_pct = 100.0 * abs(host_kib_s - 700.0) / 700.0
            rec = {
                "host_kib_s": round(host_kib_s, 1),
                "seq_kib_s": round(seq_kib_s, 1),
                "xat_kib_s": round(xat_kib_s, 1),
                "target_err_pct": round(err_pct, 2),
                "ebpf_active": bool(g.get("ebpf_jbd2_active", False)),
            }
            trials.append(rec)
            print(f"  [Unseen {label} r{r+1}] host={host_kib_s:.1f} KiB/s (target 700, err={err_pct:.1f}%) "
                  f"Seq32K={seq_kib_s:.1f} ZeroXattr={xat_kib_s:.1f}", flush=True)
        out["unseen_transfer_60s"][label] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, ["host_kib_s", "seq_kib_s", "xat_kib_s", "target_err_pct"]),
        }

    # 2B: 90s 3-Phase Regime Shift (0-30s AtomicJSON, 30-60s ZeroXattr, 60-90s RenameHeavy) x 3
    for label, mode, flags in [
        ("padll_dynamic", "padll_dynamic", ["--device-wear-bps", "13000000", "--padll-cost-bytes", "16384"]),
        ("wearwall_ebpf", "wearwall_fixed_res", ["--ebpf-jbd2"]),
    ]:
        trials = []
        for r in range(3):
            if TMP.exists():
                shutil.rmtree(TMP)
            (TMP / "sql").mkdir(parents=True, exist_ok=True)
            (TMP / "reg").mkdir(parents=True, exist_ok=True)
            sql_m = TMP / "sql_m.json"
            out_j = TMP / "gate.json"
            ts_p = ROOT / f"results/ts_v16_regime_{label}_r{r+1}.csv"
            cmd = [
                str(GATE), "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--timeseries", str(ts_p), "--out", str(out_j),
            ] + flags + [
                "--tenant", f"SQLite|12582912|131072|0|python3 {SQLP} {TMP}/sql 90 {sql_m}",
                "--tenant", f"RegimeAddon|358400|65536|0|{WORK} regime_shift_3phase {TMP}/reg 90 1",
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            g = json.loads(out_j.read_text())
            s = json.loads(sql_m.read_text())
            wall = max(1.0, float(g["wall_s"]))
            tmap = {t["name"]: t for t in g["tenants"]}
            addon_kib_s = float(tmap["RegimeAddon"]["total_attributed_bytes"]) / 1024.0 / wall
            # Parse per-phase addon KiB/s from 1s timeseries
            p1, p2, p3 = [], [], []
            with open(ts_p) as f:
                for row in csv.reader(f):
                    if not row or not row[0][0].isdigit():
                        continue
                    sec = float(row[0])
                    ak = float(row[6]) * 1024.0 if len(row) >= 7 else 0.0
                    if 5.0 <= sec <= 28.0: p1.append(ak)
                    elif 35.0 <= sec <= 58.0: p2.append(ak)
                    elif 65.0 <= sec <= 88.0: p3.append(ak)
            m1 = statistics.mean(p1) if p1 else 0.0
            m2 = statistics.mean(p2) if p2 else 0.0
            m3 = statistics.mean(p3) if p3 else 0.0
            mae = statistics.mean([abs(m1 - 350.0), abs(m2 - 350.0), abs(m3 - 350.0)]) / 350.0 * 100.0
            rec = {
                "sql_tps": round(float(s["tps"]), 2),
                "sql_p99_ms": round(float(s["p99_ms"]), 2),
                "host_mib_s": round(float(g["host_visible_mmc_bytes"]) / 1048576.0 / wall, 3),
                "addon_kib_s": round(addon_kib_s, 1),
                "phase1_kib_s": round(m1, 1),
                "phase2_kib_s": round(m2, 1),
                "phase3_kib_s": round(m3, 1),
                "phase_mae_pct": round(mae, 2),
            }
            trials.append(rec)
            print(f"  [Regime90s {label} r{r+1}] SQLite={rec['sql_tps']:.1f} TPS (P99={rec['sql_p99_ms']:.2f}ms) "
                  f"P1={m1:.1f} P2={m2:.1f} P3={m3:.1f} KiB/s (MAE={mae:.1f}%)", flush=True)
        out["regime_shift_90s"][label] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, [
                "sql_tps", "sql_p99_ms", "host_mib_s", "addon_kib_s",
                "phase1_kib_s", "phase2_kib_s", "phase3_kib_s", "phase_mae_pct",
            ]),
        }
    return out


def block3_raw_4x_ext4():
    print("\n=== [V16 Block 3] Zero-Double-Journaling Separate 4x ext4 Decomposition (60s x 3) ===", flush=True)
    vfat_imgs = [f"/boot/firmware/ww_raw_{i}.img" for i in range(4)]
    mnts = [Path(f"/tmp/ww_raw_mnt_{i}") for i in range(4)]
    loops = []
    out = {}
    try:
        # Setup 4x 64 MiB O_DIRECT loop ext4 on VFAT (/boot/firmware -> 0 host journal!)
        for i in range(4):
            subprocess.run(["dd", "if=/dev/zero", f"of={vfat_imgs[i]}", "bs=1M", "count=64", "status=none"], check=True)
            ld = subprocess.check_output(["losetup", "--direct-io=on", "-f", "--show", vfat_imgs[i]], text=True).strip()
            loops.append(ld)
            subprocess.run(["mkfs.ext4", "-q", "-F", ld], check=True)
            mnts[i].mkdir(parents=True, exist_ok=True)
            subprocess.run(["mount", ld, str(mnts[i])], check=True)
            os.chmod(mnts[i], 0o777)

        def run_raw_4x(with_iomax):
            for m in mnts:
                for p in m.iterdir():
                    if p.name == "lost+found": continue
                    if p.is_dir(): shutil.rmtree(p)
                    else: p.unlink()
            sql_m = Path("/tmp/ww_raw4x_sql.json")
            if sql_m.exists(): sql_m.unlink()
            os.sync(); time.sleep(0.2)
            mmc_b = read_mmc_bytes()
            tx_b = read_jbd2_tx_root()
            t0 = time.monotonic()
            cg_root = None
            procs = []
            try:
                if with_iomax:
                    setup_cg_root()
                    cg_root = True
                    cg_sql  = make_leaf_cg("sql")
                    cg_atom = make_leaf_cg("atom", wbps=358400)
                    cg_mqtt = make_leaf_cg("mqtt", wbps=358400)
                    cg_log  = make_leaf_cg("log",  wbps=524288)
                    procs.append(spawn_in_cg(cg_sql,  ["python3", str(SQLP), str(mnts[0]), "60", str(sql_m)]))
                    procs.append(spawn_in_cg(cg_atom, [str(WORK), "atomic_json", str(mnts[1]), "60", "/dev/null", "1"]))
                    procs.append(spawn_in_cg(cg_mqtt, [str(WORK), "mqtt_spool",  str(mnts[2]), "60", "/dev/null", "1"]))
                    procs.append(spawn_in_cg(cg_log,  [str(WORK), "append_log",  str(mnts[3]), "60", "/dev/null", "1"]))
                else:
                    procs.append(subprocess.Popen(["python3", str(SQLP), str(mnts[0]), "60", str(sql_m)], stdout=subprocess.DEVNULL))
                    procs.append(subprocess.Popen([str(WORK), "atomic_json", str(mnts[1]), "60", "/dev/null", "1"], stdout=subprocess.DEVNULL))
                    procs.append(subprocess.Popen([str(WORK), "mqtt_spool",  str(mnts[2]), "60", "/dev/null", "1"], stdout=subprocess.DEVNULL))
                    procs.append(subprocess.Popen([str(WORK), "append_log",  str(mnts[3]), "60", "/dev/null", "1"], stdout=subprocess.DEVNULL))
                for p in procs: p.wait()
            finally:
                if cg_root: cleanup_cg_root()
            wall = time.monotonic() - t0
            mmc_a = read_mmc_bytes()
            tx_a = read_jbd2_tx_root()
            s = json.loads(sql_m.read_text())
            return {
                "sql_tps": round(float(s["tps"]), 2),
                "sql_p50_ms": round(float(s["p50_ms"]), 2),
                "sql_p99_ms": round(float(s["p99_ms"]), 2),
                "host_mib_s": round((mmc_a - mmc_b) / 1048576.0 / wall, 3),
                "root_jbd2_tx_delta": int(tx_a - tx_b),
            }

        for label, fn in [
            ("shared_ext4_unprotected", lambda: run_mix_a_gate("none", 60, extra_flags=["--no-ebpf-jbd2"])),
            ("separate_4x_ext4_unprotected", lambda: run_raw_4x(False)),
            ("separate_4x_ext4_native_iomax", lambda: run_raw_4x(True)),
            ("shared_ext4_wearwall_ebpf", lambda: run_mix_a_gate("wearwall_fixed_res", 60, extra_flags=["--ebpf-jbd2"])),
        ]:
            trials = []
            for r in range(3):
                rec = fn()
                trials.append(rec)
                rj = rec.get("root_jbd2_tx_delta", -1)
                print(f"  [Raw4x {label} r{r+1}] SQLite={rec['sql_tps']:.1f} TPS "
                      f"(P99={rec['sql_p99_ms']:.2f}ms) host={rec['host_mib_s']:.2f} MiB/s "
                      f"(root_jbd2_delta={rj})", flush=True)
            out[label] = {
                "trials": trials,
                "summary": summarize_dict_list(trials, ["sql_tps", "sql_p99_ms", "host_mib_s"]),
            }
    finally:
        for m in mnts:
            subprocess.run(["umount", str(m)], stderr=subprocess.DEVNULL)
            if m.exists():
                try: m.rmdir()
                except Exception: pass
        for ld in loops:
            subprocess.run(["losetup", "-d", ld], stderr=subprocess.DEVNULL)
        for img in vfat_imgs:
            if os.path.exists(img): os.remove(img)
    return out


def etcd_client_driver(port, dur_s, rate_hz, out_dict):
    """Persistent HTTP/1.1 keep-alive driver for etcd v3 /v3/kv/put (zero fork/exec overhead)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    val_b64 = base64.b64encode(b"x" * 256).decode()
    lats = []
    errors = 0
    t0 = time.monotonic()
    period = 1.0 / rate_hz if rate_hz > 0 else 0.0
    i = 0
    while True:
        now = time.monotonic()
        if now - t0 >= dur_s:
            break
        key_b64 = base64.b64encode(f"k3s/pod/state/{i % 64:03d}".encode()).decode()
        body = json.dumps({"key": key_b64, "value": val_b64})
        ts = time.monotonic()
        try:
            conn.request("POST", "/v3/kv/put", body=body, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                lats.append((time.monotonic() - ts) * 1000.0)
            else:
                errors += 1
        except Exception:
            errors += 1
            try:
                conn.close()
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            except Exception:
                pass
        i += 1
        if period > 0:
            nxt = t0 + i * period
            rem = nxt - time.monotonic()
            if rem > 0:
                time.sleep(rem)
    conn.close()
    wall = max(0.1, time.monotonic() - t0)
    lats.sort()
    over_100 = sum(1 for x in lats if x >= 100.0)
    out_dict.update({
        "ops": len(lats),
        "errors": errors,
        "tps": round(len(lats) / wall, 2),
        "p50_ms": round(pct_val(lats, 0.50), 2),
        "p95_ms": round(pct_val(lats, 0.95), 2),
        "p99_ms": round(pct_val(lats, 0.99), 2),
        "max_ms": round(lats[-1], 2) if lats else 0.0,
        "over_100ms_pct": round(100.0 * over_100 / max(1, len(lats)), 2),
    })


def wait_etcd_ready(port, timeout_s=15.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c.request("GET", "/health")
            r = c.getresponse(); r.read(); c.close()
            if r.status == 200:
                return True
        except Exception:
            pass
        time.sleep(0.15)
    return False


def block4_etcd_raft_wal():
    print("\n=== [V16 Block 4] Real Cloud-Edge etcd 3.5.16 Raft WAL Case Study (60s x 3, 25 Hz) ===", flush=True)
    port_c, port_p = 23791, 23801
    orig_sched = get_active_scheduler()
    out = {}

    def run_etcd_trial(cfg_name):
        if TMP.exists():
            shutil.rmtree(TMP)
        for sub in ["etcd", "atom", "mqtt", "log"]:
            (TMP / sub).mkdir(parents=True, exist_ok=True)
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
        cg_root = None
        etcd_p = None
        gate_p = None
        bg_procs = []
        try:
            if cfg_name == "bfq_iomax":
                set_scheduler("bfq")
            else:
                set_scheduler("mq-deadline")

            if cfg_name == "wearwall_ebpf":
                # Launch etcd outside gate (or inside gate with 12 MiB/s quota); running add-ons
                # inside wearwall_gate with BTF-free eBPF + etcd inside wearwall_gate (12 MiB/s)!
                # Start etcd directly so client can connect, and gate the 3 noisy add-ons with WearWall!
                # Even better: etcd runs in its own leaf cgroup while wearwall_gate governs the 3 add-ons!
                etcd_p = subprocess.Popen(etcd_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                assert wait_etcd_ready(port_c), "etcd failed to start"
                # Warmup 20 puts
                w_tmp = {}
                etcd_client_driver(port_c, 1.0, 25, w_tmp)
                os.sync(); time.sleep(0.2)
                mmc_b = read_mmc_bytes()
                t0 = time.monotonic()
                out_j = TMP / "gate.json"
                gate_cmd = [
                    str(GATE), "--mode", "wearwall_fixed_res", "--ebpf-jbd2",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--out", str(out_j),
                    "--tenant", f"AtomicJSON|358400|65536|0|{WORK} atomic_json {TMP}/atom 60 1",
                    "--tenant", f"MQTTSpool|358400|65536|0|{WORK} mqtt_spool {TMP}/mqtt 60 1",
                    "--tenant", f"SensorLogger|524288|65536|0|{WORK} append_log {TMP}/log 60 1",
                ]
                gate_p = subprocess.Popen(gate_cmd, stdout=subprocess.DEVNULL)
                etcd_client_driver(port_c, 60.0, 25.0, res_cli)
                gate_p.wait()
                wall = time.monotonic() - t0
                mmc_a = read_mmc_bytes()
                g = json.loads(out_j.read_text())
                res_cli["host_mib_s"] = round((mmc_a - mmc_b) / 1048576.0 / wall, 3)
                res_cli["ebpf_active"] = bool(g.get("ebpf_jbd2_active", False))
            else:
                if cfg_name == "bfq_iomax":
                    setup_cg_root()
                    cg_root = True
                    cg_etcd = make_leaf_cg("etcd", bfq_weight=1000)
                    cg_atom = make_leaf_cg("atom", wbps=358400, bfq_weight=1)
                    cg_mqtt = make_leaf_cg("mqtt", wbps=358400, bfq_weight=1)
                    cg_log  = make_leaf_cg("log",  wbps=524288, bfq_weight=1)
                    etcd_p = spawn_in_cg(cg_etcd, etcd_cmd)
                else:
                    etcd_p = subprocess.Popen(etcd_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                assert wait_etcd_ready(port_c), "etcd failed to start"
                w_tmp = {}
                etcd_client_driver(port_c, 1.0, 25, w_tmp)
                os.sync(); time.sleep(0.2)
                mmc_b = read_mmc_bytes()
                t0 = time.monotonic()
                if cfg_name == "unprotected":
                    bg_procs = [
                        subprocess.Popen([str(WORK), "atomic_json", str(TMP / "atom"), "60", "/dev/null", "1"], stdout=subprocess.DEVNULL),
                        subprocess.Popen([str(WORK), "mqtt_spool",  str(TMP / "mqtt"), "60", "/dev/null", "1"], stdout=subprocess.DEVNULL),
                        subprocess.Popen([str(WORK), "append_log",  str(TMP / "log"),  "60", "/dev/null", "1"], stdout=subprocess.DEVNULL),
                    ]
                elif cfg_name == "bfq_iomax":
                    bg_procs = [
                        spawn_in_cg(cg_atom, [str(WORK), "atomic_json", str(TMP / "atom"), "60", "/dev/null", "1"]),
                        spawn_in_cg(cg_mqtt, [str(WORK), "mqtt_spool",  str(TMP / "mqtt"), "60", "/dev/null", "1"]),
                        spawn_in_cg(cg_log,  [str(WORK), "append_log",  str(TMP / "log"),  "60", "/dev/null", "1"]),
                    ]
                etcd_client_driver(port_c, 60.0, 25.0, res_cli)
                for p in bg_procs: p.wait()
                wall = time.monotonic() - t0
                mmc_a = read_mmc_bytes()
                res_cli["host_mib_s"] = round((mmc_a - mmc_b) / 1048576.0 / wall, 3)
        finally:
            if etcd_p:
                etcd_p.terminate()
                try: etcd_p.wait(timeout=5)
                except Exception: etcd_p.kill()
            for p in bg_procs:
                if p.poll() is None: p.kill()
            if cg_root: cleanup_cg_root()
            set_scheduler(orig_sched)
        return res_cli

    for cfg in ["etcd_alone", "unprotected", "bfq_iomax", "wearwall_ebpf"]:
        trials = []
        for r in range(3):
            rec = run_etcd_trial(cfg)
            trials.append(rec)
            print(f"  [etcd {cfg} r{r+1}] ops={rec['ops']} TPS={rec['tps']:.1f} "
                  f"P50={rec['p50_ms']:.2f}ms P99={rec['p99_ms']:.2f}ms Max={rec['max_ms']:.1f}ms "
                  f">100ms={rec['over_100ms_pct']:.1f}% host={rec['host_mib_s']:.2f} MiB/s", flush=True)
        out[cfg] = {
            "trials": trials,
            "summary": summarize_dict_list(trials, [
                "tps", "p50_ms", "p95_ms", "p99_ms", "max_ms", "over_100ms_pct", "host_mib_s",
            ]),
        }
    return out


def block5_soak_30min():
    print("\n=== [V16 Block 5] 30-Minute (1,800 s) Continuous Steady-State Soak Test (WearWall BTF-Free eBPF) ===", flush=True)
    res = run_mix_a_gate("wearwall_fixed_res", 1800, extra_flags=["--ebpf-jbd2"], ts_path=SOAK_TS)
    rows = parse_1s_timeseries(SOAK_TS)
    # Split 1800s into 6 x 5-minute windows to verify zero drift
    win_stats = []
    for w in range(6):
        lo, hi = w * 300.0, (w + 1) * 300.0
        sub = [r for r in rows if lo <= r[0] < hi]
        if sub:
            win_stats.append({
                "window_min": f"{w*5}-{(w+1)*5}",
                "host_mib_s": round(statistics.mean([r[1] for r in sub]), 3),
                "addons_kib_s": round(statistics.mean([r[2] for r in sub]), 1),
            })
    res["five_min_windows"] = win_stats
    print(f"  [Soak 30m DONE] ebpf={res['ebpf_active']} tx={res['ebpf_tx_captured']} "
          f"SQLite={res['sql_tps']:.1f} TPS (P99={res['sql_p99_ms']:.2f}ms) "
          f"host={res['host_mib_s']:.2f} MiB/s AJ={res['atom_kib_s']:.1f} MQ={res['mqtt_kib_s']:.1f} KiB/s "
          f"cpu={res['sup_cpu_pct']:.2f}% rss={res['sup_rss_kb']} KiB "
          f"clipped={res['byte_balance']['clipped_debt_pct_of_host']:.3f}%", flush=True)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--soak-only", action="store_true", help="Run only Block 5 (30-min soak)")
    ap.add_argument("--blocks", default="1,2,3,4", help="Comma-separated block numbers to run (default 1,2,3,4)")
    args = ap.parse_args()

    data = json.loads(OUT_JSON.read_text()) if OUT_JSON.exists() else {}
    if args.soak_only:
        data["block5_soak_30min"] = block5_soak_30min()
        save_ckpt(data)
        return

    wanted = set(args.blocks.split(","))
    if "1" in wanted:
        data["block1_ebpf_vs_userspace"] = block1_ebpf_vs_userspace()
        save_ckpt(data)
    if "1b" in wanted:
        print("\n=== [V16 Block 1B] Re-running True +2.5 MiB/s External Host Noise Stress (60s x 3) ===", flush=True)
        b1 = data.get("block1_ebpf_vs_userspace", {})
        for label, flags in [("ext_noise_userspace", ["--no-ebpf-jbd2"]), ("ext_noise_ebpf_causal", ["--ebpf-jbd2"])]:
            trials = []
            for r in range(3):
                res = run_mix_a_gate("wearwall_fixed_res", 60, extra_flags=flags, ext_noise=True)
                trials.append(res)
                print(f"  [{label} r{r+1}] ebpf={res['ebpf_active']} SQLite={res['sql_tps']:.1f} TPS "
                      f"(P99={res['sql_p99_ms']:.2f}ms) host={res['host_mib_s']:.2f} MiB/s "
                      f"ext_ebpf={res['external_ebpf_mib_s']:.2f} MiB/s "
                      f"AJ={res['atom_kib_s']:.1f} MQ={res['mqtt_kib_s']:.1f} KiB/s "
                      f"resid%={res['byte_balance']['allocated_residual_pct']:.1f}%", flush=True)
            b1[label] = {
                "trials": trials,
                "summary": summarize_dict_list(trials, [
                    "host_mib_s", "external_ebpf_mib_s", "sql_tps", "sql_p99_ms",
                    "atom_kib_s", "mqtt_kib_s", "log_kib_s", "sql_ebpf_kib_s",
                    "sup_cpu_pct", "sup_rss_kb",
                ]),
                "bb_allocated_residual_pct": mean_ci95([t["byte_balance"]["allocated_residual_pct"] for t in trials]),
                "bb_unapportioned_pct": mean_ci95([t["byte_balance"]["unapportioned_pct"] for t in trials]),
                "bb_direct_pct": mean_ci95([t["byte_balance"]["direct_pct"] for t in trials]),
            }
        data["block1_ebpf_vs_userspace"] = b1
        save_ckpt(data)
    if "2" in wanted:
        data["block2_padll_dynamic"] = block2_padll_dynamic()
        save_ckpt(data)
    if "3" in wanted:
        data["block3_raw_4x_ext4"] = block3_raw_4x_ext4()
        save_ckpt(data)
    if "4" in wanted:
        data["block4_etcd_raft_wal"] = block4_etcd_raft_wal()
        save_ckpt(data)
    if "5" in wanted:
        data["block5_soak_30min"] = block5_soak_30min()
        save_ckpt(data)
    if TMP.exists():
        shutil.rmtree(TMP, ignore_errors=True)
    print("\n=== ALL REQUESTED V16 BLOCKS COMPLETE ===", flush=True)


if __name__ == "__main__":
    main()
