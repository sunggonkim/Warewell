#!/usr/bin/env python3
"""
Experiment v5-A: Independent Per-Tenant Quota Verification, Post-Run sync() Drain,
Short-Window 1s Peaks, and Matched-Rate Oracle Baseline.
Directly answers Stanford OSDI Review Questions 1 & 2:
  A0) Solo physical host-visible cost per op (in-window + post-run sync() drain)
      measured strictly on /sys/block/mmcblk0/stat (independent of WearWall's ledger!).
  A1) 60-second 4-container run comparing none, 4 KiB-aligned data_only_iomax, and
      WearWall v5 (two-phase wakeup recheck): reports BOTH WearWall's ledger AND each
      add-on's INDEPENDENT physical implied wear (ops * solo_bytes_per_op / wall_s)
      against its individual 350 KiB/s quota, plus post_sync_drain_bytes, peak_1s_host,
      re_deferred_count, and clipped_debt_bytes!
  A2) Matched-Rate Oracle Baseline (3x15s): unprotected add-ons self-paced to the exact
      ops/s admitted by WearWall, isolating competing-write reduction vs supervision overhead.
"""
import json, math, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v5_a_independent_quota_and_matched.json"
TS60 = ROOT / "results/ts_v5_60s_wearwall.csv"
TMP  = ROOT / ".work_v5_a"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4


def ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in vals) / (n - 1)
    t_crit = {2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571}.get(n, 2.571)
    return m, t_crit * math.sqrt(var / n)


def sync_pause(sec=1.5):
    os.sync()
    time.sleep(sec)


def run_gate(mode, tenants, extra=None):
    out_j = TMP / "gate.json"
    out_j.unlink(missing_ok=True)
    cmd = [
        GATE, "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(out_j),
    ]
    if extra:
        cmd += extra
    for t in tenants:
        cmd += ["--tenant", t]
    subprocess.run(cmd, check=True)
    return json.loads(out_j.read_text())


def run_a0_solo_costs():
    print("\n=== v5-A0: Independent Solo Physical Cost per Op (In-Window + Post-sync Drain, 3x8s) ===")
    out = {}
    for wl, cmd_tpl in [
        ("atomic_json", f"{WORK} atomic_json {{d}} 8 {{m}}"),
        ("mqtt_spool",  f"{WORK} mqtt_spool {{d}} 8 {{m}}"),
        ("append_log",  f"{WORK} append_log {{d}} 8 {{m}} 40"),
    ]:
        inwin_bop, tot_bop, drain_pcts = [], [], []
        for tr in range(3):
            d = TMP / f"a0_{wl}_{tr}"
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True)
            mj = d / "m.json"
            sync_pause(1.5)
            g = run_gate("none", [f"{wl}|8388608|524288|0|{cmd_tpl.format(d=d, m=mj)}"])
            m = json.loads(mj.read_text())
            ops = max(1, m["ops"])
            hb = g["host_visible_mmc_bytes"]
            db = g["post_sync_drain_bytes"]
            inwin_bop.append(hb / ops)
            tot_bop.append((hb + db) / ops)
            drain_pcts.append(100.0 * db / max(1, hb + db))
            shutil.rmtree(d, ignore_errors=True)
        im, ici = ci95(inwin_bop)
        tm, tci = ci95(tot_bop)
        out[wl] = {
            "in_window_bytes_per_op": round(im, 1),
            "in_window_ci95": round(ici, 1),
            "total_incl_drain_bytes_per_op": round(tm, 1),
            "total_incl_drain_ci95": round(tci, 1),
            "post_sync_drain_pct": round(sum(drain_pcts) / len(drain_pcts), 2),
        }
        print(f"  {wl:12s}: in-win={im/1024:.2f} KiB/op | incl-drain={tm/1024:.2f} +/- {tci/1024:.2f} KiB/op (drain={out[wl]['post_sync_drain_pct']:.2f}%)")
    return out


def run_a1_60s_independent(solo):
    print("\n=== v5-A1: 60s 4-Container Independent Per-Tenant Quota & Post-Run Drain ===")
    dur = 60
    out = {}
    b_atom = solo["atomic_json"]["total_incl_drain_bytes_per_op"]
    b_mqtt = solo["mqtt_spool"]["total_incl_drain_bytes_per_op"]

    for mode in ["none", "data_only_iomax", "wearwall"]:
        wd = TMP / f"a1_{mode}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]:
            (wd / s).mkdir(parents=True)
        sync_pause(2.0)
        extra = ["--timeseries", str(TS60)] if mode == "wearwall" else []
        g = run_gate(mode, [
            f"core|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
            f"atom|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
            f"mqtt|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
            f"log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
        ], extra=extra)
        mc = json.loads((wd / "core.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        mm = json.loads((wd / "mqtt.json").read_text())
        ml = json.loads((wd / "log.json").read_text())
        wall = g["wall_s"]
        ta, tm_t, tl = g["tenants"][1], g["tenants"][2], g["tenants"][3]

        indep_atom_kib_s = (ma["ops"] * b_atom) / 1024.0 / wall
        indep_mqtt_kib_s = (mm["ops"] * b_mqtt) / 1024.0 / wall
        ledger_atom_kib_s = ta["total_attributed_bytes"] / 1024.0 / wall
        ledger_mqtt_kib_s = tm_t["total_attributed_bytes"] / 1024.0 / wall

        hb = g["host_visible_mmc_bytes"]
        db = g["post_sync_drain_bytes"]
        rec = {
            "wall_s": round(wall, 2),
            "core_tps": mc["tps"],
            "core_p99_ms": mc["p99_ms"],
            "atomic_ops": ma["ops"],
            "atomic_ops_s": round(ma["ops"] / wall, 2),
            "mqtt_ops": mm["ops"],
            "mqtt_ops_s": round(mm["ops"] / wall, 2),
            "logger_ops": ml["ops"],
            "logger_paced": tl["paced_count"],
            "indep_atom_kib_s": round(indep_atom_kib_s, 1),
            "indep_atom_ratio_vs_350": round(indep_atom_kib_s / 350.0, 3),
            "indep_mqtt_kib_s": round(indep_mqtt_kib_s, 1),
            "indep_mqtt_ratio_vs_350": round(indep_mqtt_kib_s / 350.0, 3),
            "indep_addons_combined_kib_s": round(indep_atom_kib_s + indep_mqtt_kib_s, 1),
            "ledger_atom_kib_s": round(ledger_atom_kib_s, 1),
            "ledger_mqtt_kib_s": round(ledger_mqtt_kib_s, 1),
            "ledger_addons_combined_kib_s": round(ledger_atom_kib_s + ledger_mqtt_kib_s, 1),
            "host_mib_s": round(hb / 1048576.0 / wall, 3),
            "peak_1s_host_mib_s": g["peak_1s_host_mib_s"],
            "post_sync_drain_kib": round(db / 1024.0, 1),
            "post_sync_drain_pct": round(100.0 * db / max(1, hb + db), 3),
            "shared_bg_overhead_kib": round(g["shared_bg_overhead_bytes"] / 1024.0, 1),
            "atom_re_deferred": ta["re_deferred_count"],
            "mqtt_re_deferred": tm_t["re_deferred_count"],
            "total_clipped_debt_kib": round(sum(t["clipped_debt_bytes"] for t in g["tenants"]) / 1024.0, 1),
            "atom_lambda": ta["final_lambda"],
            "mqtt_lambda": tm_t["final_lambda"],
        }
        out[mode] = rec
        print(f"  {mode:16s}: SQL={rec['core_tps']:5.1f} TPS (p99={rec['core_p99_ms']:.2f}ms) | "
              f"INDEP Atom={rec['indep_atom_kib_s']:6.1f} ({rec['indep_atom_ratio_vs_350']:.2f}x) MQTT={rec['indep_mqtt_kib_s']:6.1f} ({rec['indep_mqtt_ratio_vs_350']:.2f}x) | "
              f"LEDGER={rec['ledger_addons_combined_kib_s']:6.1f} KiB/s | drain={rec['post_sync_drain_kib']:.0f} KiB ({rec['post_sync_drain_pct']:.2f}%) | "
              f"peak1s={rec['peak_1s_host_mib_s']:.2f} MiB/s | redef={rec['atom_re_deferred']}+{rec['mqtt_re_deferred']} | clip={rec['total_clipped_debt_kib']:.0f} KiB")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def run_a2_matched_rate_oracle(a1_ww):
    print("\n=== v5-A2: Matched-Rate Oracle Baseline vs WearWall v5 (3x15s) ===")
    dur = 15
    atom_hz = a1_ww["atomic_ops_s"]
    mqtt_hz = a1_ww["mqtt_ops_s"]
    print(f"  Target matched rates from 60s WearWall: AtomicJSON={atom_hz:.2f} Hz, MQTTSpool={mqtt_hz:.2f} Hz")
    out = {"matched_rates_hz": {"atomic_json": atom_hz, "mqtt_spool": mqtt_hz}}

    for label, mode, atom_cmd_tpl, mqtt_cmd_tpl in [
        ("matched_rate_oracle", "none",
         f"{WORK} atomic_json_rate {{wd}}/atom {dur} {{wd}}/atom.json {atom_hz:.3f}",
         f"{WORK} mqtt_spool {{wd}}/mqtt {dur} {{wd}}/mqtt.json {mqtt_hz:.3f}"),
        ("wearwall_v5", "wearwall",
         f"{WORK} atomic_json {{wd}}/atom {dur} {{wd}}/atom.json",
         f"{WORK} mqtt_spool {{wd}}/mqtt {dur} {{wd}}/mqtt.json"),
    ]:
        trials = []
        for tr in range(3):
            wd = TMP / f"a2_{label}_{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            sync_pause(1.5)
            g = run_gate(mode, [
                f"core|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                f"atom|358400|65536|0|{atom_cmd_tpl.format(wd=wd)}",
                f"mqtt|358400|65536|0|{mqtt_cmd_tpl.format(wd=wd)}",
                f"log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
            ])
            mc = json.loads((wd / "core.json").read_text())
            ma = json.loads((wd / "atom.json").read_text())
            mm = json.loads((wd / "mqtt.json").read_text())
            wall = g["wall_s"]
            trials.append({
                "core_tps": mc["tps"],
                "core_p99_ms": mc["p99_ms"],
                "atomic_ops": ma["ops"],
                "mqtt_ops": mm["ops"],
                "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
                "drain_kib": round(g["post_sync_drain_bytes"] / 1024.0, 1),
            })
            print(f"  {label:20s} t{tr}: SQL={mc['tps']:5.1f} TPS (p99={mc['p99_ms']:.2f}ms) | Atom={ma['ops']} MQTT={mm['ops']} | host={trials[-1]['host_mib_s']:.2f} MiB/s")
            shutil.rmtree(wd, ignore_errors=True)
        tm, tci = ci95([r["core_tps"] for r in trials])
        pm, pci = ci95([r["core_p99_ms"] for r in trials])
        hm, hci = ci95([r["host_mib_s"] for r in trials])
        out[label] = {
            "core_tps_mean": round(tm, 2), "core_tps_ci95": round(tci, 2),
            "core_p99_mean": round(pm, 2), "core_p99_ci95": round(pci, 2),
            "host_mib_s_mean": round(hm, 3), "host_mib_s_ci95": round(hci, 3),
            "atomic_ops_mean": round(sum(r["atomic_ops"] for r in trials) / 3, 1),
            "mqtt_ops_mean": round(sum(r["mqtt_ops"] for r in trials) / 3, 1),
            "trials": trials,
        }
    return out


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    solo = run_a0_solo_costs()
    a1 = run_a1_60s_independent(solo)
    a2 = run_a2_matched_rate_oracle(a1["wearwall"])
    res = {"a0_solo_physical_costs": solo, "a1_60s_independent_quota": a1, "a2_matched_rate_oracle": a2}
    RES.write_text(json.dumps(res, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
