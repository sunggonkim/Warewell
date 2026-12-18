#!/usr/bin/env python3
"""
Experiment v5-B: Factorial Component Ablation (Folio De-Inflation x MAP-RLS x Residual Debiting)
Directly answers Stanford OSDI Review: separates the individual contribution of each
mechanism on BOTH quota control (4-container stack, 2x15s) and attribution error.
Variants:
  1) open_raw:           Open-loop prior ONLY (no folio, no RLS, no residual)
  2) open_folio:         + Folio De-Inflation ONLY
  3) rls_only:           + Folio De-Inflation + Cov-Gated MAP-RLS (NO residual debit)
  4) no_folio_closed:    MAP-RLS + Residual Debit WITHOUT Folio De-Inflation
  5) full_wearwall_v5:   Folio De-Inflation + Cov-Gated MAP-RLS + Residual Debit
"""
import json, math, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v5_b_factorial_ablation.json"
TMP  = ROOT / ".work_v5_b"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4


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


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    # Use solo reference costs from exp_v5_a if present, else measure quick fallback
    a_path = ROOT / "results/exp_v5_a_independent_quota_and_matched.json"
    if a_path.exists():
        a_dat = json.loads(a_path.read_text())["a0_solo_physical_costs"]
        b_atom = a_dat["atomic_json"]["total_incl_drain_bytes_per_op"]
        b_mqtt = a_dat["mqtt_spool"]["total_incl_drain_bytes_per_op"]
    else:
        b_atom, b_mqtt = 84000.0, 72000.0

    dur = 15
    variants = [
        ("1_open_raw",        "wearwall_open", ["--no-folio-deinflate"]),
        ("2_open_folio",      "wearwall_open", []),
        ("3_rls_no_residual", "wearwall",      ["--no-residual-debit"]),
        ("4_closed_no_folio", "wearwall",      ["--no-folio-deinflate"]),
        ("5_full_wearwall",   "wearwall",      []),
    ]

    print("\n=== v5-B: 5-Variant Factorial Ablation (2x15s, 4-Container Stack, Cap=700 KiB/s) ===")
    out = {}
    for name, mode, extra in variants:
        trials = []
        for tr in range(2):
            wd = TMP / f"{name}_{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            os.sync()
            time.sleep(1.5)
            g = run_gate(mode, [
                f"core|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                f"atom|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                f"mqtt|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                f"log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
            ], extra=extra)
            mc = json.loads((wd / "core.json").read_text())
            ma = json.loads((wd / "atom.json").read_text())
            mm = json.loads((wd / "mqtt.json").read_text())
            wall = g["wall_s"]
            ta, tm_t = g["tenants"][1], g["tenants"][2]
            indep_comb = (ma["ops"] * b_atom + mm["ops"] * b_mqtt) / 1024.0 / wall
            ledger_comb = (ta["total_attributed_bytes"] + tm_t["total_attributed_bytes"]) / 1024.0 / wall
            trials.append({
                "core_tps": mc["tps"],
                "core_p99_ms": mc["p99_ms"],
                "indep_addons_kib_s": round(indep_comb, 1),
                "ledger_addons_kib_s": round(ledger_comb, 1),
                "indep_err_pct": round(100.0 * (indep_comb - 700.0) / 700.0, 1),
                "peak_1s_host_mib_s": g["peak_1s_host_mib_s"],
                "atomic_ops": ma["ops"],
                "mqtt_ops": mm["ops"],
                "atom_lambda": ta["final_lambda"],
                "mqtt_lambda": tm_t["final_lambda"],
            })
            shutil.rmtree(wd, ignore_errors=True)
        out[name] = {
            "core_tps_mean": round(sum(r["core_tps"] for r in trials) / 2, 1),
            "core_p99_mean": round(sum(r["core_p99_ms"] for r in trials) / 2, 2),
            "indep_addons_kib_s_mean": round(sum(r["indep_addons_kib_s"] for r in trials) / 2, 1),
            "ledger_addons_kib_s_mean": round(sum(r["ledger_addons_kib_s"] for r in trials) / 2, 1),
            "indep_err_pct_mean": round(sum(r["indep_err_pct"] for r in trials) / 2, 1),
            "peak_1s_host_mib_s_mean": round(sum(r["peak_1s_host_mib_s"] for r in trials) / 2, 2),
            "trials": trials,
        }
        r = out[name]
        print(f"  {name:20s}: SQL={r['core_tps_mean']:5.1f} TPS (p99={r['core_p99_mean']:.2f}ms) | "
              f"INDEP={r['indep_addons_kib_s_mean']:6.1f} KiB/s ({r['indep_err_pct_mean']:+5.1f}%) | "
              f"LEDGER={r['ledger_addons_kib_s_mean']:6.1f} KiB/s | peak1s={r['peak_1s_host_mib_s_mean']:.2f} MiB/s")

    RES.write_text(json.dumps(out, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
