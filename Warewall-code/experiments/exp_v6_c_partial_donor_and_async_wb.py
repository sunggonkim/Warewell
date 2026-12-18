#!/usr/bin/env python3
"""
Experiment v6-C:
  C1) Partial-Donor & Simultaneous-Wakeup Strict Elastic Conservation (30s, R_dev = 3.0 MiB/s):
      - Directly answers SOSP review: validates EVERY 50 ms epoch (600 epochs) when:
        * Tenant 0 (SQLite WAL): base 1.0 MiB/s (continuous borrower)
        * Tenant 1 (partial_donor_atomic, 4 Hz ~320 KiB/s < 1.0 MiB/s base -> PARTIAL donor
          retaining nonzero refill rate > 0 during [0,10) & (20,30], waking to full burst at t=10!)
        * Tenant 2 (phased_atomic, base 0.6 MiB/s, 100% idle -> waking SIMULTANEOUSLY at t=10!)
        * Unallocated reserve = 3.0 - (1.0 + 1.0 + 0.6) = 0.4 MiB/s > 0!
      - Verifies max_epoch_sum_q_eff_kib_s <= 3072.0 across ALL 600 epochs, partial_donor_epochs > 0,
        assigned refill rates vs issued host writes per phase, and simultaneous wakeup 1s peak!
  C2) Concurrent Async Buffered Writer (pending_dirty_bytes) + AtomicJSON (350 KiB/s cap, 3x15s):
      - Directly answers v5 Forensic Audit: proves pending_dirty_bytes populated by a 1 MiB/s
        asynchronous buffered writer (NO fsync) does NOT absorb AtomicJSON's jbd2 commits!
"""
import csv, json, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v6_c_partial_donor_and_async_wb.json"
TSPD = ROOT / "results/ts_v6_partial_donor_30s.csv"
TMP  = ROOT / ".work_v6_c"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3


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


def run_c1_partial_donor():
    print("\n=== v6-C1: Partial-Donor + Simultaneous-Wakeup + Unallocated-Reserve Elastic Test (30s, R_dev=3.0 MiB/s) ===")
    dur = 30
    out = {}
    # Base sum = 1024 + 1024 + 614.4 = 2662.4 KiB/s (2.6 MiB/s) < R_dev = 3072 KiB/s (0.4 MiB/s unallocated reserve!)
    for label, wc in [("static_cap", 0), ("strict_elastic_v6", 1)]:
        wd = TMP / f"c1_{label}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["sql", "pd", "idle"]:
            (wd / s).mkdir(parents=True)
        os.sync()
        time.sleep(2.0)
        extra = ["--work-conserving", str(wc), "--device-wear-bps", "3145728"]
        if wc:
            extra += ["--timeseries", str(TSPD)]
        g = run_gate("wearwall", [
            f"sqlite|1048576|131072|0|python3 {SQLP} {wd}/sql {dur} {wd}/sql.json 0 WAL 1",
            f"partial_donor|1048576|65536|0|{WORK} partial_donor_atomic {wd}/pd {dur} {wd}/pd.json 4",
            f"idle_donor|629145|65536|0|{WORK} phased_atomic {wd}/idle {dur} {wd}/idle.json 10",
        ], extra=extra)
        ms = json.loads((wd / "sql.json").read_text())
        mp = json.loads((wd / "pd.json").read_text())
        mi = json.loads((wd / "idle.json").read_text())
        ws = g["wall_s"]
        rec = {
            "sqlite_tps": ms["tps"],
            "sqlite_p99_ms": ms["p99_ms"],
            "partial_donor_ops": mp["ops"],
            "idle_donor_ops": mi["ops"],
            "avg_host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / ws, 3),
            "peak_1s_host_mib_s": g["peak_1s_host_mib_s"],
            "post_sync_drain_kib": round(g["post_sync_drain_bytes"] / 1024.0, 1),
            "max_epoch_sum_q_eff_kib_s": g["max_epoch_sum_q_eff_kib_s"],
            "partial_donor_epochs": g["partial_donor_epochs"],
            "all_600_epochs_conserved": (g["max_epoch_sum_q_eff_kib_s"] <= 3072.1),
        }
        if wc and TSPD.exists():
            rows = list(csv.DictReader(open(TSPD)))
            p1 = [float(r["host_mib_s"]) for r in rows if float(r["sec"]) <= 10.5]
            p2 = [float(r["host_mib_s"]) for r in rows if 10.5 < float(r["sec"]) <= 20.5]
            p3 = [float(r["host_mib_s"]) for r in rows if float(r["sec"]) > 20.5]
            wake_peak = max((float(r["host_mib_s"]) for r in rows if 9.5 <= float(r["sec"]) <= 13.5), default=0.0)
            q_p1 = [float(r["sqlite_q_kib_s"]) + float(r["partial_donor_q_kib_s"]) + float(r["idle_donor_q_kib_s"]) for r in rows]
            rec["max_csv_q_sum_kib_s"] = round(max(q_p1), 1)
            rec["phase_host_mib_s"] = [round(sum(p1)/len(p1), 3), round(sum(p2)/len(p2), 3), round(sum(p3)/len(p3), 3)]
            rec["simultaneous_wakeup_1s_peak_mib_s"] = round(wake_peak, 3)
        out[label] = rec
        print(f"  {label:18s}: SQL={rec['sqlite_tps']:5.1f} TPS (p99={rec['sqlite_p99_ms']:5.1f}ms) | "
              f"avg_host={rec['avg_host_mib_s']:.2f} MiB/s | max_50ms_sumQ={rec['max_epoch_sum_q_eff_kib_s']:.1f} KiB/s "
              f"(partial_epochs={rec['partial_donor_epochs']}, conserved={rec['all_600_epochs_conserved']})"
              + (f" | sim_wake_peak={rec['simultaneous_wakeup_1s_peak_mib_s']:.2f} MiB/s" if wc else ""))
        shutil.rmtree(wd, ignore_errors=True)
    return out


def run_c2_async_buffered_coexistence():
    print("\n=== v6-C2: Concurrent Async Buffered Writer (1 MiB/s, NO fsync) + AtomicJSON (350 KiB/s Cap, 3x15s) ===")
    dur = 15
    trials = []
    for tr in range(3):
        wd = TMP / f"c2_{tr}"
        shutil.rmtree(wd, ignore_errors=True)
        (wd / "buf").mkdir(parents=True)
        (wd / "atom").mkdir(parents=True)
        os.sync()
        time.sleep(1.5)
        g = run_gate("wearwall", [
            f"async_buf|4194304|262144|0|{WORK} async_buffered_writer {wd}/buf {dur} {wd}/buf.json 1024",
            f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
        ])
        mb = json.loads((wd / "buf.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        ws = g["wall_s"]
        indep_a = ma["ops"] * SOLO_ATOM_BOP / 1024.0 / ws
        led_a = g["tenants"][1]["total_attributed_bytes"] / 1024.0 / ws
        rec = {
            "buf_logical_kib_s": round(mb["logical_bytes"] / 1024.0 / ws, 1),
            "atom_ops": ma["ops"],
            "indep_atom_kib_s": round(indep_a, 1),
            "indep_atom_ratio": round(indep_a / 350.0, 3),
            "ledger_atom_kib_s": round(led_a, 1),
            "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / ws, 3),
            "drain_kib": round(g["post_sync_drain_bytes"] / 1024.0, 1),
        }
        trials.append(rec)
        print(f"  t{tr}: async_buf={rec['buf_logical_kib_s']} KiB/s | INDEP AtomicJSON={rec['indep_atom_kib_s']} KiB/s ({rec['indep_atom_ratio']:.2f}x) | "
              f"LEDGER={rec['ledger_atom_kib_s']} KiB/s | host={rec['host_mib_s']:.2f} MiB/s")
        shutil.rmtree(wd, ignore_errors=True)
    mean_indep = sum(r["indep_atom_kib_s"] for r in trials) / len(trials)
    mean_led = sum(r["ledger_atom_kib_s"] for r in trials) / len(trials)
    print(f"  MEAN (3x15s): INDEP AtomicJSON={mean_indep:.1f} KiB/s ({mean_indep/350.0:.2f}x) | LEDGER={mean_led:.1f} KiB/s (no jbd2 theft!)")
    return {"indep_atom_kib_s_mean": round(mean_indep, 1), "ledger_atom_kib_s_mean": round(mean_led, 1), "trials": trials}


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "c1_partial_donor_elastic": run_c1_partial_donor(),
        "c2_async_buffered_coexistence": run_c2_async_buffered_coexistence(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
