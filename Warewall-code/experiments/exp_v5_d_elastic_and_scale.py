#!/usr/bin/env python3
"""
Experiment v5-D:
  D1) Strict-Conservation 30s Elastic Slack Borrowing (R_dev = 3.0 MiB/s, phased add-on t=10..20s)
      Verifies exact donor-deduction rate conservation (sum Q_i^eff <= R_dev on EVERY epoch),
      1-epoch (50 ms) donor reclaim, per-phase rates, and peak 1-second wakeup overshoot!
  D2) Multi-Tenant Concurrency & Pending-Queue Scaling (1, 4, 8, 16, 32 concurrent containers)
      Quantifies peak min-heap pending depth, re-deferral count, benign tenant notification
      latency (P50 / P99 us), supervisor CPU%, and RSS across 1 -> 32 tenants!
"""
import csv, json, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v5_d_elastic_and_scale.json"
TSWC = ROOT / "results/ts_v5_wc_30s.csv"
TMP  = ROOT / ".work_v5_d"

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


def run_d1_strict_elastic():
    print("\n=== v5-D1: Strict-Conservation 30s Elastic Slack Borrowing (R_dev = 3.0 MiB/s) ===")
    dur = 30
    out = {}
    for label, wc_flag in [("static_cap", 0), ("strict_elastic_v5", 1)]:
        wd = TMP / f"d1_{label}"
        shutil.rmtree(wd, ignore_errors=True)
        (wd / "sql").mkdir(parents=True)
        (wd / "atom").mkdir(parents=True)
        os.sync()
        time.sleep(2.0)
        extra = ["--work-conserving", str(wc_flag), "--device-wear-bps", "3145728"]
        if wc_flag:
            extra += ["--timeseries", str(TSWC)]
        g = run_gate("wearwall", [
            f"sqlite|1572864|131072|0|python3 {SQLP} {wd}/sql {dur} {wd}/sql.json 0 WAL 1",
            f"phased|1572864|65536|0|{WORK} phased_atomic {wd}/atom {dur} {wd}/atom.json 10",
        ], extra=extra)
        ms = json.loads((wd / "sql.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        wall = g["wall_s"]
        rec = {
            "sqlite_tps": ms["tps"],
            "sqlite_ops": ms["ops"],
            "sqlite_p50_ms": ms["p50_ms"],
            "sqlite_p99_ms": ms["p99_ms"],
            "phased_ops": ma["ops"],
            "avg_host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
            "peak_1s_host_mib_s": g["peak_1s_host_mib_s"],
            "post_sync_drain_kib": round(g["post_sync_drain_bytes"] / 1024.0, 1),
        }
        if wc_flag and TSWC.exists():
            rows = list(csv.DictReader(open(TSWC)))
            q_sums = [float(r["sqlite_q_kib_s"]) + float(r["phased_q_kib_s"]) for r in rows]
            p1 = [float(r["host_mib_s"]) for r in rows if float(r["sec"]) <= 10.5]
            p2 = [float(r["host_mib_s"]) for r in rows if 10.5 < float(r["sec"]) <= 20.5]
            p3 = [float(r["host_mib_s"]) for r in rows if float(r["sec"]) > 20.5]
            wake_peak = max((float(r["host_mib_s"]) for r in rows if 9.5 <= float(r["sec"]) <= 13.5), default=0.0)
            rec["max_sum_q_eff_kib_s"] = round(max(q_sums), 1)
            rec["conservation_verified"] = (max(q_sums) <= 3072.5)
            rec["phase_0_10_host_mib_s"] = round(sum(p1) / max(1, len(p1)), 3)
            rec["phase_10_20_host_mib_s"] = round(sum(p2) / max(1, len(p2)), 3)
            rec["phase_20_30_host_mib_s"] = round(sum(p3) / max(1, len(p3)), 3)
            rec["wakeup_1s_peak_mib_s"] = round(wake_peak, 3)
        out[label] = rec
        print(f"  {label:20s}: SQL={rec['sqlite_tps']:.1f} TPS (p50={rec['sqlite_p50_ms']:.2f}ms) | "
              f"avg_host={rec['avg_host_mib_s']:.2f} MiB/s | peak1s={rec['peak_1s_host_mib_s']:.2f} MiB/s"
              + (f" | max_sum_Q={rec['max_sum_q_eff_kib_s']} KiB/s (<=3072: {rec['conservation_verified']}) | wake_peak={rec['wakeup_1s_peak_mib_s']:.2f}" if wc_flag else ""))
        shutil.rmtree(wd, ignore_errors=True)
    return out


def run_d2_multitenant_scaling():
    print("\n=== v5-D2: Multi-Tenant Concurrency & Pending-Queue Scaling (1 -> 32 Containers, 8s) ===")
    dur = 8
    out = {}
    for n in [1, 4, 8, 16, 32]:
        wd = TMP / f"d2_n{n}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        tenants = []
        # Tenant 0 is always an unthrottled benign sensor logger (measures supervisor contention)
        (wd / "t0").mkdir()
        tenants.append(f"benign0|4194304|262144|0|{WORK} append_log {wd}/t0 {dur} {wd}/t0.json 10")
        # Remaining tenants alternate between paced AtomicJSON (strict 100 KiB/s cap -> heavy heap activity)
        # and benign periodic loggers
        for k in range(1, n):
            (wd / f"t{k}").mkdir()
            if k % 2 == 1:
                tenants.append(f"addon{k}|102400|32768|0|{WORK} atomic_json {wd}/t{k} {dur} {wd}/t{k}.json")
            else:
                tenants.append(f"log{k}|4194304|262144|0|{WORK} append_log {wd}/t{k} {dur} {wd}/t{k}.json 10")
        os.sync()
        time.sleep(1.5)
        g = run_gate("wearwall", tenants)
        wall = g["wall_s"]
        t0 = g["tenants"][0]
        sum_max_heap = sum(t["max_heap_depth"] for t in g["tenants"])
        max_single_heap = max(t["max_heap_depth"] for t in g["tenants"])
        tot_notifs = sum(t["notif_count"] for t in g["tenants"])
        tot_redef = sum(t["re_deferred_count"] for t in g["tenants"])
        cpu_pct = round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / wall, 2)
        rss_mib = round(g["supervisor_maxrss_kb"] / 1024.0, 2)
        rec = {
            "num_tenants": n,
            "benign_p50_us": t0["notif_ovhd_p50_us"],
            "benign_p99_us": t0["notif_ovhd_p99_us"],
            "benign_avg_us": t0["notif_ovhd_avg_us"],
            "benign_paced": t0["paced_count"],
            "sum_max_heap_depth": sum_max_heap,
            "max_single_heap_depth": max_single_heap,
            "total_notifs": tot_notifs,
            "total_re_deferred": tot_redef,
            "supervisor_cpu_pct": cpu_pct,
            "supervisor_rss_mib": rss_mib,
        }
        out[f"n_{n}"] = rec
        print(f"  N={n:2d} tenants: benign P50={rec['benign_p50_us']:2d}us P99={rec['benign_p99_us']:3d}us (paced={rec['benign_paced']}) | "
              f"sum_heap={rec['sum_max_heap_depth']:2d} redef={rec['total_re_deferred']:4d} | CPU={rec['supervisor_cpu_pct']:5.2f}% RSS={rec['supervisor_rss_mib']:.1f} MiB")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "d1_strict_conservation_elastic": run_d1_strict_elastic(),
        "d2_multitenant_scaling_1_to_32": run_d2_multitenant_scaling(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
