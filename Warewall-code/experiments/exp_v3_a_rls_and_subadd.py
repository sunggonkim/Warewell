#!/usr/bin/env python3
"""
Experiment v3-A:
  Part A1: Symmetric Tight-Quota Concurrent Anti-Pollution Test (v2 Scalar EWMA vs v3 Bounded RLS)
    Co-locates unseen high-amplification AtomicJSON (k ~ 2.2) and benign warm SQLite WAL 50 Hz (k ~ 0.6)
    starting simultaneously at t=0, BOTH given an identical tight symmetric quota (1.2 MiB/s, 64 KiB burst).
    Proves v3 Online Bounded RLS cleanly separates lambda_Atomic vs lambda_SQLite with zero false pollution.
  Part A2: Bidirectional Anchor-Swap Sub-Additivity & Shapley Bounds (Review Section 3.5)
    Measures AtomicJSON (rate-locked 25 Hz) solo, SQLite WAL (rate-locked 60 Hz) solo, and both concurrent
    (3x8s trials) to quantify exact sub-additivity ratio and forward/reverse/Shapley attribution bounds.
"""
import json
import math
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = ROOT / "bin" / "wearwall_gate"
WORK = ROOT / "bin" / "workloads"
SQLITE = ROOT / "bench" / "sqlite_victim.py"
RES_DIR = ROOT / "results"
TMP_DIR = RES_DIR / "_tmp_v3_a"


def load_prior():
    p = RES_DIR / "exp_v2_a_attribution.json"
    if p.exists():
        c = json.loads(p.read_text())["primitive_calibration"]
        return c["alpha"], c["beta"], c["gamma"]
    return 2094.9, 4234.7, 5955.4


def ci95(vals):
    if len(vals) < 2:
        return 0.0
    return 1.96 * statistics.stdev(vals) / math.sqrt(len(vals))


def run_gate(tag, mode, tenants, alpha, beta, gamma, extra_flags=None):
    og = TMP_DIR / f"{tag}_g.json"
    cmd = [
        str(GATE), "--mode", mode,
        "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
        "--include-data-budget", "1",
        "--out", str(og),
    ]
    if extra_flags:
        cmd.extend(extra_flags)
    for t in tenants:
        cmd.extend(["--tenant", t])
    subprocess.run(cmd, check=True)
    return json.loads(og.read_text())


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_prior()

    # --- PART A1: Symmetric Tight-Quota Anti-Pollution (3 trials x 15s) ---
    print("[v3-A1] Symmetric Tight-Quota Anti-Pollution (AtomicJSON + SQLite WAL 50 Hz, BOTH = 1.2 MiB/s)...")
    Q_SYM = 1258291  # 1.2 MiB/s
    B_SYM = 65536    # 64 KiB burst
    sym_res = {}
    for label, mode, flags in [
        ("none", "none", []),
        ("v2_scalar_ewma", "wearwall", ["--no-rls"]),
        ("v3_bounded_rls", "wearwall", []),
    ]:
        trials = []
        for tr in range(3):
            da, ma = TMP_DIR / f"sym_{label}_{tr}_a", TMP_DIR / f"sym_{label}_{tr}_a.json"
            db, mb = TMP_DIR / f"sym_{label}_{tr}_b", TMP_DIR / f"sym_{label}_{tr}_b.json"
            g = run_gate(
                f"sym_{label}_{tr}", mode,
                [
                    f"atomic_json|{Q_SYM}|{B_SYM}|40|{WORK} atomic_json {da} 15 {ma}",
                    f"sqlite_50hz|{Q_SYM}|{B_SYM}|40|{sys.executable} {SQLITE} {db} 15 {mb} 50 WAL 1",
                ],
                alpha, beta, gamma, extra_flags=flags,
            )
            ja = json.loads(ma.read_text())
            jb = json.loads(mb.read_text())
            ta, tb = g["tenants"]
            wall = max(0.1, g["wall_s"])
            trials.append({
                "atomic_mib_s": round(ta["total_attributed_bytes"] / 1048576.0 / wall, 3),
                "atomic_ops": ja["ops"],
                "atomic_lambda": ta["final_lambda"],
                "sqlite_mib_s": round(tb["total_attributed_bytes"] / 1048576.0 / wall, 3),
                "sqlite_tps": jb["tps"],
                "sqlite_p99_ms": jb["p99_ms"],
                "sqlite_paced": tb["paced_count"],
                "sqlite_lambda": tb["final_lambda"],
                "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
            })
        sym_res[label] = {
            "atomic_mib_s_mean": round(statistics.mean(x["atomic_mib_s"] for x in trials), 3),
            "atomic_mib_s_ci95": round(ci95([x["atomic_mib_s"] for x in trials]), 3),
            "atomic_lambda_mean": round(statistics.mean(x["atomic_lambda"] for x in trials), 3),
            "sqlite_tps_mean": round(statistics.mean(x["sqlite_tps"] for x in trials), 2),
            "sqlite_tps_ci95": round(ci95([x["sqlite_tps"] for x in trials]), 2),
            "sqlite_p99_mean": round(statistics.mean(x["sqlite_p99_ms"] for x in trials), 2),
            "sqlite_paced_mean": round(statistics.mean(x["sqlite_paced"] for x in trials), 1),
            "sqlite_lambda_mean": round(statistics.mean(x["sqlite_lambda"] for x in trials), 3),
            "host_mib_s_mean": round(statistics.mean(x["host_mib_s"] for x in trials), 3),
            "trials": trials,
        }
        s = sym_res[label]
        print(f"  {label:16s} | Atomic={s['atomic_mib_s_mean']:.2f} MiB/s (lam={s['atomic_lambda_mean']:.2f}) | "
              f"SQLite={s['sqlite_tps_mean']:.1f} TPS (p99={s['sqlite_p99_mean']:.2f}ms, paced={s['sqlite_paced_mean']:.1f}, lam={s['sqlite_lambda_mean']:.2f})")

    # --- PART A2: Bidirectional Anchor-Swap Sub-Additivity & Shapley Bounds (3 trials x 8s) ---
    print("\n[v3-A2] Bidirectional Anchor-Swap Sub-Additivity & Shapley Bounds (AtomicJSON 25Hz + SQLite 60Hz)...")
    solo_a_bytes, solo_a_ops = [], []
    solo_b_bytes, solo_b_ops = [], []
    both_host, both_a_ops, both_b_ops = [], [], []
    ww_shares, linux_shares = [], []

    for tr in range(3):
        # Solo A: AtomicJSON rated 25 Hz
        da, ma = TMP_DIR / f"sa_{tr}", TMP_DIR / f"sa_{tr}.json"
        ga = run_gate(f"sa_{tr}", "none", [f"atom25|100000000|1048576|40|{WORK} atomic_json_rated {da} 8 {ma} 25"], alpha, beta, gamma)
        ja = json.loads(ma.read_text())
        solo_a_bytes.append(ga["host_visible_mmc_bytes"])
        solo_a_ops.append(ja["ops"])

        # Solo B: Warm SQLite WAL rated 60 Hz
        db, mb = TMP_DIR / f"sb_{tr}", TMP_DIR / f"sb_{tr}.json"
        gb = run_gate(f"sb_{tr}", "none", [f"sql60|100000000|1048576|40|{sys.executable} {SQLITE} {db} 8 {mb} 60 WAL 1"], alpha, beta, gamma)
        jb = json.loads(mb.read_text())
        solo_b_bytes.append(gb["host_visible_mmc_bytes"])
        solo_b_ops.append(jb["ops"])

        # Concurrent A + B under WearWall non-throttling attribution
        dc1, mc1 = TMP_DIR / f"cb_a_{tr}", TMP_DIR / f"cb_a_{tr}.json"
        dc2, mc2 = TMP_DIR / f"cb_b_{tr}", TMP_DIR / f"cb_b_{tr}.json"
        gc = run_gate(
            f"cb_{tr}", "wearwall",
            [
                f"atom25|100000000|1048576|40|{WORK} atomic_json_rated {dc1} 8 {mc1} 25",
                f"sql60|100000000|1048576|40|{sys.executable} {SQLITE} {dc2} 8 {mc2} 60 WAL 1",
            ],
            alpha, beta, gamma,
        )
        jc1 = json.loads(mc1.read_text())
        jc2 = json.loads(mc2.read_text())
        tc1, tc2 = gc["tenants"]
        both_host.append(gc["host_visible_mmc_bytes"])
        both_a_ops.append(jc1["ops"])
        both_b_ops.append(jc2["ops"])
        tot_attr = tc1["total_attributed_bytes"] + tc2["total_attributed_bytes"]
        ww_shares.append(100.0 * tc1["total_attributed_bytes"] / max(1.0, tot_attr))
        tot_lin = tc1["exact_task_write_bytes"] + tc2["exact_task_write_bytes"]
        linux_shares.append(100.0 * tc1["exact_task_write_bytes"] / max(1.0, tot_lin))

    b_per_op_a = statistics.mean(solo_a_bytes) / max(1.0, statistics.mean(solo_a_ops))
    b_per_op_b = statistics.mean(solo_b_bytes) / max(1.0, statistics.mean(solo_b_ops))

    fwd_list, rev_list, shapley_list, subadd_list = [], [], [], []
    for tr in range(3):
        exp_a = both_a_ops[tr] * b_per_op_a
        exp_b = both_b_ops[tr] * b_per_op_b
        tot = max(1.0, float(both_host[tr]))
        subadd_list.append(tot / (exp_a + exp_b))
        # Forward GT (Anchor = B): share_A = (tot - exp_b) / tot
        gt_fwd = 100.0 * max(0.0, tot - exp_b) / tot
        # Reverse GT (Anchor = A): share_A = exp_a / tot (capped at 100%)
        gt_rev = 100.0 * min(tot, exp_a) / tot
        # Exact Shapley value for 2-player cooperative cost game v({A})=exp_a, v({B})=exp_b, v({A,B})=tot:
        # phi_A = 0.5 * (exp_a + (tot - exp_b)) -> share = 100 * phi_A / tot = 0.5 * (gt_fwd + gt_rev)
        gt_shap = 0.5 * (gt_fwd + gt_rev)
        fwd_list.append(gt_fwd)
        rev_list.append(gt_rev)
        shapley_list.append(gt_shap)

    subadd_res = {
        "solo_atomic25_bytes_mean": round(statistics.mean(solo_a_bytes), 1),
        "solo_atomic25_bytes_per_op": round(b_per_op_a, 1),
        "solo_sqlite60_bytes_mean": round(statistics.mean(solo_b_bytes), 1),
        "solo_sqlite60_bytes_per_op": round(b_per_op_b, 1),
        "concurrent_host_bytes_mean": round(statistics.mean(both_host), 1),
        "subadditivity_ratio_mean": round(statistics.mean(subadd_list), 3),
        "gt_forward_anchor_B_pct": round(statistics.mean(fwd_list), 2),
        "gt_reverse_anchor_A_pct": round(statistics.mean(rev_list), 2),
        "gt_shapley_pct": round(statistics.mean(shapley_list), 2),
        "gt_shapley_ci95_pp": round(ci95(shapley_list), 2),
        "gt_interval_halfwidth_pp": round(abs(statistics.mean(rev_list) - statistics.mean(fwd_list)) / 2.0, 2),
        "wearwall_share_a_pct": round(statistics.mean(ww_shares), 2),
        "wearwall_err_vs_shapley_pp": round(abs(statistics.mean(ww_shares) - statistics.mean(shapley_list)), 2),
        "linux_share_a_pct": round(statistics.mean(linux_shares), 2),
        "linux_err_vs_shapley_pp": round(abs(statistics.mean(linux_shares) - statistics.mean(shapley_list)), 2),
    }
    print(f"  Sub-additivity ratio: {subadd_res['subadditivity_ratio_mean']:.3f} | "
          f"Fwd GT={subadd_res['gt_forward_anchor_B_pct']:.1f}%, Rev GT={subadd_res['gt_reverse_anchor_A_pct']:.1f}%, "
          f"Shapley={subadd_res['gt_shapley_pct']:.1f}% (+/-{subadd_res['gt_interval_halfwidth_pp']:.1f} pp)")
    print(f"  WearWall={subadd_res['wearwall_share_a_pct']:.1f}% (err vs Shapley={subadd_res['wearwall_err_vs_shapley_pp']:.2f} pp) | "
          f"Linux={subadd_res['linux_share_a_pct']:.1f}% (err={subadd_res['linux_err_vs_shapley_pp']:.2f} pp)")

    out = {"a1_symmetric_tight_quota": sym_res, "a2_bidirectional_subadditivity": subadd_res}
    of = RES_DIR / "exp_v3_a_rls_subadd.json"
    of.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
