#!/usr/bin/env python3
"""
Experiment v6-B:
  B1) 5x20s Interleaved Matched-Rate Oracle vs WearWall v6:
      - Computes exact paired difference (WearWall - Oracle) with 95% Student-t CI
        (directly addressing SOSP review: overlapping CIs do not establish equivalence!).
      - Reports paced application cost (AtomicJSON & MQTTSpool durable ops, P50/P99 latency).
  B2) Estimator Comparison Simulation (WearWall Cov-Gated RLS vs Fixed-Ridge RLS vs
      Unregularized Forgetting RLS vs Scalar EWMA) under intermittent excitation,
      step-rate phase changes, and correlated tenants (rho=0.95), reporting BOTH
      per-tenant parameter MAE AND aggregate prediction RMSE!
"""
import json, math, os, random, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v6_b_oracle_and_estimator.json"
TMP  = ROOT / ".work_v6_b"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
T_CRIT = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776}
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in vals) / (n - 1)
    return m, T_CRIT.get(n, 2.776) * math.sqrt(var / n)


def run_b1_oracle_5x20():
    print("\n=== v6-B1: 5x20s Interleaved Matched-Rate Oracle vs WearWall v6 (Paired Diff CI + Paced App Cost) ===")
    dur = 20
    # Rates matched to v5/v6 60s steady-state WearWall (4.56 Hz & 4.67 Hz)
    rate_a, rate_m = 4.56, 4.67
    ora_trials, ww_trials = [], []

    for tr in range(5):
        for pol in ["matched_rate_oracle", "wearwall_v6"]:
            wd = TMP / f"b1_{pol}_{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            out_j = wd / "gate.json"
            os.sync()
            time.sleep(1.5)
            if pol == "matched_rate_oracle":
                cmd = [
                    GATE, "--mode", "none",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--out", str(out_j),
                    "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                    "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json_rate {wd}/atom {dur} {wd}/atom.json {rate_a}",
                    "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json {rate_m}",
                    "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
                ]
            else:
                cmd = [
                    GATE, "--mode", "wearwall",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--out", str(out_j),
                    "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                    "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                    "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                    "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
                ]
            subprocess.run(cmd, check=True)
            g = json.loads(out_j.read_text())
            ms = json.loads((wd / "core.json").read_text())
            ma = json.loads((wd / "atom.json").read_text())
            mm = json.loads((wd / "mqtt.json").read_text())
            ml = json.loads((wd / "log.json").read_text())
            ws = g["wall_s"]
            rec = {
                "core_tps": ms["tps"],
                "core_p99_ms": ms["p99_ms"],
                "atomic_ops": ma["ops"],
                "atomic_p50_ms": ma["p50_ms"],
                "atomic_p99_ms": ma["p99_ms"],
                "mqtt_ops": mm["ops"],
                "mqtt_p50_ms": mm["p50_ms"],
                "mqtt_p99_ms": mm["p99_ms"],
                "logger_ops": ml["ops"],
                "indep_atom_kib_s": round(ma["ops"] * SOLO_ATOM_BOP / 1024.0 / ws, 1),
                "indep_mqtt_kib_s": round(mm["ops"] * SOLO_MQTT_BOP / 1024.0 / ws, 1),
                "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / ws, 3),
                "drain_kib": round(g["post_sync_drain_bytes"] / 1024.0, 1),
            }
            if pol == "matched_rate_oracle":
                ora_trials.append(rec)
            else:
                ww_trials.append(rec)
            print(f"  t{tr} {pol:20s}: SQL={rec['core_tps']:5.1f} TPS (p99={rec['core_p99_ms']:.2f}ms) | "
                  f"Atom={rec['atomic_ops']:3d}ops (p50={rec['atomic_p50_ms']:5.1f} p99={rec['atomic_p99_ms']:5.1f}ms) | "
                  f"MQTT={rec['mqtt_ops']:3d}ops (p50={rec['mqtt_p50_ms']:5.1f} p99={rec['mqtt_p99_ms']:5.1f}ms)")
            shutil.rmtree(wd, ignore_errors=True)

    diff_tps = [ww_trials[i]["core_tps"] - ora_trials[i]["core_tps"] for i in range(5)]
    diff_p99 = [ww_trials[i]["core_p99_ms"] - ora_trials[i]["core_p99_ms"] for i in range(5)]
    om, oci = ci95([r["core_tps"] for r in ora_trials])
    wm, wci = ci95([r["core_tps"] for r in ww_trials])
    dm, dci = ci95(diff_tps)
    op99, op99ci = ci95([r["core_p99_ms"] for r in ora_trials])
    wp99, wp99ci = ci95([r["core_p99_ms"] for r in ww_trials])
    dp99, dp99ci = ci95(diff_p99)

    print(f"\n  SUMMARY (5x20s): Oracle={om:.1f} +/- {oci:.1f} TPS vs WearWall={wm:.1f} +/- {wci:.1f} TPS")
    print(f"  PAIRED DIFF (WW - Oracle): dTPS = {dm:+.1f} +/- {dci:.1f} TPS | dP99 = {dp99:+.2f} +/- {dp99ci:.2f} ms")
    print(f"  PACED APP LATENCY (WW): AtomicJSON P50={sum(r['atomic_p50_ms'] for r in ww_trials)/5:.1f}ms P99={sum(r['atomic_p99_ms'] for r in ww_trials)/5:.1f}ms | "
          f"MQTTSpool P50={sum(r['mqtt_p50_ms'] for r in ww_trials)/5:.1f}ms P99={sum(r['mqtt_p99_ms'] for r in ww_trials)/5:.1f}ms")

    return {
        "oracle_tps": {"mean": round(om, 2), "ci95": round(oci, 2)},
        "wearwall_tps": {"mean": round(wm, 2), "ci95": round(wci, 2)},
        "paired_diff_tps": {"mean": round(dm, 2), "ci95": round(dci, 2)},
        "oracle_p99_ms": {"mean": round(op99, 2), "ci95": round(op99ci, 2)},
        "wearwall_p99_ms": {"mean": round(wp99, 2), "ci95": round(wp99ci, 2)},
        "paired_diff_p99_ms": {"mean": round(dp99, 2), "ci95": round(dp99ci, 2)},
        "paced_app_cost": {
            "ww_atomic_ops_mean": round(sum(r["atomic_ops"] for r in ww_trials) / 5.0, 1),
            "ww_atomic_p50_ms_mean": round(sum(r["atomic_p50_ms"] for r in ww_trials) / 5.0, 1),
            "ww_atomic_p99_ms_mean": round(sum(r["atomic_p99_ms"] for r in ww_trials) / 5.0, 1),
            "ww_mqtt_ops_mean": round(sum(r["mqtt_ops"] for r in ww_trials) / 5.0, 1),
            "ww_mqtt_p50_ms_mean": round(sum(r["mqtt_p50_ms"] for r in ww_trials) / 5.0, 1),
            "ww_mqtt_p99_ms_mean": round(sum(r["mqtt_p99_ms"] for r in ww_trials) / 5.0, 1),
            "ora_atomic_p50_ms_mean": round(sum(r["atomic_p50_ms"] for r in ora_trials) / 5.0, 1),
            "ora_atomic_p99_ms_mean": round(sum(r["atomic_p99_ms"] for r in ora_trials) / 5.0, 1),
        },
        "oracle_trials": ora_trials,
        "wearwall_trials": ww_trials,
    }


def eval_estimator(mode, seq_x, seq_k, noise_sd=0.05):
    rng = random.Random(99)
    T = len(seq_x)
    n = len(seq_x[0])
    lam = [1.0] * n
    P = [[0.25 if i == j else 0.0 for j in range(n)] for i in range(n)]
    sq_pred_errs = []
    param_errs_tail = []

    for t in range(T):
        x = seq_x[t]
        k = seq_k[t]
        y = max(0.0, sum(k[i] * x[i] for i in range(n)) + rng.gauss(0.0, noise_sd))
        pred = sum(lam[i] * x[i] for i in range(n))
        innov = y - pred
        if t >= 40:
            sq_pred_errs.append(innov * innov)
        if t >= T - 50:
            param_errs_tail.append(sum(abs(lam[i] - k[i]) for i in range(n)) / n)

        if mode == "scalar_ewma":
            s_tot = sum(lam[i] * x[i] for i in range(n))
            if s_tot > 0.05:
                for i in range(n):
                    if x[i] > 0.05:
                        obs = (y * (lam[i] * x[i] / s_tot)) / x[i]
                        lam[i] = min(3.5, max(0.05, 0.75 * lam[i] + 0.25 * obs))
            continue

        Px = [sum(P[i][j] * x[j] for j in range(n)) for i in range(n)]
        xPx = sum(x[i] * Px[i] for i in range(n))
        beta = 0.96

        if mode == "plain_rls":
            denom = beta + xPx + 1e-6
            g = [Px[i] / denom for i in range(n)]
            for i in range(n):
                for j in range(n):
                    P[i][j] = (P[i][j] - g[i] * Px[j]) / beta
            for i in range(n):
                lam[i] = min(3.5, max(0.05, lam[i] + g[i] * innov))
        elif mode == "fixed_ridge_rls":
            denom = beta + xPx + 0.10
            g = [Px[i] / denom for i in range(n)]
            for i in range(n):
                for j in range(n):
                    P[i][j] = (P[i][j] - g[i] * Px[j]) / beta
                P[i][i] = min(0.50, max(0.01, P[i][i] + 0.002))
            for i in range(n):
                if x[i] >= 0.0625:
                    nl = 0.97 * (lam[i] + 0.5 * g[i] * innov) + 0.03 * 1.0
                    lam[i] = min(3.5, max(0.05, nl))
        elif mode == "wearwall_cov_gated":
            denom = beta + xPx + 0.10
            g = [Px[i] / denom for i in range(n)]
            for i in range(n):
                for j in range(n):
                    P[i][j] = (P[i][j] - g[i] * Px[j]) / beta
                    if i != j:
                        P[i][j] *= 0.99
                P[i][i] = min(0.50, max(0.01, P[i][i] + 0.002))
            for i in range(n):
                for j in range(i + 1, n):
                    lim = 0.98 * math.sqrt(P[i][i] * P[j][j])
                    P[i][j] = P[j][i] = max(-lim, min(lim, P[i][j]))
            for i in range(n):
                if x[i] >= 0.0625:
                    nl = lam[i] + 0.5 * g[i] * innov
                    p_norm = max(0.0, (P[i][i] - 0.02) / 0.48)
                    shrink = 0.0005 + 0.006 * p_norm * p_norm
                    nl = (1.0 - shrink) * nl + shrink * 1.0
                    lam[i] = min(3.5, max(0.05, nl))

    return {
        "final_lam": [round(v, 3) for v in lam],
        "per_tenant_mae": round(sum(param_errs_tail) / len(param_errs_tail), 3),
        "agg_pred_rmse": round(math.sqrt(sum(sq_pred_errs) / len(sq_pred_errs)), 3),
    }


def run_b2_estimator_comparison():
    print("\n=== v6-B2: Estimator Comparison (Intermittent Excitation, Step-Change, Correlated rho=0.95) ===")
    rng = random.Random(2026)
    T = 250
    scenarios = {}
    # 1) Intermittent excitation: bursts only 25% of epochs, silent 75%
    seq1 = [[rng.uniform(0.5, 2.5) if (t % 4 == 0) else 0.0,
             rng.uniform(0.5, 2.5) if (t % 5 == 0) else 0.0] for t in range(T)]
    k1 = [[2.50, 0.70] for _ in range(T)]
    scenarios["intermittent_excitation"] = (seq1, k1)

    # 2) Phase step-change at t=125: tenant A shifts 2.5 -> 1.1, tenant B shifts 0.7 -> 2.2
    seq2 = [[rng.uniform(0.3, 2.2), rng.uniform(0.3, 2.2)] for _ in range(T)]
    k2 = [[2.50, 0.70] if t < 125 else [1.10, 2.20] for t in range(T)]
    scenarios["step_rate_phase_change"] = (seq2, k2)

    # 3) Strongly correlated tenants (rho ~ 0.95)
    seq3 = []
    for _ in range(T):
        base = rng.uniform(0.5, 2.5)
        seq3.append([max(0.1, base + rng.gauss(0, 0.15)), max(0.1, base + rng.gauss(0, 0.15))])
    k3 = [[2.50, 0.70] for _ in range(T)]
    scenarios["correlated_rho_0.95"] = (seq3, k3)

    # 4) Pure collinear static (unidentifiable: checks stability / no blowup)
    seq4 = [[1.5, 1.5] for _ in range(T)]
    k4 = [[2.50, 0.70] for _ in range(T)]
    scenarios["pure_collinear_static"] = (seq4, k4)

    out = {}
    for sc, (sx, sk) in scenarios.items():
        out[sc] = {}
        print(f"  Scenario: {sc}")
        for m in ["scalar_ewma", "plain_rls", "fixed_ridge_rls", "wearwall_cov_gated"]:
            r = eval_estimator(m, sx, sk)
            out[sc][m] = r
            print(f"    {m:20s}: final={str(r['final_lam']):16s} | per-tenant MAE={r['per_tenant_mae']:.3f} | agg RMSE={r['agg_pred_rmse']:.3f}")
    return out


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "b1_oracle_5x20s": run_b1_oracle_5x20(),
        "b2_estimator_comparison": run_b2_estimator_comparison(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
