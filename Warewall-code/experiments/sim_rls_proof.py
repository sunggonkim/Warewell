#!/usr/bin/env python3
"""
Exact mathematical simulation comparing v3 MAP-RLS (unconditional 0.03 shrinkage)
against v4 Covariance-Gated Conditional MAP-RLS across all 5 excitation regimes:
  1) Orthogonal excitation:        k_true = [2.00, 0.00]
  2) Varying / paced excitation:   k_true = [2.00, 0.00]
  3) Asymmetric concurrent:        k_true = [2.89, 0.60]  (AtomicJSON + SQLite)
  4) Pure collinear constant:      k_true = [2.89, 0.60], C_A = C_B = const
  5) Collinear identical add-ons:  k_true = [1.10, 1.10], C_A ~ C_B (Exp B/E)
"""
import json, math, random
from pathlib import Path

OUT = Path("/home/bigdatalab/skim/Test/Warewall-code/results/exp_v4_rls_sim_proof.json")


def run_sim(mode, k_true, seq, steps=200):
    n = len(k_true)
    lam = [1.0] * n
    P = [[0.25 if i == j else 0.0 for j in range(n)] for i in range(n)]

    for t in range(steps):
        x = seq[t]
        y = sum(k_true[i] * x[i] for i in range(n))
        pred = sum(lam[i] * x[i] for i in range(n))
        innov = y - pred

        Px = [sum(P[i][j] * x[j] for j in range(n)) for i in range(n)]
        xPx = sum(x[i] * Px[i] for i in range(n))

        if mode == "v3_fixed_shrink":
            beta = 0.96
            denom = beta + xPx + 0.10
            g = [Px[i] / denom for i in range(n)]
            for i in range(n):
                for j in range(n):
                    P[i][j] = (P[i][j] - g[i] * Px[j]) / beta
                    if i != j:
                        P[i][j] *= 0.95
                P[i][i] = min(0.50, max(0.02, P[i][i] + 0.005))
            for i in range(n):
                if x[i] >= 4096.0 / 65536.0:
                    nl = lam[i] + 0.5 * g[i] * innov
                    nl = 0.97 * nl + 0.03 * 1.0
                    lam[i] = min(3.5, max(0.25, nl))

        elif mode == "v4_cov_gated":
            # Covariance-gated MAP-RLS (exact match to src/wearwall_gate.c):
            # - Damped innovation gain (0.5 * g * innov) with LM damping (+0.10) for microSD jitter
            # - Keep off-diagonal covariance intact (0.99 decay + Cauchy-Schwarz PSD guard)
            # - Conditional shrinkage ONLY scales with posterior uncertainty P[i][i]:
            #   when excited (P[i][i] ~ 0.02-0.10), shrink ~ 0.0005 (<1.8% bias);
            #   when unexcited/collinear (P[i][i] near P_max=0.50), gentle anchor prevents drift.
            # - Unified clamp [0.05, 3.5] across code and paper.
            beta = 0.96
            denom = beta + xPx + 0.10
            g = [Px[i] / denom for i in range(n)]
            for i in range(n):
                for j in range(n):
                    P[i][j] = (P[i][j] - g[i] * Px[j]) / beta
                    if i != j:
                        P[i][j] *= 0.99
                P[i][i] = min(0.50, max(0.01, P[i][i] + 0.002))
            # Enforce positive semi-definiteness / Cauchy-Schwarz bound on off-diagonals
            for i in range(n):
                for j in range(i + 1, n):
                    lim = 0.98 * math.sqrt(P[i][i] * P[j][j])
                    if P[i][j] > lim:
                        P[i][j] = P[j][i] = lim
                    elif P[i][j] < -lim:
                        P[i][j] = P[j][i] = -lim
            for i in range(n):
                if x[i] >= 4096.0 / 65536.0:
                    nl = lam[i] + 0.5 * g[i] * innov
                    p_norm = max(0.0, (P[i][i] - 0.02) / (0.50 - 0.02))
                    shrink = 0.0005 + 0.006 * (p_norm ** 2)
                    nl = (1.0 - shrink) * nl + shrink * 1.0
                    lam[i] = min(3.5, max(0.05, nl))

    return [round(v, 4) for v in lam], [round(P[i][i], 4) for i in range(n)]


def main():
    rng = random.Random(42)
    T = 200
    scenarios = {
        "1_orthogonal_2_0": (
            [2.00, 0.00],
            [[2.0, 0.0] if (t % 2 == 0) else [0.0, 2.0] for t in range(T)],
        ),
        "2_varying_2_0": (
            [2.00, 0.00],
            [[rng.uniform(0.3, 3.0), rng.uniform(0.3, 3.0)] for _ in range(T)],
        ),
        "3_asymmetric_2.89_0.60": (
            [2.89, 0.60],
            [[rng.uniform(0.2, 2.5), rng.uniform(0.5, 2.0)] for _ in range(T)],
        ),
        "4_pure_collinear_const": (
            [2.89, 0.60],
            [[1.5, 1.5] for _ in range(T)],
        ),
        "5_collinear_addons_1.10_1.10": (
            [1.10, 1.10],
            [[1.5 + rng.uniform(-0.08, 0.08), 1.5 + rng.uniform(-0.08, 0.08)] for _ in range(T)],
        ),
    }

    res = {}
    print(f"{'Scenario':30s} | {'k_true':12s} | {'v3 (shrink=0.03)':18s} | {'v4 (cov-gated)':18s} | {'v4 P_diag':14s}")
    print("-" * 104)
    for name, (k_true, seq) in scenarios.items():
        l3, p3 = run_sim("v3_fixed_shrink", k_true, seq, T)
        l4, p4 = run_sim("v4_cov_gated", k_true, seq, T)
        res[name] = {
            "k_true": k_true,
            "v3_lambda": l3,
            "v3_P_diag": p3,
            "v4_lambda": l4,
            "v4_P_diag": p4,
        }
        print(f"{name:30s} | {str(k_true):12s} | {str(l3):18s} | {str(l4):18s} | {str(p4):14s}")

    OUT.write_text(json.dumps(res, indent=2) + "\n")
    print(f"\nSaved {OUT}")


if __name__ == "__main__":
    main()
