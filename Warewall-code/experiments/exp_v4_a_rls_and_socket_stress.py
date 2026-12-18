#!/usr/bin/env python3
"""
Experiment v4-A:
  A1) Covariance-Gated MAP-RLS Symmetric Tight-Quota Anti-Pollution (1.2 MiB/s BOTH, 3x15s)
      Verifies eliminating v3's unconditional 0.03 shrinkage bias locks AtomicJSON tightly
      to its 1.20 MiB/s cap while keeping benign warm SQLite unharmed.
  A2) /proc/<pid>/io wchar Socket & Pipe Contamination Stress Test (3x12s)
      Warm SQLite WAL (50 Hz) streams 10 MiB/s TCP loopback + 10 MiB/s pipe traffic
      (20 MiB/s non-disk wchar pollution!) inside the same process alongside AtomicJSON
      (350 KiB/s cap). Compares none vs --no-socket-guard vs v4 Socket-Immune Guard.
"""
import json, math, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v4_a_rls_and_socket_stress.json"
TMP  = ROOT / ".work_v4_a"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
T_CRIT = {2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571}


def ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in vals) / (n - 1)
    return m, T_CRIT.get(n, 2.571) * math.sqrt(var / n)


def sync_pause(sec=1.5):
    os.sync()
    time.sleep(sec)


def run_gate(mode, tenants, extra_args=None):
    out_j = TMP / "gate.json"
    out_j.unlink(missing_ok=True)
    cmd = [
        GATE, "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(out_j),
    ]
    if extra_args:
        cmd += extra_args
    for t in tenants:
        cmd += ["--tenant", t]
    subprocess.run(cmd, check=True)
    return json.loads(out_j.read_text())


def run_a1_symmetric_tight_quota():
    print("\n=== v4-A1: Symmetric Tight-Quota Anti-Pollution (1.2 MiB/s BOTH, 3x15s) ===")
    dur = 15
    cap = 1258291  # 1.20 MiB/s
    out = {}
    for label, mode, extra in [
        ("none", "none", []),
        ("v2_scalar_ewma", "wearwall", ["--no-rls"]),
        ("v4_cov_gated_rls", "wearwall", []),
    ]:
        trials = []
        for tr in range(3):
            d_a = TMP / f"a1_{label}_{tr}_a"
            d_b = TMP / f"a1_{label}_{tr}_b"
            shutil.rmtree(d_a, ignore_errors=True)
            shutil.rmtree(d_b, ignore_errors=True)
            d_a.mkdir(parents=True)
            d_b.mkdir(parents=True)
            m_a, m_b = d_a / "m.json", d_b / "m.json"
            sync_pause(1.5)
            g = run_gate(mode, [
                f"atomic|{cap}|65536|0|{WORK} atomic_json {d_a} {dur} {m_a}",
                f"sqlite|{cap}|131072|0|python3 {SQLP} {d_b} {dur} {m_b} 50 WAL 1",
            ], extra_args=extra)
            ma = json.loads(m_a.read_text())
            mb = json.loads(m_b.read_text())
            ta = g["tenants"][0]
            tb = g["tenants"][1]
            wall = g["wall_s"]
            rec = {
                "atomic_mib_s": round(ta["total_attributed_bytes"] / 1048576.0 / wall, 3),
                "atomic_ops": ma["ops"],
                "atomic_lambda": ta["final_lambda"],
                "atomic_P_diag": ta["final_P_diag"],
                "sqlite_mib_s": round(tb["total_attributed_bytes"] / 1048576.0 / wall, 3),
                "sqlite_tps": mb["tps"],
                "sqlite_p99_ms": mb["p99_ms"],
                "sqlite_paced": tb["paced_count"],
                "sqlite_lambda": tb["final_lambda"],
                "sqlite_P_diag": tb["final_P_diag"],
                "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
            }
            trials.append(rec)
            print(f"  {label:18s} t{tr}: Atom={rec['atomic_mib_s']:.2f} MiB/s (lam={rec['atomic_lambda']:.2f}, P={rec['atomic_P_diag']:.2f}) | "
                  f"SQL={rec['sqlite_tps']:.1f} TPS p99={rec['sqlite_p99_ms']:.2f}ms (lam={rec['sqlite_lambda']:.2f}, P={rec['sqlite_P_diag']:.2f}, paced={rec['sqlite_paced']})")
            shutil.rmtree(d_a, ignore_errors=True)
            shutil.rmtree(d_b, ignore_errors=True)
        am, aci = ci95([r["atomic_mib_s"] for r in trials])
        sm, sci = ci95([r["sqlite_tps"] for r in trials])
        pm, pci = ci95([r["sqlite_p99_ms"] for r in trials])
        out[label] = {
            "atomic_mib_s_mean": round(am, 3),
            "atomic_mib_s_ci95": round(aci, 3),
            "atomic_lambda_mean": round(sum(r["atomic_lambda"] for r in trials) / 3, 3),
            "atomic_P_diag_mean": round(sum(r["atomic_P_diag"] for r in trials) / 3, 3),
            "sqlite_tps_mean": round(sm, 2),
            "sqlite_tps_ci95": round(sci, 2),
            "sqlite_p99_mean": round(pm, 2),
            "sqlite_p99_ci95": round(pci, 2),
            "sqlite_paced_mean": round(sum(r["sqlite_paced"] for r in trials) / 3, 1),
            "sqlite_lambda_mean": round(sum(r["sqlite_lambda"] for r in trials) / 3, 3),
            "sqlite_P_diag_mean": round(sum(r["sqlite_P_diag"] for r in trials) / 3, 3),
            "host_mib_s_mean": round(sum(r["host_mib_s"] for r in trials) / 3, 3),
            "trials": trials,
        }
    return out


def run_a2_socket_wchar_stress():
    print("\n=== v4-A2: /proc/io wchar Socket & Pipe Contamination Stress (20 MiB/s TCP+Pipe + Warm SQLite + AtomicJSON, 3x12s) ===")
    dur = 12
    atom_cap = 358400      # 350 KiB/s
    sql_cap  = 4194304     # 4.0 MiB/s
    out = {}
    for label, mode, extra in [
        ("none", "none", []),
        ("naive_wchar_no_guard", "wearwall", ["--no-socket-guard"]),
        ("v4_socket_guarded", "wearwall", []),
    ]:
        trials = []
        for tr in range(3):
            d_a = TMP / f"a2_{label}_{tr}_a"
            d_b = TMP / f"a2_{label}_{tr}_b"
            shutil.rmtree(d_a, ignore_errors=True)
            shutil.rmtree(d_b, ignore_errors=True)
            d_a.mkdir(parents=True)
            d_b.mkdir(parents=True)
            m_a, m_b = d_a / "m.json", d_b / "m.json"
            sync_pause(1.5)
            # SQLite streams 10 MiB/s TCP loopback + 10 MiB/s pipe inside the same process!
            g = run_gate(mode, [
                f"atomic|{atom_cap}|65536|0|{WORK} atomic_json {d_a} {dur} {m_a}",
                f"sqlite_net|{sql_cap}|131072|0|python3 {SQLP} {d_b} {dur} {m_b} 50 WAL 1 10.0 10.0",
            ], extra_args=extra)
            ma = json.loads(m_a.read_text())
            mb = json.loads(m_b.read_text())
            ta = g["tenants"][0]
            tb = g["tenants"][1]
            wall = g["wall_s"]
            rec = {
                "atomic_kib_s": round(ta["total_attributed_bytes"] / 1024.0 / wall, 1),
                "atomic_ops": ma["ops"],
                "atomic_lambda": ta["final_lambda"],
                "sqlite_tps": mb["tps"],
                "sqlite_p99_ms": mb["p99_ms"],
                "sqlite_paced": tb["paced_count"],
                "sqlite_wchar_mib_s": round(tb["exact_task_wchar"] / 1048576.0 / wall, 2),
                "sqlite_wbytes_mib_s": round(tb["exact_task_write_bytes"] / 1048576.0 / wall, 2),
                "sqlite_guarded_epochs": tb["wchar_socket_guarded_epochs"],
                "tcp_mib_s": round(mb.get("tcp_bytes_sent", 0) / 1048576.0 / mb["elapsed_s"], 2),
                "pipe_mib_s": round(mb.get("pipe_bytes_sent", 0) / 1048576.0 / mb["elapsed_s"], 2),
                "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
                "jbd2_tx": g["jbd2_transactions_delta"],
            }
            trials.append(rec)
            print(f"  {label:22s} t{tr}: Atom={rec['atomic_kib_s']:6.1f} KiB/s (ops={rec['atomic_ops']:3d}) | "
                  f"SQL={rec['sqlite_tps']:.1f} TPS p99={rec['sqlite_p99_ms']:.2f}ms | "
                  f"wchar={rec['sqlite_wchar_mib_s']:.1f} MiB/s (TCP={rec['tcp_mib_s']:.1f}+Pipe={rec['pipe_mib_s']:.1f}) | "
                  f"guarded_ep={rec['sqlite_guarded_epochs']} | host={rec['host_mib_s']:.2f} MiB/s")
            shutil.rmtree(d_a, ignore_errors=True)
            shutil.rmtree(d_b, ignore_errors=True)
        akm, akci = ci95([r["atomic_kib_s"] for r in trials])
        sm, sci = ci95([r["sqlite_tps"] for r in trials])
        pm, pci = ci95([r["sqlite_p99_ms"] for r in trials])
        hm, hci = ci95([r["host_mib_s"] for r in trials])
        out[label] = {
            "atomic_kib_s_mean": round(akm, 1),
            "atomic_kib_s_ci95": round(akci, 1),
            "atomic_ops_mean": round(sum(r["atomic_ops"] for r in trials) / 3, 1),
            "sqlite_tps_mean": round(sm, 2),
            "sqlite_tps_ci95": round(sci, 2),
            "sqlite_p99_mean": round(pm, 2),
            "sqlite_p99_ci95": round(pci, 2),
            "sqlite_wchar_mib_s_mean": round(sum(r["sqlite_wchar_mib_s"] for r in trials) / 3, 2),
            "sqlite_guarded_epochs_mean": round(sum(r["sqlite_guarded_epochs"] for r in trials) / 3, 1),
            "host_mib_s_mean": round(hm, 3),
            "host_mib_s_ci95": round(hci, 3),
            "trials": trials,
        }
    return out


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "a1_symmetric_tight_quota": run_a1_symmetric_tight_quota(),
        "a2_socket_pipe_wchar_stress": run_a2_socket_wchar_stress(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
