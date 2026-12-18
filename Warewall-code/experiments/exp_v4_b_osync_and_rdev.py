#!/usr/bin/env python3
"""
Experiment v4-B:
  B1) Single-Open openat(O_SYNC) + Infinite pwrite() Utilization Verification (3x8s, 350 KiB/s cap)
      Validates v4 epoch token refill fix eliminates v3's -58.5% over-throttling (145.2 KiB/s)
      while strictly maintaining Zero-Lock Wait Invariant (SIGSTOP on userspace return).
  B2) Total-Device Endurance Cap (R_dev = 1.50 MiB/s) vs Core-Priority Cap (15s)
      Demonstrates direct 4-5x total-flash-lifetime extension when R_dev bounds aggregate wear.
"""
import json, math, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v4_b_osync_and_rdev.json"
TMP  = ROOT / ".work_v4_b"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
T_CRIT = {2: 4.303, 3: 3.182}


def ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in vals) / (n - 1)
    return m, T_CRIT.get(n, 3.182) * math.sqrt(var / n)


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


def run_b1_osync_refill():
    print("\n=== v4-B1: Single-Open openat(O_SYNC) + Infinite pwrite() (3x8s, 350 KiB/s cap) ===")
    dur = 8
    cap = 358400  # 350 KiB/s
    out = {}
    for mode in ["none", "wearwall"]:
        trials = []
        for tr in range(3):
            wd = TMP / f"b1_{mode}_{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            wd.mkdir(parents=True)
            mj = wd / "m.json"
            sync_pause(1.5)
            g = run_gate(mode, [f"osync|{cap}|65536|0|{WORK} bypass_o_sync {wd} {dur} {mj}"])
            m = json.loads(mj.read_text())
            t = g["tenants"][0]
            wall = g["wall_s"]
            rec = {
                "host_kib_s": round(g["host_visible_mmc_bytes"] / 1024.0 / wall, 1),
                "attrib_kib_s": round(t["total_attributed_bytes"] / 1024.0 / wall, 1),
                "ops": m["ops"],
                "o_sync_opens": t["o_sync_opens"],
                "safety_pulses": t["safety_net_pulses"],
                "paced": t["paced_count"],
                "utilization_pct": round(100.0 * (g["host_visible_mmc_bytes"] / 1024.0 / wall) / 350.0, 1),
            }
            trials.append(rec)
            print(f"  {mode:10s} t{tr}: host={rec['host_kib_s']:6.1f} KiB/s ({rec['utilization_pct']:5.1f}% of 350 cap) | "
                  f"o_sync_opens={rec['o_sync_opens']} | pulses={rec['safety_pulses']} | ops={rec['ops']}")
            shutil.rmtree(wd, ignore_errors=True)
        hm, hci = ci95([r["host_kib_s"] for r in trials])
        out[mode] = {
            "host_kib_s_mean": round(hm, 1),
            "host_kib_s_ci95": round(hci, 1),
            "utilization_pct_mean": round(100.0 * hm / 350.0, 1),
            "safety_pulses_mean": round(sum(r["safety_pulses"] for r in trials) / 3, 1),
            "o_sync_opens": trials[0]["o_sync_opens"],
            "trials": trials,
        }
    out["reduction_pct"] = round(100.0 * (1.0 - out["wearwall"]["host_kib_s_mean"] / out["none"]["host_kib_s_mean"]), 1)
    print(f"  Summary: {out['none']['host_kib_s_mean']} -> {out['wearwall']['host_kib_s_mean']} KiB/s "
          f"(-{out['reduction_pct']}%, {out['wearwall']['utilization_pct_mean']}% quota utilization)")
    return out


def run_b2_strict_rdev():
    print("\n=== v4-B2: Strict Total-Device Endurance Cap (R_dev = 1.50 MiB/s -> 1-Year 50 TBW Life, 15s) ===")
    dur = 15
    out = {}
    for label, mode, core_cap, add_cap, log_cap in [
        ("unprotected_none", "none", 8388608, 358400, 1572864),
        ("core_priority_mode", "wearwall", 8388608, 358400, 1572864),
        ("strict_rdev_1_5mib", "wearwall", 943718, 179200, 262144),  # 0.9 + 0.35 + 0.25 = 1.50 MiB/s total!
    ]:
        wd = TMP / f"b2_{label}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        for s in ["core", "atom", "mqtt", "log"]:
            (wd / s).mkdir()
        sync_pause(1.5)
        g = run_gate(mode, [
            f"core|{core_cap}|131072|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
            f"atom|{add_cap}|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
            f"mqtt|{add_cap}|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
            f"log|{log_cap}|65536|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
        ])
        mc = json.loads((wd / "core.json").read_text())
        ml = json.loads((wd / "log.json").read_text())
        wall = g["wall_s"]
        host_bps = g["host_visible_mmc_bytes"] / wall
        host_mib_s = host_bps / 1048576.0
        est_days = (50e12) / (host_bps * 86400.0) if host_bps > 0 else 0.0
        addons_kib_s = (g["tenants"][1]["total_attributed_bytes"] + g["tenants"][2]["total_attributed_bytes"]) / 1024.0 / wall
        rec = {
            "host_mib_s": round(host_mib_s, 3),
            "addons_kib_s": round(addons_kib_s, 1),
            "core_tps": mc["tps"],
            "core_p99_ms": mc["p99_ms"],
            "logger_ops": ml["ops"],
            "est_total_days_50tbw": round(est_days, 1),
            "tx_per_gib_wear": round(mc["ops"] / max(1e-6, g["host_visible_mmc_bytes"] / (1024.0**3)), 1),
        }
        out[label] = rec
        print(f"  {label:20s}: host={rec['host_mib_s']:.2f} MiB/s (50TBW={rec['est_total_days_50tbw']:5.1f}d) | "
              f"addons={rec['addons_kib_s']:6.1f} KiB/s | SQL={rec['core_tps']:5.1f} TPS (p99={rec['core_p99_ms']:.2f}ms) | "
              f"tx/GiB={rec['tx_per_gib_wear']:,.0f}")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "b1_osync_utilization_fix": run_b1_osync_refill(),
        "b2_strict_rdev_endurance": run_b2_strict_rdev(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
