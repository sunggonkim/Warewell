#!/usr/bin/env python3
"""
Experiment v9-A (16 KiB Kernel, memcg ON — Addressing ALL FAST P0 & SOSP Review Items):
  A1: Multithread K=1, 4, 16, 32 concurrent fsync() storm inside ONE container (350 KiB/s cap, 10s),
      proving per-container serialized single liveness token prevents K-thread 2*tau_max bypass!
  A2: Pure async buffered write storm (openat(O_WRONLY)+write, NO fsync) + newly closed ARM64
      syscalls (fchmod storm + fadvise64(POSIX_FADV_DONTNEED) flush storm, 10s each, 350 KiB/s cap).
  A3: Same-Gate PADLL-Style Fixed-Cost (`--mode padll_fixed`) vs. Full `WearWall` (3x30s interleaved
      4-container stack, 95% CI) — directly isolating attribution + closed-loop feedback on the exact
      same asynchronous seccomp gate!
  A4: 60-Second All-Tenant Endurance Cap Convergence (R_dev = 1.50 MiB/s across 4 containers),
      replacing the 15s startup-burst transient (+43.3%) with a 60s steady-state measurement.
  A5: Consistent Warm-WAL (1,050-frame) 5-Trial E2E Overhead (Bare vs. Unthrottled WearWall),
      reconciling Table 7 with Section 4.2's ~645 TPS solo SQLite baseline.
"""
import json
import math
import os
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v9_a_p0_hardening_and_padll.json"
TMP  = ROOT / ".work_v9_a"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def read_mmc_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def mean_ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return round(m, 2), 0.0
    s = math.sqrt(sum((x - m) ** 2 for x in vals) / (n - 1))
    tval = {2: 4.303, 3: 3.182, 4: 2.776}.get(n - 1, 2.571)
    return round(m, 2), round(tval * s / math.sqrt(n), 2)


def write_helper_py():
    """Tiny Python helper for K-thread fsync, pure buffered write, fchmod, and fadvise64 storms."""
    p = TMP / "v9_stress.py"
    p.write_text("""#!/usr/bin/env python3
import ctypes, os, sys, threading, time
mode = sys.argv[1]
wdir = sys.argv[2]
dur = float(sys.argv[3])
param = int(sys.argv[4]) if len(sys.argv) > 4 else 1
os.makedirs(wdir, exist_ok=True)
stop_t = time.monotonic() + dur
ops = [0]

if mode == "mt_fsync":
    def worker(tid):
        fp = os.path.join(wdir, f"t{tid}.dat")
        fd = os.open(fp, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
        buf = b"X" * 256
        c = 0
        while time.monotonic() < stop_t:
            os.pwrite(fd, buf, 0)
            os.fsync(fd)
            c += 1
        os.close(fd)
        ops[0] += c
    ths = [threading.Thread(target=worker, args=(k,)) for k in range(param)]
    for t in ths: t.start()
    for t in ths: t.join()

elif mode == "buf_write":
    fp = os.path.join(wdir, "buf.dat")
    # Pre-create before loop, then open O_WRONLY (no O_CREAT/O_TRUNC/O_SYNC) and stream 64 KiB writes
    with open(fp, "wb") as f: f.write(b"0" * 4096)
    fd = os.open(fp, os.O_WRONLY)
    buf = b"B" * 65536
    c = 0
    while time.monotonic() < stop_t:
        os.pwrite(fd, buf, (c % 512) * 65536)
        c += 1
    os.close(fd)
    ops[0] = c

elif mode == "fchmod_storm":
    fp = os.path.join(wdir, "m.dat")
    fd = os.open(fp, os.O_CREAT | os.O_RDWR, 0o644)
    os.pwrite(fd, b"A" * 64, 0)
    c = 0
    while time.monotonic() < stop_t:
        os.fchmod(fd, 0o644 if (c & 1) else 0o600)
        os.fsync(fd)
        c += 1
    os.close(fd)
    ops[0] = c

elif mode == "fadvise_storm":
    fp = os.path.join(wdir, "adv.dat")
    fd = os.open(fp, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
    buf = b"F" * 16384
    c = 0
    while time.monotonic() < stop_t:
        os.pwrite(fd, buf, (c % 256) * 16384)
        os.posix_fadvise(fd, (c % 256) * 16384, 16384, os.POSIX_FADV_DONTNEED)
        c += 1
    os.close(fd)
    ops[0] = c

print(ops[0])
""")
    return str(p)


def run_a1_multithread(helper_py):
    print("\n=== A1: Multithread K=1, 4, 16, 32 Concurrent fsync() Bypass Test (350 KiB/s cap, 10s) ===")
    out = {}
    for k in [1, 4, 16, 32]:
        res_k = {}
        for mode in ["none", "wearwall"]:
            wd = TMP / f"mt_k{k}_{mode}"
            shutil.rmtree(wd, ignore_errors=True)
            wd.mkdir(parents=True)
            oj = TMP / f"mt_k{k}_{mode}.json"
            os.sync()
            time.sleep(1.2)
            cmd = [
                GATE, "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
                "--tenant", f"mt_k{k}|358400|65536|0|python3 {helper_py} mt_fsync {wd} 10 {k}",
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            g = json.loads(oj.read_text())
            host_kib_s = g["host_visible_mmc_bytes"] / 1024.0 / g["wall_s"]
            t0 = g["tenants"][0]
            res_k[mode] = {
                "host_kib_s": round(host_kib_s, 1),
                "forced_releases": t0["forced_release_count"],
                "max_heap_depth": t0["max_heap_depth"],
            }
            shutil.rmtree(wd, ignore_errors=True)
        red = 100.0 * (1.0 - res_k["wearwall"]["host_kib_s"] / max(1.0, res_k["none"]["host_kib_s"]))
        res_k["reduction_pct"] = round(red, 1)
        out[f"K_{k}"] = res_k
        print(f"  [K={k:2d} threads] none={res_k['none']['host_kib_s']:6.1f} KiB/s -> "
              f"wearwall={res_k['wearwall']['host_kib_s']:5.1f} KiB/s (-{red:.1f}%, "
              f"forced={res_k['wearwall']['forced_releases']}, heap={res_k['wearwall']['max_heap_depth']})")
    return out


def run_a2_buf_and_syscalls(helper_py):
    print("\n=== A2: Pure Buffered Write Storm & Newly Closed ARM64 Syscalls (350 KiB/s cap, 10s) ===")
    out = {}
    for test in ["buf_write", "fchmod_storm", "fadvise_storm"]:
        rt = {}
        for mode in ["none", "wearwall"]:
            wd = TMP / f"a2_{test}_{mode}"
            shutil.rmtree(wd, ignore_errors=True)
            wd.mkdir(parents=True)
            oj = TMP / f"a2_{test}_{mode}.json"
            os.sync()
            time.sleep(1.2)
            cmd = [
                GATE, "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
                "--tenant", f"{test}|358400|65536|0|python3 {helper_py} {test} {wd} 10 1",
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            g = json.loads(oj.read_text())
            # Include post-sync drain for buffered write fairness!
            tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
            host_kib_s = tot_b / 1024.0 / g["wall_s"]
            rt[mode] = {
                "host_incl_drain_kib_s": round(host_kib_s, 1),
                "host_in_win_kib_s": round(g["host_visible_mmc_bytes"] / 1024.0 / g["wall_s"], 1),
                "safety_pulses": g["tenants"][0]["safety_net_pulses"],
                "paced_count": g["tenants"][0]["paced_count"],
            }
            shutil.rmtree(wd, ignore_errors=True)
        red = 100.0 * (1.0 - rt["wearwall"]["host_incl_drain_kib_s"] / max(1.0, rt["none"]["host_incl_drain_kib_s"]))
        rt["reduction_pct"] = round(red, 1)
        out[test] = rt
        print(f"  [{test:14s}] none={rt['none']['host_incl_drain_kib_s']:7.1f} KiB/s -> "
              f"wearwall={rt['wearwall']['host_incl_drain_kib_s']:6.1f} KiB/s (-{red:.1f}%, "
              f"pulses={rt['wearwall']['safety_pulses']}, paced={rt['wearwall']['paced_count']})")
    return out


def run_a3_same_gate_padll():
    print("\n=== A3: Same-Gate PADLL-Style Fixed-Cost vs. Full WearWall (3x30s Interleaved 4-Container Stack) ===")
    dur = 30
    trials = {"none": [], "padll_fixed": [], "wearwall": []}
    for tr in range(3):
        for mode in ["none", "padll_fixed", "wearwall"]:
            wd = TMP / f"a3_{mode}_t{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            oj = TMP / f"a3_{mode}_t{tr}.json"
            os.sync()
            time.sleep(1.5)
            cmd = [
                GATE, "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
                "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
            ]
            subprocess.run(cmd, check=True)
            g = json.loads(oj.read_text())
            ms = json.loads((wd / "core.json").read_text())
            ma = json.loads((wd / "atom.json").read_text())
            mm = json.loads((wd / "mqtt.json").read_text())
            ml = json.loads((wd / "log.json").read_text())
            ws = g["wall_s"]
            rec = {
                "core_tps": ms["tps"],
                "core_p99_ms": ms["p99_ms"],
                "atomic_ops": ma["ops"],
                "mqtt_ops": mm["ops"],
                "sensor_ops": ml["ops"],
                "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / ws, 3),
                "indep_addons_kib_s": round((ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / ws, 1),
            }
            trials[mode].append(rec)
            print(f"  [trial {tr+1} {mode:11s}] SQLite={rec['core_tps']:5.1f} TPS (P99={rec['core_p99_ms']:5.2f} ms) "
                  f"host={rec['host_mib_s']:.2f} MiB/s indep_add={rec['indep_addons_kib_s']:6.1f} KiB/s "
                  f"atom={ma['ops']} mqtt={mm['ops']}")
            shutil.rmtree(wd, ignore_errors=True)
    summary = {}
    for mode, lst in trials.items():
        tps_m, tps_ci = mean_ci95([x["core_tps"] for x in lst])
        p99_m, p99_ci = mean_ci95([x["core_p99_ms"] for x in lst])
        h_m, h_ci = mean_ci95([x["host_mib_s"] for x in lst])
        a_m, a_ci = mean_ci95([x["indep_addons_kib_s"] for x in lst])
        summary[mode] = {
            "core_tps_mean": tps_m, "core_tps_ci95": tps_ci,
            "core_p99_mean": p99_m, "core_p99_ci95": p99_ci,
            "host_mib_s_mean": h_m, "host_mib_s_ci95": h_ci,
            "indep_addons_kib_s_mean": a_m, "indep_addons_kib_s_ci95": a_ci,
            "trials": lst,
        }
        print(f"  => SUMMARY [{mode:11s}]: SQLite={tps_m} +/- {tps_ci} TPS, P99={p99_m} ms, "
              f"host={h_m} MiB/s, indep_add={a_m} KiB/s")
    return summary


def run_a4_60s_all_tenant_cap():
    print("\n=== A4: 60-Second All-Tenant Endurance Cap Convergence (R_dev = 1.50 MiB/s = 1,536 KiB/s) ===")
    dur = 60
    wd = TMP / "a4_60s_cap"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    oj = TMP / "a4_60s_cap.json"
    os.sync()
    time.sleep(1.5)
    # Sum of base quotas = 600 + 312 + 312 + 312 = 1,536 KiB/s = 1.50 MiB/s, 64 KiB burst each
    cmd = [
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(oj),
        "--tenant", f"core_sqlite|614400|65536|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
        "--tenant", f"atomic_json|319488|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
        "--tenant", f"mqtt_spool|319488|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
        "--tenant", f"sensor_log|319488|65536|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ]
    subprocess.run(cmd, check=True)
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    ws = g["wall_s"]
    host_mib_s = g["host_visible_mmc_bytes"] / 1048576.0 / ws
    drain_pct = 100.0 * g["post_sync_drain_bytes"] / max(1, g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"])
    forced_tot = sum(t["forced_release_count"] for t in g["tenants"])
    clipped_kib = sum(t["clipped_debt_bytes"] for t in g["tenants"]) / 1024.0
    out = {
        "wall_s": round(ws, 2),
        "nominal_cap_mib_s": 1.50,
        "host_mib_s": round(host_mib_s, 3),
        "overshoot_pct": round(100.0 * (host_mib_s - 1.50) / 1.50, 1),
        "drain_pct": round(drain_pct, 3),
        "core_tps": ms["tps"],
        "forced_releases_total": forced_tot,
        "clipped_debt_kib": round(clipped_kib, 1),
    }
    print(f"  [60s 1.50 MiB/s all-tenant cap] host={out['host_mib_s']:.3f} MiB/s "
          f"(overshoot={out['overshoot_pct']:+.1f}%, drain={out['drain_pct']:.3f}%, "
          f"forced={forced_tot}, clipped={clipped_kib:.1f} KiB, SQLite={ms['tps']:.1f} TPS)")
    shutil.rmtree(wd, ignore_errors=True)
    return out


def run_a5_warm_e2e_overhead():
    print("\n=== A5: Consistent Warm-WAL (1,050-frame) 5-Trial E2E Overhead (Bare vs. Unthrottled WearWall) ===")
    bare_tps, ww_tps, bare_p99, ww_p99 = [], [], [], []
    for tr in range(5):
        for pol in ["bare", "wearwall"]:
            wd = TMP / f"a5_{pol}_t{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            wd.mkdir(parents=True)
            os.sync()
            time.sleep(1.0)
            if pol == "bare":
                subprocess.run(["python3", SQLP, str(wd), "10", str(wd / "m.json"), "0", "WAL", "1"], check=True)
            else:
                oj = TMP / f"a5_ww_t{tr}.json"
                subprocess.run([
                    GATE, "--mode", "wearwall",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--out", str(oj),
                    "--tenant", f"core_sqlite|16777216|1048576|0|python3 {SQLP} {wd} 10 {wd}/m.json 0 WAL 1",
                ], check=True)
            m = json.loads((wd / "m.json").read_text())
            if pol == "bare":
                bare_tps.append(m["tps"]); bare_p99.append(m["p99_ms"])
            else:
                ww_tps.append(m["tps"]); ww_p99.append(m["p99_ms"])
            shutil.rmtree(wd, ignore_errors=True)
    bm, bci = mean_ci95(bare_tps)
    wm, wci = mean_ci95(ww_tps)
    bp, _ = mean_ci95(bare_p99)
    wp, _ = mean_ci95(ww_p99)
    out = {
        "bare_tps_mean": bm, "bare_tps_ci95": bci, "bare_p99_ms": bp,
        "wearwall_tps_mean": wm, "wearwall_tps_ci95": wci, "wearwall_p99_ms": wp,
    }
    print(f"  [5x10s warm-WAL E2E] Bare={bm} +/- {bci} TPS ({bp} ms P99) vs. "
          f"WearWall={wm} +/- {wci} TPS ({wp} ms P99)")
    return out


def main():
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    try:
        helper_py = write_helper_py()
        out = {
            "kernel": os.uname().release,
            "pagesize": os.sysconf("SC_PAGE_SIZE"),
            "a1_multithread_liveness": run_a1_multithread(helper_py),
            "a2_bufwrite_and_syscalls": run_a2_buf_and_syscalls(helper_py),
            "a3_same_gate_padll_3x30s": run_a3_same_gate_padll(),
            "a4_60s_all_tenant_1p5mibs": run_a4_60s_all_tenant_cap(),
            "a5_warm_wal_5trial_e2e": run_a5_warm_e2e_overhead(),
        }
        RES.write_text(json.dumps(out, indent=2) + "\n")
        print(f"\nSaved {RES}")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()

