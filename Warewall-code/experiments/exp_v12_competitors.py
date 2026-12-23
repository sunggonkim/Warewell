#!/usr/bin/env python3
"""
Experiment v12: Named Top-Tier Competitor Benchmarks for Fig 5(a), Fig 6(a), and Fig 7(a).
  Part 1: PADLL-16K (CCGrid'23 fixed-cost adaptation) across all 8 workloads (3x6s, 1.50 MiB/s + 1 MiB burst) -> Fig 6(a)
  Part 2: PADLL-16K & PADLL-24K 60s warm-WAL steady-state time-series -> Fig 5(a)
  Part 3: Real Native memcg-enabled cgroup v2 io.max (179:0 wbps=358400) across all 6 bypass vectors -> Fig 7(a)
"""
import csv, json, math, os, shutil, statistics, subprocess, sys, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v12_competitors.json"
TS_P16 = ROOT / "results/ts_v12_60s_padll16.csv"
TS_P24 = ROOT / "results/ts_v12_60s_padll24.csv"
TMP  = ROOT / ".work_v12"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def ci95(vals):
    if len(vals) < 2:
        return 0.0
    return 1.96 * statistics.stdev(vals) / math.sqrt(len(vals))


def read_mmc_write_bytes():
    # /sys/block/mmcblk0/stat field 7 (0-indexed 6) = sectors written (512 B)
    fields = Path("/sys/block/mmcblk0/stat").read_text().split()
    return int(fields[6]) * 512


def run_part1_8workloads_padll():
    print("\n=== Part 1: 8-Workload Generality under PADLL-16K (3x6s, 1.50 MiB/s + 1 MiB burst) ===", flush=True)
    Q_UNIF = 1572864
    B_UNIF = 1048576
    workloads = [
        ("sqlite_wal_50hz", lambda d, m: f"{sys.executable} {SQLP} {d} 6.0 {m} 50 WAL"),
        ("append_log",      lambda d, m: f"{WORK} append_log {d} 6.0 {m} 8"),
        ("ota_update",      lambda d, m: f"{WORK} ota_update {d} 6.0 {m} 3"),
        ("lsm_compaction",  lambda d, m: f"{WORK} lsm_compaction {d} 6.0 {m}"),
        ("atomic_json",     lambda d, m: f"{WORK} atomic_json {d} 6.0 {m}"),
        ("small_files",     lambda d, m: f"{WORK} small_files {d} 6.0 {m}"),
        ("rename_heavy",    lambda d, m: f"{WORK} rename_heavy {d} 6.0 {m}"),
        ("xattr_zero",      lambda d, m: f"{WORK} xattr_zero {d} 6.0 {m}"),
    ]
    out = {}
    for name, cmd_fn in workloads:
        mib_l, ops_l = [], []
        for tr in range(3):
            wd = TMP / f"p1_{name}_{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            wd.mkdir(parents=True)
            mp = TMP / f"p1_{name}_{tr}_m.json"
            og = TMP / f"p1_{name}_{tr}_g.json"
            os.sync()
            time.sleep(0.5)
            subprocess.run([
                GATE, "--mode", "padll_fixed", "--padll-cost-bytes", "16384",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--include-data-budget", "1",
                "--out", str(og),
                "--tenant", f"{name}|{Q_UNIF}|{B_UNIF}|0|{cmd_fn(wd, mp)}",
            ], check=True)
            g = json.loads(og.read_text())
            m = json.loads(mp.read_text())
            wall = max(0.1, g["tenants"][0]["wall_s"])
            mib_l.append(g["host_visible_mmc_bytes"] / 1048576.0 / wall)
            ops_l.append(m.get("tps", m.get("ops_per_s", 0)))
        out[name] = {
            "host_mib_s_mean": round(statistics.mean(mib_l), 3),
            "host_mib_s_ci95": round(ci95(mib_l), 3),
            "ops_per_s_mean": round(statistics.mean(ops_l), 2),
        }
        print(f"  {name:16s} | PADLL-16K = {out[name]['host_mib_s_mean']:5.3f} +/- {out[name]['host_mib_s_ci95']:5.3f} MiB/s", flush=True)
    return out


def run_part2_60s_padll_ts():
    print("\n=== Part 2: 60s Warm-WAL Steady-State Time-Series for PADLL-16K & PADLL-24K ===", flush=True)
    dur = 60
    out = {}
    for label, cost, ts_path in [("padll_16k", 16384, TS_P16), ("padll_24k", 24576, TS_P24)]:
        wd = TMP / f"p2_{label}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]:
            (wd / s).mkdir(parents=True)
        out_j = wd / "gate.json"
        os.sync()
        time.sleep(1.5)
        subprocess.run([
            GATE, "--mode", "padll_fixed", "--padll-cost-bytes", str(cost),
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(out_j),
            "--timeseries", str(ts_path),
            "--tenant", f"core_sqlite|8388608|524288|0|{sys.executable} {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
            "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
            "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
            "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
        ], check=True)
        g = json.loads(out_j.read_text())
        ms = json.loads((wd / "core.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        mm = json.loads((wd / "mqtt.json").read_text())
        ws = g["wall_s"]
        indep = (ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / ws
        out[label] = {
            "core_tps": round(ms["tps"], 2),
            "core_p99_ms": round(ms["p99_ms"], 3),
            "indep_addons_kib_s": round(indep, 1),
            "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / ws, 3),
        }
        print(f"  {label:10s}: SQL={out[label]['core_tps']:5.1f} TPS (p99={out[label]['core_p99_ms']:5.2f}ms) | indep_addons={out[label]['indep_addons_kib_s']:6.1f} KiB/s", flush=True)
    return out


def run_part3_bypass_native_iomax():
    print("\n=== Part 3: 6 Bypass Vectors under REAL Native memcg-enabled cgroup v2 io.max (358400 B/s) ===", flush=True)
    cg = Path("/sys/fs/cgroup/ww_v12_bypass")
    # Enable +io +memory in root subtree_control if not already
    st = Path("/sys/fs/cgroup/cgroup.subtree_control").read_text()
    if "io" not in st or "memory" not in st:
        Path("/sys/fs/cgroup/cgroup.subtree_control").write_text("+io +memory\n")
    cg.mkdir(exist_ok=True)
    (cg / "io.max").write_text("179:0 wbps=358400\n")

    bypasses = [
        ("bypass_o_sync",           "5.0", ""),
        ("bypass_pwritev2",         "5.0", ""),
        ("bypass_msync",            "5.0", ""),
        ("bypass_sync_file_range",  "5.0", ""),
        ("bypass_short_lived_fork", "5.0", ""),
        ("multiproc_xattr",         "5.0", "4"),
    ]
    out = {}
    for w, dur, extra in bypasses:
        wd = TMP / f"p3_{w}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        mp = TMP / f"p3_{w}_m.json"
        os.sync()
        time.sleep(1.0)
        b0 = read_mmc_write_bytes()
        t0 = time.monotonic()
        cmd_str = f"echo $$ > {cg}/cgroup.procs && exec {WORK} {w} {wd} {dur} {mp} {extra}".strip()
        subprocess.run(["bash", "-c", cmd_str], check=True)
        os.sync()
        t1 = time.monotonic()
        b1 = read_mmc_write_bytes()
        kib_s = (b1 - b0) / 1024.0 / max(0.1, t1 - t0)
        out[w] = {"native_iomax_kib_s": round(kib_s, 1), "wall_s": round(t1 - t0, 2)}
        print(f"  {w:25s} | Native memcg io.max = {kib_s:7.1f} KiB/s", flush=True)
    try:
        cg.rmdir()
    except OSError:
        pass
    return out


def main():
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "part1_8workloads_padll16": run_part1_8workloads_padll(),
        "part2_60s_padll_ts": run_part2_60s_padll_ts(),
        "part3_bypass_native_iomax": run_part3_bypass_native_iomax(),
    }
    shutil.rmtree(TMP, ignore_errors=True)
    RES.write_text(json.dumps(res, indent=2))
    print(f"\nSAVED {RES}", flush=True)


if __name__ == "__main__":
    main()
