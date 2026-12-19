#!/usr/bin/env python3
"""
Experiment v10-4K (Standard 4 KiB-Page Kernel `6.18.50+rpt-rpi-v8`, memcg ENABLED):
  Part 1: 3x60s (2x vm.dirty_expire) Interleaved 4-Container Stack — `none` vs. REAL
          `native_memcg_iomax` vs. `WearWall` (ZERO parameter retuning!).
  Part 2: 60-Second Continuous Lossless `/sys/kernel/tracing` Validation on 4-Container `WearWall`:
          - Verifies 0 overruns, 10s-windowed independent kernel per-tenant rates across 60s, AND
          - Allocation-Rule Sensitivity across 3 defensible conventions:
              (1) Dirtied-Block Proportional,
              (2) Handle-Count Proportional,
              (3) Equal-Overhead Split (2-block descriptor+commit split equally among participants).
"""
import glob
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v10_4k_60s_and_ftrace.json"
TMP  = ROOT / ".work_v10_4k"
CG_ROOT = Path("/sys/fs/cgroup/ww_v10_4k")
TRC  = Path("/sys/kernel/tracing")

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4


def read_blk_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def setup_cg_root():
    root_sub = Path("/sys/fs/cgroup/cgroup.subtree_control")
    cur = root_sub.read_text().strip()
    if "memory" not in cur or "io" not in cur:
        root_sub.write_text("+memory +io\n")
    cleanup_cg_root()
    CG_ROOT.mkdir(exist_ok=True)
    (CG_ROOT / "cgroup.subtree_control").write_text("+memory +io\n")


def cleanup_cg_root():
    if CG_ROOT.exists():
        for ch in list(CG_ROOT.iterdir()):
            if ch.is_dir():
                try: ch.rmdir()
                except OSError: pass
        try: CG_ROOT.rmdir()
        except OSError: pass


def make_leaf_cg(name, wbps=None):
    d = CG_ROOT / name
    if d.exists():
        try: d.rmdir()
        except OSError: pass
    d.mkdir(exist_ok=True)
    (d / "io.max").write_text(f"179:0 wbps={wbps}\n" if wbps is not None else "179:0 wbps=max\n")
    return d


def spawn_in_cg(cg_dir, cmd):
    def _pre():
        Path(cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n")
    return subprocess.Popen(cmd, preexec_fn=_pre)


def mean_ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return round(m, 2), 0.0
    s = math.sqrt(sum((x - m) ** 2 for x in vals) / (n - 1))
    tval = {2: 4.303, 3: 3.182, 4: 2.776}.get(n - 1, 2.571)
    return round(m, 2), round(tval * s / math.sqrt(n), 2)


def run_part1_4k_3x60s():
    print("\n=== Part 1: 4 KiB Native ext4 3x60s Interleaved (none vs. real memcg io.max vs. WearWall) ===")
    dur = 60
    trials = {"none": [], "native_memcg_iomax": [], "wearwall": []}
    for tr in range(3):
        for pol in ["none", "native_memcg_iomax", "wearwall"]:
            wd = TMP / f"p1_{pol}_t{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            os.sync(); time.sleep(1.5)
            if pol in ("none", "native_memcg_iomax"):
                wb_c = 8388608 if pol == "native_memcg_iomax" else None
                wb_a = 358400  if pol == "native_memcg_iomax" else None
                wb_l = 1572864 if pol == "native_memcg_iomax" else None
                cg_c = make_leaf_cg(f"c_{tr}_{pol}", wb_c)
                cg_a = make_leaf_cg(f"a_{tr}_{pol}", wb_a)
                cg_m = make_leaf_cg(f"m_{tr}_{pol}", wb_a)
                cg_l = make_leaf_cg(f"l_{tr}_{pol}", wb_l)
                b0, t0 = read_blk_bytes(), time.perf_counter()
                p1 = spawn_in_cg(cg_c, ["python3", SQLP, str(wd / "core"), str(dur), str(wd / "core.json"), "0", "WAL", "1"])
                p2 = spawn_in_cg(cg_a, [WORK, "atomic_json", str(wd / "atom"), str(dur), str(wd / "atom.json")])
                p3 = spawn_in_cg(cg_m, [WORK, "mqtt_spool", str(wd / "mqtt"), str(dur), str(wd / "mqtt.json")])
                p4 = spawn_in_cg(cg_l, [WORK, "append_log", str(wd / "log"), str(dur), str(wd / "log.json"), "40"])
                for p in [p1, p2, p3, p4]: p.wait()
                wall = time.perf_counter() - t0
                b1 = read_blk_bytes()
                ms = json.loads((wd / "core.json").read_text())
                ma = json.loads((wd / "atom.json").read_text())
                mm = json.loads((wd / "mqtt.json").read_text())
                rec = {
                    "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
                    "atomic_ops": ma["ops"], "mqtt_ops": mm["ops"],
                    "host_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
                }
            else:
                oj = TMP / f"p1_ww_t{tr}.json"
                subprocess.run([
                    GATE, "--mode", "wearwall",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--out", str(oj),
                    "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                    "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                    "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                    "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
                ], check=True)
                g = json.loads(oj.read_text())
                ms = json.loads((wd / "core.json").read_text())
                ma = json.loads((wd / "atom.json").read_text())
                mm = json.loads((wd / "mqtt.json").read_text())
                rec = {
                    "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
                    "atomic_ops": ma["ops"], "mqtt_ops": mm["ops"],
                    "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / g["wall_s"], 3),
                }
            trials[pol].append(rec)
            print(f"  [4K 60s t{tr+1} {pol:18s}] SQLite={rec['core_tps']:5.1f} TPS (P99={rec['core_p99_ms']:5.2f} ms) "
                  f"host={rec['host_mib_s']:.2f} MiB/s atom={rec['atomic_ops']} mqtt={rec['mqtt_ops']}")
            shutil.rmtree(wd, ignore_errors=True)

    summary = {}
    for pol, lst in trials.items():
        tm, tci = mean_ci95([x["core_tps"] for x in lst])
        pm, pci = mean_ci95([x["core_p99_ms"] for x in lst])
        hm, hci = mean_ci95([x["host_mib_s"] for x in lst])
        summary[pol] = {
            "core_tps_mean": tm, "core_tps_ci95": tci,
            "core_p99_mean": pm, "core_p99_ci95": pci,
            "host_mib_s_mean": hm, "host_mib_s_ci95": hci,
            "trials": lst,
        }
        print(f"  => 4K 60s SUMMARY [{pol:18s}]: SQLite={tm} +/- {tci} TPS, P99={pm} +/- {pci} ms, host={hm} +/- {hci} MiB/s")
    return summary


def ftrace_reset():
    (TRC / "tracing_on").write_text("0\n")
    (TRC / "set_event").write_text("\n")
    (TRC / "trace").write_text("\n")


def check_ftrace_overruns():
    ov, dr = 0, 0
    for sf in sorted(glob.glob(str(TRC / "per_cpu/cpu*/stats"))):
        txt = Path(sf).read_text()
        m1 = re.search(r"overrun:\s*(\d+)", txt)
        m2 = re.search(r"dropped events:\s*(\d+)", txt)
        if m1: ov += int(m1.group(1))
        if m2: dr += int(m2.group(1))
    return ov, dr


def run_part2_60s_ftrace_sensitivity():
    print("\n=== Part 2: 60s Continuous Lossless ftrace Validation + 10s Windows + 3-Rule Sensitivity ===")
    dur = 60
    wd = TMP / "p2_ftrace60"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    oj = TMP / "p2_gate.json"
    os.sync(); time.sleep(1.5)

    ftrace_reset()
    (TRC / "buffer_size_kb").write_text("98304\n")
    (TRC / "events/block/block_bio_queue/enable").write_text("1\n")
    (TRC / "events/jbd2/jbd2_handle_stats/enable").write_text("1\n")
    (TRC / "events/jbd2/jbd2_run_stats/enable").write_text("1\n")
    (TRC / "tracing_on").write_text("1\n")
    try:
        subprocess.run([
            GATE, "--mode", "wearwall",
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(oj),
            "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
            "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
            "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
            "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
        ], check=True)
    finally:
        (TRC / "tracing_on").write_text("0\n")
    ov, dr = check_ftrace_overruns()
    g = json.loads(oj.read_text())
    pid_to_t = {t["pid"]: t["name"] for t in g["tenants"] if t.get("pid", 0) > 0}
    t_names = ["core_sqlite", "atomic_json", "mqtt_spool", "sensor_log"]

    bio_dev_t = {0: defaultdict(int), 2: defaultdict(int)}
    bio_dev_win = {0: defaultdict(lambda: defaultdict(int)), 2: defaultdict(lambda: defaultdict(int))}
    tid_dirty = defaultdict(lambda: defaultdict(int))
    tid_handles = defaultdict(lambda: defaultdict(int))
    tid_logged = {}
    tid_ts = {}
    t_first = None

    re_prefix = re.compile(r"^\s*(.+?)-(\d+)\s+\[\d+\]\s+\S+\s+([\d.]+):\s+(\w+):\s+(.*)$")
    re_bio = re.compile(r"^179,([02])\s+([A-Z]+)\s+\d+\s+\+\s+(\d+)\s+\[([^\]]*)\]")
    re_hstat = re.compile(r"dev 179,2 tid (\d+) .* sync (\d+) requested_blocks \d+ dirtied_blocks (\d+)")
    re_rstat = re.compile(r"dev 179,2 tid (\d+) .* handle_count (\d+) blocks (\d+) blocks_logged (\d+)")

    with open(TRC / "trace", "r", errors="replace") as f:
        for line in f:
            if line.startswith("#"): continue
            mp = re_prefix.match(line)
            if not mp: continue
            pid_s, ts_val, ev, rest = int(mp.group(2)), float(mp.group(3)), mp.group(4), mp.group(5)
            if t_first is None and pid_s in pid_to_t:
                t_first = ts_val
            widx = int(max(0.0, ts_val - (t_first or ts_val)) // 10.0)
            if widx > 5: widx = 5

            if ev == "block_bio_queue":
                mb = re_bio.match(rest)
                if not mb or "W" not in mb.group(2): continue
                nr = int(mb.group(3))
                if nr > 0 and pid_s in pid_to_t:
                    minor = int(mb.group(1))
                    tn = pid_to_t[pid_s]
                    bio_dev_t[minor][tn] += nr * 512
                    bio_dev_win[minor][widx][tn] += nr * 512
            elif ev == "jbd2_handle_stats":
                mh = re_hstat.match(rest)
                if not mh: continue
                tid, dblk = int(mh.group(1)), int(mh.group(3))
                owner = pid_to_t.get(pid_s, "host_bg")
                tid_handles[tid][owner] += 1
                if dblk > 0:
                    tid_dirty[tid][owner] += dblk
            elif ev == "jbd2_run_stats":
                mr = re_rstat.match(rest)
                if mr:
                    tid = int(mr.group(1))
                    tid_logged[tid] = int(mr.group(4))
                    tid_ts[tid] = widx
    ftrace_reset()
    shutil.rmtree(wd, ignore_errors=True)

    use_minor = 0 if sum(bio_dev_t[0].values()) > 0 else 2
    bio_t = bio_dev_t[use_minor]
    bio_w = bio_dev_win[use_minor]

    # Compute 3 defensible allocation conventions!
    allocs = {
        "dirtied_block_prop": defaultdict(float),
        "handle_count_prop": defaultdict(float),
        "equal_overhead_split": defaultdict(float),
    }
    win_kern = defaultdict(lambda: defaultdict(float))  # using default dirtied_block_prop

    for tid, blks in tid_logged.items():
        tx_b = blks * 4096.0
        dm = tid_dirty.get(tid)
        hm = tid_handles.get(tid)
        widx = tid_ts.get(tid, 0)

        # Rule 1: Dirtied-Block Proportional
        if dm and sum(dm.values()) > 0:
            s = float(sum(dm.values()))
            for o, v in dm.items():
                allocs["dirtied_block_prop"][o] += tx_b * (v / s)
                win_kern[widx][o] += tx_b * (v / s)
        elif hm and sum(hm.values()) > 0:
            s = float(sum(hm.values()))
            for o, v in hm.items():
                allocs["dirtied_block_prop"][o] += tx_b * (v / s)
                win_kern[widx][o] += tx_b * (v / s)

        # Rule 2: Handle-Count Proportional
        if hm and sum(hm.values()) > 0:
            s = float(sum(hm.values()))
            for o, v in hm.items():
                allocs["handle_count_prop"][o] += tx_b * (v / s)

        # Rule 3: Equal-Overhead Split (2 header/commit blocks split equally among active participants)
        parts = list((hm or dm or {}).keys())
        if parts:
            hdr_b = min(tx_b, 8192.0)
            rem_b = max(0.0, tx_b - hdr_b)
            for o in parts:
                allocs["equal_overhead_split"][o] += hdr_b / len(parts)
            if rem_b > 0.0:
                if dm and sum(dm.values()) > 0:
                    s = float(sum(dm.values()))
                    for o, v in dm.items():
                        allocs["equal_overhead_split"][o] += rem_b * (v / s)
                else:
                    for o in parts:
                        allocs["equal_overhead_split"][o] += rem_b / len(parts)

    ws = g["wall_s"]
    ww_by = {t["name"]: t for t in g["tenants"]}
    ww_tot = {n: ww_by[n]["total_attributed_bytes"] for n in t_names}
    ww_sum = max(1.0, sum(ww_tot.values()))
    lin_tot = {n: float(ww_by[n]["exact_task_write_bytes"]) for n in t_names}
    lin_sum = max(1.0, sum(lin_tot.values()))

    rule_results = {}
    for rname, jmap in allocs.items():
        ktot = {n: bio_t.get(n, 0.0) + jmap.get(n, 0.0) for n in t_names}
        ksum = max(1.0, sum(ktot.values()))
        ww_errs, lin_errs = [], []
        rates = {}
        for n in t_names:
            kp = 100.0 * ktot[n] / ksum
            wp = 100.0 * ww_tot[n] / ww_sum
            lp = 100.0 * lin_tot[n] / lin_sum
            ww_errs.append(abs(wp - kp))
            lin_errs.append(abs(lp - kp))
            rates[n] = {
                "kern_kib_s": round(ktot[n] / 1024.0 / ws, 1),
                "ww_kib_s": round(ww_tot[n] / 1024.0 / ws, 1),
                "kern_share_pct": round(kp, 2),
                "ww_share_pct": round(wp, 2),
            }
        rule_results[rname] = {
            "ww_mae_pp": round(sum(ww_errs) / len(t_names), 2),
            "linux_mae_pp": round(sum(lin_errs) / len(t_names), 2),
            "per_tenant": rates,
        }
        print(f"  [60s Rule={rname:22s}] WearWall MAE={rule_results[rname]['ww_mae_pp']:.2f} pp vs "
              f"Linux={rule_results[rname]['linux_mae_pp']:.2f} pp | "
              f"atom={rates['atomic_json']['kern_kib_s']} KiB/s, mqtt={rates['mqtt_spool']['kern_kib_s']} KiB/s")

    # 10s windowed independent kernel-measured add-on KiB/s across 60s
    win_summary = []
    for w in range(6):
        ak = (bio_w[w].get("atomic_json", 0.0) + win_kern[w].get("atomic_json", 0.0)) / 1024.0 / 10.0
        mk = (bio_w[w].get("mqtt_spool", 0.0) + win_kern[w].get("mqtt_spool", 0.0)) / 1024.0 / 10.0
        win_summary.append({
            "window_s": f"{w*10}-{(w+1)*10}",
            "kern_atom_kib_s": round(ak, 1),
            "kern_mqtt_kib_s": round(mk, 1),
            "kern_addons_sum_kib_s": round(ak + mk, 1),
        })
        print(f"    [window {w*10:2d}-{(w+1)*10:2d}s] kern_atom={ak:5.1f}, kern_mqtt={mk:5.1f}, sum={ak+mk:5.1f} KiB/s")

    return {
        "wall_s": round(ws, 2),
        "ftrace_overrun": ov,
        "ftrace_dropped": dr,
        "tx_count": len(tid_logged),
        "allocation_sensitivity": rule_results,
        "windowed_10s_addons": win_summary,
    }


def main():
    if os.geteuid() != 0:
        print("ERROR: Run with sudo", file=sys.stderr)
        sys.exit(2)
    owner_stat = ROOT.stat()
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    setup_cg_root()
    try:
        out = {
            "kernel": os.uname().release,
            "pagesize": os.sysconf("SC_PAGE_SIZE"),
            "part1_4k_3x60s": run_part1_4k_3x60s(),
            "part2_60s_ftrace_sensitivity": run_part2_60s_ftrace_sensitivity(),
        }
        RES.write_text(json.dumps(out, indent=2) + "\n")
        os.chown(RES, owner_stat.st_uid, owner_stat.st_gid)
        print(f"\nSaved {RES}")
    finally:
        try: ftrace_reset()
        except Exception: pass
        cleanup_cg_root()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
