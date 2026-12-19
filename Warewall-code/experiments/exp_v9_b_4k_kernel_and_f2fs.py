#!/usr/bin/env python3
"""
Experiment v9-B (Standard 4 KiB-Page Linux Kernel `6.18.50+rpt-rpi-v8`, memcg ENABLED):
Must be run via `sudo python3 experiments/exp_v9_b_4k_kernel_and_f2fs.py`:
  B1: Solo native kernel `memcg` `io.max` (179:0 wbps=358400) leakage on standard 4 KiB pages.
  B2: 4-Container stack (3x20s interleaved) comparing `none`, real `native_memcg_iomax`, and
      `WearWall` (ZERO parameter retuning; runtime guard auto-disables 16 KiB folio deflation!).
  B3: Native 4 KiB `F2FS` mount + solo + 4-container stack (`none` vs `WearWall`), proving both
      cross-kernel portability and cross-filesystem generality!
"""
import json
import math
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v9_b_4k_kernel_and_f2fs.json"
TMP  = ROOT / ".work_v9_b"
CG_ROOT = Path("/sys/fs/cgroup/ww_v9_4k")

# Exact same 16 KiB prior parameters — ZERO retuning!
ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def read_blk_bytes(dev="mmcblk0"):
    return int(Path(f"/sys/block/{dev}/stat").read_text().split()[6]) * 512


def read_jbd2_tx():
    return int(Path("/proc/fs/jbd2/mmcblk0p2-8/info").read_text().split()[0])


def read_cg_iostat_wbytes(cg_dir):
    p = cg_dir / "io.stat"
    if not p.exists():
        return 0
    for line in p.read_text().splitlines():
        if line.startswith("179:0 "):
            for tok in line.split():
                if tok.startswith("wbytes="):
                    return int(tok.split("=")[1])
    return 0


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


def run_b1_4k_solo():
    print("\n=== B1: 4 KiB Kernel Solo Native memcg io.max (179:0 wbps=358400) Leakage ===")
    out = {}
    for wl in ["atomic_json", "mqtt_spool", "xattr_zero"]:
        cg = make_leaf_cg(f"s_{wl}", wbps=358400)
        wd = TMP / f"b1_{wl}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        mj = wd / "m.json"
        os.sync(); time.sleep(1.2)
        b0, i0, tx0, t0 = read_blk_bytes(), read_cg_iostat_wbytes(cg), read_jbd2_tx(), time.perf_counter()
        p = spawn_in_cg(cg, [WORK, wl, str(wd), "10", str(mj)])
        p.wait()
        wall = time.perf_counter() - t0
        b1, i1, tx1 = read_blk_bytes(), read_cg_iostat_wbytes(cg), read_jbd2_tx()
        m = json.loads(mj.read_text())
        mmc_kib_s = (b1 - b0) / 1024.0 / wall
        iost_kib_s = (i1 - i0) / 1024.0 / wall
        leak_x = mmc_kib_s / 350.0
        unacc = 100.0 * max(0, (b1 - b0) - (i1 - i0)) / max(1, b1 - b0)
        out[wl] = {
            "ops": m["ops"],
            "cg_iostat_kib_s": round(iost_kib_s, 1),
            "mmc_kib_s": round(mmc_kib_s, 1),
            "mmc_mib_s": round(mmc_kib_s / 1024.0, 2),
            "leak_multiple": round(leak_x, 2),
            "unaccounted_pct": round(unacc, 1),
            "jbd2_tx": tx1 - tx0,
        }
        print(f"  [4 KiB solo {wl:12s}] io.stat={iost_kib_s:6.1f} KiB/s mmc={mmc_kib_s:7.1f} KiB/s "
              f"({mmc_kib_s/1024.0:.2f} MiB/s = {leak_x:.2f}x cap, unacc={unacc:.1f}%)")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def run_b2_4k_stack():
    print("\n=== B2: 4 KiB Kernel 4-Container Stack (3x20s Interleaved, ZERO Retuning) ===")
    dur = 20
    trials = {"none": [], "native_memcg_iomax": [], "wearwall": []}
    for tr in range(3):
        for pol in ["none", "native_memcg_iomax", "wearwall"]:
            wd = TMP / f"b2_{pol}_t{tr}"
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
                oj = TMP / f"b2_ww_t{tr}.json"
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
            print(f"  [4 KiB t{tr+1} {pol:18s}] SQLite={rec['core_tps']:5.1f} TPS (P99={rec['core_p99_ms']:5.2f} ms) "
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
        print(f"  => 4 KiB SUMMARY [{pol:18s}]: SQLite={tm} +/- {tci} TPS, P99={pm} ms, host={hm} MiB/s")
    return summary


def run_b3_4k_f2fs():
    print("\n=== B3: Native 4 KiB F2FS Mount + Solo + 4-Container Stack (none vs. WearWall) ===")
    img = TMP / "f2fs_4k.img"
    mnt = TMP / "mnt_f2fs_4k"
    mnt.mkdir(parents=True, exist_ok=True)
    subprocess.run(["dd", "if=/dev/zero", f"of={img}", "bs=4M", "count=128", "conv=fsync"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["mkfs.f2fs", "-f", str(img)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.sync()
    loop_dev = subprocess.check_output(["losetup", "-f", "--show", "--direct-io=on", str(img)], text=True).strip()
    loop_name = Path(loop_dev).name
    subprocess.run(["mount", "-t", "f2fs", loop_dev, str(mnt)], check=True)
    out = {"mounted": True, "loop_dev": loop_dev, "solo": {}, "stack_4c": {}}
    try:
        for wl in ["atomic_json", "xattr_zero", "sqlite_wal"]:
            d = mnt / f"solo_{wl}"
            d.mkdir(exist_ok=True)
            mj = d / "m.json"
            os.sync(); time.sleep(1.2)
            lb0, mb0, t0 = read_blk_bytes(loop_name), read_blk_bytes("mmcblk0"), time.perf_counter()
            if wl == "sqlite_wal":
                subprocess.run(["python3", SQLP, str(d), "8", str(mj), "0", "WAL", "1"], check=True)
            else:
                subprocess.run([WORK, wl, str(d), "8", str(mj)], check=True)
            wall = time.perf_counter() - t0
            lb1, mb1 = read_blk_bytes(loop_name), read_blk_bytes("mmcblk0")
            m = json.loads(mj.read_text())
            out["solo"][wl] = {
                "ops": m["ops"], "tps": round(m.get("tps", m["ops"] / wall), 1),
                "p99_ms": round(m.get("p99_ms", 0.0), 2),
                "loop_mib_s": round((lb1 - lb0) / 1048576.0 / wall, 3),
                "mmc_mib_s": round((mb1 - mb0) / 1048576.0 / wall, 3),
            }
            print(f"  [F2FS solo {wl:12s}] ops={m['ops']} tps={out['solo'][wl]['tps']} "
                  f"loop={out['solo'][wl]['loop_mib_s']:.2f} mmc={out['solo'][wl]['mmc_mib_s']:.2f} MiB/s")
            shutil.rmtree(d, ignore_errors=True)

        dur = 20
        for mode in ["none", "wearwall"]:
            wd = mnt / f"stack_{mode}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            oj = TMP / f"f2fs_gate_{mode}.json"
            os.sync(); time.sleep(1.5)
            lb0, mb0 = read_blk_bytes(loop_name), read_blk_bytes("mmcblk0")
            subprocess.run([
                GATE, "--mode", mode,
                "--block-dev", loop_name,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
                "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
            ], check=True)
            lb1, mb1 = read_blk_bytes(loop_name), read_blk_bytes("mmcblk0")
            g = json.loads(oj.read_text())
            ms = json.loads((wd / "core.json").read_text())
            ma = json.loads((wd / "atom.json").read_text())
            mm = json.loads((wd / "mqtt.json").read_text())
            ws = g["wall_s"]
            out["stack_4c"][mode] = {
                "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
                "atomic_ops": ma["ops"], "mqtt_ops": mm["ops"],
                "loop_mib_s": round((lb1 - lb0) / 1048576.0 / ws, 3),
                "mmc_mib_s": round((mb1 - mb0) / 1048576.0 / ws, 3),
            }
            print(f"  [F2FS 4c {mode:8s}] SQLite={ms['tps']:5.1f} TPS (P99={ms['p99_ms']:5.2f} ms) "
                  f"atom={ma['ops']} mqtt={mm['ops']} loop={out['stack_4c'][mode]['loop_mib_s']:.2f} "
                  f"mmc={out['stack_4c'][mode]['mmc_mib_s']:.2f} MiB/s")
            shutil.rmtree(wd, ignore_errors=True)
    finally:
        subprocess.run(["umount", str(mnt)], check=False)
        subprocess.run(["losetup", "-d", loop_dev], check=False)
        img.unlink(missing_ok=True)
    return out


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
            "cgroup_controllers": Path("/sys/fs/cgroup/cgroup.controllers").read_text().strip(),
            "b1_4k_solo_native_iomax": run_b1_4k_solo(),
            "b2_4k_4c_stack_3x20s": run_b2_4k_stack(),
            "b3_4k_f2fs": run_b3_4k_f2fs(),
        }
        RES.write_text(json.dumps(out, indent=2) + "\n")
        os.chown(RES, owner_stat.st_uid, owner_stat.st_gid)
        print(f"\nSaved {RES}")
    finally:
        cleanup_cg_root()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
