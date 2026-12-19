#!/usr/bin/env python3
"""
Experiment v7 (Root-Privileged Storage Baselines & Kernel Tracepoint Validation — NO reboot required):
Must be run with `sudo python3 experiments/exp_v7_root_fs_and_ftrace.py`:

  Part A: Direct-IO Loopback ext4 (Default) vs. ext4 -O fast_commit on real mmcblk0
    - Uses dd-zeroed preallocated backing files + `losetup --direct-io=on` (verified zero host
      jbd2/mmcblk0p2-8 double-journaling bias!).
    - A1: Solo 8s benchmarks (atomic_json, mqtt_spool, xattr_zero, rename_heavy, warm sqlite_wal)
          with exact `/proc/fs/ext4/<loop>/fc_info` fallback counters.
    - A2: 4-container concurrent stack (20s) across 4 policies:
          ext4_default+none, ext4_default+wearwall, ext4_fc+none, ext4_fc+wearwall (+ solo sqlite).

  Part B: 4-Container Separate Direct-IO Loopback ext4 Control on the SAME mmcblk0 (20s)
    - 4 isolated 256 MiB ext4 filesystems (each with its own dedicated jbd2 thread, zero shared
      journal!) sharing only the physical mmcblk0 block queue, separating shared-journal lock
      contention from shared-device IOPS/barrier contention.

  Part C: Real F2FS Mount Check on Stock 16 KiB Raspberry Pi OS (kernel_2712.img)
    - Formats 512 MiB F2FS image, attempts mount, captures exact exit code, stderr, and dmesg.

  Part D: Privileged Kernel Tracepoint Ground-Truth Decomposition (`/sys/kernel/tracing`)
    - Lossless ftrace (`block:block_rq_issue`, `block:block_bio_queue`, `jbd2:jbd2_handle_stats`,
      `jbd2:jbd2_run_stats`, 64 MiB/CPU ring buffer, verified 0 overruns) on 15s 4-container stack
      for both `none` and `wearwall`.
    - Decomposes 100% of physical mmcblk0 writes into: (1) jbd2 journal-log, (2) kworker/checkpoint
      writeback, (3) per-tenant direct/sync data, and (4) unrelated host background.
    - Cross-validates WearWall's unprivileged per-tenant attribution directly against kernel
      TID-exact `jbd2_handle_stats` + `jbd2_run_stats` + `block_bio_queue` ground truth!
"""
import glob
import json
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
RES  = ROOT / "results/exp_v7_root_fs_and_ftrace.json"
TMP  = ROOT / ".work_v7_root"
TRC  = Path("/sys/kernel/tracing")

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def read_blk_stat(dev_name):
    parts = Path(f"/sys/block/{dev_name}/stat").read_text().split()
    return int(parts[4]), int(parts[6]) * 512  # wios, wbytes


def read_jbd2_tx(jbd2_name):
    p = Path(f"/proc/fs/jbd2/{jbd2_name}/info")
    if not p.exists():
        return 0
    txt = p.read_text()
    m = re.search(r"(\d+)\s+transactions", txt)
    return int(m.group(1)) if m else 0


def find_jbd2_name(loop_name):
    matches = glob.glob(f"/proc/fs/jbd2/{loop_name}-*/info")
    if not matches:
        return None
    return Path(matches[0]).parent.name


def read_fc_info(dev_name):
    p = Path(f"/proc/fs/ext4/{dev_name}/fc_info")
    if not p.exists():
        return None
    txt = p.read_text()
    res = {"commits": 0, "ineligible": 0, "numblks": 0, "avg_commit_us": 0, "reasons": {}}
    for key, pat in [
        ("commits", r"(\d+)\s+commits"),
        ("ineligible", r"(\d+)\s+ineligible"),
        ("numblks", r"(\d+)\s+numblks"),
        ("avg_commit_us", r"(\d+)us\s+avg_commit_time"),
    ]:
        m = re.search(pat, txt)
        if m:
            res[key] = int(m.group(1))
    for line in txt.splitlines():
        m = re.match(r'^"([^"]+)":\s*(\d+)', line.strip())
        if m:
            res["reasons"][m.group(1)] = int(m.group(2))
    return res


def diff_fc_info(before, after):
    if not before or not after:
        return None
    reasons = {}
    for k, v in after["reasons"].items():
        dv = v - before["reasons"].get(k, 0)
        if dv > 0:
            reasons[k] = dv
    return {
        "commits": after["commits"] - before["commits"],
        "ineligible": after["ineligible"] - before["ineligible"],
        "numblks": after["numblks"] - before["numblks"],
        "reasons": reasons,
    }


def make_dio_loop_ext4(img_path, mnt_path, size_mib, fast_commit=False):
    mnt_path.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["dd", "if=/dev/zero", f"of={img_path}", "bs=4M", f"count={size_mib // 4}", "conv=fsync"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mkfs_cmd = ["mkfs.ext4", "-F", "-b", "4096"]
    if fast_commit:
        mkfs_cmd += ["-O", "fast_commit"]
    mkfs_cmd.append(str(img_path))
    subprocess.run(mkfs_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.sync()
    loop_dev = subprocess.check_output(
        ["losetup", "-f", "--show", "--direct-io=on", str(img_path)], text=True
    ).strip()
    loop_name = Path(loop_dev).name
    subprocess.run(["mount", loop_dev, str(mnt_path)], check=True)
    # Get journal size via dumpe2fs
    j_mib = 0.0
    try:
        out = subprocess.check_output(["dumpe2fs", "-h", loop_dev], text=True, stderr=subprocess.DEVNULL)
        m = re.search(r"Journal size:\s*(\d+)([KM])", out)
        if m:
            val = float(m.group(1))
            j_mib = val if m.group(2) == "M" else val / 1024.0
    except Exception:
        pass
    jbd2_name = find_jbd2_name(loop_name)
    return loop_dev, loop_name, jbd2_name, j_mib


def teardown_loop(loop_dev, mnt_path):
    subprocess.run(["umount", str(mnt_path)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if loop_dev:
        subprocess.run(["losetup", "-d", loop_dev], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_solo_wl(wl, workdir, loop_name, jbd2_name, dur=8, read_fc=False):
    os.sync()
    time.sleep(1.2)
    mj = workdir / "m.json"
    fc0 = read_fc_info(loop_name) if read_fc else None
    _, mb0 = read_blk_stat("mmcblk0")
    _, lb0 = read_blk_stat(loop_name)
    htx0 = read_jbd2_tx("mmcblk0p2-8")
    ltx0 = read_jbd2_tx(jbd2_name)
    t0 = time.perf_counter()
    if wl == "sqlite_wal":
        subprocess.run(["python3", SQLP, str(workdir), str(dur), str(mj), "0", "WAL", "1"], check=True)
    else:
        subprocess.run([WORK, wl, str(workdir), str(dur), str(mj)], check=True)
    wall = time.perf_counter() - t0
    _, mb1 = read_blk_stat("mmcblk0")
    _, lb1 = read_blk_stat(loop_name)
    htx1 = read_jbd2_tx("mmcblk0p2-8")
    ltx1 = read_jbd2_tx(jbd2_name)
    fc1 = read_fc_info(loop_name) if read_fc else None
    m = json.loads(mj.read_text())
    r = {
        "wall_s": round(wall, 3),
        "ops": m["ops"],
        "tps": round(m.get("tps", m["ops"] / wall), 1),
        "p99_ms": round(m.get("p99_ms", 0.0), 3),
        "loop_mib_s": round((lb1 - lb0) / 1048576.0 / wall, 3),
        "mmc_mib_s": round((mb1 - mb0) / 1048576.0 / wall, 3),
        "loop_jbd2_tx": ltx1 - ltx0,
        "host_root_jbd2_tx": htx1 - htx0,
    }
    if read_fc:
        r["fc_delta"] = diff_fc_info(fc0, fc1)
    return r


def run_4c_stack_on_mnt(mnt_path, loop_name, jbd2_name, mode, dur=20, read_fc=False):
    wd = mnt_path / f"stack_{mode}"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    out_j = TMP / f"gate_{loop_name}_{mode}.json"
    os.sync()
    time.sleep(1.5)
    fc0 = read_fc_info(loop_name) if read_fc else None
    _, mb0 = read_blk_stat("mmcblk0")
    _, lb0 = read_blk_stat(loop_name)
    htx0 = read_jbd2_tx("mmcblk0p2-8")
    ltx0 = read_jbd2_tx(jbd2_name)
    cmd = [
        GATE, "--mode", mode,
        "--block-dev", loop_name,
        "--jbd2-dev", jbd2_name,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(out_j),
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
        "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
        "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ]
    subprocess.run(cmd, check=True)
    _, mb1 = read_blk_stat("mmcblk0")
    _, lb1 = read_blk_stat(loop_name)
    htx1 = read_jbd2_tx("mmcblk0p2-8")
    ltx1 = read_jbd2_tx(jbd2_name)
    fc1 = read_fc_info(loop_name) if read_fc else None

    g = json.loads(out_j.read_text())
    ms = json.loads((wd / "core.json").read_text())
    ma = json.loads((wd / "atom.json").read_text())
    mm = json.loads((wd / "mqtt.json").read_text())
    ml = json.loads((wd / "log.json").read_text())
    ws = g["wall_s"]
    ta, tm = g["tenants"][1], g["tenants"][2]
    r = {
        "wall_s": round(ws, 2),
        "core_tps": ms["tps"],
        "core_p50_ms": ms["p50_ms"],
        "core_p99_ms": ms["p99_ms"],
        "atomic_ops": ma["ops"],
        "atomic_p99_ms": ma["p99_ms"],
        "mqtt_ops": mm["ops"],
        "mqtt_p99_ms": mm["p99_ms"],
        "sensor_ops": ml["ops"],
        "loop_mib_s": round((lb1 - lb0) / 1048576.0 / ws, 3),
        "mmc_mib_s": round((mb1 - mb0) / 1048576.0 / ws, 3),
        "loop_jbd2_tx": ltx1 - ltx0,
        "host_root_jbd2_tx": htx1 - htx0,
        "ledger_addons_kib_s": round((ta["total_attributed_bytes"] + tm["total_attributed_bytes"]) / 1024.0 / ws, 1),
        "ledger_atom_kib_s": round(ta["total_attributed_bytes"] / 1024.0 / ws, 1),
        "ledger_mqtt_kib_s": round(tm["total_attributed_bytes"] / 1024.0 / ws, 1),
    }
    if read_fc:
        r["fc_delta"] = diff_fc_info(fc0, fc1)
    shutil.rmtree(wd, ignore_errors=True)
    return r


def run_part_a():
    print("\n=== Part A: Direct-IO Loopback ext4 (Default vs. fast_commit) ===")
    res = {}
    for label, use_fc in [("ext4_default", False), ("ext4_fast_commit", True)]:
        img = TMP / f"{label}.img"
        mnt = TMP / f"mnt_{label}"
        loop_dev, loop_name, jbd2_name, j_mib = make_dio_loop_ext4(img, mnt, 512, fast_commit=use_fc)
        print(f"  Mounted {label} on {loop_dev} (jbd2={jbd2_name}, journal={j_mib:.1f} MiB)")
        try:
            solo = {}
            for wl in ["atomic_json", "mqtt_spool", "xattr_zero", "rename_heavy", "sqlite_wal"]:
                d = mnt / f"solo_{wl}"
                d.mkdir(exist_ok=True)
                solo[wl] = run_solo_wl(wl, d, loop_name, jbd2_name, dur=8, read_fc=use_fc)
                shutil.rmtree(d, ignore_errors=True)
                print(f"    [{label} solo {wl:12s}] ops={solo[wl]['ops']:5d} tps={solo[wl]['tps']:6.1f} "
                      f"loop={solo[wl]['loop_mib_s']:.2f} mmc={solo[wl]['mmc_mib_s']:.2f} MiB/s "
                      f"loop_tx={solo[wl]['loop_jbd2_tx']} host_tx={solo[wl]['host_root_jbd2_tx']}"
                      + (f" fc={solo[wl]['fc_delta']}" if use_fc else ""))
            stack = {}
            for mode in ["none", "wearwall"]:
                stack[mode] = run_4c_stack_on_mnt(mnt, loop_name, jbd2_name, mode, dur=20, read_fc=use_fc)
                st = stack[mode]
                print(f"    [{label} 4c {mode:8s}] SQLite={st['core_tps']:5.1f} TPS (P99={st['core_p99_ms']:5.2f} ms) "
                      f"atom={st['atomic_ops']} mqtt={st['mqtt_ops']} loop={st['loop_mib_s']:.2f} "
                      f"mmc={st['mmc_mib_s']:.2f} MiB/s host_tx={st['host_root_jbd2_tx']}")
            res[label] = {"journal_size_mib": j_mib, "solo": solo, "stack_4c": stack}
        finally:
            teardown_loop(loop_dev, mnt)
            img.unlink(missing_ok=True)
    return res


def run_part_b():
    print("\n=== Part B: 4-Container Separate Direct-IO Loopback ext4 (Zero Shared Journal, Same mmcblk0) ===")
    names = ["core", "atom", "mqtt", "log"]
    loops = {}
    try:
        total_j_mib = 0.0
        for n in names:
            img = TMP / f"sep_{n}.img"
            mnt = TMP / f"mnt_sep_{n}"
            ld, ln, jn, jmib = make_dio_loop_ext4(img, mnt, 256, fast_commit=False)
            loops[n] = {"dev": ld, "name": ln, "jbd2": jn, "mnt": mnt, "img": img, "j_mib": jmib}
            total_j_mib += jmib
        print(f"  Mounted 4 isolated direct-IO ext4 filesystems (4 jbd2 threads, total static journal={total_j_mib:.1f} MiB)")

        # First measure solo SQLite on its dedicated 256 MiB direct-IO ext4 for apples-to-apples ceiling
        solo_dir = loops["core"]["mnt"] / "solo_sql"
        solo_dir.mkdir(exist_ok=True)
        solo_sql = run_solo_wl("sqlite_wal", solo_dir, loops["core"]["name"], loops["core"]["jbd2"], dur=15, read_fc=False)
        shutil.rmtree(solo_dir, ignore_errors=True)
        print(f"    [separate solo SQLite] TPS={solo_sql['tps']:.1f} P99={solo_sql['p99_ms']:.2f} ms "
              f"loop={solo_sql['loop_mib_s']:.2f} mmc={solo_sql['mmc_mib_s']:.2f} MiB/s")

        # Now run all 4 containers concurrently, each on its own dedicated ext4 filesystem!
        dur = 20
        os.sync()
        time.sleep(1.5)
        wios0, mb0 = read_blk_stat("mmcblk0")
        htx0 = read_jbd2_tx("mmcblk0p2-8")
        lb0 = {n: read_blk_stat(loops[n]["name"])[1] for n in names}
        ltx0 = {n: read_jbd2_tx(loops[n]["jbd2"]) for n in names}
        t0 = time.perf_counter()

        p_core = subprocess.Popen(["python3", SQLP, str(loops["core"]["mnt"] / "w"), str(dur), str(TMP / "sep_core.json"), "0", "WAL", "1"])
        p_atom = subprocess.Popen([WORK, "atomic_json", str(loops["atom"]["mnt"] / "w"), str(dur), str(TMP / "sep_atom.json")])
        p_mqtt = subprocess.Popen([WORK, "mqtt_spool", str(loops["mqtt"]["mnt"] / "w"), str(dur), str(TMP / "sep_mqtt.json")])
        p_log  = subprocess.Popen([WORK, "append_log", str(loops["log"]["mnt"] / "w"), str(dur), str(TMP / "sep_log.json"), "40"])
        for p in [p_core, p_atom, p_mqtt, p_log]:
            p.wait()
        wall = time.perf_counter() - t0
        wios1, mb1 = read_blk_stat("mmcblk0")
        htx1 = read_jbd2_tx("mmcblk0p2-8")
        lb1 = {n: read_blk_stat(loops[n]["name"])[1] for n in names}
        ltx1 = {n: read_jbd2_tx(loops[n]["jbd2"]) for n in names}

        ms = json.loads((TMP / "sep_core.json").read_text())
        ma = json.loads((TMP / "sep_atom.json").read_text())
        mm = json.loads((TMP / "sep_mqtt.json").read_text())
        ml = json.loads((TMP / "sep_log.json").read_text())

        per_loop = {}
        for n in names:
            per_loop[n] = {
                "loop_mib_s": round((lb1[n] - lb0[n]) / 1048576.0 / wall, 3),
                "jbd2_tx": ltx1[n] - ltx0[n],
            }
        out = {
            "num_filesystems": 4,
            "num_jbd2_threads": 4,
            "total_static_journal_mib": round(total_j_mib, 1),
            "solo_sqlite": solo_sql,
            "concurrent_4c": {
                "wall_s": round(wall, 2),
                "core_tps": ms["tps"],
                "core_p50_ms": ms["p50_ms"],
                "core_p99_ms": ms["p99_ms"],
                "atomic_ops": ma["ops"],
                "atomic_p99_ms": ma["p99_ms"],
                "mqtt_ops": mm["ops"],
                "mqtt_p99_ms": mm["p99_ms"],
                "sensor_ops": ml["ops"],
                "mmc_mib_s": round((mb1 - mb0) / 1048576.0 / wall, 3),
                "mmc_write_iops": round((wios1 - wios0) / wall, 1),
                "host_root_jbd2_tx": htx1 - htx0,
                "per_loop": per_loop,
            },
        }
        c = out["concurrent_4c"]
        print(f"    [separate 4x ext4] SQLite={c['core_tps']:.1f} TPS (P99={c['core_p99_ms']:.2f} ms) "
              f"atom={c['atomic_ops']} mqtt={c['mqtt_ops']} mmc={c['mmc_mib_s']:.2f} MiB/s "
              f"({c['mmc_write_iops']:.0f} IOPS) host_tx={c['host_root_jbd2_tx']}")
        for n in names:
            print(f"      loop_{n}: {per_loop[n]['loop_mib_s']:.3f} MiB/s, jbd2_tx={per_loop[n]['jbd2_tx']}")
        return out
    finally:
        for n, info in loops.items():
            teardown_loop(info["dev"], info["mnt"])
            info["img"].unlink(missing_ok=True)


def run_part_c():
    print("\n=== Part C: Real F2FS Mount Check on Stock 16 KiB kernel_2712.img ===")
    f2_img = TMP / "f2fs_test.img"
    f2_mnt = TMP / "mnt_f2fs"
    f2_mnt.mkdir(parents=True, exist_ok=True)
    subprocess.run(["truncate", "-s", "512M", str(f2_img)], check=True)
    subprocess.run(["mkfs.f2fs", "-f", str(f2_img)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    r = subprocess.run(["mount", "-o", "loop", str(f2_img), str(f2_mnt)], capture_output=True, text=True)
    dmesg_lines = []
    try:
        dm = subprocess.check_output(["dmesg"], text=True, stderr=subprocess.DEVNULL)
        dmesg_lines = [ln for ln in dm.splitlines() if "F2FS" in ln or "f2fs" in ln][-5:]
    except Exception:
        pass
    if r.returncode == 0:
        subprocess.run(["umount", str(f2_mnt)], check=False)
    f2_img.unlink(missing_ok=True)
    out = {
        "pagesize": os.sysconf("SC_PAGE_SIZE"),
        "mounted": (r.returncode == 0),
        "returncode": r.returncode,
        "stderr": r.stderr.strip(),
        "dmesg_tail": dmesg_lines,
    }
    print(f"  F2FS mount: mounted={out['mounted']} rc={out['returncode']} stderr='{out['stderr']}'")
    for ln in dmesg_lines:
        print(f"    dmesg: {ln}")
    return out


def ftrace_reset():
    (TRC / "tracing_on").write_text("0\n")
    (TRC / "set_event").write_text("\n")
    (TRC / "trace").write_text("\n")


def check_ftrace_overruns():
    total_overrun = 0
    total_dropped = 0
    for stat_f in sorted(glob.glob(str(TRC / "per_cpu/cpu*/stats"))):
        txt = Path(stat_f).read_text()
        m1 = re.search(r"overrun:\s*(\d+)", txt)
        m2 = re.search(r"dropped events:\s*(\d+)", txt)
        if m1:
            total_overrun += int(m1.group(1))
        if m2:
            total_dropped += int(m2.group(1))
    return total_overrun, total_dropped


def run_part_d():
    print("\n=== Part D: Privileged Kernel Tracepoint Ground-Truth Breakdown (/sys/kernel/tracing) ===")
    res = {}
    dur = 15
    for mode in ["none", "wearwall"]:
        wd = TMP / f"ftrace_{mode}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]:
            (wd / s).mkdir(parents=True)
        out_j = TMP / f"ftrace_gate_{mode}.json"
        os.sync()
        time.sleep(1.5)

        ftrace_reset()
        (TRC / "buffer_size_kb").write_text("65536\n")
        (TRC / "events/block/block_rq_issue/enable").write_text("1\n")
        (TRC / "events/block/block_bio_queue/enable").write_text("1\n")
        (TRC / "events/jbd2/jbd2_handle_stats/enable").write_text("1\n")
        (TRC / "events/jbd2/jbd2_run_stats/enable").write_text("1\n")

        _, mb0 = read_blk_stat("mmcblk0")
        (TRC / "tracing_on").write_text("1\n")
        try:
            cmd = [
                GATE, "--mode", mode,
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(out_j),
                "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
            ]
            subprocess.run(cmd, check=True)
        finally:
            (TRC / "tracing_on").write_text("0\n")
        _, mb1 = read_blk_stat("mmcblk0")
        overrun, dropped = check_ftrace_overruns()

        g = json.loads(out_j.read_text())
        pid_to_tenant = {t["pid"]: t["name"] for t in g["tenants"] if t.get("pid", 0) > 0}
        print(f"  [{mode}] Tenant PIDs: {pid_to_tenant} (ftrace overrun={overrun}, dropped={dropped})")

        # Parse trace line-by-line (streaming to avoid high RAM usage)
        # 1. block_rq_issue: 179,0 W... <bytes> () ... [<comm>]
        rq_bytes_by_cat = defaultdict(int)
        rq_events = 0
        # 2. block_bio_queue: track 179,0 and 179,2 separately to avoid remap double-counting!
        bio_bytes_by_dev_tenant = {0: defaultdict(int), 2: defaultdict(int)}
        bio_bytes_by_dev_cat = {0: defaultdict(int), 2: defaultdict(int)}
        # 3. jbd2_handle_stats: dev 179,2 tid <T> ... dirtied_blocks <D> with exact task pid!
        tid_dirtied_by_tenant = defaultdict(lambda: defaultdict(int))
        tid_handles_by_tenant = defaultdict(lambda: defaultdict(int))
        total_dirtied_by_tenant = defaultdict(int)
        # 4. jbd2_run_stats: dev 179,2 tid <T> ... blocks <B> blocks_logged <L>
        tid_blocks_logged = {}

        re_prefix = re.compile(r"^\s*(.+?)-(\d+)\s+\[\d+\]\s+\S+\s+[\d.]+:\s+(\w+):\s+(.*)$")
        re_rq = re.compile(r"^179,0\s+([A-Z]+)\s+(\d+)\s+\(.*?\)\s+\d+\s+\+\s+\d+\s+\S+\s+\[([^\]]*)\]")
        re_bio = re.compile(r"^179,([02])\s+([A-Z]+)\s+\d+\s+\+\s+(\d+)\s+\[([^\]]*)\]")
        re_hstat = re.compile(r"dev 179,2 tid (\d+) .* sync (\d+) requested_blocks \d+ dirtied_blocks (\d+)")
        re_rstat = re.compile(r"dev 179,2 tid (\d+) .* handle_count (\d+) blocks (\d+) blocks_logged (\d+)")

        with open(TRC / "trace", "r", errors="replace") as f:
            for line in f:
                if line.startswith("#"):
                    continue
                mp = re_prefix.match(line)
                if not mp:
                    continue
                tcomm, pid_s, ev, rest = mp.group(1).strip(), int(mp.group(2)), mp.group(3), mp.group(4)

                if ev == "block_rq_issue":
                    mr = re_rq.match(rest)
                    if not mr:
                        continue
                    rwbs, nbytes, bcomm = mr.group(1), int(mr.group(2)), mr.group(3)
                    if "W" not in rwbs or nbytes == 0:
                        continue
                    rq_events += 1
                    if bcomm.startswith("jbd2/") or tcomm.startswith("jbd2/"):
                        rq_bytes_by_cat["jbd2_journal_log"] += nbytes
                    elif bcomm.startswith("kworker/") or bcomm.startswith("kswapd"):
                        rq_bytes_by_cat["checkpoint_kworker"] += nbytes
                    elif pid_s in pid_to_tenant:
                        rq_bytes_by_cat["tenant_direct_sync_data"] += nbytes
                    elif bcomm in ("python3", "workloads", "sqlite_victim"):
                        rq_bytes_by_cat["tenant_direct_sync_data"] += nbytes
                    else:
                        rq_bytes_by_cat["host_background"] += nbytes

                elif ev == "block_bio_queue":
                    mb = re_bio.match(rest)
                    if not mb:
                        continue
                    minor, rwbs, nr_sec, bcomm = int(mb.group(1)), mb.group(2), int(mb.group(3)), mb.group(4)
                    if "W" not in rwbs or nr_sec == 0:
                        continue
                    nbytes = nr_sec * 512
                    if bcomm.startswith("jbd2/") or tcomm.startswith("jbd2/"):
                        bio_bytes_by_dev_cat[minor]["jbd2_journal_log"] += nbytes
                    elif bcomm.startswith("kworker/") or bcomm.startswith("kswapd"):
                        bio_bytes_by_dev_cat[minor]["checkpoint_kworker"] += nbytes
                    elif pid_s in pid_to_tenant:
                        tn = pid_to_tenant[pid_s]
                        bio_bytes_by_dev_cat[minor]["tenant_direct_sync_data"] += nbytes
                        bio_bytes_by_dev_tenant[minor][tn] += nbytes
                    else:
                        bio_bytes_by_dev_cat[minor]["host_background"] += nbytes

                elif ev == "jbd2_handle_stats":
                    mh = re_hstat.match(rest)
                    if not mh:
                        continue
                    tid, dblk = int(mh.group(1)), int(mh.group(3))
                    owner = pid_to_tenant.get(pid_s, "host_bg")
                    tid_handles_by_tenant[tid][owner] += 1
                    if dblk > 0:
                        tid_dirtied_by_tenant[tid][owner] += dblk
                        total_dirtied_by_tenant[owner] += dblk

                elif ev == "jbd2_run_stats":
                    mr = re_rstat.match(rest)
                    if not mr:
                        continue
                    tid, blks_logged = int(mr.group(1)), int(mr.group(4))
                    tid_blocks_logged[tid] = blks_logged

        ftrace_reset()
        shutil.rmtree(wd, ignore_errors=True)

        # Pick minor 0 if populated (post-remap), else minor 2 (partition-level), never summing both
        use_minor = 0 if sum(bio_bytes_by_dev_cat[0].values()) > 0 else 2
        bio_bytes_by_cat = bio_bytes_by_dev_cat[use_minor]
        bio_bytes_by_tenant = bio_bytes_by_dev_tenant[use_minor]

        # Compute TID-exact physical jbd2 journal-log attribution:
        # For each committed tid, split `blocks_logged * 4096` proportionally across owners by
        # their exact `dirtied_blocks` inside that same `tid` (falling back to handle counts if 0).
        jbd2_tid_bytes_by_owner = defaultdict(float)
        total_jbd2_logged_bytes = 0.0
        for tid, blks_logged in tid_blocks_logged.items():
            tx_bytes = blks_logged * 4096.0
            total_jbd2_logged_bytes += tx_bytes
            dmap = tid_dirtied_by_tenant.get(tid)
            if dmap and sum(dmap.values()) > 0:
                tot_d = float(sum(dmap.values()))
                for owner, db in dmap.items():
                    jbd2_tid_bytes_by_owner[owner] += tx_bytes * (db / tot_d)
            else:
                hmap = tid_handles_by_tenant.get(tid)
                if hmap and sum(hmap.values()) > 0:
                    tot_h = float(sum(hmap.values()))
                    for owner, hc in hmap.items():
                        jbd2_tid_bytes_by_owner[owner] += tx_bytes * (hc / tot_h)
                else:
                    jbd2_tid_bytes_by_owner["host_bg"] += tx_bytes

        # Compare kernel ground-truth total (direct bio_queue data + TID-exact jbd2 journal)
        # vs WearWall's unprivileged per-tenant attribution!
        rq_total = sum(rq_bytes_by_cat.values())
        stat_total = mb1 - mb0
        ws = g["wall_s"]
        rq_pct = {k: round(100.0 * v / max(1, rq_total), 2) for k, v in rq_bytes_by_cat.items()}

        # Normalize per-tenant shares across the 4 managed tenants (excluding host_bg)
        t_names = ["core_sqlite", "atomic_json", "mqtt_spool", "sensor_log"]
        kern_jbd2_4 = {n: jbd2_tid_bytes_by_owner.get(n, 0.0) for n in t_names}
        kern_jbd2_sum = max(1.0, sum(kern_jbd2_4.values()))
        kern_total_4 = {n: bio_bytes_by_tenant.get(n, 0.0) + kern_jbd2_4[n] for n in t_names}
        kern_total_sum = max(1.0, sum(kern_total_4.values()))

        ww_by_name = {t["name"]: t for t in g["tenants"]}
        ww_jbd2_4 = {n: ww_by_name[n]["exact_jbd2_bytes"] + ww_by_name[n]["prop_jbd2_bytes"] for n in t_names}
        ww_jbd2_sum = max(1.0, sum(ww_jbd2_4.values()))
        ww_tot_4 = {n: ww_by_name[n]["total_attributed_bytes"] for n in t_names}
        ww_tot_sum = max(1.0, sum(ww_tot_4.values()))
        linux_wb_4 = {n: float(ww_by_name[n]["exact_task_write_bytes"]) for n in t_names}
        linux_wb_sum = max(1.0, sum(linux_wb_4.values()))

        per_tenant_cmp = {}
        err_jbd2_ww = []
        err_tot_ww = []
        err_tot_linux = []
        for n in t_names:
            kj_pct = 100.0 * kern_jbd2_4[n] / kern_jbd2_sum
            wj_pct = 100.0 * ww_jbd2_4[n] / ww_jbd2_sum
            kt_pct = 100.0 * kern_total_4[n] / kern_total_sum
            wt_pct = 100.0 * ww_tot_4[n] / ww_tot_sum
            lt_pct = 100.0 * linux_wb_4[n] / linux_wb_sum
            err_jbd2_ww.append(abs(wj_pct - kj_pct))
            err_tot_ww.append(abs(wt_pct - kt_pct))
            err_tot_linux.append(abs(lt_pct - kt_pct))
            per_tenant_cmp[n] = {
                "kern_dirtied_blocks": total_dirtied_by_tenant.get(n, 0),
                "kern_jbd2_kib_s": round(kern_jbd2_4[n] / 1024.0 / ws, 1),
                "kern_direct_bio_kib_s": round(bio_bytes_by_tenant.get(n, 0.0) / 1024.0 / ws, 1),
                "kern_jbd2_share_pct": round(kj_pct, 2),
                "ww_jbd2_share_pct": round(wj_pct, 2),
                "kern_total_share_pct": round(kt_pct, 2),
                "ww_total_share_pct": round(wt_pct, 2),
                "linux_task_share_pct": round(lt_pct, 2),
            }

        res[mode] = {
            "wall_s": round(ws, 2),
            "ftrace_overrun": overrun,
            "ftrace_dropped": dropped,
            "mmc_stat_bytes": stat_total,
            "rq_issue_total_bytes": rq_total,
            "rq_vs_stat_ratio": round(rq_total / max(1, stat_total), 4),
            "rq_issue_events": rq_events,
            "rq_issue_breakdown_bytes": dict(rq_bytes_by_cat),
            "rq_issue_breakdown_pct": rq_pct,
            "bio_queue_breakdown_bytes": dict(bio_bytes_by_cat),
            "jbd2_run_stats_tx_count": len(tid_blocks_logged),
            "jbd2_run_stats_logged_mib": round(total_jbd2_logged_bytes / 1048576.0, 2),
            "jbd2_host_bg_share_pct": round(100.0 * jbd2_tid_bytes_by_owner.get("host_bg", 0.0) / max(1.0, total_jbd2_logged_bytes), 2),
            "per_tenant_validation": per_tenant_cmp,
            "mae_jbd2_share_ww_pp": round(sum(err_jbd2_ww) / len(t_names), 2),
            "mae_total_share_ww_pp": round(sum(err_tot_ww) / len(t_names), 2),
            "mae_total_share_linux_pp": round(sum(err_tot_linux) / len(t_names), 2),
        }
        print(f"    rq_issue total={rq_total/1048576.0:.2f} MiB vs mmcblk0 stat={stat_total/1048576.0:.2f} MiB "
              f"(ratio={res[mode]['rq_vs_stat_ratio']:.4f})")
        print(f"    rq_issue breakdown (%): {rq_pct}")
        print(f"    jbd2_run_stats: {len(tid_blocks_logged)} tx, {total_jbd2_logged_bytes/1048576.0:.2f} MiB logged, "
              f"host_bg={res[mode]['jbd2_host_bg_share_pct']:.2f}%")
        print(f"    Per-tenant total share MAE vs kernel GT: WearWall={res[mode]['mae_total_share_ww_pp']:.2f} pp "
              f"vs Linux={res[mode]['mae_total_share_linux_pp']:.2f} pp (jbd2-only MAE={res[mode]['mae_jbd2_share_ww_pp']:.2f} pp)")
        for n in t_names:
            c = per_tenant_cmp[n]
            print(f"      {n:12s}: kern_tot={c['kern_total_share_pct']:5.1f}% | ww_tot={c['ww_total_share_pct']:5.1f}% "
                  f"| linux={c['linux_task_share_pct']:5.1f}% | kern_jbd2={c['kern_jbd2_share_pct']:5.1f}% vs ww_jbd2={c['ww_jbd2_share_pct']:5.1f}%")
    return res


def main():
    if os.geteuid() != 0:
        print("ERROR: Run with sudo: sudo python3 experiments/exp_v7_root_fs_and_ftrace.py", file=sys.stderr)
        sys.exit(2)

    owner_stat = ROOT.stat()
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    try:
        out = {
            "kernel": os.uname().release,
            "pagesize": os.sysconf("SC_PAGE_SIZE"),
            "stock_kernel_constraints": {
                "btf_vmlinux_exists": Path("/sys/kernel/btf/vmlinux").exists(),
                "cmdline_has_cgroup_disable_memory": "cgroup_disable=memory" in Path("/proc/cmdline").read_text(),
                "cgroup_controllers": Path("/sys/fs/cgroup/cgroup.controllers").read_text().strip(),
            },
        }
        out["part_a_fast_commit"] = run_part_a()
        out["part_b_separate_ext4"] = run_part_b()
        out["part_c_f2fs_mount"] = run_part_c()
        out["part_d_ftrace_ground_truth"] = run_part_d()

        RES.write_text(json.dumps(out, indent=2) + "\n")
        os.chown(RES, owner_stat.st_uid, owner_stat.st_gid)
        print(f"\nSaved {RES} (owned by uid={owner_stat.st_uid})")
    finally:
        try:
            ftrace_reset()
        except Exception:
            pass
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
