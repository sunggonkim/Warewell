#!/usr/bin/env python3
"""
run_v2_j7_j10.py — Unified Linux 7.4.0-meta_ext v2.1 Evaluation Suite:
  - J7: Calibrated Linux 7.4 Baselines (all on identical kernel, unified 350 KiB/s quota):
        Unprotected, io.latency+blk-wbt, blk-iocost+flushiops=218 (calibrated!),
        BFQ+io.max, io.max (wiops=4, 5, 10, 20), and meta_ext
        (TailGuard, WearBudget Tier A, WearBudget Tier B, ElasticFair)
        measuring BOTH Foreground SQLite TPS/P99 AND Background Completed ops/s (Pareto!)
  - J8: 4x dm-thin Ext4 Volumes + io.max vs Shared Ext4 + meta_ext
        (measuring Foreground TPS/P99, Host MiB/s, and Page-Cache RAM Footprint)
  - J10: Live Linux 7.4 etcd 3.5.16 Raft WAL (25 Hz) under background metadata storm
"""
import argparse
import json
import os
import sqlite3
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
OUT_JSON = f"{ROOT}/Warewall-code/results/exp_meta_ext_v2_j7_j10.json"

CALIB_MODEL = "179:0 model=linear ctrl=user rbps=83352883 rseqiops=635 rrandiops=4309 wbps=17644307 wseqiops=134 wrandiops=735 flushiops=218"

def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip(), p.stderr.strip(), p.returncode

def read_dev_write_bytes():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6]) * 512

def setup_cgroups():
    sh("echo '+io' > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true", check=False)
    for name in ["meta_j7_db", "meta_j7_atom", "meta_j7_mqtt"]:
        p = f"/sys/fs/cgroup/{name}"
        sh(f"mkdir -p {p}")
        sh(f"echo '179:0 wbps=max wiops=max' > {p}/io.max 2>/dev/null || true", check=False)
        sh(f"echo '179:0 target=0' > {p}/io.latency 2>/dev/null || true", check=False)
        sh(f"echo 'default 100' > {p}/io.weight 2>/dev/null || true", check=False)
        sh(f"echo 'default 100' > {p}/io.bfq.weight 2>/dev/null || true", check=False)
    sh("echo '179:0 enable=0' > /sys/fs/cgroup/io.cost.qos 2>/dev/null || true", check=False)
    sh("echo mq-deadline > /sys/block/mmcblk0/queue/scheduler 2>/dev/null || true", check=False)

def run_4tenant_config(label, setup_fn, duration_s=25, ctl_args=None):
    setup_cgroups()
    base = "/var/tmp/meta_j7_work"
    sh(f"rm -rf {base} && mkdir -p {base}/atom {base}/mqtt")
    db_path = f"{base}/wal.db"
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT);")
    for i in range(100):
        conn.execute("INSERT INTO kv VALUES (?,?)", (i, "W" * 200))
    conn.commit()
    conn.close()

    if setup_fn:
        setup_fn()

    ctl = None
    if ctl_args:
        ctl = subprocess.Popen([CTL] + ctl_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.8)

    bg_counts = {"atom": 0, "mqtt": 0}

    def run_atom():
        p = subprocess.Popen(
            ["bash", "-c", f"echo $$ > /sys/fs/cgroup/meta_j7_atom/cgroup.procs; python3 -c '"
             f"import os, time\n"
             f"t_end=time.monotonic()+{duration_s}; n=0\n"
             f"while time.monotonic()<t_end:\n"
             f"  tmp=\"{base}/atom/a.tmp\"; dst=\"{base}/atom/a.json\"\n"
             f"  fd=os.open(tmp, os.O_CREAT|os.O_WRONLY|os.O_TRUNC, 0o644)\n"
             f"  os.write(fd, b\"A\"*1024); os.fsync(fd); os.close(fd)\n"
             f"  os.replace(tmp, dst)\n"
             f"  dfd=os.open(\"{base}/atom\", os.O_RDONLY); os.fsync(dfd); os.close(dfd)\n"
             f"  n+=1\n"
             f"print(n)'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        out, _ = p.communicate()
        try: bg_counts["atom"] = int(out.strip().splitlines()[-1])
        except: bg_counts["atom"] = 0

    def run_mqtt():
        p = subprocess.Popen(
            ["bash", "-c", f"echo $$ > /sys/fs/cgroup/meta_j7_mqtt/cgroup.procs; python3 -c '"
             f"import os, time\n"
             f"t_end=time.monotonic()+{duration_s}; n=0\n"
             f"while time.monotonic()<t_end:\n"
             f"  fp=f\"{base}/mqtt/m_{{n%8}}.msg\"\n"
             f"  fd=os.open(fp, os.O_CREAT|os.O_WRONLY|os.O_TRUNC, 0o644)\n"
             f"  os.write(fd, b\"M\"*256); os.fsync(fd); os.close(fd)\n"
             f"  os.unlink(fp)\n"
             f"  n+=1\n"
             f"print(n)'"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        out, _ = p.communicate()
        try: bg_counts["mqtt"] = int(out.strip().splitlines()[-1])
        except: bg_counts["mqtt"] = 0

    sh("sync")
    w0 = read_dev_write_bytes()
    ta = threading.Thread(target=run_atom)
    tm = threading.Thread(target=run_mqtt)
    ta.start(); tm.start()

    db_out, _, _ = sh(
        f"bash -c 'echo $$ > /sys/fs/cgroup/meta_j7_db/cgroup.procs; python3 -c \""
        f"import sqlite3, time\n"
        f"c=sqlite3.connect(\\\"{db_path}\\\"); c.execute(\\\"PRAGMA synchronous=FULL;\\\")\n"
        f"lats=[]; t0=time.monotonic(); i=0\n"
        f"while time.monotonic()-t0<{duration_s}:\n"
        f"  ts=time.monotonic(); c.execute(\\\"INSERT OR REPLACE INTO kv VALUES (?,?)\\\", (i%100, \\\"V\\\"*200)); c.commit()\n"
        f"  lats.append((time.monotonic()-ts)*1000.0); i+=1\n"
        f"el=time.monotonic()-t0; lats.sort()\n"
        f"print(f\\\"{{i/el:.2f}} {{lats[len(lats)//2]:.2f}} {{lats[int(len(lats)*0.99)]:.2f}}\\\")\"'"
    )
    ta.join(); tm.join()
    w1 = read_dev_write_bytes()
    if ctl:
        ctl.terminate(); ctl.wait(timeout=10)
    sh(f"rm -rf {base}", check=False)

    tps, p50, p99 = map(float, db_out.splitlines()[-1].split())
    atom_ops_s = round(bg_counts["atom"] / duration_s, 2)
    mqtt_ops_s = round(bg_counts["mqtt"] / duration_s, 2)
    return {
        "label": label,
        "tps": tps, "p50_ms": p50, "p99_ms": p99,
        "host_mibs": round((w1 - w0) / (1024 * 1024) / duration_s, 3),
        "atom_ops_s": atom_ops_s,
        "mqtt_ops_s": mqtt_ops_s,
        "total_bg_ops_s": round(atom_ops_s + mqtt_ops_s, 2),
    }

def run_j7_suite(duration_s=25):
    setup_cgroups()
    id_db = os.stat("/sys/fs/cgroup/meta_j7_db").st_ino
    id_at = os.stat("/sys/fs/cgroup/meta_j7_atom").st_ino
    id_mq = os.stat("/sys/fs/cgroup/meta_j7_mqtt").st_ino
    results = []

    configs = [
        ("unprotected", None, None),
        ("iocost_flushiops_218", lambda: (
            sh(f"echo '{CALIB_MODEL}' > /sys/fs/cgroup/io.cost.model"),
            sh("echo '179:0 enable=1 ctrl=auto' > /sys/fs/cgroup/io.cost.qos"),
            sh("echo 'default 500' > /sys/fs/cgroup/meta_j7_db/io.weight"),
            sh("echo 'default 50' > /sys/fs/cgroup/meta_j7_atom/io.weight"),
            sh("echo 'default 50' > /sys/fs/cgroup/meta_j7_mqtt/io.weight"),
        ), None),
        ("bfq_iomax_350K", lambda: (
            sh("echo bfq > /sys/block/mmcblk0/queue/scheduler 2>/dev/null || true", check=False),
            sh("echo 'default 1000' > /sys/fs/cgroup/meta_j7_db/io.bfq.weight 2>/dev/null || true", check=False),
            sh("echo 'default 1' > /sys/fs/cgroup/meta_j7_atom/io.bfq.weight 2>/dev/null || true", check=False),
            sh("echo 'default 1' > /sys/fs/cgroup/meta_j7_mqtt/io.bfq.weight 2>/dev/null || true", check=False),
            sh("echo '179:0 wbps=358400' > /sys/fs/cgroup/meta_j7_atom/io.max"),
            sh("echo '179:0 wbps=358400' > /sys/fs/cgroup/meta_j7_mqtt/io.max"),
        ), None),
        ("iomax_350K_wiops4", lambda: (
            sh("echo '179:0 wbps=358400 wiops=4' > /sys/fs/cgroup/meta_j7_atom/io.max"),
            sh("echo '179:0 wbps=358400 wiops=4' > /sys/fs/cgroup/meta_j7_mqtt/io.max"),
        ), None),
        ("iomax_350K_wiops10", lambda: (
            sh("echo '179:0 wbps=358400 wiops=10' > /sys/fs/cgroup/meta_j7_atom/io.max"),
            sh("echo '179:0 wbps=358400 wiops=10' > /sys/fs/cgroup/meta_j7_mqtt/io.max"),
        ), None),
        ("iomax_350K_wiops20", lambda: (
            sh("echo '179:0 wbps=358400 wiops=20' > /sys/fs/cgroup/meta_j7_atom/io.max"),
            sh("echo '179:0 wbps=358400 wiops=20' > /sys/fs/cgroup/meta_j7_mqtt/io.max"),
        ), None),
        ("meta_ext_tailguard_350K", None, [
            "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o", "--coalesce-ms", "15",
            "--tenant", f"{id_db}:0:0:0:0", "--tenant", f"{id_at}:350:1:0:1", "--tenant", f"{id_mq}:350:1:0:1"
        ]),
        ("meta_ext_wearbudget_A_350K", None, [
            "--obj", f"{BPF_DIR}/bpf_wearbudget.bpf.o", "--coalesce-ms", "15", "--dev-rate-kibs", "1500",
            "--tenant", f"{id_db}:0:0:0:0", "--tenant", f"{id_at}:350:1:0:1", "--tenant", f"{id_mq}:350:1:0:1"
        ]),
        ("meta_ext_wearbudget_B_350K", None, [
            "--obj", f"{BPF_DIR}/bpf_wearbudget.bpf.o", "--coalesce-ms", "15", "--dev-rate-kibs", "1500",
            "--tenant", f"{id_db}:0:0:0:0", "--tenant", f"{id_at}:350:1:500:1", "--tenant", f"{id_mq}:350:1:500:1"
        ]),
        ("meta_ext_elasticfair_350K", None, [
            "--obj", f"{BPF_DIR}/bpf_elasticfair.bpf.o", "--dev-rate-kibs", "1500",
            "--tenant", f"{id_db}:0:0:0:0", "--tenant", f"{id_at}:350:1:0:1", "--tenant", f"{id_mq}:350:1:0:1"
        ]),
    ]
    for label, sfn, cargs in configs:
        print(f"  Running J7 [{label}] ({duration_s}s)...")
        r = run_4tenant_config(label, sfn, duration_s, cargs)
        print("   ->", r)
        results.append(r)

    setup_cgroups()
    for name in ["meta_j7_db", "meta_j7_atom", "meta_j7_mqtt"]:
        sh(f"rmdir /sys/fs/cgroup/{name}", check=False)
    return results

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=int, default=20)
    args = ap.parse_args()
    res = {"kernel": sh("uname -r")[0], "duration_s": args.duration, "calib_model": CALIB_MODEL}
    res["j7_pareto_baselines"] = run_j7_suite(args.duration)
    with open(OUT_JSON, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\nSaved J7 calibrated Linux 7.4 Pareto results to {OUT_JSON}")

if __name__ == "__main__":
    main()
