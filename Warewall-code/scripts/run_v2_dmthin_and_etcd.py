#!/usr/bin/env python3
"""
J8 (4x dm-thin vs Shared ext4 + meta_ext: SQLite QoS + Page-Cache RAM Footprint)
and J10 (Live Linux 7.4 etcd 3.5.16 25 Hz Raft WAL under Unprotected vs meta_ext).
"""
import json
import os
import shutil
import signal
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time

BPF_DIR = "/home/bigdatalab/skim/Test/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
OUT = "/home/bigdatalab/skim/Test/Warewall-code/results/exp_meta_ext_v2_dmthin_etcd.json"
CG_ROOT = "/sys/fs/cgroup"

def start_ctl(tenants):
    cmd = [CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o", "--coalesce-ms", "15"]
    for t in tenants:
        cmd.extend(["--tenant", t])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    if p.poll() is not None:
        out, err = p.communicate()
        raise RuntimeError(f"meta_ext_ctl exited early: {out}\n{err}")
    return p

def stop_ctl(p):
    if p is None:
        return
    p.send_signal(signal.SIGINT)
    try:
        p.wait(timeout=5)
    except Exception:
        p.kill()
    time.sleep(0.2)

def run(cmd, check=True, timeout=60):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True, timeout=timeout)

def mmc_sectors():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6])

def read_mem_cached_kib():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            info[k.strip()] = int(v.strip().split()[0])
    return info.get("Cached", 0) + info.get("Buffers", 0)

def mk_cg(name):
    p = os.path.join(CG_ROOT, name)
    os.makedirs(p, exist_ok=True)
    return p

def cgid(p):
    return os.stat(p).st_ino

def cleanup_cg(p):
    if not os.path.exists(p):
        return
    try:
        with open(os.path.join(p, "cgroup.procs")) as f:
            for pid in f.read().split():
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
        time.sleep(0.1)
        os.rmdir(p)
    except Exception:
        pass

def sqlite_worker(db_path, dur, out_dict):
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    # Warm WAL
    for i in range(40):
        conn.execute("INSERT INTO t(v) VALUES (?);", (f"w{i:04d}" + "x" * 120,))
    conn.commit()
    lats = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < dur:
        s0 = time.monotonic()
        conn.execute("INSERT INTO t(v) VALUES (?);", ("payload_" + "a" * 128,))
        conn.commit()
        lats.append((time.monotonic() - s0) * 1000.0)
    el = time.monotonic() - t0
    conn.close()
    lats.sort()
    p50 = lats[len(lats) // 2] if lats else 0.0
    p99 = lats[min(len(lats) - 1, int(len(lats) * 0.99))] if lats else 0.0
    out_dict["tps"] = round(len(lats) / el, 2)
    out_dict["p50_ms"] = round(p50, 2)
    out_dict["p99_ms"] = round(p99, 2)
    out_dict["count"] = len(lats)

def spawn_atomicjson(cg_path, workdir, dur):
    code = f"""
import os, time
d = {workdir!r}
os.makedirs(d, exist_ok=True)
payload = b'{{"sensor":"temp","val":23.4,"pad":"' + b'x'*3800 + b'"}}'
t0 = time.monotonic()
n = 0
while time.monotonic() - t0 < {dur}:
    tmp = os.path.join(d, f"state.tmp.{{n & 3}}")
    dst = os.path.join(d, "state.json")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, payload)
    os.fsync(fd)
    os.close(fd)
    os.replace(tmp, dst)
    dfd = os.open(d, os.O_RDONLY)
    os.fsync(dfd)
    os.close(dfd)
    n += 1
print(n)
"""
    def preexec():
        with open(os.path.join(cg_path, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=preexec)

def spawn_mqttspool(cg_path, workdir, dur):
    code = f"""
import os, time
d = {workdir!r}
os.makedirs(d, exist_ok=True)
payload = b'm' * 1024
t0 = time.monotonic()
n = 0
while time.monotonic() - t0 < {dur}:
    p = os.path.join(d, f"msg_{{n & 31}}.dat")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, payload)
    os.fsync(fd)
    os.close(fd)
    n += 1
print(n)
"""
    def preexec():
        with open(os.path.join(cg_path, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=preexec)

def test_j8_dmthin():
    print("[1/2] Testing J8: 4x dm-thin volumes vs Shared ext4 + meta_ext (QoS + Page-Cache RAM)...")
    base = "/var/tmp/meta_ext_j8_dmthin"
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)

    meta_img = os.path.join(base, "meta.img")
    data_img = os.path.join(base, "data.img")
    run(f"truncate -s 16M {meta_img} && truncate -s 1024M {data_img}")
    loop_meta = run(f"losetup -f --show {meta_img}").stdout.strip()
    loop_data = run(f"losetup -f --show {data_img}").stdout.strip()

    mnts = [os.path.join(base, f"vol{i}") for i in range(4)]
    for m in mnts:
        os.makedirs(m, exist_ok=True)

    res = {}
    try:
        # 1024M = 2097152 sectors; chunk = 128 sectors (64 KiB)
        run(f"dmsetup create ww_tpool --table '0 2097152 thin-pool {loop_meta} {loop_data} 128 0'")
        for i in range(4):
            run(f"dmsetup message ww_tpool 0 'create_thin {i}'")
            # 256M = 524288 sectors per thin volume
            run(f"dmsetup create ww_thin{i} --table '0 524288 thin /dev/mapper/ww_tpool {i}'")
            run(f"mkfs.ext4 -q -F /dev/mapper/ww_thin{i}")
            run(f"mount /dev/mapper/ww_thin{i} {mnts[i]}")

        # (A) Page-cache duplication test: 4x 32 MiB identical read-only base file
        blob = os.urandom(1024 * 1024)
        for m in mnts:
            p = os.path.join(m, "base_32m.bin")
            with open(p, "wb") as f:
                for _ in range(32):
                    f.write(blob)
        shared_dir = os.path.join(base, "shared_ext4")
        os.makedirs(shared_dir, exist_ok=True)
        shared_base = os.path.join(shared_dir, "base_32m.bin")
        with open(shared_base, "wb") as f:
            for _ in range(32):
                f.write(blob)
        run("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.3)

        c0 = read_mem_cached_kib()
        for m in mnts:
            with open(os.path.join(m, "base_32m.bin"), "rb") as f:
                while f.read(1024 * 1024):
                    pass
        c1 = read_mem_cached_kib()
        dmthin_cache_mib = round((c1 - c0) / 1024.0, 2)

        run("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.3)
        c2 = read_mem_cached_kib()
        # 4 containers reading the SAME shared ext4 base file
        for _ in range(4):
            with open(shared_base, "rb") as f:
                while f.read(1024 * 1024):
                    pass
        c3 = read_mem_cached_kib()
        shared_cache_mib = round((c3 - c2) / 1024.0, 2)

        # (B) 4x dm-thin QoS test (20s): vol0=SQLite, vol1=AtomicJSON1, vol2=AtomicJSON2, vol3=MQTTSpool
        cgs = [mk_cg(f"j8_c{i}") for i in range(4)]
        dur = 20
        run("sync")
        sec0 = mmc_sectors()
        sq_out = {}
        t_sq = threading.Thread(target=sqlite_worker, args=(os.path.join(mnts[0], "app.db"), dur, sq_out))
        p1 = spawn_atomicjson(cgs[1], os.path.join(mnts[1], "aj1"), dur)
        p2 = spawn_atomicjson(cgs[2], os.path.join(mnts[2], "aj2"), dur)
        p3 = spawn_mqttspool(cgs[3], os.path.join(mnts[3], "mq"), dur)
        t_sq.start()
        t_sq.join()
        o1, _ = p1.communicate(timeout=30)
        o2, _ = p2.communicate(timeout=30)
        o3, _ = p3.communicate(timeout=30)
        sec1 = mmc_sectors()
        dmthin_mibs = round((sec1 - sec0) * 512.0 / (1024 * 1024) / dur, 3)
        dmthin_bg_ops = round((int(o1.strip() or 0) + int(o2.strip() or 0) + int(o3.strip() or 0)) / dur, 2)

        # (C) Shared ext4 + meta_ext (TailGuard) on same workload (20s)
        ctl = start_ctl([
            f"{cgid(cgs[0])}:0:0:0:0",
            f"{cgid(cgs[1])}:350:1:0:0",
            f"{cgid(cgs[2])}:350:1:0:0",
            f"{cgid(cgs[3])}:350:1:0:0",
        ])
        try:
            run("sync")
            sec2 = mmc_sectors()
            sq_meta = {}
            t_sq2 = threading.Thread(target=sqlite_worker, args=(os.path.join(shared_dir, "app.db"), dur, sq_meta))
            p1 = spawn_atomicjson(cgs[1], os.path.join(shared_dir, "aj1"), dur)
            p2 = spawn_atomicjson(cgs[2], os.path.join(shared_dir, "aj2"), dur)
            p3 = spawn_mqttspool(cgs[3], os.path.join(shared_dir, "mq"), dur)
            t_sq2.start()
            t_sq2.join()
            o1, _ = p1.communicate(timeout=30)
            o2, _ = p2.communicate(timeout=30)
            o3, _ = p3.communicate(timeout=30)
            sec3 = mmc_sectors()
            meta_mibs = round((sec3 - sec2) * 512.0 / (1024 * 1024) / dur, 3)
            meta_bg_ops = round((int(o1.strip() or 0) + int(o2.strip() or 0) + int(o3.strip() or 0)) / dur, 2)
        finally:
            stop_ctl(ctl)

        for c in cgs:
            cleanup_cg(c)

        res = {
            "page_cache_4x_32mib_file": {
                "dm_thin_4x_mib": dmthin_cache_mib,
                "shared_ext4_mib": shared_cache_mib,
                "cache_inflation_x": round(dmthin_cache_mib / max(shared_cache_mib, 1.0), 2),
            },
            "dm_thin_4x_qos": {
                "sqlite_tps": sq_out["tps"],
                "sqlite_p50_ms": sq_out["p50_ms"],
                "sqlite_p99_ms": sq_out["p99_ms"],
                "bg_ops_s": dmthin_bg_ops,
                "host_mibs": dmthin_mibs,
            },
            "shared_ext4_meta_ext_tailguard": {
                "sqlite_tps": sq_meta["tps"],
                "sqlite_p50_ms": sq_meta["p50_ms"],
                "sqlite_p99_ms": sq_meta["p99_ms"],
                "bg_ops_s": meta_bg_ops,
                "host_mibs": meta_mibs,
            },
            "pass": (dmthin_cache_mib > shared_cache_mib * 2.5) and (sq_meta["tps"] > sq_out["tps"]),
        }
    finally:
        for m in mnts:
            run(f"umount -f {m}", check=False)
        for i in range(4):
            run(f"dmsetup remove -f ww_thin{i}", check=False)
        run("dmsetup remove -f ww_tpool", check=False)
        run(f"losetup -d {loop_meta} {loop_data}", check=False)
        shutil.rmtree(base, ignore_errors=True)
    return res

def run_etcd_trial(mode, dur=20):
    base = f"/var/tmp/meta_ext_j10_etcd_{mode}"
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)
    data_dir = os.path.join(base, "etcd_data")
    cg_bg1 = mk_cg("j10_bg1")
    cg_bg2 = mk_cg("j10_bg2")
    cg_etcd = mk_cg("j10_etcd")

    run("pkill -9 etcd", check=False)
    time.sleep(0.3)

    ctl = None
    if mode == "meta_ext_tailguard":
        ctl = start_ctl([
            f"{cgid(cg_etcd)}:0:0:0:0",
            f"{cgid(cg_bg1)}:350:1:0:0",
            f"{cgid(cg_bg2)}:350:1:0:0",
        ])

    def etcd_preexec():
        with open(os.path.join(cg_etcd, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))

    etcd_proc = subprocess.Popen(
        [
            "etcd",
            "--name", "node1",
            "--data-dir", data_dir,
            "--listen-client-urls", "http://127.0.0.1:2379",
            "--advertise-client-urls", "http://127.0.0.1:2379",
            "--listen-peer-urls", "http://127.0.0.1:2380",
            "--initial-advertise-peer-urls", "http://127.0.0.1:2380",
            "--initial-cluster", "node1=http://127.0.0.1:2380",
            "--log-level", "error",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        preexec_fn=etcd_preexec,
    )

    try:
        # Wait for etcd ready
        for _ in range(40):
            r = run("ETCDCTL_API=3 etcdctl --endpoints=http://127.0.0.1:2379 put /ready 1", check=False)
            if r.returncode == 0:
                break
            time.sleep(0.25)

        run("sync")
        sec0 = mmc_sectors()
        p1 = spawn_atomicjson(cg_bg1, os.path.join(base, "aj1"), dur)
        p2 = spawn_atomicjson(cg_bg2, os.path.join(base, "aj2"), dur)

        # 25 Hz Raft Put benchmark using curl against etcd v3 HTTP/JSON gateway or etcdctl
        # etcdctl spawns a Go process (~5ms); use persistent HTTP/1.1 keep-alive to /v3/kv/put for clean Raft latency!
        import urllib.request, base64, http.client
        conn = http.client.HTTPConnection("127.0.0.1", 2379, timeout=10)
        lats = []
        spikes_100 = 0
        t_start = time.monotonic()
        seq = 0
        period = 1.0 / 25.0  # 25 Hz
        while time.monotonic() - t_start < dur:
            target = t_start + seq * period
            now = time.monotonic()
            if target > now:
                time.sleep(target - now)
            k_b64 = base64.b64encode(f"/k3s/pod/{seq & 63}".encode()).decode()
            v_b64 = base64.b64encode((f"val-{seq}-" + "z" * 128).encode()).decode()
            body = json.dumps({"key": k_b64, "value": v_b64})
            s0 = time.monotonic()
            conn.request("POST", "/v3/kv/put", body=body, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            lat_ms = (time.monotonic() - s0) * 1000.0
            lats.append(lat_ms)
            if lat_ms > 100.0:
                spikes_100 += 1
            seq += 1
        conn.close()
        o1, _ = p1.communicate(timeout=30)
        o2, _ = p2.communicate(timeout=30)
        sec1 = mmc_sectors()
        mibs = round((sec1 - sec0) * 512.0 / (1024 * 1024) / dur, 3)
        bg_ops = round((int(o1.strip() or 0) + int(o2.strip() or 0)) / dur, 2)
        lats.sort()
        return {
            "mode": mode,
            "puts": len(lats),
            "p50_ms": round(lats[len(lats) // 2], 2) if lats else 0.0,
            "p99_ms": round(lats[min(len(lats) - 1, int(len(lats) * 0.99))], 2) if lats else 0.0,
            "max_ms": round(lats[-1], 2) if lats else 0.0,
            "spikes_gt_100ms": spikes_100,
            "bg_ops_s": bg_ops,
            "host_mibs": mibs,
        }
    finally:
        etcd_proc.terminate()
        try:
            etcd_proc.wait(timeout=5)
        except Exception:
            etcd_proc.kill()
        stop_ctl(ctl)
        cleanup_cg(cg_bg1)
        cleanup_cg(cg_bg2)
        cleanup_cg(cg_etcd)
        shutil.rmtree(base, ignore_errors=True)

def main():
    j8 = test_j8_dmthin()
    print(json.dumps(j8, indent=2))
    print("[2/2] Testing J10: Live Linux 7.4 etcd 3.5.16 (25 Hz Raft WAL) Unprotected vs meta_ext...")
    e_unp = run_etcd_trial("unprotected", dur=20)
    e_meta = run_etcd_trial("meta_ext_tailguard", dur=20)
    j10 = {
        "unprotected": e_unp,
        "meta_ext_tailguard": e_meta,
        "p99_reduction_pct": round((1.0 - e_meta["p99_ms"] / max(e_unp["p99_ms"], 0.01)) * 100.0, 1),
        "host_write_reduction_pct": round((1.0 - e_meta["host_mibs"] / max(e_unp["host_mibs"], 0.01)) * 100.0, 1),
        "pass": e_meta["p99_ms"] < e_unp["p99_ms"] and e_meta["host_mibs"] < e_unp["host_mibs"],
    }
    print(json.dumps(j10, indent=2))
    out = {
        "kernel": os.uname().release,
        "j8_dmthin_vs_meta_ext": j8,
        "j10_etcd_3_5_16_25hz": j10,
    }
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2)
    print(f"Saved to {OUT}")

if __name__ == "__main__":
    main()
