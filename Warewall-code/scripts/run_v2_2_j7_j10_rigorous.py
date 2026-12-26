#!/usr/bin/env python3
"""
v2.2 Rigorous J7 (n=3 interleaved x 45s with 95% CI across calibrated baselines + ZeroXattr)
and J10 (Live Linux 7.4 #9 etcd 3.5.16 5 / 25 / 50 Hz Raft WAL sweep).
"""
import base64
import http.client
import json
import math
import os
import shutil
import signal
import sqlite3
import statistics
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v2_2_j7_j10_ci.json"
CALIB_MODEL = "179:0 model=linear ctrl=user rbps=83352883 rseqiops=635 rrandiops=4309 wbps=17644307 wseqiops=134 wrandiops=735 flushiops=218"

def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()

def mmc_sectors():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6])

def start_ctl(obj, tenants, coalesce_ms=15, dev_cap=0):
    cmd = [CTL, "--obj", f"{BPF_DIR}/{obj}", "--coalesce-ms", str(coalesce_ms)]
    if dev_cap > 0:
        cmd.extend(["--dev-cap-kibs", str(dev_cap)])
    for t in tenants:
        cmd.extend(["--tenant", t])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    if p.poll() is not None:
        o, e = p.communicate()
        raise RuntimeError(f"ctl exited: {o}\n{e}")
    return p

def stop_ctl(p):
    if p is None: return
    p.send_signal(signal.SIGINT)
    try: p.wait(timeout=5)
    except Exception: p.kill()
    time.sleep(0.2)

def sqlite_worker(db_path, dur, out_dict):
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    for i in range(40):
        conn.execute("INSERT INTO t(v) VALUES (?);", (f"w{i:04d}" + "x" * 120,))
    conn.commit()
    lats = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < dur:
        s0 = time.monotonic()
        conn.execute("INSERT INTO t(v) VALUES (?);", ("p_" + "a" * 128,))
        conn.commit()
        lats.append((time.monotonic() - s0) * 1000.0)
    el = time.monotonic() - t0
    conn.close()
    lats.sort()
    out_dict["tps"] = round(len(lats) / el, 2)
    out_dict["p50_ms"] = round(lats[len(lats) // 2], 2)
    out_dict["p99_ms"] = round(lats[min(len(lats) - 1, int(len(lats) * 0.99))], 2)

def spawn_bg(kind, cg_path, workdir, dur):
    if kind == "atom":
        code = f"""
import os, time
d = {workdir!r}; os.makedirs(d, exist_ok=True)
buf = b'{{"v":1,"p":"' + b'x'*3800 + b'"}}'
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < {dur}:
    tmp = f"{{d}}/s.{{n&3}}"; dst = f"{{d}}/s.json"
    fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd)
    os.replace(tmp, dst)
    dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
    n += 1
print(n)
"""
    else:
        code = f"""
import os, time
d = {workdir!r}; os.makedirs(d, exist_ok=True)
buf = b'm'*1024
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < {dur}:
    p = f"{{d}}/m_{{n&31}}.dat"
    fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd)
    n += 1
print(n)
"""
    def pre():
        with open(cg_path + "/cgroup.procs", "w") as f:
            f.write(str(os.getpid()))
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, preexec_fn=pre)

def ci95(vals):
    m = statistics.mean(vals)
    if len(vals) < 2:
        return round(m, 2), 0.0
    sd = statistics.stdev(vals)
    # t_{0.975, df=2} = 4.303 for n=3
    t_crit = 4.303 if len(vals) == 3 else 2.776
    return round(m, 2), round(t_crit * sd / math.sqrt(len(vals)), 2)

def run_j7_interleaved(n_trials=3, dur=30):
    print(f"[1/2] Running J7 n={n_trials} interleaved x {dur}s Pareto baselines on #9...")
    sh("echo '+io' > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true", check=False)
    cgs = [f"/sys/fs/cgroup/v22_j7_{k}" for k in ("db", "bg1", "bg2")]
    for c in cgs: os.makedirs(c, exist_ok=True)
    id_db, id_bg1, id_bg2 = [os.stat(c).st_ino for c in cgs]

    modes = [
        "unprotected",
        "iocost_flushiops_218",
        "iomax_350K_wiops20",
        "iomax_350K_wiops4",
        "meta_ext_tailguard_350K",
        "meta_ext_wearbudget_B_350K",
        "meta_ext_elasticfair_350K",
    ]
    raw = {m: [] for m in modes}

    for tr in range(n_trials):
        for m in modes:
            # Reset cgroup controls
            sh("echo '179:0 enable=0' > /sys/fs/cgroup/io.cost.qos 2>/dev/null || true", check=False)
            for c in cgs:
                sh(f"echo '179:0 wbps=max wiops=max' > {c}/io.max 2>/dev/null || true", check=False)
                sh(f"echo 'default 100' > {c}/io.weight 2>/dev/null || true", check=False)
            work = f"/var/tmp/v22_j7_w_{m}_{tr}"
            shutil.rmtree(work, ignore_errors=True)
            os.makedirs(work, exist_ok=True)

            ctl = None
            if m == "iocost_flushiops_218":
                sh(f"echo '{CALIB_MODEL}' > /sys/fs/cgroup/io.cost.model")
                sh("echo '179:0 enable=1 ctrl=user rpct=95.00 rlat=10000 wpct=95.00 wlat=10000 min=50.00 max=150.00' > /sys/fs/cgroup/io.cost.qos")
                sh(f"echo 'default 500' > {cgs[0]}/io.weight")
                sh(f"echo 'default 50' > {cgs[1]}/io.weight")
                sh(f"echo 'default 50' > {cgs[2]}/io.weight")
            elif m == "iomax_350K_wiops20":
                sh(f"echo '179:0 wbps=358400 wiops=20' > {cgs[1]}/io.max")
                sh(f"echo '179:0 wbps=358400 wiops=20' > {cgs[2]}/io.max")
            elif m == "iomax_350K_wiops4":
                sh(f"echo '179:0 wbps=358400 wiops=4' > {cgs[1]}/io.max")
                sh(f"echo '179:0 wbps=358400 wiops=4' > {cgs[2]}/io.max")
            elif m == "meta_ext_tailguard_350K":
                ctl = start_ctl("bpf_tailguard.bpf.o", [f"{id_db}:0:0:0:0", f"{id_bg1}:350:1:0:0", f"{id_bg2}:350:1:0:0"])
            elif m == "meta_ext_wearbudget_B_350K":
                ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{id_db}:0:0:0:0", f"{id_bg1}:350:1:3:1000", f"{id_bg2}:350:1:3:1000"], dev_cap=1500)
            elif m == "meta_ext_elasticfair_350K":
                ctl = start_ctl("bpf_elasticfair.bpf.o", [f"{id_db}:0:0:0:0", f"{id_bg1}:350:1:0:0", f"{id_bg2}:350:1:0:0"], dev_cap=1500)

            sh("sync")
            sec0 = mmc_sectors()
            sq = {}
            t_sq = threading.Thread(target=sqlite_worker, args=(f"{work}/app.db", dur, sq))
            p1 = spawn_bg("atom", cgs[1], f"{work}/aj", dur)
            p2 = spawn_bg("mqtt", cgs[2], f"{work}/mq", dur)
            t_sq.start()
            t_sq.join()
            o1, _ = p1.communicate(timeout=45)
            o2, _ = p2.communicate(timeout=45)
            sec1 = mmc_sectors()
            stop_ctl(ctl)
            shutil.rmtree(work, ignore_errors=True)

            mibs = round((sec1 - sec0) * 512.0 / (1024 * 1024) / dur, 3)
            bg_ops = round((int(o1.strip() or 0) + int(o2.strip() or 0)) / dur, 2)
            rec = {"tps": sq["tps"], "p50_ms": sq["p50_ms"], "p99_ms": sq["p99_ms"], "host_mibs": mibs, "bg_ops_s": bg_ops}
            raw[m].append(rec)
            print(f"  [trial {tr+1}/{n_trials}] {m}: TPS={rec['tps']} P99={rec['p99_ms']}ms Host={rec['host_mibs']}MiB/s Bg={rec['bg_ops_s']}ops/s")

    sh("echo '179:0 enable=0' > /sys/fs/cgroup/io.cost.qos 2>/dev/null || true", check=False)
    for c in cgs:
        try: os.rmdir(c)
        except OSError: pass

    summary = {}
    for m, trials in raw.items():
        tps_m, tps_ci = ci95([x["tps"] for x in trials])
        p99_m, p99_ci = ci95([x["p99_ms"] for x in trials])
        hw_m, hw_ci   = ci95([x["host_mibs"] for x in trials])
        bg_m, bg_ci   = ci95([x["bg_ops_s"] for x in trials])
        summary[m] = {
            "tps_mean": tps_m, "tps_ci95": tps_ci,
            "p99_mean_ms": p99_m, "p99_ci95_ms": p99_ci,
            "host_mibs_mean": hw_m, "host_mibs_ci95": hw_ci,
            "bg_ops_s_mean": bg_m, "bg_ops_s_ci95": bg_ci,
            "trials": trials,
        }
    return summary

def run_etcd_rate(rate_hz, mode, dur=20):
    base = f"/var/tmp/v22_etcd_{rate_hz}_{mode}"
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)
    cgs = [f"/sys/fs/cgroup/v22_et_{k}" for k in ("etcd", "bg1", "bg2")]
    for c in cgs: os.makedirs(c, exist_ok=True)
    ids = [os.stat(c).st_ino for c in cgs]

    sh("pkill -9 etcd 2>/dev/null || true", check=False)
    time.sleep(0.3)
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{ids[0]}:0:0:0:0", f"{ids[1]}:350:1:0:0", f"{ids[2]}:350:1:0:0"]) if mode == "meta_ext" else None

    def pre_et():
        with open(cgs[0] + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    et = subprocess.Popen(
        ["etcd", "--name", "n1", "--data-dir", f"{base}/data",
         "--listen-client-urls", "http://127.0.0.1:2379",
         "--advertise-client-urls", "http://127.0.0.1:2379",
         "--listen-peer-urls", "http://127.0.0.1:2380",
         "--initial-advertise-peer-urls", "http://127.0.0.1:2380",
         "--initial-cluster", "n1=http://127.0.0.1:2380", "--log-level", "error"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=pre_et)
    try:
        for _ in range(40):
            r = subprocess.run("ETCDCTL_API=3 etcdctl --endpoints=http://127.0.0.1:2379 put /r 1", shell=True, capture_output=True)
            if r.returncode == 0: break
            time.sleep(0.25)
        sh("sync")
        sec0 = mmc_sectors()
        p1 = spawn_bg("atom", cgs[1], f"{base}/aj1", dur)
        p2 = spawn_bg("atom", cgs[2], f"{base}/aj2", dur)
        conn = http.client.HTTPConnection("127.0.0.1", 2379, timeout=10)
        lats = []
        t0 = time.monotonic()
        seq = 0
        period = 1.0 / rate_hz
        while time.monotonic() - t0 < dur:
            tgt = t0 + seq * period
            now = time.monotonic()
            if tgt > now: time.sleep(tgt - now)
            body = json.dumps({
                "key": base64.b64encode(f"/k/{seq&63}".encode()).decode(),
                "value": base64.b64encode((f"v{seq}-" + "z"*128).encode()).decode(),
            })
            s0 = time.monotonic()
            conn.request("POST", "/v3/kv/put", body=body, headers={"Content-Type": "application/json"})
            conn.getresponse().read()
            lats.append((time.monotonic() - s0) * 1000.0)
            seq += 1
        conn.close()
        p1.communicate(timeout=30); p2.communicate(timeout=30)
        sec1 = mmc_sectors()
        lats.sort()
        return {
            "puts": len(lats),
            "p50_ms": round(lats[len(lats)//2], 2),
            "p99_ms": round(lats[min(len(lats)-1, int(len(lats)*0.99))], 2),
            "host_mibs": round((sec1 - sec0) * 512.0 / (1024*1024) / dur, 3),
        }
    finally:
        et.terminate()
        try: et.wait(timeout=5)
        except Exception: et.kill()
        stop_ctl(ctl)
        for c in cgs:
            try: os.rmdir(c)
            except OSError: pass
        shutil.rmtree(base, ignore_errors=True)

def main():
    j7 = run_j7_interleaved(n_trials=3, dur=30)
    print("[2/2] Running J10 Live Linux 7.4 #9 etcd 3.5.16 5 / 25 / 50 Hz sweep...")
    j10 = {}
    for hz in (5, 25, 50):
        u = run_etcd_rate(hz, "unprotected", dur=20)
        m = run_etcd_rate(hz, "meta_ext", dur=20)
        j10[f"{hz}Hz"] = {
            "unprotected": u,
            "meta_ext": m,
            "p99_cut_pct": round((1.0 - m["p99_ms"] / max(u["p99_ms"], 0.01)) * 100.0, 1),
            "host_write_cut_pct": round((1.0 - m["host_mibs"] / max(u["host_mibs"], 0.01)) * 100.0, 1),
        }
        print(f"  etcd {hz}Hz: P99 {u['p99_ms']} -> {m['p99_ms']}ms | Host {u['host_mibs']} -> {m['host_mibs']}MiB/s")
    out = {
        "kernel": os.uname().release,
        "version": os.uname().version,
        "lockdep_present": os.path.exists("/proc/lockdep"),
        "j7_n3_interleaved_30s": j7,
        "j10_etcd_5_25_50hz": j10,
    }
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2)
    print(f"Saved to {OUT}")

if __name__ == "__main__":
    main()
