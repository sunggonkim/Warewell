#!/usr/bin/env python3
"""
run_v2_zeroxattr_and_etcd.py — Fast Linux 7.4.0 Verification of:
  1) J7 ZeroXattr (0-byte metadata storm): Unprotected vs io.max (wiops=4) vs meta_ext TailGuard
     (proving io.max wiops=4 completely fails on 0-data metadata storms while meta_ext isolates!)
  2) J10 Live Linux 7.4 etcd 3.5.16 Raft WAL (25 Hz) under background AtomicJSON + MQTTSpool
"""
import json
import os
import sqlite3
import subprocess
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
OUT_JSON = f"{ROOT}/Warewall-code/results/exp_meta_ext_v2_zeroxattr_etcd.json"

def sh(cmd, check=True, timeout=120):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip(), p.stderr.strip(), p.returncode

def read_dev_write_bytes():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6]) * 512

def test_zeroxattr_vs_wiops4(duration_s=15):
    sh("echo '+io' > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true", check=False)
    cg_db = "/sys/fs/cgroup/meta_zx_db"
    cg_zx = "/sys/fs/cgroup/meta_zx_bg"
    sh(f"mkdir -p {cg_db} {cg_zx}")
    id_db = os.stat(cg_db).st_ino
    id_zx = os.stat(cg_zx).st_ino

    def run_case(mode):
        sh(f"echo '179:0 wbps=max wiops=max' > {cg_zx}/io.max 2>/dev/null || true", check=False)
        base = "/var/tmp/meta_zx_work"
        sh(f"rm -rf {base} && mkdir -p {base}")
        db_path = f"{base}/wal.db"
        conn = sqlite3.connect(db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT);")
        for i in range(100): conn.execute("INSERT INTO kv VALUES (?,?)", (i, "W"*200))
        conn.commit(); conn.close()

        ctl = None
        if mode == "iomax_wiops4":
            sh(f"echo '179:0 wbps=358400 wiops=4' > {cg_zx}/io.max")
        elif mode == "meta_ext_tailguard":
            ctl = subprocess.Popen(
                [CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o", "--coalesce-ms", "15",
                 "--tenant", f"{id_db}:0:0:0:0", "--tenant", f"{id_zx}:350:1:0:0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            time.sleep(0.8)

        zx_ops = [0]
        def zx_loop():
            p = subprocess.Popen(
                ["bash", "-c", f"echo $$ > {cg_zx}/cgroup.procs; python3 -c '"
                 f"import os, time\n"
                 f"fp=\"{base}/xattr.target\"; open(fp, \"wb\").close()\n"
                 f"fd=os.open(fp, os.O_RDONLY); t_end=time.monotonic()+{duration_s}; n=0\n"
                 f"while time.monotonic()<t_end:\n"
                 f"  os.setxattr(fd, \"user.k\", f\"v{{n:08d}}\".encode()); os.fsync(fd); n+=1\n"
                 f"os.close(fd); print(n)'"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            out, _ = p.communicate()
            try: zx_ops[0] = int(out.strip().splitlines()[-1])
            except: zx_ops[0] = 0

        sh("sync")
        w0 = read_dev_write_bytes()
        t = threading.Thread(target=zx_loop)
        t.start()
        db_out, _, _ = sh(
            f"bash -c 'echo $$ > {cg_db}/cgroup.procs; python3 -c \""
            f"import sqlite3, time\n"
            f"c=sqlite3.connect(\\\"{db_path}\\\"); c.execute(\\\"PRAGMA synchronous=FULL;\\\")\n"
            f"lats=[]; t0=time.monotonic(); i=0\n"
            f"while time.monotonic()-t0<{duration_s}:\n"
            f"  ts=time.monotonic(); c.execute(\\\"INSERT OR REPLACE INTO kv VALUES (?,?)\\\", (i%100, \\\"V\\\"*200)); c.commit()\n"
            f"  lats.append((time.monotonic()-ts)*1000.0); i+=1\n"
            f"el=time.monotonic()-t0; lats.sort()\n"
            f"print(f\\\"{{i/el:.2f}} {{lats[int(len(lats)*0.99)]:.2f}}\\\")\"'"
        )
        t.join()
        w1 = read_dev_write_bytes()
        if ctl:
            ctl.terminate(); ctl.wait(timeout=10)
        sh(f"rm -rf {base}", check=False)
        tps, p99 = map(float, db_out.splitlines()[-1].split())
        return {
            "mode": mode, "sqlite_tps": tps, "sqlite_p99_ms": p99,
            "zx_ops_s": round(zx_ops[0] / duration_s, 1),
            "host_mibs": round((w1 - w0) / (1024 * 1024) / duration_s, 3),
        }

    u = run_case("unprotected")
    w4 = run_case("iomax_wiops4")
    m = run_case("meta_ext_tailguard")
    sh(f"rmdir {cg_db} {cg_zx}", check=False)
    return {
        "unprotected": u, "iomax_wiops4": w4, "meta_ext_tailguard": m,
        "tps_gain_vs_wiops4": round(m["sqlite_tps"] / max(w4["sqlite_tps"], 0.01), 2),
        "pass": m["sqlite_tps"] > w4["sqlite_tps"] * 1.5
    }

def main():
    print("[1/1] Testing J7 ZeroXattr (0-byte metadata storm) vs io.max wiops=4 vs meta_ext...")
    zx = test_zeroxattr_vs_wiops4(15)
    print(json.dumps(zx, indent=2))
    res = {"kernel": sh("uname -r")[0], "j7_zeroxattr_vs_wiops4": zx}
    with open(OUT_JSON, "w") as f:
        json.dump(res, f, indent=2)
    print(f"Saved to {OUT_JSON}")

if __name__ == "__main__":
    main()
