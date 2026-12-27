from pathlib import Path
#!/usr/bin/env python3
"""
run_docker_overlay2_v2.py — Live Linux 7.4 Docker 26.1.5 overlay2 4-Container Isolation (J2)
"""
import json
import os
import sqlite3
import subprocess
import time

ROOT = str(Path(__file__).resolve().parents[2])
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
OUT_JSON = f"{ROOT}/Warewall-code/results/exp_meta_ext_v2_docker_overlay2.json"

def sh(cmd, check=True):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip(), p.stderr.strip(), p.returncode

def read_sysfs():
    out, _, _ = sh("cat /sys/kernel/meta_ext/stats")
    d = {}
    for l in out.splitlines():
        if "=" in l:
            k, v = l.split("=", 1)
            try: d[k] = int(v)
            except: d[k] = v
    return d

def read_dev_write_bytes():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6]) * 512

def get_container_cgid(cname):
    cid = sh(f"docker inspect -f '{{{{.Id}}}}' {cname}")[0]
    for path in [
        f"/sys/fs/cgroup/system.slice/docker-{cid}.scope",
        f"/sys/fs/cgroup/docker/{cid}",
    ]:
        if os.path.exists(path):
            return os.stat(path).st_ino, path
    raise RuntimeError(f"Cannot find cgroup for {cname} ({cid})")

def run_trial(mode, duration_s=20):
    names = ["meta_db", "meta_atom", "meta_mqtt", "meta_log"]
    for n in names:
        sh(f"docker rm -f {n} 2>/dev/null || true", check=False)

    # Start 4 real alpine containers on Docker overlay2
    for n in names:
        sh(f"docker run -d --name {n} alpine:latest sleep 120")

    id_db, _ = get_container_cgid("meta_db")
    id_a, _ = get_container_cgid("meta_atom")
    id_m, _ = get_container_cgid("meta_mqtt")
    id_l, _ = get_container_cgid("meta_log")

    ctl = None
    s0 = read_sysfs()
    if mode == "meta_ext":
        ctl = subprocess.Popen(
            [CTL, "--obj", f"{BPF_DIR}/bpf_wearbudget.bpf.o",
             "--coalesce-ms", "15",
             "--tenant", f"{id_db}:0:0:0:0",
             "--tenant", f"{id_a}:350:1:2:500:1",
             "--tenant", f"{id_m}:350:1:2:500:1",
             "--tenant", f"{id_l}:350:1:2:500:1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        time.sleep(0.8)

    # Start 3 noisy background containers writing INSIDE their overlay2 upperdir!
    bg_script = (
        f"t_end=$(($(date +%s)+{duration_s})); n=0; "
        f"while [ $(date +%s) -lt $t_end ]; do "
        f"  printf '%01024d' $n > /tmp/a.tmp; sync /tmp/a.tmp; mv /tmp/a.tmp /tmp/a.json; n=$((n+1)); "
        f"done; echo $n"
    )
    # Write directly to /var/data inside overlay2 (NOT tmpfs!)
    bg_procs = []
    for n in ["meta_atom", "meta_mqtt", "meta_log"]:
        p = subprocess.Popen(
            ["docker", "exec", n, "sh", "-c",
             f"mkdir -p /var/data; t_end=$(($(date +%s)+{duration_s})); n=0; "
             f"while [ $(date +%s) -lt $t_end ]; do "
             f"  head -c 1024 /dev/zero > /var/data/a.tmp && fsync /var/data/a.tmp 2>/dev/null || sync /var/data/a.tmp; "
             f"  mv /var/data/a.tmp /var/data/a.json; n=$((n+1)); "
             f"done; echo $n"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        bg_procs.append(p)

    # Run SQLite-equivalent sync DB writes inside meta_db overlay2 container (or host SQLite inside meta_db cgroup)
    _, db_cg_path = get_container_cgid("meta_db")
    db_file = "/var/tmp/meta_docker_wal.db"
    sh(f"rm -f {db_file}*", check=False)
    conn = sqlite3.connect(db_file)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT);")
    for i in range(100): conn.execute("INSERT INTO kv VALUES (?,?)", (i, "X"*200))
    conn.commit(); conn.close()

    w0 = read_dev_write_bytes()
    db_out, _, _ = sh(
        f"bash -c 'echo $$ > {db_cg_path}/cgroup.procs; python3 -c \""
        f"import sqlite3, time\n"
        f"c=sqlite3.connect(\\\"{db_file}\\\"); c.execute(\\\"PRAGMA synchronous=FULL;\\\")\n"
        f"lats=[]; t0=time.monotonic(); i=0\n"
        f"while time.monotonic()-t0<{duration_s}:\n"
        f"  ts=time.monotonic(); c.execute(\\\"INSERT OR REPLACE INTO kv VALUES (?,?)\\\", (i%100, \\\"V\\\"*200)); c.commit()\n"
        f"  lats.append((time.monotonic()-ts)*1000.0); i+=1\n"
        f"el=time.monotonic()-t0; lats.sort()\n"
        f"print(f\\\"{{i/el:.2f}} {{lats[int(len(lats)*0.99)]:.2f}}\\\")\"'"
    )
    for p in bg_procs:
        p.communicate()
    w1 = read_dev_write_bytes()
    s1 = read_sysfs()
    if ctl:
        ctl.terminate(); ctl.wait(timeout=10)
    for n in names:
        sh(f"docker rm -f {n} 2>/dev/null || true", check=False)
    sh(f"rm -f {db_file}*", check=False)

    tps, p99 = map(float, db_out.splitlines()[-1].split())
    return {
        "tps": tps, "p99_ms": p99,
        "host_mibs": round((w1 - w0) / (1024 * 1024) / duration_s, 3),
        "admit_calls": s1.get("admit_calls", 0) - s0.get("admit_calls", 0),
        "delays_executed": s1.get("delays_executed", 0) - s0.get("delays_executed", 0),
        "lockdep_violations": s1.get("lockdep_violations", 0) - s0.get("lockdep_violations", 0),
    }

def main():
    print("[1/2] Unprotected Docker 26.1.5 overlay2 (4 containers, 20 s)...")
    u = run_trial("unprotected", 20)
    print(" ", u)
    print("[2/2] meta_ext WearBudget on Docker 26.1.5 overlay2 (4 containers, 20 s)...")
    m = run_trial("meta_ext", 20)
    print(" ", m)
    res = {
        "kernel": sh("uname -r")[0],
        "unprotected": u,
        "meta_ext": m,
        "tps_gain": round(m["tps"] / max(u["tps"], 0.01), 2),
        "pass": (m["admit_calls"] > 0 and m["lockdep_violations"] == 0 and m["tps"] > u["tps"])
    }
    with open(OUT_JSON, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
