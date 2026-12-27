#!/usr/bin/env python3
"""v5.0 M=4 Open-Loop TBW with META_CFG_F_LOCALITY (flags=5) active, verifying locality_steered_delta > 0."""
import json, os, subprocess, threading, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
CTL = ROOT / "meta_ext_bpf/meta_ext_ctl"
POL = ROOT / "meta_ext_bpf/bpf_wearbudget.bpf.o"
OUT = ROOT / "results/exp_meta_ext_v50_m4_gcoal.json"

def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, text=True, capture_output=True)

def read_disk_write_bytes(dev="mmcblk0"):
    for line in Path("/proc/diskstats").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 10 and parts[2] == dev:
            return int(parts[9]) * 512
    return 0

def read_stat(key):
    for line in Path("/sys/kernel/meta_ext/stats").read_text().splitlines():
        if line.startswith(key + ":") or line.startswith(key + " "):
            return int(line.split()[-1])
    return 0

def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return p, os.stat(p).st_ino

def run_m4(mode, cg_path, cgid):
    sh("pkill -f meta_ext_ctl || true", check=False)
    time.sleep(0.2)
    proc = None
    if mode == "tierA_gcoal":
        # META_CFG_F_CONFIGURED (1) | META_CFG_F_LOCALITY (4) = 5, loc_hint=1!
        args = [str(CTL), "--obj", str(POL), "--tenant", f"{cgid}:700:1:5:0:1"]
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.9)
        assert proc.poll() is None, proc.stderr.read()
    elif mode == "tierB_rpo500":
        # META_CFG_F_CONFIGURED (1) | META_CFG_F_RPO_OPTIN (2) | META_CFG_F_LOCALITY (4) = 7, rpo=500, loc=1
        args = [str(CTL), "--obj", str(POL), "--tenant", f"{cgid}:700:1:7:500:1"]
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.9)
        assert proc.poll() is None, proc.stderr.read()

    work = Path(f"/home/bigdatalab/skim/Test/results/.v50_m4_{mode}")
    sh(f"rm -rf {work} && mkdir -p {work}")
    for m in range(4):
        (work / f"d{m}").mkdir()
    sh("sync")
    w0 = read_disk_write_bytes()
    loc0 = read_stat("locality_steered")
    rpo0 = read_stat("rpo_suppressed")

    def worker(idx):
        Path(f"{cg_path}/cgroup.procs").write_text(str(os.getpid()))
        payload = b"M" * 4096
        for i in range(150):
            t = work / f"d{idx}" / f"f_{i}.tmp"
            d = work / f"d{idx}" / f"f_{i}.json"
            fd = os.open(str(t), os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
            os.write(fd, payload)
            os.fsync(fd)
            os.close(fd)
            os.rename(str(t), str(d))
            time.sleep(0.05)

    # Use 4 child processes so each joins cg_path cleanly
    procs = []
    for idx in range(4):
        code = f"import os,time; open(\x27{cg_path}/cgroup.procs\x27,\x27w\x27).write(str(os.getpid())); p=b\x27M\x27*4096\nfor i in range(150):\n t=\x27{work}/d{idx}/f_\x27+str(i)+\x27.tmp\x27; d=\x27{work}/d{idx}/f_\x27+str(i)+\x27.json\x27; fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644); os.write(fd,p); os.fsync(fd); os.close(fd); os.rename(t,d); time.sleep(0.05)"
        procs.append(subprocess.Popen(["python3", "-c", code]))
    for p in procs: p.wait()
    sh("sync")
    w1 = read_disk_write_bytes()
    loc1 = read_stat("locality_steered")
    rpo1 = read_stat("rpo_suppressed")
    if proc:
        proc.terminate()
        try: proc.wait(timeout=3)
        except: proc.kill()
    sh(f"rm -rf {work}")
    total_mib = round((w1 - w0)/(1024*1024), 2)
    kib_op = round((w1 - w0)/(1024*600), 2)
    return {"completed_ops": 600, "total_mib": total_mib, "kib_per_op": kib_op,
            "locality_steered_delta": loc1 - loc0, "rpo_suppressed_delta": rpo1 - rpo0}

def main():
    cg, cgid = ensure_cg("v50_m4")
    u = run_m4("unprotected", cg, cgid)
    a = run_m4("tierA_gcoal", cg, cgid)
    b = run_m4("tierB_rpo500", cg, cgid)
    res = {
        "kernel": sh("uname -a").stdout.strip(),
        "unprotected": u, "tierA_gcoal": a, "tierB_rpo500": b,
        "tierA_reduction_pct": round((1.0 - a["kib_per_op"]/u["kib_per_op"])*100.0, 2),
        "tierB_reduction_x": round(u["kib_per_op"]/max(b["kib_per_op"], 0.01), 2),
    }
    OUT.write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
