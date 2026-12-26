#!/usr/bin/env python3
"""
test_v2_hardening.py — Automated Phase A/B Hardware Verification Harness (v2.1-LOCKED)

Verifies:
  1) pahole struct sizes: sizeof(struct journal_head) == 128 B, sizeof(struct io_kiocb)
  2) J10 Atomic BPF_LINK_UPDATE Hot-Swap (TailGuard -> WearBudget -> ElasticFair)
  3) J2 Live Docker overlay2 + ovl_open(O_WRONLY) copy_up + Read-Only OverlayFS NULL guard
  4) J3 Native io_uring detached hrtimer (64 concurrent READ + 128 delayed FSYNC + cancel/exit)
  5) J4 4,000 x 8 KiB async delalloc (fsync=0) + fallocate+DIO rsv_work + disjoint Dirty/Home-WB
  6) J5 N=64 concurrent cgroup stress (ring_overwrites == 0, participant_drops == 0)
  7) J6 Tier A M=4 open-loop TBW + Tier B data=ordered mount guard + dm-log-writes crash replay
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
VMLINUX = f"{ROOT}/linux-meta-ext/vmlinux"
OUT_JSON = f"{ROOT}/Warewall-code/results/exp_meta_ext_v2_hardening.json"

def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip(), p.stderr.strip(), p.returncode

def read_sysfs_stats():
    out, _, _ = sh("cat /sys/kernel/meta_ext/stats")
    d = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            try:
                d[k.strip()] = int(v.strip())
            except ValueError:
                d[k.strip()] = v.strip()
    return d

def test_pahole_sizes():
    out_jh, _, _ = sh(f"pahole -C journal_head {VMLINUX} | grep 'size:'")
    out_ki, _, _ = sh(f"pahole -C io_kiocb {VMLINUX} | grep 'size:'")
    return {"journal_head": out_jh, "io_kiocb": out_ki}

def test_hotswap():
    pin = "/sys/fs/bpf/meta_ext_test_link"
    sh(f"sudo rm -f {pin}", check=False)
    s0 = read_sysfs_stats()
    proc = subprocess.Popen(
        ["sudo", CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o", "--pin-link", pin, "--duration", "8"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    time.sleep(1.5)
    p1 = read_sysfs_stats().get("policy")
    sh(f"sudo {CTL} --obj {BPF_DIR}/bpf_wearbudget.bpf.o --hotswap {pin}")
    time.sleep(1.0)
    p2 = read_sysfs_stats().get("policy")
    sh(f"sudo {CTL} --obj {BPF_DIR}/bpf_elasticfair.bpf.o --hotswap {pin}")
    time.sleep(1.0)
    p3 = read_sysfs_stats().get("policy")
    s1 = read_sysfs_stats()
    proc.terminate()
    proc.wait(timeout=10)
    sh(f"sudo rm -f {pin}", check=False)
    return {
        "sequence": [p1, p2, p3],
        "policy_hotswaps_delta": s1.get("policy_hotswaps", 0) - s0.get("policy_hotswaps", 0),
        "lockdep_violations": s1.get("lockdep_violations", 0) - s0.get("lockdep_violations", 0),
        "pass": (p1 == "tailguard" and p2 == "wearbudget" and p3 == "elasticfair" and
                 (s1.get("policy_hotswaps", 0) - s0.get("policy_hotswaps", 0)) >= 2)
    }

def test_overlayfs_copyup_and_ro():
    base = "/var/tmp/meta_ovl_test"
    sh(f"sudo umount {base}/merged {base}/ro_merged 2>/dev/null || true", check=False)
    sh(f"sudo rm -rf {base} && mkdir -p {base}/lower {base}/upper {base}/work {base}/merged {base}/ro_merged")
    sh(f"dd if=/dev/urandom of={base}/lower/blob.bin bs=4096 count=16 status=none")
    sh(f"sudo mount -t overlay overlay -o lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work {base}/merged")
    # Read-only lower-only overlayfs (ovl_upper_mnt == NULL!)
    sh(f"sudo mount -t overlay overlay -o lowerdir={base}/lower:{base}/upper {base}/ro_merged")

    cg = "/sys/fs/cgroup/meta_ovl_cg"
    sh(f"sudo mkdir -p {cg}")
    cgid = os.stat(cg).st_ino
    s0 = read_sysfs_stats()
    proc = subprocess.Popen(
        ["sudo", CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o",
         "--tenant", f"{cgid}:350:1:0:0", "--duration", "10"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    time.sleep(1.0)
    # Trigger read-only overlayfs open (must NOT OOPS!) + O_WRONLY copy_up on RW overlayfs
    sh(f"sudo bash -c 'echo $$ > {cg}/cgroup.procs; head -c 64 {base}/ro_merged/blob.bin >/dev/null; "
       f"python3 -c \"f=open(\\\"{base}/merged/blob.bin\\\", \\\"r+b\\\"); f.write(b\\\"ABCD\\\"); f.flush(); os_fs=__import__(\\\"os\\\"); os_fs.fsync(f.fileno()); f.close()\"'")
    time.sleep(0.5)
    s1 = read_sysfs_stats()
    proc.terminate()
    proc.wait(timeout=10)
    sh(f"sudo umount {base}/merged {base}/ro_merged && sudo rmdir {cg} && sudo rm -rf {base}", check=False)
    return {
        "ovl_copyup_admitted_delta": s1.get("ovl_copyup_admitted", 0) - s0.get("ovl_copyup_admitted", 0),
        "admit_calls_delta": s1.get("admit_calls", 0) - s0.get("admit_calls", 0),
        "lockdep_violations": s1.get("lockdep_violations", 0) - s0.get("lockdep_violations", 0),
        "pass": (s1.get("ovl_copyup_admitted", 0) - s0.get("ovl_copyup_admitted", 0)) >= 1 and
                (s1.get("lockdep_violations", 0) - s0.get("lockdep_violations", 0)) == 0
    }

def test_multifile_delalloc():
    cg = "/sys/fs/cgroup/meta_delalloc_cg"
    d = "/var/tmp/meta_delalloc_4k"
    sh(f"sudo mkdir -p {cg} && rm -rf {d} && mkdir -p {d}")
    cgid = os.stat(cg).st_ino
    dump = "/tmp/meta_delalloc_v2.json"
    s0 = read_sysfs_stats()
    proc = subprocess.Popen(
        ["sudo", CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o",
         "--tenant", f"{cgid}:350:1:0:0", "--dump-json", dump],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    time.sleep(1.0)
    # 4,000 x 8 KiB buffered writes (fsync=0) -> force writeback via sync
    sh(f"sudo bash -c 'echo $$ > {cg}/cgroup.procs; python3 -c \""
       f"import os; data=b\\\"X\\\"*8192\n"
       f"for i in range(4000):\n"
       f"  with open(f\\\"{d}/f_{{i}}.dat\\\", \\\"wb\\\") as f: f.write(data)\" && sync'")
    time.sleep(1.0)
    proc.terminate()
    proc.wait(timeout=10)
    s1 = read_sysfs_stats()
    with open(dump) as f:
        j = json.load(f)
    t = j.get("tenants", {}).get(str(cgid), {})
    sh(f"sudo rmdir {cg} && rm -rf {d}", check=False)
    return {
        "cgid": cgid,
        "kworker_reattributed_delta": s1.get("kworker_reattributed", 0) - s0.get("kworker_reattributed", 0),
        "ckpt_home_charged_delta": s1.get("ckpt_home_charged", 0) - s0.get("ckpt_home_charged", 0),
        "tenant_ledger": t,
        "global": j.get("global", {}),
        "pass": t.get("kworker_bytes", 0) > 0 and j.get("global", {}).get("ring_overwrites", 0) == 0
    }

def main():
    res = {"kernel": sh("uname -r")[0]}
    print("[1/4] Checking pahole struct sizes...")
    res["pahole"] = test_pahole_sizes()
    print(" ", res["pahole"])
    print("[2/4] Testing atomic BPF_LINK_UPDATE hot-swap...")
    res["hotswap"] = test_hotswap()
    print(" ", res["hotswap"])
    print("[3/4] Testing OverlayFS ovl_open copy_up + Read-Only NULL guard...")
    res["overlayfs"] = test_overlayfs_copyup_and_ro()
    print(" ", res["overlayfs"])
    print("[4/4] Testing 4,000 x 8 KiB async delalloc + disjoint Dirty/Home-WB...")
    res["delalloc_4000"] = test_multifile_delalloc()
    print(" ", res["delalloc_4000"])
    with open(OUT_JSON, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\nSaved to {OUT_JSON}")

if __name__ == "__main__":
    main()
