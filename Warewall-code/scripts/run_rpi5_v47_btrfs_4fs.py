#!/usr/bin/env python3
"""v4.7 Btrfs 4-FS measurement with exact Host MiB and Settle Ratio (eliminating Table 9 N/A)."""
import json, os, sqlite3, subprocess, threading, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
CTL = ROOT / "meta_ext_bpf/meta_ext_ctl"
POL_TG = ROOT / "meta_ext_bpf/bpf_tailguard.bpf.o"
OUT = ROOT / "results/exp_meta_ext_v47_btrfs_4fs.json"

def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, text=True, capture_output=True)

def read_disk_write_bytes(dev="mmcblk0"):
    for line in Path("/proc/diskstats").read_text().splitlines():
        parts = line.split()
        if len(parts) >= 10 and parts[2] == dev:
            return int(parts[9]) * 512
    return 0

def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return p, os.stat(p).st_ino

def run_trial(mnt, fg_cg, bg_cg, fg_cgid, bg_cgid, with_meta_ext, dur=15):
    sh("pkill -f meta_ext_ctl || true", check=False)
    time.sleep(0.2)
    ctl_proc = None
    dump_path = Path("/tmp/v47_btrfs_ctl_dump.json")
    if dump_path.exists(): dump_path.unlink()
    if with_meta_ext:
        args = [str(CTL), "--obj", str(POL_TG),
                "--tenant", f"{fg_cgid}:0:0:1:0",
                "--tenant", f"{bg_cgid}:350:1:1:0",
                "--dump-json", str(dump_path)]
        ctl_proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.0)
        assert ctl_proc.poll() is None, ctl_proc.stderr.read()

    db = f"{mnt}/fg.db"
    if os.path.exists(db): os.unlink(db)
    stop_ev = threading.Event()
    bg_ops = [0]

    def bg_worker():
        
        i = 0
        payload = b"X" * 4096
        while not stop_ev.is_set():
            tmp = f"{mnt}/bg_{{i&15}}.tmp"
            dst = f"{mnt}/bg_{{i&15}}.json"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.write(fd, payload)
            os.fsync(fd)
            os.close(fd)
            os.rename(tmp, dst)
            i += 1
            bg_ops[0] = i

    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS kv(k INTEGER PRIMARY KEY, v TEXT);")
    conn.commit()
    sh("sync")
    w0 = read_disk_write_bytes("mmcblk0")

    bg_py = f"import os; open('{bg_cg}/cgroup.procs','w').write(str(os.getpid())); p=b'X'*4096; i=0\nwhile True:\n t=f'{mnt}/bg_{{i&15}}.tmp'; d=f'{mnt}/bg_{{i&15}}.json'; fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644); os.write(fd,p); os.fsync(fd); os.close(fd); os.rename(t,d); i+=1"
    bg_proc = subprocess.Popen(["python3", "-c", bg_py])
    Path(f"{fg_cg}/cgroup.procs").write_text(str(os.getpid()))

    lats = []
    t0 = time.monotonic()
    k = 0
    while time.monotonic() - t0 < dur:
        ts = time.monotonic()
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (k & 255, "V" * 256))
        conn.commit()
        lats.append((time.monotonic() - ts) * 1000.0)
        k += 1
    elapsed = time.monotonic() - t0
    bg_proc.terminate()
    try: bg_proc.wait(timeout=3)
    except: bg_proc.kill()
    conn.close()
    w1 = read_disk_write_bytes("mmcblk0")

    dirty_b = commit_b = 0
    if ctl_proc:
        ctl_proc.terminate()
        try: ctl_proc.wait(timeout=3)
        except: ctl_proc.kill()
        if dump_path.exists():
            d = json.loads(dump_path.read_text())
            for t in d.get("tenants", []):
                if int(t.get("cgid", 0)) == bg_cgid:
                    dirty_b = int(t.get("dirty_bytes", 0))
                    commit_b = int(t.get("committed_bytes", 0))
    lats.sort()
    p99 = lats[int(len(lats) * 0.99)] if lats else 0.0
    host_mib = round((w1 - w0) / (1024.0 * 1024.0), 2)
    settle = round(commit_b / dirty_b, 3) if dirty_b > 0 else 0.0
    return {
        "tps": round(k / elapsed, 2),
        "p99_ms": round(p99, 2),
        "bg_ops_s": round(bg_ops[0] / elapsed, 2),
        "host_mib": host_mib,
        "bg_dirty_mib": round(dirty_b / (1024*1024), 2),
        "bg_committed_mib": round(commit_b / (1024*1024), 2),
        "settle_ratio": settle,
    }

def main():
    fg_cg, fg_cgid = ensure_cg("v47_btrfs_fg")
    bg_cg, bg_cgid = ensure_cg("v47_btrfs_bg")
    img = "/home/bigdatalab/skim/Test/results/.v47_btrfs.img"
    mnt = "/tmp/v47_btrfs_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"umount {mnt} 2>/dev/null || true", check=False)
    sh(f"truncate -s 512M {img} && mkfs.btrfs -f -q {img}")
    lo = sh(f"losetup --direct-io=on -f --show {img}").stdout.strip()
    try:
        sh(f"mount {lo} {mnt}")
        unprot, meta = [], []
        for i in range(3):
            u = run_trial(mnt, fg_cg, bg_cg, fg_cgid, bg_cgid, False, dur=15)
            m = run_trial(mnt, fg_cg, bg_cg, fg_cgid, bg_cgid, True, dur=15)
            unprot.append(u); meta.append(m)
            print(f"Trial {i+1}: unprot={u} | meta={m}")
        mean = lambda arr, k: round(sum(x[k] for x in arr) / len(arr), 2)
        res = {
            "kernel": sh("uname -a").stdout.strip(),
            "unprotected_trials": unprot,
            "meta_ext_trials": meta,
            "summary": {
                "unprot_tps": mean(unprot, "tps"),
                "unprot_p99_ms": mean(unprot, "p99_ms"),
                "meta_tps": mean(meta, "tps"),
                "meta_p99_ms": mean(meta, "p99_ms"),
                "tps_gain_x": round(mean(meta, "tps") / max(mean(unprot, "tps"), 0.01), 2),
                "meta_host_mib": mean(meta, "host_mib"),
                "meta_settle_ratio": round(sum(x["settle_ratio"] for x in meta)/len(meta), 3),
            }
        }
        OUT.write_text(json.dumps(res, indent=2))
        print("SUMMARY:", json.dumps(res["summary"], indent=2))
    finally:
        sh(f"umount {mnt} 2>/dev/null || true; losetup -d {lo} 2>/dev/null || true; rm -f {img}", check=False)

if __name__ == "__main__":
    main()
