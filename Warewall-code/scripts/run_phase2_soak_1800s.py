#!/usr/bin/env python3
"""
Phase 2 Soak (1,800 s = 30 min, 6 x 5-min windows) + N=64 zero-overwrite check
on Bare-Metal x86_64 i9-12900K + Samsung PM9A1 PCIe Gen4 NVMe (Linux 7.4.0-meta_ext).
"""
import json, os, shutil, signal, sqlite3, subprocess, threading, time

ROOT = "/home/bigdatalab/meta_ext_phase2/Warewell"
BPF = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF}/meta_ext_ctl"
NVME_WORK = "/nvme_ssd_hint/meta_ext_soak"
OUT = "/home/bigdatalab/meta_ext_phase2/exp_meta_ext_phase2_soak_1800s.json"


def sh(cmd, check=True, timeout=180):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed: {cmd}\n{p.stderr}")
    return p.stdout.strip()


def read_stats():
    d = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                try:
                    d[k] = int(v)
                except ValueError:
                    d[k] = v
    return d


def read_slabs():
    out = {}
    with open("/proc/slabinfo") as f:
        for line in f:
            for name in ("io_kiocb", "jbd2_journal_head", "meta_uring_timer"):
                if line.startswith(name + " "):
                    parts = line.split()
                    out[name] = {"active_objs": int(parts[1]), "objsize": int(parts[3])}
    return out


def dev_write_sectors():
    with open("/sys/block/nvme0n1/stat") as f:
        return int(f.read().split()[6])


def main():
    os.makedirs(NVME_WORK, exist_ok=True)
    img = f"{NVME_WORK}/soak_ext4.img"
    mnt = f"{NVME_WORK}/mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"umount {mnt} 2>/dev/null || true", check=False)
    sh(f"truncate -s 6G {img} && mkfs.ext4 -F -q {img}")
    lo = sh(f"losetup --direct-io=on -f --show {img}")
    sh(f"mount -o data=ordered,barrier=1 {lo} {mnt}")

    try:
        # 1. Verify N=64 with META_TX_RING_SIZE=256 -> ring_overwrites == 0
        cgs, tens = [], []
        for i in range(64):
            cg = f"/sys/fs/cgroup/p2_s256_{i}"
            os.makedirs(cg, exist_ok=True)
            cid = os.stat(cg).st_ino
            cgs.append((cg, cid))
            tens.append(f"{cid}:50000:1:0:0")
        dump64 = "/tmp/p2_s256.json"
        cmd64 = [CTL, "--obj", f"{BPF}/bpf_tailguard.bpf.o", "--coalesce-ms", "0", "--dump-json", dump64]
        for t in tens:
            cmd64 += ["--tenant", t]
        ctl64 = subprocess.Popen(cmd64, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.6)
        st0 = read_stats()
        w64 = f"{mnt}/w64"; os.makedirs(w64, exist_ok=True)
        code64 = f"""
import os, threading, time
stop_t = time.monotonic() + 15.0
ops = [0] * 64
buf = b"S" * 4096
def w(i):
    cg = f"/sys/fs/cgroup/p2_s256_{{i}}"
    try:
        with open(cg + "/cgroup.threads", "w") as f: f.write(str(threading.get_native_id()))
    except Exception:
        with open(cg + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    d = f"{w64}/c_{{i}}"; os.makedirs(d, exist_ok=True)
    seq = 0
    while time.monotonic() < stop_t:
        p = f"{{d}}/f_{{seq & 3}}.dat"
        fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
        os.write(fd, buf); os.fsync(fd); os.close(fd)
        ops[i] += 1; seq += 1
ts = [threading.Thread(target=w, args=(i,)) for i in range(64)]
for t in ts: t.start()
for t in ts: t.join()
print(sum(ops))
"""
        t0 = time.monotonic()
        n64 = int(subprocess.run(["python3", "-c", code64], check=True, text=True, capture_output=True).stdout.strip())
        el64 = time.monotonic() - t0
        st1 = read_stats()
        ctl64.send_signal(signal.SIGINT); ctl64.wait(timeout=5)
        dj64 = json.load(open(dump64))
        shutil.rmtree(w64, ignore_errors=True)
        for cg, _ in cgs:
            try: os.rmdir(cg)
            except OSError: pass
        scale64_256 = {
            "tx_ring_size": 256,
            "fsync_ops_s": round(n64 / el64, 1),
            "ring_overwrites": dj64["global"]["ring_overwrites"],
            "participant_drops": dj64["global"]["participant_drops"],
            "slot_alloc_fail": st1["slot_alloc_fail"] - st0["slot_alloc_fail"],
        }
        print(f"[N=64 ring=256] fsync/s={scale64_256['fsync_ops_s']}, ring_overwrites={scale64_256['ring_overwrites']}, drops={scale64_256['participant_drops']}")

        # 2. 1,800 s (30-min) continuous soak (6 x 300s windows) with WearBudget Tier B
        fg_cg = "/sys/fs/cgroup/p2_soak_fg"; bg_cg = "/sys/fs/cgroup/p2_soak_bg"
        os.makedirs(fg_cg, exist_ok=True); os.makedirs(bg_cg, exist_ok=True)
        fg_id = os.stat(fg_cg).st_ino; bg_id = os.stat(bg_cg).st_ino
        dump_soak = "/tmp/p2_soak_bpf.json"
        ctl = subprocess.Popen(
            [CTL, "--obj", f"{BPF}/bpf_wearbudget.bpf.o", "--coalesce-ms", "2",
             "--dev-cap-kibs", "4000", "--dump-json", dump_soak,
             "--tenant", f"{fg_id}:0:0:0:0", "--tenant", f"{bg_id}:2000:1:2:500"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        time.sleep(0.6)

        db = f"{mnt}/soak_fg.sqlite"
        conn = sqlite3.connect(db)
        conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
        conn.execute("INSERT INTO t(v) VALUES('init');"); conn.commit(); conn.close()

        stop_ev = threading.Event()
        bg_dir = f"{mnt}/bg"; os.makedirs(bg_dir, exist_ok=True)
        bg_code = f"""
import os, threading, time
with open({bg_cg!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
stop_t = time.monotonic() + 1810
buf = b"S" * 4096
def w(tid):
    d = f"{bg_dir}/w_{{tid}}"; os.makedirs(d, exist_ok=True)
    seq = 0
    while time.monotonic() < stop_t:
        tmp = f"{{d}}/f_{{seq & 7}}.tmp"; dst = f"{{d}}/f_{{seq & 7}}.json"
        fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
        os.write(fd, buf); os.fsync(fd); os.close(fd)
        os.replace(tmp, dst)
        dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
        seq += 1
ts = [threading.Thread(target=w, args=(i,)) for i in range(4)]
for t in ts: t.start()
for t in ts: t.join()
"""
        p_bg = subprocess.Popen(["python3", "-c", bg_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        # Ephemeral cgroup churn thread (creates & reclaims 50 cgroups per 5-min window)
        eph_base = "/sys/fs/cgroup/p2_soak_eph"
        os.makedirs(eph_base, exist_ok=True)
        eph_total = [0]
        def eph_churn():
            idx = 0
            while not stop_ev.is_set():
                d = f"{eph_base}/e_{idx}"
                try:
                    os.mkdir(d)
                    cid = os.stat(d).st_ino
                    with open("/sys/kernel/meta_ext/slot_bind", "w") as sf:
                        sf.write(str(cid))
                    os.rmdir(d)
                    eph_total[0] += 1
                    idx += 1
                except OSError:
                    pass
                time.sleep(0.5)
        t_eph = threading.Thread(target=eph_churn, daemon=True)
        t_eph.start()

        st_start = read_stats()
        slabs_start = read_slabs()
        sec_start = dev_write_sectors()
        windows = []
        win_dur = 300
        for w in range(6):
            ws0 = dev_write_sectors()
            fg_code = f"""
import json, os, sqlite3, time
with open({fg_cg!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
conn = sqlite3.connect({db!r}, timeout=30)
conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("PRAGMA synchronous=FULL;")
lats = []; t0 = time.monotonic()
while time.monotonic() - t0 < {win_dur}:
    ts = time.monotonic()
    conn.execute("INSERT INTO t(v) VALUES('soak_payload_0123456789abcdef');")
    conn.commit()
    lats.append((time.monotonic() - ts) * 1000.0)
el = time.monotonic() - t0; conn.close()
lats.sort(); n = len(lats)
print(json.dumps({{"tps": round(n/el, 2), "p50_ms": round(lats[n//2], 3), "p99_ms": round(lats[min(n-1, int(n*0.99))], 3), "tx": n}}))
"""
            fg_out = subprocess.run(["python3", "-c", fg_code], check=True, text=True, capture_output=True).stdout.strip()
            fg = json.loads(fg_out.splitlines()[-1])
            ws1 = dev_write_sectors()
            st_w = read_stats()
            win_mib = round((ws1 - ws0) * 512.0 / 1048576.0, 2)
            rec = {
                "window": w + 1,
                "elapsed_min": (w + 1) * 5,
                **fg,
                "nvme_mib": win_mib,
                "nvme_mibs": round(win_mib / win_dur, 2),
                "ht_tombstones": st_w["ht_tombstones"],
                "slots_reclaimed": st_w["slots_reclaimed"] - st_start["slots_reclaimed"],
                "slot_alloc_fail": st_w["slot_alloc_fail"] - st_start["slot_alloc_fail"],
                "lockdep_violations": st_w["lockdep_violations"],
            }
            windows.append(rec)
            print(f"  [Window {w+1}/6 ({(w+1)*5}m)] TPS={fg['tps']} P99={fg['p99_ms']}ms NVMe={rec['nvme_mibs']} MiB/s reclaimed={rec['slots_reclaimed']} tomb={rec['ht_tombstones']}")

        stop_ev.set()
        p_bg.terminate()
        try: p_bg.wait(timeout=10)
        except Exception: p_bg.kill()
        st_end = read_stats()
        slabs_end = read_slabs()
        sec_end = dev_write_sectors()
        ctl.send_signal(signal.SIGINT); ctl.wait(timeout=5)
        dj_soak = json.load(open(dump_soak))

        total_mib = round((sec_end - sec_start) * 512.0 / 1048576.0, 2)
        total_gib = round(total_mib / 1024.0, 4)
        total_tx = sum(w["tx"] for w in windows)
        tps_vals = [w["tps"] for w in windows]
        out = {
            "schema_version": "v4.0-phase2-soak-1800s",
            "kernel": sh("uname -r"),
            "duration_s": 1800,
            "scale64_ring256": scale64_256,
            "total_sqlite_tx": total_tx,
            "mean_tps": round(sum(tps_vals) / len(tps_vals), 2),
            "min_tps": min(tps_vals),
            "max_tps": max(tps_vals),
            "total_nvme_mib": total_mib,
            "total_nvme_gib": total_gib,
            "ephemeral_cgroups_churned": eph_total[0],
            "slots_reclaimed_delta": st_end["slots_reclaimed"] - st_start["slots_reclaimed"],
            "slot_alloc_fail_delta": st_end["slot_alloc_fail"] - st_start["slot_alloc_fail"],
            "ring_overwrites": dj_soak["global"]["ring_overwrites"],
            "participant_drops": dj_soak["global"]["participant_drops"],
            "lockdep_violations": st_end["lockdep_violations"],
            "slabs_start": slabs_start,
            "slabs_end": slabs_end,
            "windows": windows,
        }
        with open(OUT, "w") as f:
            json.dump(out, f, indent=2)
        print(f"\nPHASE2_SOAK_1800S_DONE -> {OUT} (total_tx={total_tx}, {total_gib} GiB, ring_overwrites={out['ring_overwrites']}, slot_alloc_fail={out['slot_alloc_fail_delta']})")
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        shutil.rmtree(NVME_WORK, ignore_errors=True)
        for d in ("/sys/fs/cgroup/p2_soak_eph", "/sys/fs/cgroup/p2_soak_fg", "/sys/fs/cgroup/p2_soak_bg"):
            try: os.rmdir(d)
            except OSError: pass


if __name__ == "__main__":
    main()
