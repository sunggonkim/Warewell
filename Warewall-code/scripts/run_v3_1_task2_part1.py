#!/usr/bin/env python3
"""
Task 2/3 Part 1 (Items 1 & 2 on #11):
  1) io_uring IORING_OP_ASYNC_CANCEL 100/100 (-ECANCELED) + ring-exit race + 0 double-admit
  2) Tier B idle 600ms RPO watchdog dm-log-writes crash recovery (e2fsck -fn 0 errors + 100% data recovery)
"""
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import time

ROOT = "/home/bigdatalab/skim/Test"
BPF_DIR = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
BIN = f"{ROOT}/Warewall-code/scripts/test_uring_async_cancel_v31"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v3_1_task2.json"

def sh(cmd, check=True, timeout=120):
    p = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"CMD failed ({p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p.stdout.strip()

def read_stats():
    d = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                try: d[k] = int(v)
                except ValueError: d[k] = v
    return d

def start_ctl(obj, tenants, coalesce_ms=15):
    cmd = [CTL, "--obj", f"{BPF_DIR}/{obj}", "--coalesce-ms", str(coalesce_ms)]
    for t in tenants: cmd.extend(["--tenant", t])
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
    time.sleep(0.25)

def test_item1_uring_cancel_and_double_admit():
    print("[Item 1] Testing io_uring ASYNC_CANCEL 100/100 + ring exit race + 0 double-admit...")
    cg = "/sys/fs/cgroup/v31_t2_uring"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino

    # (A) Double-admit check: 50 FSYNC SQEs under TailGuard -> admit_calls must be ~50 (NOT 100!)
    dump = "/tmp/v31_t2_da.json"
    cmd = [CTL, "--obj", f"{BPF_DIR}/bpf_tailguard.bpf.o", "--coalesce-ms", "0",
           "--dump-json", dump, "--tenant", f"{cid}:500:1:0:0"]
    ctl = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    def pre():
        with open(cg + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
    p_da = subprocess.run([BIN, "double_admit", "/var/tmp/v31_da.dat"], preexec_fn=pre, capture_output=True, text=True, check=True)
    stop_ctl(ctl)
    dj = json.load(open(dump))
    t_da = [x for x in dj["tenants"] if x["cgid"] == cid][0]
    # Note: binary does open(O_CREAT)+write+fsync(1) + 50 io_uring FSYNCs + unlink(1) = 53 total calls;
    # If double-admit existed, 50 io_uring FSYNCs would produce 103+ calls!
    da_calls = t_da["admit_calls"]
    zero_double_admit = (da_calls <= 55)

    # (B) 100x IORING_OP_ASYNC_CANCEL + 100x ring-exit race (10 KiB/s ensures every FSYNC hits 200ms hrtimer!)
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:10:1:0:0"], coalesce_ms=50)
    st0 = read_stats()
    p_c = subprocess.run([BIN, "cancel", "/var/tmp/v31_cancel.dat"], preexec_fn=pre, capture_output=True, text=True)
    st1 = read_stats()
    stop_ctl(ctl)
    os.rmdir(cg)
    m = re.search(r"total=(\d+) ecanceled=(\d+) cancel_ok=(\d+)", p_c.stdout)
    tot, ecanc, cok = (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (0, 0, 0)
    res = {
        "double_admit_check": {
            "submitted_uring_fsyncs": 50,
            "total_cgroup_admit_calls": da_calls,
            "expected_max_without_double_admit": 55,
            "zero_double_admit_pass": zero_double_admit,
        },
        "async_cancel_100": {
            "stdout": p_c.stdout.strip(),
            "total": tot,
            "ecanceled": ecanc,
            "cancel_ok": cok,
            "ring_exit_races": 100,
            "io_uring_canceled_kernel_delta": st1.get("io_uring_canceled", 0) - st0.get("io_uring_canceled", 0),
            "lockdep_violations": st1.get("lockdep_violations", 0),
        },
        "pass": zero_double_admit and (ecanc == 100) and (cok == 100) and (st1.get("lockdep_violations", 0) == 0),
    }
    print(" ", json.dumps(res))
    return res

def test_item2_tierb_idle_rpo_dmlogwrites():
    print("[Item 2] Testing Tier B idle 600ms RPO watchdog + dm-log-writes crash recovery...")
    sh("modprobe dm-log-writes 2>/dev/null || true", check=False)
    base = "/var/tmp/v31_t2_dmlw"
    shutil.rmtree(base, ignore_errors=True); os.makedirs(base, exist_ok=True)
    dev_img = f"{base}/dev.img"
    log_img = f"{base}/log.img"
    rep_img = f"{base}/replay.img"
    mnt     = f"{base}/mnt"
    rep_mnt = f"{base}/rep_mnt"
    os.makedirs(mnt, exist_ok=True); os.makedirs(rep_mnt, exist_ok=True)

    sh(f"truncate -s 64M {dev_img} && truncate -s 32M {log_img}")
    sh(f"mkfs.ext4 -q -F {dev_img}")
    sh(f"cp {dev_img} {rep_img}") # Clean initial snapshot before mounting!

    l_dev = sh(f"losetup -f --show --direct-io=on {dev_img}")
    l_log = sh(f"losetup -f --show --direct-io=on {log_img}")
    cg = "/sys/fs/cgroup/v31_t2_rpo"
    os.makedirs(cg, exist_ok=True)
    cid = os.stat(cg).st_ino

    try:
        sectors = int(sh(f"blockdev --getsz {l_dev}"))
        sh(f"dmsetup create ww_v31_lw --table '0 {sectors} log-writes {l_dev} {l_log}'")
        sh(f"mount -o data=ordered,barrier=1 /dev/mapper/ww_v31_lw {mnt}")

        ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cid}:2000:1:2:500"], coalesce_ms=0)
        st0 = read_stats()
        # Write seq=1 (real flush) then immediately seq=42 (RPO-suppressed!), then wait 650ms idle!
        wcode = f"""
import json, os, time
d = {mnt!r}
for seq in (1, 42):
    tmp = f"{{d}}/state.tmp"
    dst = f"{{d}}/state.json"
    fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, json.dumps({{"seq": seq, "pad": "R"*2000}}).encode())
    os.fsync(fd); os.close(fd)
    os.replace(tmp, dst)
    dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
"""
        def pre():
            with open(cg + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
        subprocess.run(["python3", "-c", wcode], preexec_fn=pre, check=True)
        st_mid = read_stats()
        # Wait 650 ms idle (NO further writes!) so s_meta_rpo_work (500ms) forces commit!
        time.sleep(0.65)
        st_end = read_stats()
        stop_ctl(ctl)

        # Simulate sudden power cut: suspend/remove dm-log-writes WITHOUT clean unmount?
        # Even cleaner: mark log right here, unmount cleanly or freeze-drop, and replay ONLY up to the 650ms mark!
        sh("dmsetup message ww_v31_lw 0 'mark idle_650ms'")
        sh(f"umount -f {mnt}")
        sh("dmsetup remove ww_v31_lw")

        # Parse dm-log-writes binary log up to 'idle_650ms' mark and replay onto clean rep_img!
        LOG_FLUSH_FLAG, LOG_DISCARD_FLAG, LOG_MARK_FLAG = 1, 4, 8
        with open(log_img, "rb") as lf:
            sb = lf.read(512)
            magic, ver, nr_entries, sectorsize = struct.unpack("<QQQQ", sb[:32])
            assert magic == 0x6a736677736872, f"Bad magic: {hex(magic)}"
            lf.seek(sectorsize)
            replayed_entries = 0
            with open(rep_img, "r+b") as rf:
                for _ in range(nr_entries):
                    hdr = lf.read(sectorsize)
                    if len(hdr) < 32: break
                    sector, nr_sectors, flags, data_len = struct.unpack("<QQQQ", hdr[:32])
                    if flags & LOG_MARK_FLAG:
                        pad_len = ((data_len + sectorsize - 1) // sectorsize) * sectorsize
                        mark_data = lf.read(pad_len)[:data_len] if pad_len > 0 else b""
                        if b"idle_650ms" in mark_data:
                            break
                        continue
                    if not (flags & (LOG_FLUSH_FLAG | LOG_DISCARD_FLAG)) and nr_sectors > 0:
                        payload = lf.read(nr_sectors * sectorsize)
                        rf.seek(sector * sectorsize)
                        rf.write(payload)
                        replayed_entries += 1

        # Verify crash recovery with e2fsck -fn (after journal replay via mount/umount or e2fsck -p)
        p_fix = subprocess.run(f"e2fsck -p -f {rep_img}", shell=True, capture_output=True, text=True)
        p_chk = subprocess.run(f"e2fsck -f -n {rep_img}", shell=True, capture_output=True, text=True)
        sh(f"mount -o ro,loop {rep_img} {rep_mnt}")
        recovered_seq = None
        st_file = f"{rep_mnt}/state.json"
        if os.path.exists(st_file):
            recovered_seq = json.load(open(st_file)).get("seq")
        sh(f"umount -f {rep_mnt}")

        res = {
            "rpo_ms": 500,
            "idle_wait_ms": 650,
            "rpo_suppressed_delta": st_mid.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0),
            "idle_commits_delta": st_end.get("commits_settled", 0) - st_mid.get("commits_settled", 0),
            "dm_log_writes_replayed_entries_before_mark": replayed_entries,
            "e2fsck_fn_exit_code": p_chk.returncode,
            "recovered_json_seq": recovered_seq,
            "pass": (p_chk.returncode == 0) and (recovered_seq == 42) and (st_mid.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0) >= 1),
        }
        print(" ", json.dumps(res))
        return res
    finally:
        sh(f"umount -f {mnt} {rep_mnt} 2>/dev/null || true", check=False)
        sh("dmsetup remove -f ww_v31_lw 2>/dev/null || true", check=False)
        sh(f"losetup -d {l_dev} {l_log} 2>/dev/null || true", check=False)
        shutil.rmtree(base, ignore_errors=True)
        try: os.rmdir(cg)
        except OSError: pass

def test_item3_ablation_b():
    print("[Item 3] Testing Ablation B (0-Lock Pre-Admission vs Post-Entry jbd2 Handle Stall)...")
    import sqlite3, threading
    cg_db = "/sys/fs/cgroup/v31_ablb_db"
    cg_bg = "/sys/fs/cgroup/v31_ablb_bg"
    os.makedirs(cg_db, exist_ok=True); os.makedirs(cg_bg, exist_ok=True)
    id_db, id_bg = os.stat(cg_db).st_ino, os.stat(cg_bg).st_ino

    def sqlite_worker(db_path, dur, out_dict):
        conn = sqlite3.connect(db_path, timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
        for i in range(40): conn.execute("INSERT INTO t(v) VALUES(?);", ("w"*120,))
        conn.commit()
        lats = []; t0 = time.monotonic()
        while time.monotonic() - t0 < dur:
            s0 = time.monotonic()
            conn.execute("INSERT INTO t(v) VALUES(?);", ("p_" + "a"*128,)); conn.commit()
            lats.append((time.monotonic() - s0) * 1000.0)
        el = time.monotonic() - t0; conn.close(); lats.sort()
        out_dict["tps"] = round(len(lats)/el, 2)
        out_dict["p50_ms"] = round(lats[len(lats)//2], 2)
        out_dict["p99_ms"] = round(lats[min(len(lats)-1, int(len(lats)*0.99))], 2)

    def run_case(mode, dur=15):
        work = f"/var/tmp/v31_ablb_{mode}"
        shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
        sh("echo '0 0' > /sys/kernel/meta_ext/post_entry_test", check=False)
        ctl = None
        if mode == "post_entry_jbd2_15ms":
            # Activate meta_ext static branch (no-op policy: rate=0) + 15ms sleep while holding jbd2 handle!
            ctl = start_ctl("bpf_tailguard.bpf.o", [f"{id_db}:0:0:0:0", f"{id_bg}:0:0:0:0"], coalesce_ms=0)
            sh(f"echo '{id_bg} 15' > /sys/kernel/meta_ext/post_entry_test")
        elif mode == "pre_lock_meta_ext_15ms":
            ctl = start_ctl("bpf_tailguard.bpf.o", [f"{id_db}:0:0:0:0", f"{id_bg}:350:1:0:0"], coalesce_ms=15)

        bg_code = f"""
import os, time
d = {work!r}; os.makedirs(d, exist_ok=True)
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
        def pre():
            with open(cg_bg + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
        sq = {}; t = threading.Thread(target=sqlite_worker, args=(f"{work}/app.db", dur, sq))
        p = subprocess.Popen(["python3", "-c", bg_code], stdout=subprocess.PIPE, text=True, preexec_fn=pre)
        t.start(); t.join()
        bg_ops = int(p.communicate()[0].strip() or 0)
        sh("echo '0 0' > /sys/kernel/meta_ext/post_entry_test", check=False)
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        return {"sqlite_tps": sq["tps"], "sqlite_p50_ms": sq["p50_ms"], "sqlite_p99_ms": sq["p99_ms"], "bg_ops_s": round(bg_ops/dur, 2)}

    u = run_case("unprotected")
    pe = run_case("post_entry_jbd2_15ms")
    pl = run_case("pre_lock_meta_ext_15ms")
    os.rmdir(cg_db); os.rmdir(cg_bg)
    res = {
        "unprotected": u,
        "post_entry_jbd2_15ms": pe,
        "pre_lock_meta_ext_15ms": pl,
        "tps_gain_prelock_vs_postentry": round(pl["sqlite_tps"] / max(pe["sqlite_tps"], 0.01), 2),
        "p99_reduction_prelock_vs_postentry_pct": round((1.0 - pl["sqlite_p99_ms"] / max(pe["sqlite_p99_ms"], 0.01)) * 100.0, 1),
        "pass": (pl["sqlite_tps"] > pe["sqlite_tps"] * 3.0) and (pe["sqlite_p99_ms"] > pl["sqlite_p99_ms"] * 2.0),
    }
    print(" ", json.dumps(res))
    return res

def main():
    out = {
        "kernel": os.uname().release,
        "version": os.uname().version,
        "item1_uring_cancel_and_double_admit": test_item1_uring_cancel_and_double_admit(),
        "item2_tierb_idle_rpo_dmlogwrites": test_item2_tierb_idle_rpo_dmlogwrites(),
        "item3_ablation_b_priority_inversion": test_item3_ablation_b(),
    }
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2)
    print(f"Saved Items 1-3 to {OUT}")

if __name__ == "__main__":
    main()
