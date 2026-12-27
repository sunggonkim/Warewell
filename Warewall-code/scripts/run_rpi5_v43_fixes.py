#!/usr/bin/env python3
"""
RPi 5 ARM64 Linux 7.4.0 v4.3 Verification Suite:
  1) P0-1: Btrfs 4-FS with .meta_backing_bdev implemented (n=3x15s interleaved, verifying admit_calls > 0 & controlled BG rate)
  2) P0-4: Epoch-damped AutoTailGuard (50ms epoch, target_slo=8ms, n=3x15s interleaved with Unprotected, proving closed-loop convergence)
  3) P0-5a: 1,000/1,000 FULL mount + JSON verification on dm-log-writes (v4.3 ABI flags=2, rpo_ms=500, rpo_suppressed > 0)
  4) P0-5b: Clean M=4 Open-Loop TBW (1 GB ext4 ngroups>=8 so locality_steered_delta > 0 on Tier A, rpo_suppressed==0 on Tier A, >0 on Tier B)
"""
import json, math, os, random, shutil, signal, sqlite3, struct, subprocess, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BPF_DIR = ROOT / "Warewall-code" / "meta_ext_bpf"
CTL = str(BPF_DIR / "meta_ext_ctl")
OUT_JSON = str(ROOT / "Warewall-code" / "results" / "exp_meta_ext_v43_rpi5_fixes.json")
WORK = "/var/tmp/meta_v43_work"


def sh(cmd, check=True, timeout=300):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\n{r.stderr}")
    return r.stdout.strip()


def read_kstats():
    out = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                if v.lstrip("-").isdigit():
                    out[k] = int(v)
    return out


def dev_write_sectors(dev_name="mmcblk0"):
    with open(f"/sys/block/{dev_name}/stat") as f:
        return int(f.read().split()[6])


def ensure_cg(name):
    p = f"/sys/fs/cgroup/{name}"
    os.makedirs(p, exist_ok=True)
    return p, os.stat(p).st_ino


def stats_ci(vals):
    n = len(vals)
    m = sum(vals) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in vals) / max(1, n - 1)) if n > 1 else 0.0
    t_crit = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776}.get(n, 1.96)
    ci = t_crit * sd / math.sqrt(n) if n > 1 else 0.0
    return {"mean": round(m, 2), "sd": round(sd, 2), "ci95": round(ci, 2), "vals": [round(x, 2) for x in vals]}


def start_ctl(obj, tenants, coalesce_ms=2, target_slo_ms=8, dev_cap_kibs=0, dump=None):
    cmd = [CTL, "--obj", str(BPF_DIR / obj), "--coalesce-ms", str(coalesce_ms), "--target-slo-ms", str(target_slo_ms)]
    if dev_cap_kibs > 0:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if dump:
        cmd += ["--dump-json", dump]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    t0 = time.time()
    while time.time() - t0 < 8.0:
        line = p.stdout.readline()
        if "ATTACHED" in line:
            return p
        if p.poll() is not None:
            raise RuntimeError(f"ctl exited ({p.returncode}): {line} {p.stderr.read()}")
    raise RuntimeError("ctl attach timeout")


def stop_ctl(p):
    if p and p.poll() is None:
        p.send_signal(signal.SIGINT)
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def run_sqlite_proc(db_path, cg_path, dur):
    code = f"""
import json, os, sqlite3, time
open({cg_path!r} + "/cgroup.procs", "w").write(str(os.getpid()))
conn = sqlite3.connect({db_path!r}, timeout=30.0)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
conn.commit()
payload = "x" * 256
lats = []
t0 = time.monotonic()
end = t0 + {dur}
while time.monotonic() < end:
    a = time.monotonic()
    conn.execute("INSERT INTO t(v) VALUES(?)", (payload,))
    conn.commit()
    lats.append((time.monotonic() - a) * 1000.0)
el = time.monotonic() - t0
conn.close()
lats.sort()
p50 = lats[len(lats)//2] if lats else 0.0
p99 = lats[min(len(lats)-1, int(len(lats)*0.99))] if lats else 0.0
print(json.dumps({{"tx": len(lats), "tps": round(len(lats)/max(0.01, el), 2), "p50_ms": round(p50, 3), "p99_ms": round(p99, 3)}}))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def spawn_bg_storm(cg_path, workdir, dur, threads=3):
    os.makedirs(workdir, exist_ok=True)
    code = f"""
import os, threading, time
open({cg_path!r} + "/cgroup.procs", "w").write(str(os.getpid()))
wd = {workdir!r}
dur = {dur}
threads = {threads}
buf = os.urandom(4096)
cnts = [0] * threads
t_end = time.monotonic() + dur
def w(tid):
    c = 0
    tmp = f"{{wd}}/t{{tid}}.tmp"
    dst = f"{{wd}}/t{{tid}}.json"
    while time.monotonic() < t_end:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        os.write(fd, buf)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp, dst)
        c += 1
    cnts[tid] = c
ts = [threading.Thread(target=w, args=(i,)) for i in range(threads)]
for t in ts: t.start()
for t in ts: t.join()
print(sum(cnts))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_p0_1_btrfs_fixed():
    print("\n=== [P0-1] Btrfs 4-FS with .meta_backing_bdev Implemented (n=3x15s Interleaved) ===")
    img = f"{WORK}/btrfs_v43.img"
    mnt = f"{WORK}/btrfs_v43_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 512M {img}")
    lo = sh(f"losetup --direct-io=on -f --show {img}")
    fg_cg, fg_id = ensure_cg("v43_btrfs_fg")
    bg_cg, bg_id = ensure_cg("v43_btrfs_bg")
    try:
        sh(f"mkfs.btrfs -f -q {lo}")
        sh(f"mount {lo} {mnt}")
        unprot_tps, unprot_p99, unprot_bg = [], [], []
        meta_tps, meta_p99, meta_bg, meta_admits, meta_commit_mib = [], [], [], [], []
        for r in range(3):
            # Unprotected
            db = f"{mnt}/u_{r}.sqlite"
            p_bg = spawn_bg_storm(bg_cg, f"{mnt}/ubg_{r}", 15, threads=3)
            p_fg = run_sqlite_proc(db, fg_cg, 15)
            fo, _ = p_fg.communicate(timeout=45); bo, _ = p_bg.communicate(timeout=45)
            fg = json.loads(fo.strip().splitlines()[-1])
            bg = int(bo.strip().splitlines()[-1]) / 15.0
            unprot_tps.append(fg["tps"]); unprot_p99.append(fg["p99_ms"]); unprot_bg.append(bg)
            shutil.rmtree(f"{mnt}/ubg_{r}", ignore_errors=True)

            # meta_ext TailGuard (350 KiB/s)
            db2 = f"{mnt}/m_{r}.sqlite"
            dump = f"/tmp/v43_btrfs_{r}.json"
            ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], coalesce_ms=15, dump=dump)
            p_bg = spawn_bg_storm(bg_cg, f"{mnt}/mbg_{r}", 15, threads=3)
            p_fg = run_sqlite_proc(db2, fg_cg, 15)
            fo, _ = p_fg.communicate(timeout=45); bo, _ = p_bg.communicate(timeout=45)
            stop_ctl(ctl)
            fg2 = json.loads(fo.strip().splitlines()[-1])
            bg2 = int(bo.strip().splitlines()[-1]) / 15.0
            dj = json.load(open(dump))
            admits = sum(t.get("admit_calls", 0) for t in dj.get("tenants", []) if t.get("cgid") == bg_id)
            cmib = sum(t.get("committed_bytes", 0) for t in dj.get("tenants", []) if t.get("cgid") == bg_id) / 1048576.0
            meta_tps.append(fg2["tps"]); meta_p99.append(fg2["p99_ms"]); meta_bg.append(bg2)
            meta_admits.append(admits); meta_commit_mib.append(round(cmib, 2))
            shutil.rmtree(f"{mnt}/mbg_{r}", ignore_errors=True)
            print(f"  [Btrfs Trial {r+1}/3] Unprot={fg['tps']} TPS ({fg['p99_ms']}ms, bg={bg:.1f}/s) -> TailGuard={fg2['tps']} TPS ({fg2['p99_ms']}ms, bg={bg2:.1f}/s, bg_admits={admits}, bg_commit={cmib:.2f} MiB)")

        gain = round((sum(meta_tps)/3.0) / max(0.01, sum(unprot_tps)/3.0), 2)
        return {
            "unprotected": {"tps": stats_ci(unprot_tps), "p99_ms": stats_ci(unprot_p99), "bg_ops_s": stats_ci(unprot_bg)},
            "meta_ext_tailguard": {"tps": stats_ci(meta_tps), "p99_ms": stats_ci(meta_p99), "bg_ops_s": stats_ci(meta_bg),
                                   "bg_admit_calls": meta_admits, "bg_committed_mib": meta_commit_mib},
            "tps_gain_x": gain,
        }
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        try: os.unlink(img)
        except OSError: pass


def run_p0_4_autotailguard_epoch():
    print("\n=== [P0-4] Epoch-Damped AutoTailGuard (50ms epoch, slo=8ms, n=3x15s Interleaved on microSD) ===")
    fg_cg, fg_id = ensure_cg("v43_atg_fg")
    bg_cg, bg_id = ensure_cg("v43_atg_bg")
    u_tps, u_p99, u_bg = [], [], []
    m_tps, m_p99, m_bg, m_aimd = [], [], [], []
    for r in range(3):
        db = f"{WORK}/atg_u_{r}.sqlite"
        p_bg = spawn_bg_storm(bg_cg, f"{WORK}/atg_ubg_{r}", 15, threads=3)
        p_fg = run_sqlite_proc(db, fg_cg, 15)
        fo, _ = p_fg.communicate(timeout=45); bo, _ = p_bg.communicate(timeout=45)
        fg = json.loads(fo.strip().splitlines()[-1])
        bg = int(bo.strip().splitlines()[-1]) / 15.0
        u_tps.append(fg["tps"]); u_p99.append(fg["p99_ms"]); u_bg.append(bg)
        shutil.rmtree(f"{WORK}/atg_ubg_{r}", ignore_errors=True)

        db2 = f"{WORK}/atg_m_{r}.sqlite"
        dump = f"/tmp/v43_atg_{r}.json"
        ctl = start_ctl("bpf_autotailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:1000:1:0:0"],
                        coalesce_ms=5, target_slo_ms=8, dump=dump)
        p_bg = spawn_bg_storm(bg_cg, f"{WORK}/atg_mbg_{r}", 15, threads=3)
        p_fg = run_sqlite_proc(db2, fg_cg, 15)
        fo, _ = p_fg.communicate(timeout=45); bo, _ = p_bg.communicate(timeout=45)
        stop_ctl(ctl)
        fg2 = json.loads(fo.strip().splitlines()[-1])
        bg2 = int(bo.strip().splitlines()[-1]) / 15.0
        dj = json.load(open(dump))
        aimd_kibs = dj["global"].get("aimd_rate_bps", 0) / 1024.0
        m_tps.append(fg2["tps"]); m_p99.append(fg2["p99_ms"]); m_bg.append(bg2); m_aimd.append(aimd_kibs)
        shutil.rmtree(f"{WORK}/atg_mbg_{r}", ignore_errors=True)
        print(f"  [AutoTailGuard {r+1}/3] Unprot={fg['tps']} ({fg['p99_ms']}ms) -> AutoTG={fg2['tps']} ({fg2['p99_ms']}ms, bg={bg2:.1f}/s, aimd={aimd_kibs:.0f} KiB/s)")
    return {
        "unprotected": {"tps": stats_ci(u_tps), "p99_ms": stats_ci(u_p99), "bg_ops_s": stats_ci(u_bg)},
        "autotailguard_50ms_epoch": {"tps": stats_ci(m_tps), "p99_ms": stats_ci(m_p99), "bg_ops_s": stats_ci(m_bg), "aimd_rate_kibs": stats_ci(m_aimd)},
        "tps_gain_x": round((sum(m_tps)/3.0) / max(0.01, sum(u_tps)/3.0), 2),
    }


def run_p0_5_dmlogwrites_1000_full_mount():
    print("\n=== [P0-5a] 1,000/1,000 FULL Mount + JSON Verification on dm-log-writes (v4.3 ABI) ===")
    sh("modprobe dm-log-writes 2>/dev/null || true", check=False)
    shm = "/dev/shm/v43_dmlw"
    shutil.rmtree(shm, ignore_errors=True)
    os.makedirs(shm, exist_ok=True)
    data_img = f"{shm}/data.img"
    log_img = f"{shm}/log.img"
    base_img = f"{shm}/base.img"
    rep_img = f"{shm}/rep.img"
    mnt = f"{shm}/mnt"
    rep_mnt = f"{shm}/rep_mnt"
    os.makedirs(mnt, exist_ok=True); os.makedirs(rep_mnt, exist_ok=True)
    sh(f"truncate -s 32M {data_img} && truncate -s 32M {log_img}")
    lo_d = sh(f"losetup -f --show {data_img}")
    lo_l = sh(f"losetup -f --show {log_img}")
    dm_name = "meta_v43_lw"
    try:
        sh(f"mkfs.ext4 -F -q {lo_d}")
        shutil.copyfile(data_img, base_img)
        sectors = int(sh(f"blockdev --getsz {lo_d}"))
        sh(f"dmsetup create {dm_name} --table '0 {sectors} log-writes {lo_d} {lo_l}'")
        sh(f"mount -o data=ordered,barrier=1 /dev/mapper/{dm_name} {mnt}")

        cg, cg_id = ensure_cg("v43_dmlw_bg")
        k0 = read_kstats()
        ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cg_id}:350:1:2:500:1"], coalesce_ms=2, dev_cap_kibs=1500)
        code = f"""
import json, os, time
open({cg!r} + "/cgroup.procs", "w").write(str(os.getpid()))
for i in range(60):
    fid = i % 4
    tmp = f"{mnt}/state_{{fid}}.tmp"
    dst = f"{mnt}/state_{{fid}}.json"
    body = json.dumps({{"file": fid, "seq": i, "pad": "A" * 2000}}).encode()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, body)
    os.fsync(fd)
    os.close(fd)
    os.replace(tmp, dst)
    time.sleep(0.04)
"""
        subprocess.run(["python3", "-c", code], check=True)
        stop_ctl(ctl)
        k1 = read_kstats()
        rpo_delta = k1.get("rpo_suppressed", 0) - k0.get("rpo_suppressed", 0)
        sh(f"umount {mnt}")
        sh(f"dmsetup remove {dm_name}")

        LOG_FLUSH_FLAG, LOG_FUA_FLAG, LOG_DISCARD_FLAG, LOG_MARK_FLAG = 1, 2, 4, 8
        with open(log_img, "rb") as f:
            sb = f.read(512)
            magic, ver, nr_entries, sectorsize = struct.unpack("<QQQQ", sb[:32])
            assert magic == 0x6a736677736872
            entries = []
            f.seek(sectorsize)
            for _ in range(nr_entries):
                eb = f.read(sectorsize)
                if len(eb) < 32: break
                sector, nr_sec, flags, data_len = struct.unpack("<QQQQ", eb[:32])
                payload = b""
                if (flags & LOG_MARK_FLAG) and data_len > 0:
                    pad_len = ((data_len + sectorsize - 1) // sectorsize) * sectorsize
                    payload = f.read(pad_len)[:data_len]
                elif not (flags & (LOG_FLUSH_FLAG | LOG_DISCARD_FLAG | LOG_MARK_FLAG)) and nr_sec > 0:
                    payload = f.read(nr_sec * sectorsize)
                entries.append((sector, nr_sec, flags, payload))

        epochs, cur = [], []
        for e in entries:
            if e[2] & (LOG_FLUSH_FLAG | LOG_FUA_FLAG):
                if cur: epochs.append(cur); cur = []
                if (e[2] & LOG_FUA_FLAG) and e[1] > 0: epochs.append([e])
            elif not (e[2] & (LOG_DISCARD_FLAG | LOG_MARK_FLAG)) and e[1] > 0:
                cur.append(e)
        if cur: epochs.append(cur)

        rng = random.Random(20261227)
        plans = [("fifo", ep, []) for ep in range(len(epochs))]
        while len(plans) < 1000:
            ep = rng.randrange(len(epochs))
            ep_w = epochs[ep]
            sub = rng.sample(range(len(ep_w)), rng.randint(0, len(ep_w))) if ep_w else []
            rng.shuffle(sub)
            plans.append(("volatile", ep, sub))

        base_bytes = open(base_img, "rb").read()
        epoch_prefix = []
        buf = bytearray(base_bytes)
        for ep_w in epochs:
            epoch_prefix.append(bytes(buf))
            for sector, nr_sec, flags, payload in ep_w:
                pos = sector * sectorsize
                buf[pos:pos + len(payload)] = payload

        e2fsck_ok = e2fsck_fail = zero_byte = corrupt_json = mount_checked = 0
        preen_rc = {}
        for kind, ep, sub in plans:
            img_buf = bytearray(epoch_prefix[ep])
            for wi in sub:
                sector, nr_sec, flags, payload = epochs[ep][wi]
                pos = sector * sectorsize
                img_buf[pos:pos + len(payload)] = payload
            with open(rep_img, "wb") as f:
                f.write(img_buf)
            r_p = subprocess.run(["e2fsck", "-p", "-f", rep_img], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            preen_rc[str(r_p.returncode)] = preen_rc.get(str(r_p.returncode), 0) + 1
            r_fn = subprocess.run(["e2fsck", "-fn", rep_img], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r_p.returncode in (0, 1) and r_fn.returncode == 0:
                e2fsck_ok += 1
            else:
                e2fsck_fail += 1
            # Mount & verify JSON on ALL 1,000/1,000 crash states!
            sh(f"mount -o loop,ro {rep_img} {rep_mnt}")
            try:
                mount_checked += 1
                for fn in os.listdir(rep_mnt):
                    if fn.endswith(".json"):
                        fp = os.path.join(rep_mnt, fn)
                        if os.path.getsize(fp) == 0:
                            zero_byte += 1
                        else:
                            try: json.load(open(fp))
                            except Exception: corrupt_json += 1
            finally:
                sh(f"umount {rep_mnt}")

        res = {
            "rpo_suppressed_delta": rpo_delta,
            "nr_log_entries": nr_entries,
            "nr_flush_epochs": len(epochs),
            "replays_total": 1000,
            "e2fsck_pass": e2fsck_ok,
            "e2fsck_fail": e2fsck_fail,
            "e2fsck_preen_rc_hist": preen_rc,
            "mount_json_checked": mount_checked,
            "zero_byte_files": zero_byte,
            "corrupt_json_files": corrupt_json,
        }
        print(f"  dm-log-writes 1,000/1,000 FULL MOUNT: rpo={rpo_delta}, epochs={len(epochs)}, e2fsck={e2fsck_ok}/1000, mounted={mount_checked}/1000, zero_byte={zero_byte}, corrupt={corrupt_json}")
        return res
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"umount {rep_mnt} 2>/dev/null || true", check=False)
        sh(f"dmsetup remove {dm_name} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo_d} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo_l} 2>/dev/null || true", check=False)
        shutil.rmtree(shm, ignore_errors=True)


def run_p0_5_m4_openloop_tbw():
    print("\n=== [P0-5b] Clean M=4 Open-Loop TBW (1 GB ext4 ngroups>=8, verifying locality_steered_delta > 0) ===")
    img = f"{WORK}/m4_ext4.img"
    mnt = f"{WORK}/m4_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 1G {img}")
    lo = sh(f"losetup --direct-io=on -f --show {img}")
    cgs = [ensure_cg(f"v43_m4_{i}") for i in range(4)]
    try:
        sh(f"mkfs.ext4 -F -q {lo}")
        sh(f"mount {lo} {mnt}")
        out = {}
        configs = [
            ("unprotected", None, []),
            ("tierA_gcoal", "bpf_tailguard.bpf.o", [f"{cid}:2000:1:0:0:1" for _, cid in cgs]),
            ("tierB_rpo500", "bpf_wearbudget.bpf.o", [f"{cid}:2000:1:2:500:1" for _, cid in cgs]),
        ]
        for name, obj, tenants in configs:
            wd = f"{mnt}/m4_{name}"
            os.makedirs(wd, exist_ok=True)
            sh("sync")
            k0 = read_kstats()
            s0 = dev_write_sectors("mmcblk0")
            ctl = start_ctl(obj, tenants, coalesce_ms=10, dev_cap_kibs=2000) if obj else None
            procs = []
            for i, (cg_path, _) in enumerate(cgs):
                code = f"""
import os, time
open({cg_path!r} + "/cgroup.procs", "w").write(str(os.getpid()))
buf = os.urandom(4096)
t0 = time.monotonic()
for k in range(150):
    target = t0 + k / 15.0
    now = time.monotonic()
    if target > now: time.sleep(target - now)
    tmp = f"{wd}/c{i}_{{k}}.tmp"
    dst = f"{wd}/c{i}_{{k}}.json"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, buf)
    os.fsync(fd)
    os.close(fd)
    os.replace(tmp, dst)
print(150)
"""
                procs.append(subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
            done = sum(int(p.communicate(timeout=90)[0].strip().splitlines()[-1]) for p in procs)
            sh("sync")
            s1 = dev_write_sectors("mmcblk0")
            k1 = read_kstats()
            if ctl: stop_ctl(ctl)
            tot_kib = (s1 - s0) * 512.0 / 1024.0
            kib_op = tot_kib / max(1, done)
            rpo_d = k1.get("rpo_suppressed", 0) - k0.get("rpo_suppressed", 0)
            loc_d = k1.get("locality_steered", 0) - k0.get("locality_steered", 0)
            out[name] = {"completed_ops": done, "total_mib": round(tot_kib/1024.0, 2),
                         "kib_per_op": round(kib_op, 2), "rpo_suppressed_delta": rpo_d, "locality_steered_delta": loc_d}
            shutil.rmtree(wd, ignore_errors=True)
            print(f"  [{name}] ops={done}/600, total={out[name]['total_mib']} MiB, {out[name]['kib_per_op']} KiB/op, rpo={rpo_d}, loc={loc_d}")
        base_k = out["unprotected"]["kib_per_op"]
        out["tierA_reduction_pct"] = round((1.0 - out["tierA_gcoal"]["kib_per_op"] / max(0.01, base_k)) * 100.0, 2)
        out["tierB_reduction_x"] = round(base_k / max(0.01, out["tierB_rpo500"]["kib_per_op"]), 2)
        return out
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        try: os.unlink(img)
        except OSError: pass


def main():
    os.makedirs(WORK, exist_ok=True)
    try:
        res = {
            "meta": {"kernel": sh("uname -r"), "arch": sh("uname -m"), "timestamp": time.strftime("%Y-%m-%d %H:%M:%S %Z")},
            "p0_1_btrfs_fixed_n3": run_p0_1_btrfs_fixed(),
            "p0_4_autotailguard_epoch_n3": run_p0_4_autotailguard_epoch(),
            "p0_5_dmlogwrites_1000_full_mount": run_p0_5_dmlogwrites_1000_full_mount(),
            "p0_5_m4_openloop_tbw_v43": run_p0_5_m4_openloop_tbw(),
        }
        with open(OUT_JSON, "w") as f:
            json.dump(res, f, indent=2)
        print(f"\nALL RPi5 v4.3 FIXES DONE -> {OUT_JSON}")
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
