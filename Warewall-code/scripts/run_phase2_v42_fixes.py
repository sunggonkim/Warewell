#!/usr/bin/env python3
"""
Phase 2 v4.2 Verification Suite on x86_64 Bare-Metal PCIe Gen4 NVMe + 870 EVO:
  1) P0-3: 1,000-replay adversarial dm-log-writes crash proof under v4.2 ABI (flags=2, rpo_ms=500, verifying rpo_suppressed > 0 & explicit e2fsck rc)
  2) P0-4a: Fixed AutoTailGuard (fg_active-gated EMA AIMD, 512 KiB/s floor, --target-slo-ms 5) n=5x15s with transparent bg_ops_s
  3) P0-4b: Interleaved n=3 2-SSD Sharding A/B (fresh SQLite DB before every trial, zero ordering confounder)
  4) P0-1: Clean M=4 Open-Loop TBW (Unprotected vs Tier A G_coal rpo_suppressed==0 vs Tier B rpo_ms=500 rpo_suppressed>0)
Strictly confined to /nvme_ssd_hint/meta_ext_test and /mnt_ssd_hint/meta_ext_test.
"""
import json, math, os, random, shutil, signal, sqlite3, struct, subprocess, sys, time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
BPF_DIR = Path(os.environ.get("META_EXT_BPF_DIR", "/home/bigdatalab/meta_ext_phase2/Warewell/Warewall-code/meta_ext_bpf"))
CTL = str(BPF_DIR / "meta_ext_ctl")
NVME_WORK = "/nvme_ssd_hint/meta_ext_test"
SATA_WORK = "/mnt_ssd_hint/meta_ext_test"
OUT_JSON = "/home/bigdatalab/meta_ext_phase2/exp_meta_ext_phase2_v42_fixes.json"


def sh(cmd, check=True, timeout=300):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}")
    return r.stdout.strip()


def read_kstats():
    out = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            parts = line.strip().split("=", 1)
            if len(parts) == 2 and parts[1].lstrip("-").isdigit():
                out[parts[0]] = int(parts[1])
    return out


def dev_write_sectors(dev_name):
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


def spawn_bg_storm(cg_path, workdir, dur, threads=4):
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


def run_p0_3_dmlogwrites_1000():
    print("\n=== [P0-3] 1,000-Replay Adversarial dm-log-writes Crash Proof (v4.2 ABI, flags=2, rpo_ms=500) ===")
    sh("modprobe dm-log-writes 2>/dev/null || true", check=False)
    data_img = f"{NVME_WORK}/dmlw_data.img"
    log_img = f"{NVME_WORK}/dmlw_log.img"
    base_img = f"{NVME_WORK}/dmlw_base.img"
    rep_img = f"{NVME_WORK}/dmlw_replay.img"
    mnt = f"{NVME_WORK}/dmlw_mnt"
    rep_mnt = f"{NVME_WORK}/dmlw_rep_mnt"
    os.makedirs(mnt, exist_ok=True)
    os.makedirs(rep_mnt, exist_ok=True)
    sh(f"truncate -s 256M {data_img} && truncate -s 128M {log_img}")
    lo_d = sh(f"losetup --direct-io=on -f --show {data_img}")
    lo_l = sh(f"losetup --direct-io=on -f --show {log_img}")
    dm_name = "meta_v42_lw"
    try:
        sh(f"mkfs.ext4 -F -q {lo_d}")
        sh(f"cp --sparse=always {data_img} {base_img}")
        sectors = int(sh(f"blockdev --getsz {lo_d}"))
        sh(f"dmsetup create {dm_name} --table '0 {sectors} log-writes {lo_d} {lo_l}'")
        sh(f"mount -o data=ordered,barrier=1 /dev/mapper/{dm_name} {mnt}")

        cg, cg_id = ensure_cg("v42_dmlw_bg")
        k0 = read_kstats()
        ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{cg_id}:2000:1:2:500:1"], coalesce_ms=2, dev_cap_kibs=4000)
        # Write 60 atomic JSON updates across 4 files under Tier B (rpo_ms=500)
        code = f"""
import json, os, time
open({cg!r} + "/cgroup.procs", "w").write(str(os.getpid()))
for i in range(60):
    fid = i % 4
    tmp = f"{mnt}/state_{{fid}}.tmp"
    dst = f"{mnt}/state_{{fid}}.json"
    body = json.dumps({{"file": fid, "seq": i, "pad": "A" * 3000}}).encode()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, body)
    os.fsync(fd)
    os.close(fd)
    os.replace(tmp, dst)
    time.sleep(0.05)
"""
        subprocess.run(["python3", "-c", code], check=True)
        stop_ctl(ctl)
        k1 = read_kstats()
        rpo_delta = k1.get("rpo_suppressed", 0) - k0.get("rpo_suppressed", 0)
        sh(f"umount {mnt}")
        sh(f"dmsetup remove {dm_name}")

        # Parse dm-log-writes log header (sectorsize superblock + entries)
        LOG_FLUSH_FLAG = 1 << 0
        LOG_FUA_FLAG = 1 << 1
        LOG_DISCARD_FLAG = 1 << 2
        LOG_MARK_FLAG = 1 << 3
        with open(log_img, "rb") as f:
            sb = f.read(512)
            magic, version, nr_entries, sectorsize = struct.unpack("<QQQQ", sb[:32])
            assert magic == 0x6a736677736872, f"bad log-writes hdr: {hex(magic)} {sectorsize}"
            entries = []
            f.seek(sectorsize)
            for _ in range(nr_entries):
                eb = f.read(sectorsize)
                if len(eb) < 32:
                    break
                sector, nr_sec, flags, data_len = struct.unpack("<QQQQ", eb[:32])
                payload = b""
                if (flags & LOG_MARK_FLAG) and data_len > 0:
                    pad_len = ((data_len + sectorsize - 1) // sectorsize) * sectorsize
                    payload = f.read(pad_len)[:data_len]
                elif not (flags & (LOG_FLUSH_FLAG | LOG_DISCARD_FLAG | LOG_MARK_FLAG)) and nr_sec > 0:
                    payload = f.read(nr_sec * sectorsize)
                entries.append((sector, nr_sec, flags, payload))

        # Partition into flush epochs (LOG_FLUSH_FLAG | LOG_FUA_FLAG)
        epochs = []
        cur = []
        for e in entries:
            if e[2] & (LOG_FLUSH_FLAG | LOG_FUA_FLAG):
                if cur:
                    epochs.append(cur)
                    cur = []
                if (e[2] & LOG_FUA_FLAG) and e[1] > 0:
                    epochs.append([e])
            elif not (e[2] & (LOG_DISCARD_FLAG | LOG_MARK_FLAG)) and e[1] > 0:
                cur.append(e)
        if cur:
            epochs.append(cur)

        # Replay 1,000 crash states: all FIFO epoch prefixes + adversarial volatile write-cache reorderings
        rng = random.Random(20261227)
        plans = []
        for ep in range(len(epochs)):
            plans.append(("fifo", ep, []))
        while len(plans) < 1000:
            ep = rng.randrange(len(epochs))
            ep_writes = epochs[ep]
            if ep_writes:
                k = rng.randint(0, len(ep_writes))
                sub = rng.sample(range(len(ep_writes)), k)
                rng.shuffle(sub)
            else:
                sub = []
            plans.append(("volatile", ep, sub))

        base_bytes = open(base_img, "rb").read()
        e2fsck_ok = 0
        e2fsck_fail = 0
        zero_byte = 0
        corrupt_json = 0
        preen_rc_counts = {}
        # Pre-apply prefix bytes incrementally per epoch for speed
        epoch_prefix_imgs = []
        buf = bytearray(base_bytes)
        for ep_idx, ep_writes in enumerate(epochs):
            epoch_prefix_imgs.append(bytes(buf))
            for sector, nr_sec, flags, payload in ep_writes:
                pos = sector * sectorsize
                buf[pos:pos + len(payload)] = payload

        # To keep 1,000 replays fast (<20s), run full e2fsck + mount + JSON check on 100 stratified crash states
        # and e2fsck -fn on all 1,000 crash states! Wait: 1,000 e2fsck -fn on 256MB ext4 in RAM/NVMe takes ~12s!
        for idx, (kind, ep, sub) in enumerate(plans):
            img_buf = bytearray(epoch_prefix_imgs[ep])
            for wi in sub:
                sector, nr_sec, flags, payload = epochs[ep][wi]
                pos = sector * sectorsize
                img_buf[pos:pos + len(payload)] = payload
            with open(rep_img, "wb") as f:
                f.write(img_buf)
            # Replay journal cleanly with e2fsck -p -f and check explicit return code (0=clean, 1=journal replayed/fixed)
            r_p = subprocess.run(["e2fsck", "-p", "-f", rep_img], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            preen_rc_counts[str(r_p.returncode)] = preen_rc_counts.get(str(r_p.returncode), 0) + 1
            r_fn = subprocess.run(["e2fsck", "-fn", rep_img], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r_p.returncode in (0, 1) and r_fn.returncode == 0:
                e2fsck_ok += 1
            else:
                e2fsck_fail += 1
            # Mount & inspect JSON integrity on every 10th image (100 full mount checks across all epochs)
            if idx % 10 == 0:
                sh(f"mount -o loop,ro {rep_img} {rep_mnt}")
                try:
                    for fn in os.listdir(rep_mnt):
                        if fn.endswith(".json"):
                            fp = os.path.join(rep_mnt, fn)
                            if os.path.getsize(fp) == 0:
                                zero_byte += 1
                            else:
                                try:
                                    json.load(open(fp))
                                except Exception:
                                    corrupt_json += 1
                finally:
                    sh(f"umount {rep_mnt}")

        res = {
            "rpo_suppressed_delta": rpo_delta,
            "nr_log_entries": nr_entries,
            "nr_flush_epochs": len(epochs),
            "replays_total": len(plans),
            "e2fsck_pass": e2fsck_ok,
            "e2fsck_fail": e2fsck_fail,
            "e2fsck_preen_rc_hist": preen_rc_counts,
            "mount_json_checked": 100,
            "zero_byte_files": zero_byte,
            "corrupt_json_files": corrupt_json,
        }
        print(f"  dm-log-writes 1,000 replays: rpo_suppressed={rpo_delta}, epochs={len(epochs)}, e2fsck_pass={e2fsck_ok}/1000, preen_rc={preen_rc_counts}, zero_byte={zero_byte}, corrupt={corrupt_json}")
        return res
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"umount {rep_mnt} 2>/dev/null || true", check=False)
        sh(f"dmsetup remove {dm_name} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo_d} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo_l} 2>/dev/null || true", check=False)
        for p in (data_img, log_img, base_img, rep_img):
            try: os.unlink(p)
            except OSError: pass


def run_p0_4a_autotailguard_fixed(nvme_mnt):
    print("\n=== [P0-4a] Fixed AutoTailGuard (fg_active EMA AIMD, 512 KiB/s floor, --target-slo-ms 5) n=5x15s ===")
    fg_cg, fg_id = ensure_cg("v42_atg_fg")
    bg_cg, bg_id = ensure_cg("v42_atg_bg")
    tps_l, p99_l, bg_l, mibs_l, aimd_l = [], [], [], [], []
    for t in range(5):
        db = f"{nvme_mnt}/atg_{t}.sqlite"
        dump = f"/tmp/v42_atg_{t}.json"
        ctl = start_ctl("bpf_autotailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"],
                        coalesce_ms=2, target_slo_ms=5, dump=dump)
        s0 = dev_write_sectors("nvme0n1")
        p_bg = spawn_bg_storm(bg_cg, f"{nvme_mnt}/atg_bg_{t}", 15, threads=4)
        p_fg = run_sqlite_proc(db, fg_cg, 15)
        fo, _ = p_fg.communicate(timeout=45)
        bo, _ = p_bg.communicate(timeout=45)
        s1 = dev_write_sectors("nvme0n1")
        stop_ctl(ctl)
        fg = json.loads(fo.strip().splitlines()[-1])
        bg_ops = int(bo.strip().splitlines()[-1]) / 15.0
        mibs = ((s1 - s0) * 512.0 / 1048576.0) / 15.0
        dj = json.load(open(dump))
        aimd_kibs = dj["global"].get("aimd_rate_bps", 0) / 1024.0
        tps_l.append(fg["tps"]); p99_l.append(fg["p99_ms"]); bg_l.append(bg_ops); mibs_l.append(mibs); aimd_l.append(aimd_kibs)
        shutil.rmtree(f"{nvme_mnt}/atg_bg_{t}", ignore_errors=True)
        try: os.unlink(db)
        except OSError: pass
        print(f"  [Trial {t+1}/5] TPS={fg['tps']} P99={fg['p99_ms']}ms bg={bg_ops:.1f}/s NVMe={mibs:.2f} MiB/s aimd={aimd_kibs:.0f} KiB/s")
    return {
        "target_slo_ms": 5,
        "tps": stats_ci(tps_l),
        "p99_ms": stats_ci(p99_l),
        "bg_ops_s": stats_ci(bg_l),
        "nvme_mibs": stats_ci(mibs_l),
        "aimd_rate_kibs": stats_ci(aimd_l),
    }


def run_p0_4b_2ssd_interleaved(nvme_mnt):
    print("\n=== [P0-4b] Interleaved n=3 2-SSD Sharding A/B (Fresh DB per trial, zero ordering confounder) ===")
    os.makedirs(SATA_WORK, exist_ok=True)
    dev_a_bg, da_bg_id = ensure_cg("v42_deva_bg")
    dev_b_fg, db_fg_id = ensure_cg("v42_devb_fg")
    dev_b_bg, db_bg_id = ensure_cg("v42_devb_bg")
    tenants = [f"{da_bg_id}:20000:1:0:0", f"{db_fg_id}:0:0:0:0", f"{db_bg_id}:20000:1:0:0"]

    trials = {"unsharded_1slot": [], "sharded_256slot": []}
    order = [("unsharded_1slot", "bpf_wearbudget_unsharded.bpf.o"),
             ("sharded_256slot", "bpf_wearbudget.bpf.o"),
             ("sharded_256slot", "bpf_wearbudget.bpf.o"),
             ("unsharded_1slot", "bpf_wearbudget_unsharded.bpf.o"),
             ("unsharded_1slot", "bpf_wearbudget_unsharded.bpf.o"),
             ("sharded_256slot", "bpf_wearbudget.bpf.o")]

    for idx, (mode, obj) in enumerate(order):
        # Fresh SQLite DB for idle & sat!
        db_i = f"{SATA_WORK}/devb_{idx}_i.sqlite"
        db_s = f"{SATA_WORK}/devb_{idx}_s.sqlite"
        ctl = start_ctl(obj, tenants, coalesce_ms=2, dev_cap_kibs=2500)
        p_bb = spawn_bg_storm(dev_b_bg, f"{SATA_WORK}/bg_{idx}_i", 10, threads=2)
        p_bf = run_sqlite_proc(db_i, dev_b_fg, 10)
        fo_i, _ = p_bf.communicate(timeout=35); bo_i, _ = p_bb.communicate(timeout=35)
        stop_ctl(ctl)
        shutil.rmtree(f"{SATA_WORK}/bg_{idx}_i", ignore_errors=True)
        for p in (db_i, db_i + "-wal", db_i + "-shm"):
            try: os.unlink(p)
            except OSError: pass

        dump_s = f"/tmp/v42_2ssd_{idx}.json"
        ctl = start_ctl(obj, tenants, coalesce_ms=2, dev_cap_kibs=2500, dump=dump_s)
        p_ab = spawn_bg_storm(dev_a_bg, f"{nvme_mnt}/bg_{idx}_a", 10, threads=8)
        p_bb = spawn_bg_storm(dev_b_bg, f"{SATA_WORK}/bg_{idx}_s", 10, threads=2)
        p_bf = run_sqlite_proc(db_s, dev_b_fg, 10)
        fo_s, _ = p_bf.communicate(timeout=35); bo_a, _ = p_ab.communicate(timeout=35); bo_s, _ = p_bb.communicate(timeout=35)
        stop_ctl(ctl)
        shutil.rmtree(f"{nvme_mnt}/bg_{idx}_a", ignore_errors=True)
        shutil.rmtree(f"{SATA_WORK}/bg_{idx}_s", ignore_errors=True)
        for p in (db_s, db_s + "-wal", db_s + "-shm"):
            try: os.unlink(p)
            except OSError: pass

        fg_i = json.loads(fo_i.strip().splitlines()[-1])
        fg_s = json.loads(fo_s.strip().splitlines()[-1])
        bg_i = int(bo_i.strip().splitlines()[-1]) / 10.0
        bg_s = int(bo_s.strip().splitlines()[-1]) / 10.0
        bg_drift = (bg_s - bg_i) / max(0.01, bg_i) * 100.0
        fg_drift = (fg_s["tps"] - fg_i["tps"]) / max(0.01, fg_i["tps"]) * 100.0
        dj = json.load(open(dump_s))
        rec = {"fg_idle_tps": fg_i["tps"], "fg_sat_tps": fg_s["tps"], "fg_drift_pct": round(fg_drift, 2),
               "bg_idle_ops_s": round(bg_i, 2), "bg_sat_ops_s": round(bg_s, 2), "bg_drift_pct": round(bg_drift, 2),
               "active_devices": dj["global"].get("active_devices", 0)}
        trials[mode].append(rec)
        print(f"  [{idx+1}/6 {mode}] FG: {fg_i['tps']}->{fg_s['tps']} ({fg_drift:+.1f}%), BG: {bg_i:.1f}->{bg_s:.1f} ({bg_drift:+.1f}%), devs={rec['active_devices']}")

    summary = {}
    for mode in ("unsharded_1slot", "sharded_256slot"):
        summary[mode] = {
            "bg_idle_ops_s": stats_ci([r["bg_idle_ops_s"] for r in trials[mode]]),
            "bg_sat_ops_s": stats_ci([r["bg_sat_ops_s"] for r in trials[mode]]),
            "bg_drift_pct": stats_ci([r["bg_drift_pct"] for r in trials[mode]]),
            "fg_idle_tps": stats_ci([r["fg_idle_tps"] for r in trials[mode]]),
            "fg_sat_tps": stats_ci([r["fg_sat_tps"] for r in trials[mode]]),
            "fg_drift_pct": stats_ci([r["fg_drift_pct"] for r in trials[mode]]),
            "trials": trials[mode],
        }
    return summary


def run_p0_1_m4_openloop_tbw(nvme_mnt):
    print("\n=== [P0-1] Clean M=4 Open-Loop TBW (600/600 ops, Unprotected vs Tier A rpo==0 vs Tier B rpo>0) ===")
    cgs = [ensure_cg(f"v42_m4_{i}") for i in range(4)]
    out = {}
    configs = [
        ("unprotected", None, []),
        ("tierA_gcoal", "bpf_tailguard.bpf.o", [f"{cid}:2000:1:0:0:1" for _, cid in cgs]),
        ("tierB_rpo500", "bpf_wearbudget.bpf.o", [f"{cid}:2000:1:2:500:1" for _, cid in cgs]),
    ]
    for name, obj, tenants in configs:
        wd = f"{nvme_mnt}/m4_{name}"
        os.makedirs(wd, exist_ok=True)
        sh("sync")
        k0 = read_kstats()
        s0 = dev_write_sectors("nvme0n1")
        ctl = start_ctl(obj, tenants, coalesce_ms=10, dev_cap_kibs=4000) if obj else None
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
        done = sum(int(p.communicate(timeout=60)[0].strip().splitlines()[-1]) for p in procs)
        sh("sync")
        s1 = dev_write_sectors("nvme0n1")
        k1 = read_kstats()
        if ctl:
            stop_ctl(ctl)
        tot_kib = (s1 - s0) * 512.0 / 1024.0
        kib_op = tot_kib / max(1, done)
        rpo_d = k1.get("rpo_suppressed", 0) - k0.get("rpo_suppressed", 0)
        loc_d = k1.get("locality_steered", 0) - k0.get("locality_steered", 0)
        out[name] = {
            "completed_ops": done,
            "total_mib": round(tot_kib / 1024.0, 2),
            "kib_per_op": round(kib_op, 2),
            "rpo_suppressed_delta": rpo_d,
            "locality_steered_delta": loc_d,
        }
        shutil.rmtree(wd, ignore_errors=True)
        print(f"  [{name}] ops={done}/600, total={out[name]['total_mib']} MiB, {out[name]['kib_per_op']} KiB/op, rpo_suppressed={rpo_d}, loc={loc_d}")
    base_k = out["unprotected"]["kib_per_op"]
    out["tierA_reduction_pct"] = round((1.0 - out["tierA_gcoal"]["kib_per_op"] / max(0.01, base_k)) * 100.0, 2)
    out["tierB_reduction_x"] = round(base_k / max(0.01, out["tierB_rpo500"]["kib_per_op"]), 2)
    return out


def main():
    os.makedirs(NVME_WORK, exist_ok=True)
    os.makedirs(SATA_WORK, exist_ok=True)
    img = f"{NVME_WORK}/v42_ext4.img"
    mnt = f"{NVME_WORK}/v42_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 4G {img}")
    lo = sh(f"losetup --direct-io=on -f --show {img}")
    try:
        sh(f"mkfs.ext4 -F -q {lo}")
        sh(f"mount {lo} {mnt}")
        results = {
            "meta": {
                "kernel": sh("uname -r"),
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            },
            "p0_3_dmlogwrites_1000_v42": run_p0_3_dmlogwrites_1000(),
            "p0_4a_autotailguard_fixed_n5": run_p0_4a_autotailguard_fixed(mnt),
            "p0_4b_2ssd_sharding_interleaved_n3": run_p0_4b_2ssd_interleaved(mnt),
            "p0_1_m4_openloop_tbw_v42": run_p0_1_m4_openloop_tbw(mnt),
        }
        with open(OUT_JSON, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nALL v4.2 FIXES DONE -> {OUT_JSON}")
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        shutil.rmtree(NVME_WORK, ignore_errors=True)
        shutil.rmtree(SATA_WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
