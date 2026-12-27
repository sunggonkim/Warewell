#!/usr/bin/env python3
"""
Phase 2 v4.1 Targeted Verification Suite on x86_64 Bare-Metal PCIe Gen4 NVMe:
  - P0-1: Fair 4-way 4x LVM dm-thin vs Shared ext4 + meta_ext (Uncapped, io.max iso-bg, TailGuard, WearBudget B)
  - P0-2: True A/B Sharded (256-slot linear-probed) vs Unsharded (1-slot) 2-SSD isolation measuring BG throughput on Device B
  - P1-4: 300s Unprotected NVMe Soak control baseline (5 x 60s windows)
Safe: strictly confined to /nvme_ssd_hint/meta_ext_test and /mnt_ssd_hint/meta_ext_test.
"""
import json, os, shutil, signal, sqlite3, subprocess, sys, time

BPF_DIR = "/home/bigdatalab/meta_ext_phase2/Warewell/Warewall-code/meta_ext_bpf"
CTL = f"{BPF_DIR}/meta_ext_ctl"
NVME_WORK = "/nvme_ssd_hint/meta_ext_test"
SATA_WORK = "/mnt_ssd_hint/meta_ext_test"
OUT_JSON = "/home/bigdatalab/meta_ext_phase2/exp_meta_ext_phase2_v41_fixes.json"


def sh(cmd, check=True, timeout=300):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}")
    return r.stdout.strip()


def mem_cached_kib():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("Cached:"):
                return int(line.split()[1])
    return 0


def dev_write_sectors(dev_name):
    with open(f"/sys/block/{dev_name}/stat") as f:
        return int(f.read().split()[6])


def ensure_cg(name):
    p = f"/sys/fs/cgroup/{name}"
    os.makedirs(p, exist_ok=True)
    return p, os.stat(p).st_ino


def set_iomax(cg, dev_maj_min, wiops=0, wbps=0):
    parts = [dev_maj_min]
    parts.append(f"wiops={wiops}" if wiops > 0 else "wiops=max")
    parts.append(f"wbps={wbps}" if wbps > 0 else "wbps=max")
    with open(f"{cg}/io.max", "w") as f:
        f.write(" ".join(parts) + "\n")


def start_ctl(obj, tenants, coalesce_ms=2, slo_ms=1, dev_cap_kibs=0, dump=None):
    cmd = [CTL, "--obj", f"{BPF_DIR}/{obj}", "--coalesce-ms", str(coalesce_ms), "--slo-ms", str(slo_ms)]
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
            raise RuntimeError(f"ctl exited: {line} {p.stderr.read()}")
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


def run_p0_1_dmthin_fair(nvme_mnt):
    print("\n=== [P0-1] Fair 4-Way 4x LVM dm-thin vs Shared ext4 + meta_ext ===")
    thin_img = f"{NVME_WORK}/dmthin_pv.img"
    sh(f"truncate -s 6G {thin_img}")
    lo = sh(f"losetup --direct-io=on -f --show {thin_img}")
    vg = "vg_meta_v41"
    res = {}
    try:
        sh(f"pvcreate -ff -y {lo}")
        sh(f"vgcreate {vg} {lo}")
        sh(f"lvcreate -L 5G -T {vg}/thinpool")
        mnts = []
        lv_maj_mins = []
        for i in range(4):
            sh(f"lvcreate -V 1G -T {vg}/thinpool -n vol{i}")
            sh(f"mkfs.ext4 -F -q /dev/{vg}/vol{i}")
            m = f"{NVME_WORK}/thin_m{i}"
            os.makedirs(m, exist_ok=True)
            sh(f"mount /dev/{vg}/vol{i} {m}")
            mnts.append(m)
            st = os.stat(os.path.realpath(f"/dev/{vg}/vol{i}"))
            lv_maj_mins.append(f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}")

        payload = os.urandom(64 * 1024 * 1024)
        for m in mnts:
            with open(f"{m}/base.bin", "wb") as f:
                f.write(payload)
        sh("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.3)
        c0 = mem_cached_kib()
        for m in mnts:
            with open(f"{m}/base.bin", "rb") as f:
                while f.read(1048576):
                    pass
        c1 = mem_cached_kib()
        dmthin_cache_mib = round((c1 - c0) / 1024.0, 2)

        with open(f"{nvme_mnt}/shared_base.bin", "wb") as f:
            f.write(payload)
        sh("sync && echo 3 > /proc/sys/vm/drop_caches")
        time.sleep(0.3)
        c2 = mem_cached_kib()
        for _ in range(4):
            with open(f"{nvme_mnt}/shared_base.bin", "rb") as f:
                while f.read(1048576):
                    pass
        c3 = mem_cached_kib()
        shared_cache_mib = round((c3 - c2) / 1024.0, 2)
        os.unlink(f"{nvme_mnt}/shared_base.bin")

        fg_cg, fg_id = ensure_cg("v41_thin_fg")
        bg_cg, bg_id = ensure_cg("v41_thin_bg")
        for mm in lv_maj_mins + ["259:0"]:
            try:
                set_iomax(bg_cg, mm, 0, 0)
            except Exception:
                pass

        # Config 1: dm-thin 4x Uncapped
        s0 = dev_write_sectors("nvme0n1")
        p_bgs = [spawn_bg_storm(bg_cg, f"{mnts[i]}/bg1", 20, threads=1) for i in range(1, 4)]
        p_fg = run_sqlite_proc(f"{mnts[0]}/fg1.sqlite", fg_cg, 20)
        fo, _ = p_fg.communicate(timeout=50)
        bg = sum(int(p.communicate(timeout=50)[0].strip().splitlines()[-1]) for p in p_bgs) / 20.0
        s1 = dev_write_sectors("nvme0n1")
        c1_res = {**json.loads(fo.strip().splitlines()[-1]), "bg_ops_s": round(bg, 1), "nvme_mibs": round(((s1 - s0) * 512.0 / 1048576.0) / 20.0, 2)}
        print(f"  [1] dmthin_4x_uncapped:       TPS={c1_res['tps']} P99={c1_res['p99_ms']}ms bg={c1_res['bg_ops_s']}/s NVMe={c1_res['nvme_mibs']} MiB/s")

        # Config 2: dm-thin 4x + cgroup v2 io.max (wiops=10 per LV -> ~30 bg ops/s iso-bg with TailGuard!)
        for mm in lv_maj_mins[1:]:
            set_iomax(bg_cg, mm, wiops=10)
        s0 = dev_write_sectors("nvme0n1")
        p_bgs = [spawn_bg_storm(bg_cg, f"{mnts[i]}/bg2", 20, threads=1) for i in range(1, 4)]
        p_fg = run_sqlite_proc(f"{mnts[0]}/fg2.sqlite", fg_cg, 20)
        fo, _ = p_fg.communicate(timeout=50)
        bg = sum(int(p.communicate(timeout=50)[0].strip().splitlines()[-1]) for p in p_bgs) / 20.0
        s1 = dev_write_sectors("nvme0n1")
        for mm in lv_maj_mins[1:]:
            set_iomax(bg_cg, mm, 0, 0)
        c2_res = {**json.loads(fo.strip().splitlines()[-1]), "bg_ops_s": round(bg, 1), "nvme_mibs": round(((s1 - s0) * 512.0 / 1048576.0) / 20.0, 2)}
        print(f"  [2] dmthin_4x_iomax_iso_bg:   TPS={c2_res['tps']} P99={c2_res['p99_ms']}ms bg={c2_res['bg_ops_s']}/s NVMe={c2_res['nvme_mibs']} MiB/s")

        # Config 3: Shared ext4 + meta_ext TailGuard (iso-bg ~30 ops/s)
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"], coalesce_ms=2)
        s0 = dev_write_sectors("nvme0n1")
        p_bgs = [spawn_bg_storm(bg_cg, f"{nvme_mnt}/sh_bg3_{i}", 20, threads=1) for i in range(1, 4)]
        p_fg = run_sqlite_proc(f"{nvme_mnt}/sh_fg3.sqlite", fg_cg, 20)
        fo, _ = p_fg.communicate(timeout=50)
        bg = sum(int(p.communicate(timeout=50)[0].strip().splitlines()[-1]) for p in p_bgs) / 20.0
        s1 = dev_write_sectors("nvme0n1")
        stop_ctl(ctl)
        c3_res = {**json.loads(fo.strip().splitlines()[-1]), "bg_ops_s": round(bg, 1), "nvme_mibs": round(((s1 - s0) * 512.0 / 1048576.0) / 20.0, 2)}
        print(f"  [3] shared_ext4_tailguard:    TPS={c3_res['tps']} P99={c3_res['p99_ms']}ms bg={c3_res['bg_ops_s']}/s NVMe={c3_res['nvme_mibs']} MiB/s")

        # Config 4: Shared ext4 + meta_ext WearBudget Tier B (rpo_ms=500, >150 bg ops/s exceeding uncapped dm-thin!)
        ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:2:500"], coalesce_ms=2, dev_cap_kibs=4000)
        s0 = dev_write_sectors("nvme0n1")
        p_bgs = [spawn_bg_storm(bg_cg, f"{nvme_mnt}/sh_bg4_{i}", 20, threads=1) for i in range(1, 4)]
        p_fg = run_sqlite_proc(f"{nvme_mnt}/sh_fg4.sqlite", fg_cg, 20)
        fo, _ = p_fg.communicate(timeout=50)
        bg = sum(int(p.communicate(timeout=50)[0].strip().splitlines()[-1]) for p in p_bgs) / 20.0
        s1 = dev_write_sectors("nvme0n1")
        stop_ctl(ctl)
        c4_res = {**json.loads(fo.strip().splitlines()[-1]), "bg_ops_s": round(bg, 1), "nvme_mibs": round(((s1 - s0) * 512.0 / 1048576.0) / 20.0, 2)}
        print(f"  [4] shared_ext4_wearbudget_B: TPS={c4_res['tps']} P99={c4_res['p99_ms']}ms bg={c4_res['bg_ops_s']}/s NVMe={c4_res['nvme_mibs']} MiB/s")

        res = {
            "dmthin_4x_cache_mib": dmthin_cache_mib,
            "shared_ext4_cache_mib": shared_cache_mib,
            "cache_inflation_x": round(dmthin_cache_mib / max(1.0, shared_cache_mib), 2),
            "dmthin_4x_uncapped": c1_res,
            "dmthin_4x_iomax_iso_bg": c2_res,
            "shared_ext4_tailguard": c3_res,
            "shared_ext4_wearbudget_B": c4_res,
        }
    finally:
        for i in range(4):
            sh(f"umount {NVME_WORK}/thin_m{i} 2>/dev/null || true", check=False)
            shutil.rmtree(f"{NVME_WORK}/thin_m{i}", ignore_errors=True)
        sh(f"vgremove -ff -y {vg} 2>/dev/null || true", check=False)
        sh(f"pvremove -ff -y {lo} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        try:
            os.unlink(thin_img)
        except OSError:
            pass
        for i in range(1, 4):
            shutil.rmtree(f"{nvme_mnt}/sh_bg3_{i}", ignore_errors=True)
            shutil.rmtree(f"{nvme_mnt}/sh_bg4_{i}", ignore_errors=True)
    return res


def run_p0_2_sharded_vs_unsharded(nvme_mnt):
    print("\n=== [P0-2] True A/B Sharded (256-slot) vs Unsharded (1-slot) 2-SSD Isolation ===")
    os.makedirs(SATA_WORK, exist_ok=True)
    dev_a_bg, da_bg_id = ensure_cg("v41_deva_bg")
    dev_b_fg, db_fg_id = ensure_cg("v41_devb_fg")
    dev_b_bg, db_bg_id = ensure_cg("v41_devb_bg")

    db_b = f"{SATA_WORK}/devb_v41.sqlite"
    c = sqlite3.connect(db_b)
    c.execute("PRAGMA journal_mode=WAL;"); c.execute("PRAGMA synchronous=FULL;")
    c.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    c.execute("INSERT INTO t(v) VALUES('init');"); c.commit(); c.close()

    # High per-tenant quota (20000 KiB/s) + tight device cap (2500 KiB/s) so global_state_map[].dev_tokens
    # is the active device-level rate limiter!
    tenants = [f"{da_bg_id}:20000:1:0:0", f"{db_fg_id}:0:0:0:0", f"{db_bg_id}:20000:1:0:0"]

    out = {}
    for mode, obj in [("unsharded_1slot", "bpf_wearbudget_unsharded.bpf.o"),
                      ("sharded_256slot", "bpf_wearbudget.bpf.o")]:
        dump_idle = f"/tmp/v41_{mode}_idle.json"
        ctl = start_ctl(obj, tenants, coalesce_ms=2, dev_cap_kibs=2500, dump=dump_idle)
        p_bb = spawn_bg_storm(dev_b_bg, f"{SATA_WORK}/bg_{mode}_idle", 15, threads=2)
        p_bf = run_sqlite_proc(db_b, dev_b_fg, 15)
        fo_i, _ = p_bf.communicate(timeout=45)
        bo_i, _ = p_bb.communicate(timeout=45)
        stop_ctl(ctl)
        shutil.rmtree(f"{SATA_WORK}/bg_{mode}_idle", ignore_errors=True)
        idle_fg = json.loads(fo_i.strip().splitlines()[-1])
        idle_bg_ops = round(int(bo_i.strip().splitlines()[-1]) / 15.0, 2)

        dump_sat = f"/tmp/v41_{mode}_sat.json"
        ctl = start_ctl(obj, tenants, coalesce_ms=2, dev_cap_kibs=2500, dump=dump_sat)
        p_ab = spawn_bg_storm(dev_a_bg, f"{nvme_mnt}/bg_{mode}_sat_a", 15, threads=8)
        p_bb = spawn_bg_storm(dev_b_bg, f"{SATA_WORK}/bg_{mode}_sat_b", 15, threads=2)
        p_bf = run_sqlite_proc(db_b, dev_b_fg, 15)
        fo_s, _ = p_bf.communicate(timeout=45)
        bo_a, _ = p_ab.communicate(timeout=45)
        bo_s, _ = p_bb.communicate(timeout=45)
        stop_ctl(ctl)
        shutil.rmtree(f"{nvme_mnt}/bg_{mode}_sat_a", ignore_errors=True)
        shutil.rmtree(f"{SATA_WORK}/bg_{mode}_sat_b", ignore_errors=True)
        sat_fg = json.loads(fo_s.strip().splitlines()[-1])
        sat_bg_ops = round(int(bo_s.strip().splitlines()[-1]) / 15.0, 2)
        a_bg_ops = round(int(bo_a.strip().splitlines()[-1]) / 15.0, 2)
        dj = json.load(open(dump_sat))

        bg_drift = round((sat_bg_ops - idle_bg_ops) / max(0.01, idle_bg_ops) * 100.0, 2)
        fg_drift = round((sat_fg["tps"] - idle_fg["tps"]) / max(0.01, idle_fg["tps"]) * 100.0, 2)
        out[mode] = {
            "dev_b_idle": {"fg": idle_fg, "bg_ops_s": idle_bg_ops},
            "dev_b_when_dev_a_saturated": {"fg": sat_fg, "bg_ops_s": sat_bg_ops, "dev_a_bg_ops_s": a_bg_ops},
            "dev_b_bg_drift_pct": bg_drift,
            "dev_b_fg_tps_drift_pct": fg_drift,
            "active_devices": dj["global"].get("active_devices", 0),
            "devices": dj.get("devices", []),
        }
        print(f"  [{mode}] Dev B BG: {idle_bg_ops} -> {sat_bg_ops} ops/s (drift={bg_drift}%), Dev B FG TPS: {idle_fg['tps']} -> {sat_fg['tps']} ({fg_drift}%), active_devs={out[mode]['active_devices']}")
    return out


def run_p1_4_unprotected_soak_300s(nvme_mnt):
    print("\n=== [P1-4] 300s Unprotected Gen4 NVMe Soak Control Baseline (5 x 60s windows) ===")
    fg_cg, _ = ensure_cg("v41_soak_fg")
    bg_cg, _ = ensure_cg("v41_soak_bg")
    db = f"{nvme_mnt}/soak_unprot.sqlite"
    c = sqlite3.connect(db)
    c.execute("PRAGMA journal_mode=WAL;"); c.execute("PRAGMA synchronous=FULL;")
    c.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    c.execute("INSERT INTO t(v) VALUES('init');"); c.commit(); c.close()

    windows = []
    tot_tx = 0
    tot_bg = 0
    s_start = dev_write_sectors("nvme0n1")
    for w in range(5):
        s0 = dev_write_sectors("nvme0n1")
        p_bg = spawn_bg_storm(bg_cg, f"{nvme_mnt}/soak_unprot_bg", 60, threads=4)
        p_fg = run_sqlite_proc(db, fg_cg, 60)
        fo, _ = p_fg.communicate(timeout=90)
        bo, _ = p_bg.communicate(timeout=90)
        s1 = dev_write_sectors("nvme0n1")
        fg = json.loads(fo.strip().splitlines()[-1])
        bg_ops = int(bo.strip().splitlines()[-1])
        mibs = round(((s1 - s0) * 512.0 / 1048576.0) / 60.0, 2)
        tot_tx += fg["tx"]
        tot_bg += bg_ops
        w_rec = {"window": w + 1, **fg, "bg_ops_s": round(bg_ops / 60.0, 1), "nvme_mibs": mibs}
        windows.append(w_rec)
        print(f"  [Window {w+1}/5] TPS={fg['tps']} P99={fg['p99_ms']}ms bg={w_rec['bg_ops_s']}/s NVMe={mibs} MiB/s")
    s_end = dev_write_sectors("nvme0n1")
    tot_gib = round(((s_end - s_start) * 512.0) / (1024.0 ** 3), 4)
    avg_tps = round(tot_tx / 300.0, 2)
    avg_p99 = round(sum(w["p99_ms"] for w in windows) / len(windows), 3)
    avg_mibs = round(((s_end - s_start) * 512.0 / 1048576.0) / 300.0, 2)
    shutil.rmtree(f"{nvme_mnt}/soak_unprot_bg", ignore_errors=True)
    return {
        "duration_s": 300,
        "total_tx": tot_tx,
        "avg_tps": avg_tps,
        "avg_p99_ms": avg_p99,
        "avg_bg_ops_s": round(tot_bg / 300.0, 1),
        "avg_nvme_mibs": avg_mibs,
        "total_nvme_gib": tot_gib,
        "windows": windows,
    }


def main():
    os.makedirs(NVME_WORK, exist_ok=True)
    os.makedirs(SATA_WORK, exist_ok=True)
    img = f"{NVME_WORK}/v41_ext4.img"
    mnt = f"{NVME_WORK}/v41_mnt"
    os.makedirs(mnt, exist_ok=True)
    sh(f"truncate -s 4G {img}")
    lo = sh(f"losetup --direct-io=on -f --show {img}")
    try:
        sh(f"mkfs.ext4 -F -q {lo}")
        sh(f"mount {lo} {mnt}")
        results = {
            "meta": {
                "kernel": sh("uname -r"),
                "device_a": f"PM9A1 Gen4 NVMe (--direct-io=on ext4 via {lo})",
                "device_b": "Samsung 870 EVO SATA SSD (native ext4 /dev/sda)",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            }
        }
        results["p0_1_dmthin_fair_4way"] = run_p0_1_dmthin_fair(mnt)
        results["p0_2_sharded_vs_unsharded_2ssd"] = run_p0_2_sharded_vs_unsharded(mnt)
        results["p1_4_unprotected_soak_300s"] = run_p1_4_unprotected_soak_300s(mnt)
        with open(OUT_JSON, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nALL DONE -> {OUT_JSON}")
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {lo} 2>/dev/null || true", check=False)
        shutil.rmtree(NVME_WORK, ignore_errors=True)
        shutil.rmtree(SATA_WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
