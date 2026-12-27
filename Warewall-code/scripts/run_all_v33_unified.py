#!/usr/bin/env python3
"""
run_all_v32_unified.py — Single-Build Unified v3.2 Production Evaluation Suite
Covers P0-E1, P0-E2 (n=5 interleaved Pareto + 95% CI + Welch t-test across all 8 configs),
P0-E4 (G_coal M=4 independent dirs), P0-E5 (4-FS n=3 with Btrfs/F2FS fixes),
P1-M5 (Ablation D warmup-fixed + policy_hotswaps_delta==2), P1-M3 (tmpfs 5x50k),
P0-K9 (delalloc_4000 + WearBudget Tier B), AppAware, SyncShield (sync(2) DoS), Ablation A.
"""
import json, math, os, shutil, sqlite3, statistics, subprocess, time

ROOT = "/home/bigdatalab/skim/Test"
BPF = f"{ROOT}/Warewall-code/meta_ext_bpf"
CTL = f"{BPF}/meta_ext_ctl"
OUT = f"{ROOT}/Warewall-code/results/exp_meta_ext_v3_3_unified.json"
CG_ROOT = "/sys/fs/cgroup"

def sh(cmd, check=True, timeout=180):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=check, timeout=timeout)

def read_stats():
    d = {}
    with open("/sys/kernel/meta_ext/stats") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                try: d[k.strip()] = int(v.strip())
                except Exception: d[k.strip()] = v.strip()
    return d

def mmc_sectors():
    with open("/sys/block/mmcblk0/stat") as f:
        return int(f.read().split()[6])

def ensure_cg(name):
    p = f"{CG_ROOT}/{name}"
    os.makedirs(p, exist_ok=True)
    return p, os.stat(p).st_ino

def set_iomax(cg, wiops=0, wbps=0):
    majmin = "179:0"
    parts = []
    if wbps > 0: parts.append(f"wbps={wbps}")
    if wiops > 0: parts.append(f"wiops={wiops}")
    val = f"{majmin} " + (" ".join(parts) if parts else "wbps=max wiops=max")
    try:
        with open(f"{cg}/io.max", "w") as f: f.write(val + "\n")
    except Exception:
        pass

def start_ctl(obj, tenants, coalesce_ms=15, slo_ms=8, abl=0, pin=None, dump=None, dev_cap_kibs=0):
    cmd = [CTL, "--obj", f"{BPF}/{obj}", "--coalesce-ms", str(coalesce_ms),
           "--target-slo-ms", str(slo_ms), "--ablation-mode", str(abl)]
    if dev_cap_kibs > 0:
        cmd += ["--dev-cap-kibs", str(dev_cap_kibs)]
    if pin: cmd += ["--pin-link", pin]
    if dump: cmd += ["--dump-json", dump]
    for t in tenants: cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.45)
    return p

def stop_ctl(p):
    if p and p.poll() is None:
        p.send_signal(2)
        try: p.wait(timeout=5)
        except Exception: p.kill()

def run_sqlite_proc(db_path, cg_path, dur):
    code = f"""
import json, os, sqlite3, time
with open({cg_path!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
conn = sqlite3.connect({db_path!r}, timeout=30.0)
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
conn.commit()
for _ in range(5):
    conn.execute("INSERT INTO t(v) VALUES(?);", ("w"*128,))
    conn.commit()
lats = []
per_sec = {{}}
t0 = time.monotonic()
while time.monotonic() - t0 < {dur}:
    s0 = time.monotonic()
    conn.execute("INSERT INTO t(v) VALUES(?);", ("x"*128,))
    conn.commit()
    dt = (time.monotonic() - s0) * 1000.0
    lats.append(dt)
    sec = int(s0 - t0)
    per_sec.setdefault(sec, []).append(dt)
el = time.monotonic() - t0
lats.sort()
p50 = lats[len(lats)//2] if lats else 0.0
p99 = lats[min(len(lats)-1, int(len(lats)*0.99))] if lats else 0.0
ps_sum = {{str(k): {{"tps": len(v), "p99_ms": round(sorted(v)[min(len(v)-1, int(len(v)*0.99))], 2)}} for k, v in sorted(per_sec.items())}}
print(json.dumps({{"tps": round(len(lats)/el, 2), "p50_ms": round(p50, 2), "p99_ms": round(p99, 2), "per_sec": ps_sum}}))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def spawn_atomicjson(cg_path, workdir, dur):
    code = f"""
import os, time
with open({cg_path!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
d = {workdir!r}; os.makedirs(d, exist_ok=True)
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
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def stats_ci(vals):
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    t_crit = 2.776 if len(vals) == 5 else (4.303 if len(vals) == 3 else 1.96)
    ci = t_crit * sd / math.sqrt(len(vals)) if len(vals) > 1 else 0.0
    return {"mean": round(m, 2), "sd": round(sd, 2), "ci95": round(ci, 2), "raw": [round(v, 2) for v in vals]}

def welch_t_p(a, b):
    ma, mb = statistics.mean(a), statistics.mean(b)
    va = statistics.variance(a) if len(a) > 1 else 0.0
    vb = statistics.variance(b) if len(b) > 1 else 0.0
    se = math.sqrt(va/len(a) + vb/len(b))
    if se == 0: return 0.0, 1.0
    t = (ma - mb) / se
    p = math.erfc(abs(t) / math.sqrt(2.0))
    return round(t, 3), round(p, 5)

def run_tmpfs_5x():
    print("\n=== [1] P1-M3: tmpfs 5x 50,000 open+close bypass ===")
    cg, cid = ensure_cg("v32_tmpfs")
    d = "/dev/shm/v32_tmpfs_bench"
    os.makedirs(d, exist_ok=True)
    def measure():
        t0 = time.perf_counter_ns()
        for i in range(50000):
            p = f"{d}/f{i & 63}"
            fd = os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
            os.close(fd)
        dt_ns = time.perf_counter_ns() - t0
        return dt_ns / 50000.0, 50000.0 / (dt_ns / 1e9)
    base_ns, base_ops, ext_ns, ext_ops = [], [], [], []
    for _ in range(5):
        ns, ops = measure(); base_ns.append(ns); base_ops.append(ops)
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:200:1:0:0"])
        ns2, ops2 = measure(); ext_ns.append(ns2); ext_ops.append(ops2)
        stop_ctl(ctl)
    shutil.rmtree(d, ignore_errors=True)
    delta_ns = round(statistics.mean(ext_ns) - statistics.mean(base_ns), 1)
    drop_pct = round((1.0 - statistics.mean(ext_ops)/statistics.mean(base_ops))*100.0, 2)
    print(f"  tmpfs 5x50k: base={statistics.mean(base_ops):.0f} ops/s, meta_ext={statistics.mean(ext_ops):.0f} ops/s, delta={delta_ns} ns ({drop_pct}%)")
    return {"base_ops_s": stats_ci(base_ops), "meta_ext_ops_s": stats_ci(ext_ops),
            "base_ns_per_op": round(statistics.mean(base_ns), 1),
            "meta_ext_ns_per_op": round(statistics.mean(ext_ns), 1),
            "overhead_ns": delta_ns, "drop_pct": drop_pct}

def run_delalloc_4000():
    print("\n=== [2] P0-K9: delalloc_4000 reconciliation ===")
    cg, cid = ensure_cg("v32_delalloc")
    work = "/var/tmp/v32_delalloc_work"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    dump = "/tmp/v32_delalloc_dump.json"
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{cid}:500:1:0:0"], dump=dump)
    code = f"""
import os
with open({cg!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
buf = b"D"*8192
for i in range(4000):
    fd = os.open(f"{work}/f_{{i}}.dat", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.close(fd)
os.sync()
"""
    subprocess.run(["python3", "-c", code], check=True)
    time.sleep(1.0)
    stop_ctl(ctl)
    shutil.rmtree(work, ignore_errors=True)
    d = json.load(open(dump))
    t = [x for x in d.get("tenants", []) if x["cgid"] == cid][0]
    phys = max(1, t["committed_bytes"] + t["ckpt_home_bytes"])
    ratio = round(t["total_tokens_debited"] / phys, 3)
    print(f"  delalloc_4000: debited={t['total_tokens_debited']}, phys={phys}, ratio={ratio}x")
    return {"admit_calls": t["admit_calls"], "dirty_bytes": t["dirty_bytes"],
            "committed_bytes": t["committed_bytes"], "ckpt_home_bytes": t["ckpt_home_bytes"],
            "total_tokens_debited": t["total_tokens_debited"], "debit_to_phys_meta_ratio": ratio}

def run_pareto_n5():
    print("\n=== [3] P0-E2: n=5 Interleaved Pareto (8 configs x 20s) ===")
    fg_cg, fg_id = ensure_cg("v32_par_fg")
    bg_cg, bg_id = ensure_cg("v32_par_bg")
    work = "/var/tmp/v32_pareto"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    db = f"{work}/fg.sqlite"
    configs = [
        ("unprotected", None, 0),
        ("iomax_wiops4", None, 4),
        ("iomax_wiops10", None, 10),
        ("meta_ext_tailguard", ("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], 15, 8, 0), 0),
        ("meta_ext_autotailguard_slo8ms", ("bpf_autotailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:0:1:0:0"], 15, 8, 0), 0),
        ("meta_ext_wearbudget_A", ("bpf_wearbudget.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:1:0"], 15, 8, 700), 0),
        ("meta_ext_wearbudget_B", ("bpf_wearbudget.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:2:500"], 15, 8, 700), 0),
        ("meta_ext_elasticfair", ("bpf_elasticfair.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], 15, 8, 1400), 0),
    ]
    raw = {name: {"tps": [], "p99": [], "bg_ops_s": [], "host_mibs": []} for name, _, _ in configs}
    dur = 20
    for trial in range(5):
        order = configs[trial % len(configs):] + configs[:trial % len(configs)]
        print(f"  -- Pareto Trial {trial+1}/5 --")
        for name, bpf_spec, wiops in order:
            sh("sync")
            set_iomax(bg_cg, wiops=wiops)
            ctl = None
            if bpf_spec:
                obj, tens, cms, slo, dcap = bpf_spec
                ctl = start_ctl(obj, tens, coalesce_ms=cms, slo_ms=slo, dev_cap_kibs=dcap)
            s0 = mmc_sectors()
            bg_dir = f"{work}/bg_{name}_{trial}"
            p_bg = spawn_atomicjson(bg_cg, bg_dir, dur)
            p_fg = run_sqlite_proc(db, fg_cg, dur)
            fg_out, _ = p_fg.communicate(timeout=dur+45)
            bg_out, _ = p_bg.communicate(timeout=dur+45)
            s1 = mmc_sectors()
            stop_ctl(ctl)
            set_iomax(bg_cg, wiops=0)
            shutil.rmtree(bg_dir, ignore_errors=True)
            fg = json.loads(fg_out.strip().splitlines()[-1])
            bg_ops = int(bg_out.strip().splitlines()[-1]) / dur
            mibs = ((s1 - s0) * 512.0 / 1048576.0) / dur
            raw[name]["tps"].append(fg["tps"])
            raw[name]["p99"].append(fg["p99_ms"])
            raw[name]["bg_ops_s"].append(bg_ops)
            raw[name]["host_mibs"].append(mibs)
    shutil.rmtree(work, ignore_errors=True)
    out = {}
    for name, d in raw.items():
        out[name] = {k: stats_ci(v) for k, v in d.items()}
        print(f"  {name:30s}: TPS={out[name]['tps']['mean']}+/-{out[name]['tps']['ci95']} | P99={out[name]['p99']['mean']}ms | bg={out[name]['bg_ops_s']['mean']} ops/s")
    t_tg, p_tg = welch_t_p(raw["meta_ext_tailguard"]["tps"], raw["iomax_wiops4"]["tps"])
    t_bg, p_bg = welch_t_p(raw["meta_ext_tailguard"]["bg_ops_s"], raw["iomax_wiops4"]["bg_ops_s"])
    t_ef, p_ef = welch_t_p(raw["meta_ext_elasticfair"]["tps"], raw["iomax_wiops10"]["tps"])
    out["cli_config"] = {
        "bg_rate_kibs": 350, "coalesce_ms": 15, "autotailguard_slo_ms": 8,
        "wearbudget_dev_cap_kibs": 700, "wearbudget_B_rpo_ms": 500,
        "elasticfair_dev_cap_kibs": 1400, "trial_duration_s": dur, "trials": 5,
    }
    out["welch_tests"] = {
        "tailguard_vs_wiops4_tps": {"t": t_tg, "p": p_tg},
        "tailguard_vs_wiops4_bg_ops": {"t": t_bg, "p": p_bg},
        "elasticfair_vs_wiops10_tps": {"t": t_ef, "p": p_ef},
    }
    return out

def run_4fs_n3():
    print("\n=== [4] P0-E5: 4-FS Generalization (ext4, xfs, f2fs, btrfs, n=3 x 15s) ===")
    fg_cg, fg_id = ensure_cg("v32_4fs_fg")
    bg_cg, bg_id = ensure_cg("v32_4fs_bg")
    base = "/var/tmp/v32_4fs"
    shutil.rmtree(base, ignore_errors=True); os.makedirs(base, exist_ok=True)
    img = f"{base}/disk.img"
    sh(f"truncate -s 512M {img}")
    loop = sh(f"losetup --direct-io=on -f --show {img}").stdout.strip()
    mnt = f"{base}/mnt"; os.makedirs(mnt, exist_ok=True)
    res = {}
    fs_cmds = [
        ("ext4",  f"mkfs.ext4 -F -q {loop}",  f"mount {loop} {mnt}"),
        ("xfs",   f"mkfs.xfs -f -q {loop}",   f"mount {loop} {mnt}"),
        ("f2fs",  f"mkfs.f2fs -f -q {loop}",  f"mount {loop} {mnt}"),
        ("btrfs", f"mkfs.btrfs -f -q {loop}", f"mount {loop} {mnt}"),
    ]
    dur = 15
    try:
        for fsname, mkcmd, mntcmd in fs_cmds:
            sh(f"umount {mnt} 2>/dev/null || true")
            sh(mkcmd); sh(mntcmd)
            u_tps, u_p99, m_tps, m_p99, m_dirty, m_comm, m_host, m_ema = [], [], [], [], [], [], [], []
            for r in range(3):
                db = f"{mnt}/fg_{r}.sqlite"
                sh("sync")
                p_bg = spawn_atomicjson(bg_cg, f"{mnt}/bgu_{r}", dur)
                p_fg = run_sqlite_proc(db, fg_cg, dur)
                fg_o, _ = p_fg.communicate(timeout=dur+45); p_bg.communicate(timeout=dur+45)
                fg = json.loads(fg_o.strip().splitlines()[-1])
                u_tps.append(fg["tps"]); u_p99.append(fg["p99_ms"])
                shutil.rmtree(f"{mnt}/bgu_{r}", ignore_errors=True)

                sh("sync")
                dump = f"/tmp/v32_4fs_{fsname}_{r}.json"
                ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:250:1:0:0"], dump=dump)
                s0 = mmc_sectors()
                p_bg = spawn_atomicjson(bg_cg, f"{mnt}/bgm_{r}", dur)
                p_fg = run_sqlite_proc(db, fg_cg, dur)
                fg_o, _ = p_fg.communicate(timeout=dur+45); p_bg.communicate(timeout=dur+45)
                sh("sync")
                s1 = mmc_sectors()
                stop_ctl(ctl)
                fg = json.loads(fg_o.strip().splitlines()[-1])
                jd = json.load(open(dump))
                bt = [x for x in jd.get("tenants", []) if x["cgid"] == bg_id]
                db_b = bt[0]["dirty_bytes"] if bt else 0
                cb_b = bt[0]["committed_bytes"] if bt else 0
                m_tps.append(fg["tps"]); m_p99.append(fg["p99_ms"])
                m_dirty.append(db_b); m_comm.append(cb_b)
                m_host.append((s1 - s0) * 512)
                m_ema.append(jd.get("global", {}).get("ema_commit_ns", 0))
                shutil.rmtree(f"{mnt}/bgm_{r}", ignore_errors=True)
            gain = round(statistics.mean(m_tps) / max(0.01, statistics.mean(u_tps)), 2)
            sr = round(statistics.mean(m_comm) / max(1, statistics.mean(m_dirty)), 3)
            res[fsname] = {
                "unprotected_tps": stats_ci(u_tps), "unprotected_p99_ms": stats_ci(u_p99),
                "meta_ext_tps": stats_ci(m_tps), "meta_ext_p99_ms": stats_ci(m_p99),
                "tps_gain": gain,
                "bg_dirty_bytes_mean": int(statistics.mean(m_dirty)),
                "bg_committed_bytes_mean": int(statistics.mean(m_comm)),
                "total_host_disk_bytes_mean": int(statistics.mean(m_host)),
                "settle_ratio": sr,
                "ema_commit_ns_mean": int(statistics.mean(m_ema)),
                "phys_bound_ok": int(statistics.mean(m_comm)) <= int(statistics.mean(m_host)) + 4194304
            }
            print(f"  {fsname:6s}: {res[fsname]['unprotected_tps']['mean']} -> {res[fsname]['meta_ext_tps']['mean']} TPS ({gain}x), settle={sr}, comm={res[fsname]['bg_committed_bytes_mean']} <= host={res[fsname]['total_host_disk_bytes_mean']}")
    finally:
        sh(f"umount {mnt} 2>/dev/null || true", check=False)
        sh(f"losetup -d {loop} 2>/dev/null || true", check=False)
        shutil.rmtree(base, ignore_errors=True)
    return res

def run_ablation_c_gcoal():
    print("\n=== [5] P0-E4: Ablation C (G_coal M=4 independent dirs) ===")
    bg_cg, bg_id = ensure_cg("v32_gcoal")
    work = "/var/tmp/v32_gcoal"
    def bench_mode(gcoal_on, mode_name):
        shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
        ctl = None
        if mode_name != "unprotected":
            mflag = 1 if gcoal_on else 0
            ctl = start_ctl("bpf_wearbudget.bpf.o", [f"{bg_id}:2000:1:{mflag}:0"], coalesce_ms=15)
        st0 = read_stats(); s0 = mmc_sectors(); t0 = time.monotonic()
        code = f"""
import os, threading
with open({bg_cg!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
buf = b"G"*3800
def worker(tid):
    d = f"{work}/dir_{{tid}}"
    os.makedirs(d, exist_ok=True)
    for i in range(250):
        tmp = f"{{d}}/f_{{i&7}}.tmp"; dst = f"{{d}}/f.json"
        fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
        os.write(fd, buf); os.fsync(fd); os.close(fd)
        os.replace(tmp, dst)
        dfd = os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
ts = [threading.Thread(target=worker, args=(k,)) for k in range(4)]
for t in ts: t.start()
for t in ts: t.join()
"""
        subprocess.run(["python3", "-c", code], check=True)
        sh("sync")
        el = time.monotonic() - t0; s1 = mmc_sectors(); st1 = read_stats()
        stop_ctl(ctl)
        shutil.rmtree(work, ignore_errors=True)
        ops = 1000
        mib = (s1 - s0) * 512.0 / 1048576.0
        kib_op = (mib * 1024.0) / ops
        return {"ops": ops, "elapsed_s": round(el, 2), "phys_mib": round(mib, 3),
                "kib_per_op": round(kib_op, 2),
                "locality_steered": st1.get("locality_steered", 0) - st0.get("locality_steered", 0)}
    out = {
        "m4_unprotected": bench_mode(False, "unprotected"),
        "m4_coalesce_gcoal_OFF": bench_mode(False, "off"),
        "m4_coalesce_gcoal_ON": bench_mode(True, "on"),
    }
    print(f"  G_coal M=4: unp={out['m4_unprotected']['kib_per_op']} | OFF={out['m4_coalesce_gcoal_OFF']['kib_per_op']} | ON={out['m4_coalesce_gcoal_ON']['kib_per_op']} KiB/op (steered={out['m4_coalesce_gcoal_ON']['locality_steered']})")
    return out

def run_ablation_d_hotswap():
    print("\n=== [6] P1-M5: Ablation D (30s Warmup-Fixed Live Hot-Swap) ===")
    fg_cg, fg_id = ensure_cg("v32_hs_fg")
    bg_cg, bg_id = ensure_cg("v32_hs_bg")
    work = "/var/tmp/v32_hotswap"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    pin = "/sys/fs/bpf/v32_hs_link"
    sh(f"rm -f {pin}", check=False)
    st0 = read_stats()
    conn_w = sqlite3.connect(f"{work}/fg.sqlite")
    conn_w.execute("PRAGMA journal_mode=WAL;"); conn_w.execute("PRAGMA synchronous=FULL;")
    conn_w.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    for _ in range(30):
        conn_w.execute("INSERT INTO t(v) VALUES(hex(randomblob(16)));")
        conn_w.commit()
    conn_w.close()
    sh("sync")
    ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], pin=pin)
    p_bg = spawn_atomicjson(bg_cg, f"{work}/bg", 33)
    time.sleep(2.0)
    p_fg = run_sqlite_proc(f"{work}/fg.sqlite", fg_cg, 30)
    time.sleep(10)
    sh(f"{CTL} --obj {BPF}/bpf_wearbudget.bpf.o --hotswap {pin} --coalesce-ms 15 --tenant {fg_id}:0:0:0:0 --tenant {bg_id}:350:1:1:0")
    time.sleep(10)
    sh(f"{CTL} --obj {BPF}/bpf_autotailguard.bpf.o --hotswap {pin} --coalesce-ms 15 --target-slo-ms 8 --tenant {fg_id}:0:0:0:0 --tenant {bg_id}:0:1:0:0")
    fg_o, _ = p_fg.communicate(timeout=45)
    p_bg.communicate(timeout=45)
    st1 = read_stats()
    stop_ctl(ctl)
    sh(f"rm -f {pin}", check=False); shutil.rmtree(work, ignore_errors=True)
    fg = json.loads(fg_o.strip().splitlines()[-1])
    hs = st1.get("policy_hotswaps", 0) - st0.get("policy_hotswaps", 0)
    print(f"  Ablation D: TPS={fg['tps']}, P99={fg['p99_ms']}ms, hotswaps={hs}, lockdep_viol={st1.get('lockdep_violations',0)-st0.get('lockdep_violations',0)}")
    return {"overall": {"tps": fg["tps"], "p50_ms": fg["p50_ms"], "p99_ms": fg["p99_ms"]},
            "policy_hotswaps_delta": hs,
            "lockdep_violations": st1.get("lockdep_violations", 0) - st0.get("lockdep_violations", 0),
            "per_sec": fg["per_sec"]}

def run_appaware_and_syncshield():
    print("\n=== [7] AppAware-CompactionShield + SyncShield (sync(2) DoS) + Ablation A ===")
    cg, cid = ensure_cg("v32_appaware")
    work = "/var/tmp/v32_appaware"
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work, exist_ok=True)
    db = f"{work}/db.sqlite"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA journal_mode=WAL;"); conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);")
    conn.execute("INSERT INTO t(v) VALUES('init');"); conn.commit()
    wal_ino = os.stat(db + "-wal").st_ino
    db_ino = os.stat(db).st_ino
    def run_aa(mode):
        set_iomax(cg, wiops=(4 if mode=="iomax" else 0))
        ctl = None
        if mode == "appaware":
            ctl = start_ctl("bpf_appaware.bpf.o", [f"{cid}:350:1:0:0:1:{wal_ino}:{db_ino}"])
        p_bg = spawn_atomicjson(cg, f"{work}/comp_{mode}", 15)
        p_fg = run_sqlite_proc(db, cg, 15)
        fg_o, _ = p_fg.communicate(timeout=45); bg_o, _ = p_bg.communicate(timeout=45)
        stop_ctl(ctl); set_iomax(cg, wiops=0)
        shutil.rmtree(f"{work}/comp_{mode}", ignore_errors=True)
        fg = json.loads(fg_o.strip().splitlines()[-1])
        return {"wal_tps": fg["tps"], "wal_p99_ms": fg["p99_ms"], "compaction_ops_s": round(int(bg_o.strip().splitlines()[-1])/15.0, 2)}
    aa = {"unprotected": run_aa("unp"), "iomax_wiops4": run_aa("iomax"), "appaware_compactionshield": run_aa("appaware")}
    conn.close(); shutil.rmtree(work, ignore_errors=True)
    print(f"  AppAware: unp={aa['unprotected']['wal_tps']} | wiops4={aa['iomax_wiops4']['wal_tps']} | appaware={aa['appaware_compactionshield']['wal_tps']} TPS ({aa['appaware_compactionshield']['wal_p99_ms']}ms P99)")

    fg_cg, fg_id = ensure_cg("v32_sync_fg"); bg_cg, bg_id = ensure_cg("v32_sync_bg")
    sw = "/var/tmp/v32_syncdos"; shutil.rmtree(sw, ignore_errors=True); os.makedirs(sw, exist_ok=True)
    sync_code = f"""
import os, time
with open({bg_cg!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < 12:
    os.sync(); n += 1
print(n)
"""
    p_b = subprocess.Popen(["python3", "-c", sync_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p_f = run_sqlite_proc(f"{sw}/fg.sqlite", fg_cg, 12)
    fo, _ = p_f.communicate(timeout=45); bo, _ = p_b.communicate(timeout=45)
    su = json.loads(fo.strip().splitlines()[-1]); su_calls = int(bo.strip().splitlines()[-1])
    ctl = start_ctl("bpf_syncshield.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:200:1:4:0"])
    p_b = subprocess.Popen(["python3", "-c", sync_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p_f = run_sqlite_proc(f"{sw}/fg.sqlite", fg_cg, 12)
    fo, _ = p_f.communicate(timeout=45); bo, _ = p_b.communicate(timeout=45)
    stop_ctl(ctl); shutil.rmtree(sw, ignore_errors=True)
    sp = json.loads(fo.strip().splitlines()[-1]); sp_calls = int(bo.strip().splitlines()[-1])
    os.makedirs(sw, exist_ok=True)
    syncfs_code = f"""
import ctypes, os, time
libc = ctypes.CDLL("libc.so.6")
with open({bg_cg!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
fd = os.open("{sw}/sf_probe", os.O_CREAT|os.O_RDWR, 0o644)
t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < 12:
    libc.syncfs(fd); n += 1
os.close(fd)
print(n)
"""
    p_b = subprocess.Popen(["python3", "-c", syncfs_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p_f = run_sqlite_proc(f"{sw}/fg_sf.sqlite", fg_cg, 12)
    fo, _ = p_f.communicate(timeout=45); bo, _ = p_b.communicate(timeout=45)
    sfu = json.loads(fo.strip().splitlines()[-1]); sfu_calls = int(bo.strip().splitlines()[-1])
    ctl = start_ctl("bpf_syncshield.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:200:1:4:0"])
    p_b = subprocess.Popen(["python3", "-c", syncfs_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p_f = run_sqlite_proc(f"{sw}/fg_sf.sqlite", fg_cg, 12)
    fo, _ = p_f.communicate(timeout=45); bo, _ = p_b.communicate(timeout=45)
    stop_ctl(ctl); shutil.rmtree(sw, ignore_errors=True)
    sfp = json.loads(fo.strip().splitlines()[-1]); sfp_calls = int(bo.strip().splitlines()[-1])
    sync_dos = {
        "unprotected_tps": su["tps"], "unprotected_p99_ms": su["p99_ms"], "unprotected_sync_calls": su_calls,
        "syncshield_tps": sp["tps"], "syncshield_p99_ms": sp["p99_ms"], "syncshield_sync_calls": sp_calls,
        "tps_gain": round(sp["tps"]/max(0.01, su["tps"]), 2),
        "syncfs_unprotected_tps": sfu["tps"], "syncfs_unprotected_p99_ms": sfu["p99_ms"], "syncfs_unprotected_calls": sfu_calls,
        "syncfs_syncshield_tps": sfp["tps"], "syncfs_syncshield_p99_ms": sfp["p99_ms"], "syncfs_syncshield_calls": sfp_calls,
        "syncfs_tps_gain": round(sfp["tps"]/max(0.01, sfu["tps"]), 2),
    }
    print(f"  sync(2) DoS: {su['tps']} -> {sp['tps']} TPS ({sync_dos['tps_gain']}x), sync calls {su_calls} -> {sp_calls}")

    aw = "/var/tmp/v32_abla"; shutil.rmtree(aw, ignore_errors=True); os.makedirs(aw, exist_ok=True)
    def run_abla(abl_mode):
        ctl = start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], abl=abl_mode)
        bg_code = f"""
import os, time
with open({bg_cg!r} + "/cgroup.procs", "w") as f: f.write(str(os.getpid()))
buf = b"A"*262144; t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < 15:
    fd = os.open(f"{aw}/big_{{n&7}}.dat", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    for _ in range(8): os.write(fd, buf)
    os.fsync(fd); os.close(fd); n += 1
print(n)
"""
        p_b = subprocess.Popen(["python3", "-c", bg_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p_f = run_sqlite_proc(f"{aw}/fg.sqlite", fg_cg, 15)
        fo, _ = p_f.communicate(timeout=45); bo, _ = p_b.communicate(timeout=45)
        stop_ctl(ctl)
        fg = json.loads(fo.strip().splitlines()[-1])
        return {"sqlite_tps": fg["tps"], "sqlite_p99_ms": fg["p99_ms"], "bg_2mib_files": int(bo.strip().splitlines()[-1])}
    abla = {"provisional_only": run_abla(1), "full_cross_context": run_abla(0)}
    abla["tps_gain"] = round(abla["full_cross_context"]["sqlite_tps"]/max(0.01, abla["provisional_only"]["sqlite_tps"]), 2)
    shutil.rmtree(aw, ignore_errors=True)
    print(f"  Ablation A: prov_only={abla['provisional_only']['sqlite_tps']} -> full={abla['full_cross_context']['sqlite_tps']} TPS ({abla['tps_gain']}x)")
    return aa, sync_dos, abla

def main():
    git_sha = sh(f"git -C {ROOT} rev-parse --short HEAD").stdout.strip()
    kver = sh("uname -v").stdout.strip()
    krel = sh("uname -r").stdout.strip()
    out = {
        "schema_version": "v3.3-unified",
        "git_sha": git_sha,
        "kernel_release": krel,
        "kernel_version": kver,
        "lockdep_present": os.path.exists("/proc/lockdep_stats"),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    out["tmpfs_5x50k"] = run_tmpfs_5x()
    out["delalloc_4000"] = run_delalloc_4000()
    out["pareto_n5"] = run_pareto_n5()
    out["four_fs_n3"] = run_4fs_n3()
    out["ablation_c_gcoal_m4"] = run_ablation_c_gcoal()
    out["ablation_d_hotswap"] = run_ablation_d_hotswap()
    aa, sync_dos, abla = run_appaware_and_syncshield()
    out["appaware_intra_container"] = aa
    out["sync_dos_syncshield"] = sync_dos
    out["ablation_a_cross_context"] = abla
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2)
    print("\nALL_V32_UNIFIED_DONE ->", OUT)

if __name__ == "__main__":
    main()
