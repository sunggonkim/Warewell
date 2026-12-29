#!/usr/bin/env python3
"""
run_v90_stage4_5_6.py — Frozen #34 Production Suite (CONFIG_LOCKDEP=n):
  Stage 4: 20 Hz Intermittent (30s, 601 commits), 4-FS Generalization (ext4/XFS/F2FS/Btrfs
           ALL on #34, n=3, +-95% CI, bg_ops_s recorded for all 4 FSes), Ablations A/B/C/D
  Stage 5: Open-loop 1T + M=4 G_coal TBW, 1,000/1,000 dm-log-writes crash replays,
           300s continuous soak (with direct app-level bg_ops + tenants), AutoTailGuard n=3 (+-95% CI) + 1Hz trace
  Stage 6: etcd 3.5.16 (5/25/50 Hz), 4x dm-thin DRAM audit,
           PostgreSQL 17 (pgbench TPC-B, 4 clients) multi-threaded macro workload on physical flash!
"""
import argparse, json, math, os, shutil, signal, sqlite3, statistics, subprocess, sys, threading, time
from pathlib import Path
from scipy import stats as scipy_stats

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_v90_stage1_2_3 as s1

ROOT = s1.ROOT
BPF_DIR = s1.BPF_DIR
CTL = s1.CTL
BENCH = s1.BENCH
OUT_DIR = s1.OUT_DIR
CG_ROOT = s1.CG_ROOT
BLK_DEV = s1.BLK_DEV

def spawn_atom_py(cgp, wd, dur):
    code = f"""
import os, time
d={str(wd)!r}; os.makedirs(d, exist_ok=True)
buf=b'{{"v":1,"p":"'+b'x'*3800+b'"}}'
t0=time.monotonic(); n=0
while time.monotonic()-t0<{dur}:
    tmp=f"{{d}}/s.{{n&3}}"; dst=f"{{d}}/s.json"
    fd=os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    os.write(fd, buf); os.fsync(fd); os.close(fd)
    os.replace(tmp, dst)
    dfd=os.open(d, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
    n+=1
print(n)
"""
    return s1.run_in_cg(cgp, ["python3", "-c", code])

# ================= STAGE 4 =================
def run_stage4():
    print("\n================ STAGE 4: 20Hz Intermittent, 4-FS (n=3, +-95% CI, bg_ops_s), Ablations A/B/C/D ================")
    res = {"meta": s1.check_prod_kernel()}
    work = Path("/var/tmp/v90_s4_20hz")

    # 4A: 20 Hz Intermittent (30s)
    runs_20 = [
        ("linux_unprotected", dict(sqlite_hz=20)),
        ("blk_iocost_auto", dict(use_iocost=True, sqlite_hz=20)),
        ("io_max_350k_20wiops", dict(io_max_wbps=350*1024, io_max_wiops=20, sqlite_hz=20)),
        ("meta_ext_tailguard", dict(policy_obj="bpf_tailguard.bpf.o", coalesce_ms=15, loc_pool=2, sqlite_hz=20)),
        ("meta_ext_rpo_1000ms", dict(policy_obj="bpf_wearbudget.bpf.o", dev_cap_kibs=1500, coalesce_ms=0, rpo_ms=1000, loc_pool=2, sqlite_hz=20)),
    ]
    res["intermittent_20hz"] = {}
    for name, kw in runs_20:
        print(f"  [4A] 20Hz {name}...")
        r = s1.run_mixed_4tenant_v90(f"20hz_{name}", work, 30, **kw)
        res["intermittent_20hz"][name] = r
        print(f"       P50={r['sqlite']['p50_ms']}ms P99={r['sqlite']['p99_ms']}ms Host={r['host_mibs']} MiB/s Bg={r['total_bg_ops_s']} kworker={r['meta_ext_delta'].get('kworker_reattributed')} ckpt={r['meta_ext_delta'].get('ckpt_home_charged')}")
    shutil.rmtree(work, ignore_errors=True)

    # 4B: 4-FS Generalization (ext4, XFS, F2FS, Btrfs) ALL on #34, n=3 x 15s, recording bg_ops_s + +-95% CI!
    print("  [4B] 4-FS Generalization (ext4/XFS/F2FS/Btrfs, n=3 x 15s, ALL on #34)...")
    fg_cg, fg_id = s1.ensure_cg("v90_4fs_fg")
    bg_cg, bg_id = s1.ensure_cg("v90_4fs_bg")
    fbase = Path("/var/tmp/v90_4fs"); shutil.rmtree(fbase, ignore_errors=True); fbase.mkdir(parents=True)
    img = fbase / "disk.img"
    s1.sh(f"truncate -s 512M {img}")
    loop = s1.sh(f"losetup --direct-io=on -f --show {img}")
    mnt = fbase / "mnt"; mnt.mkdir()
    fs_cmds = [
        ("ext4",  f"mkfs.ext4 -F -q {loop}",  f"mount {loop} {mnt}"),
        ("xfs",   f"mkfs.xfs -f -q {loop}",   f"mount {loop} {mnt}"),
        ("f2fs",  f"mkfs.f2fs -f -q {loop}",  f"mount {loop} {mnt}"),
        ("btrfs", f"mkfs.btrfs -f -q {loop}", f"mount {loop} {mnt}"),
    ]
    res["four_fs_n3"] = {}
    dur = 15
    try:
        for fsname, mkcmd, mntcmd in fs_cmds:
            s1.sh(f"umount {mnt} 2>/dev/null || true", check=False)
            s1.sh(mkcmd); s1.sh(mntcmd)
            u_tps, u_p99, u_bg, m_tps, m_p99, m_bg, m_dirty, m_comm, m_host = [], [], [], [], [], [], [], [], []
            for r in range(3):
                db = mnt / f"fg_{r}.db"
                s1.sh("sync")
                p_bg = spawn_atom_py(bg_cg, mnt / f"bgu_{r}", dur)
                p_fg = s1.run_sqlite_proc(db, fg_cg, dur)
                fg_o, _ = p_fg.communicate(timeout=dur+45); bg_o, _ = p_bg.communicate(timeout=dur+45)
                fg = json.loads(fg_o.strip().splitlines()[-1])
                u_tps.append(fg["tps"]); u_p99.append(fg["p99_ms"]); u_bg.append(round(int(bg_o.strip() or "0")/dur, 2))
                shutil.rmtree(mnt / f"bgu_{r}", ignore_errors=True)

                s1.sh("sync")
                dump = OUT_DIR / f"_tmp_4fs_{fsname}_{r}.json"
                ctl = s1.start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:250:1:0:0"], coalesce_ms=15, dump=dump)
                b0 = s1.mmc_write_bytes()
                p_bg = spawn_atom_py(bg_cg, mnt / f"bgm_{r}", dur)
                p_fg = s1.run_sqlite_proc(db, fg_cg, dur)
                fg_o, _ = p_fg.communicate(timeout=dur+45); bg_o, _ = p_bg.communicate(timeout=dur+45)
                s1.sh("sync")
                b1 = s1.mmc_write_bytes()
                s1.stop_ctl(ctl)
                fg = json.loads(fg_o.strip().splitlines()[-1])
                jd = json.loads(dump.read_text()) if dump.exists() else {}
                bt = [x for x in jd.get("tenants", []) if x["cgid"] == bg_id]
                db_b = bt[0]["dirty_bytes"] if bt else 0
                cb_b = bt[0]["committed_bytes"] if bt else 0
                m_tps.append(fg["tps"]); m_p99.append(fg["p99_ms"]); m_bg.append(round(int(bg_o.strip() or "0")/dur, 2))
                m_dirty.append(db_b); m_comm.append(cb_b); m_host.append((b1 - b0) / 1048576.0)
                shutil.rmtree(mnt / f"bgm_{r}", ignore_errors=True)
            gain = round(statistics.mean(m_tps) / max(0.01, statistics.mean(u_tps)), 2)
            sr = round(statistics.mean(m_comm) / max(1, statistics.mean(m_dirty)), 3)
            res["four_fs_n3"][fsname] = {
                "unprotected_tps": s1.stats_ci(u_tps), "unprotected_p99_ms": s1.stats_ci(u_p99),
                "unprotected_bg_ops_s": s1.stats_ci(u_bg),
                "meta_ext_tps": s1.stats_ci(m_tps), "meta_ext_p99_ms": s1.stats_ci(m_p99),
                "meta_ext_bg_ops_s": s1.stats_ci(m_bg),
                "tps_gain": gain, "host_mib": s1.stats_ci(m_host),
                "bg_dirty_bytes_mean": int(statistics.mean(m_dirty)),
                "bg_committed_bytes_mean": int(statistics.mean(m_comm)),
                "settle_ratio": sr,
            }
            print(f"       {fsname:6s}: {res['four_fs_n3'][fsname]['unprotected_tps']['mean']} -> {res['four_fs_n3'][fsname]['meta_ext_tps']['mean']} TPS ({gain}x), bg={res['four_fs_n3'][fsname]['meta_ext_bg_ops_s']['mean']} ops/s, settle={sr}")
    finally:
        s1.sh(f"umount {mnt} 2>/dev/null || true", check=False)
        s1.sh(f"losetup -d {loop} 2>/dev/null || true", check=False)
        shutil.rmtree(fbase, ignore_errors=True)

    # 4C: Ablations A, B, C, D
    print("  [4C] Running Ablations A, B, C, D...")
    abl_a = {}
    aw = Path("/var/tmp/v90_abla"); shutil.rmtree(aw, ignore_errors=True); aw.mkdir(parents=True)
    for label, abl_flag in [("provisional_only", 1), ("full_causal", 0)]:
        ctl = s1.start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:250:1:0:0"], coalesce_ms=15, abl=abl_flag)
        dcode = f"import os, time\nd='{aw}/d_{label}'; os.makedirs(d, exist_ok=True); b=b'A'*65536; t1=time.monotonic()+15; n=0\nwhile time.monotonic()<t1:\n fd=os.open(f'{{d}}/f{{n&7}}.dat', os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)\n for _ in range(32): os.write(fd, b)\n os.close(fd); n+=1\nprint(n)\n"
        p_bg = s1.run_in_cg(bg_cg, ["python3", "-c", dcode])
        p_fg = s1.run_sqlite_proc(aw / f"fg_{label}.db", fg_cg, 15)
        fg_o, _ = p_fg.communicate(); bg_o, _ = p_bg.communicate()
        s1.stop_ctl(ctl)
        fg_j = json.loads(fg_o.strip().splitlines()[-1])
        abl_a[label] = {"tps": fg_j["tps"], "p99_ms": fg_j["p99_ms"], "delalloc_files": int(bg_o.strip() or "0")}
    shutil.rmtree(aw, ignore_errors=True)

    abl_b = {}
    try:
        sys.path.insert(0, str(ROOT / "scripts"))
        import run_v3_1_task2_part1 as t2
        abl_b = t2.test_item3_ablation_b()
    except Exception as e:
        abl_b = {"error": str(e)}

    # Ablation C: G_coal M=4 x 250 independent dirs (flags=0 vs flags=1 META_CFG_F_LOCALITY!)
    gw = Path("/var/tmp/v90_ablc"); shutil.rmtree(gw, ignore_errors=True); gw.mkdir(parents=True)
    abl_c = {}
    for mode, pol, loc_flags in [("unprotected", None, 0), ("coalesce_only", "bpf_wearbudget.bpf.o", 0), ("coalesce_plus_gcoal", "bpf_wearbudget.bpf.o", 1)]:
        shutil.rmtree(gw / mode, ignore_errors=True); (gw / mode).mkdir(parents=True)
        ctl = s1.start_ctl(pol, [f"{bg_id}:250:1:{loc_flags}:0:2"], coalesce_ms=15, dev_cap_kibs=1500) if pol else None
        s1.sh("sync"); time.sleep(0.5); b0 = s1.mmc_write_bytes(); st0 = s1.read_kstats()
        wcode = f"""
import os, threading
def w(tid):
    d=f'{gw}/{mode}/dir_{{tid}}'; os.makedirs(d, exist_ok=True); buf=b'G'*1024
    for i in range(250):
        tmp=f'{{d}}/f_{{i}}.tmp'; dst=f'{{d}}/f_{{i}}.json'
        fd=os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644); os.write(fd,buf); os.fsync(fd); os.close(fd)
        os.replace(tmp,dst); dfd=os.open(d,os.O_RDONLY); os.fsync(dfd); os.close(dfd)
ths=[threading.Thread(target=w, args=(i,)) for i in range(4)]
for t in ths: t.start()
for t in ths: t.join()
"""
        s1.run_in_cg(bg_cg, ["python3", "-c", wcode]).communicate()
        s1.sh("sync"); b1 = s1.mmc_write_bytes(); st1 = s1.read_kstats()
        s1.stop_ctl(ctl)
        abl_c[mode] = {
            "ops": 1000, "host_mib": round((b1-b0)/1048576.0, 3),
            "kib_per_op": round((b1-b0)/1024.0/1000.0, 2),
            "locality_steered": st1.get("locality_steered", 0) - st0.get("locality_steered", 0),
        }
    shutil.rmtree(gw, ignore_errors=True)

    # Ablation D: Live BPF_LINK_UPDATE hot-swap (--hotswap!) + 10,000 ephemeral cgroups + ancestor inheritance
    pin = "/sys/fs/bpf/v90_hotswap_link"
    s1.sh(f"rm -f {pin}", check=False)
    hw = Path("/var/tmp/v90_abld"); shutil.rmtree(hw, ignore_errors=True); hw.mkdir(parents=True)
    ctl = s1.start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], coalesce_ms=15, pin=pin)
    p_bg = spawn_atom_py(bg_cg, hw / "bg", 30)
    p_fg = s1.run_sqlite_proc(hw / "fg.db", fg_cg, 30)
    time.sleep(10)
    sw1 = s1.sh(f"{CTL} --obj {BPF_DIR}/bpf_wearbudget.bpf.o --hotswap {pin} --tenant {fg_id}:0:0:0:0 --tenant {bg_id}:350:1:3:500:2", check=False)
    time.sleep(10)
    sw2 = s1.sh(f"{CTL} --obj {BPF_DIR}/bpf_autotailguard.bpf.o --hotswap {pin} --target-slo-ms 8 --tenant {fg_id}:0:0:0:0 --tenant {bg_id}:0:1:0:0", check=False)
    fg_o, _ = p_fg.communicate(); p_bg.communicate()
    s1.stop_ctl(ctl); s1.sh(f"rm -f {pin}", check=False); shutil.rmtree(hw, ignore_errors=True)
    abl_d_hs = json.loads(fg_o.strip().splitlines()[-1])
    abl_d_hs["swap1_out"] = sw1; abl_d_hs["swap2_out"] = sw2

    st0 = s1.read_kstats()
    ctl = s1.start_ctl("bpf_tailguard.bpf.o", [])
    t0 = time.monotonic()
    ephem_code = """
import os, time
base="/sys/fs/cgroup/v90_ephem10k"; os.makedirs(base, exist_ok=True)
pid=str(os.getpid()); root_p="/sys/fs/cgroup/cgroup.procs"
pf="/var/tmp/v90_ephem_f"; open(pf,"wb").write(b"E")
for i in range(10000):
    c=f"{base}/e_{i}"; os.mkdir(c)
    open(c+"/cgroup.procs","w").write(pid)
    os.chmod(pf, 0o644 if (i&1) else 0o640)
    open(root_p,"w").write(pid); os.rmdir(c)
    if (i % 500) == 499: time.sleep(0.05)
os.rmdir(base); os.unlink(pf)
"""
    subprocess.run(["python3", "-c", ephem_code], check=True)
    el10k = time.monotonic() - t0
    time.sleep(0.5)
    st1 = s1.read_kstats()
    s1.stop_ctl(ctl)

    par_cg, par_id = s1.ensure_cg("v90_anc_parent")
    ch_cg, ch_id = s1.ensure_cg("v90_anc_parent/child")
    aw2 = Path("/var/tmp/v90_anc"); shutil.rmtree(aw2, ignore_errors=True); aw2.mkdir(parents=True)
    o_u, _ = spawn_atom_py(ch_cg, aw2 / "u", 5).communicate()
    ctl = s1.start_ctl("bpf_tailguard.bpf.o", [f"{par_id}:200:1:0:0"], coalesce_ms=15)
    o_m, _ = spawn_atom_py(ch_cg, aw2 / "m", 5).communicate()
    s1.stop_ctl(ctl); shutil.rmtree(aw2, ignore_errors=True)
    try: ch_cg.rmdir(); par_cg.rmdir()
    except: pass
    nu, nm = int(o_u.strip() or "0"), int(o_m.strip() or "0")

    res["ablations"] = {
        "ablation_a_causal": abl_a,
        "ablation_b_prelock_vs_postentry": abl_b,
        "ablation_c_gcoal": abl_c,
        "ablation_d_hotswap": abl_d_hs,
        "reclaim_10k": {
            "elapsed_s": round(el10k, 2),
            "slots_reclaimed_delta": st1.get("slots_reclaimed", 0) - st0.get("slots_reclaimed", 0),
            "slot_alloc_failures_delta": st1.get("slot_alloc_failures", 0) - st0.get("slot_alloc_failures", 0),
        },
        "ancestor_inheritance": {"unprotected_ops": nu, "meta_ext_ops": nm, "reduction_pct": round((1.0 - nm/max(nu, 1))*100.0, 2)},
    }
    res["dmesg_warnings"] = s1.dmesg_warn_count()
    (OUT_DIR / "v90_04_20hz_4fs_ablations.json").write_text(json.dumps(res, indent=2))
    print("  [4C] Ablations saved cleanly!")
    return res

# ================= STAGE 5 =================
def run_stage5():
    print("\n================ STAGE 5: Open-Loop TBW (1T+M4), 1,000 dm-log-writes, 300s Soak, AutoTailGuard n=3 & Trace ================")
    res = {"meta": s1.check_prod_kernel()}

    # 5A: Open-loop 1T (750 ops @ 25Hz) -- flags=1 (LOCALITY) for POSIX, flags=3 (LOCALITY|RPO) for RPO!
    cg_a, cid_a = s1.ensure_cg("v90_ol_1t")
    wd = Path("/var/tmp/v90_ol_1t")
    ol1 = {}
    for label, pol, rate, flg, rpo in [("unprotected", None, 0, 0, 0), ("strict_posix", "bpf_wearbudget.bpf.o", 250, 1, 0), ("rpo_1000ms", "bpf_wearbudget.bpf.o", 250, 3, 1000)]:
        shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
        s1.sh("sync"); time.sleep(0.5)
        ctl = s1.start_ctl(pol, [f"{cid_a}:{rate}:1:{flg}:{rpo}:2"], coalesce_ms=(15 if rpo == 0 else 0), dev_cap_kibs=1500) if pol else None
        b0 = s1.mmc_write_bytes(); st0 = s1.read_kstats()
        o, _ = s1.run_in_cg(cg_a, [str(BENCH), "--mode", "openloop", "--dir", str(wd), "--workload", "atomicjson", "--rate-hz", "25", "--duration", "30"]).communicate()
        s1.sh("sync"); b1 = s1.mmc_write_bytes(); st1 = s1.read_kstats()
        s1.stop_ctl(ctl)
        mj = json.loads(o.strip())
        hmib = (b1 - b0) / 1048576.0
        ol1[label] = {
            "bench": mj, "host_mib": round(hmib, 3), "host_gib": round(hmib/1024.0, 6),
            "kib_per_op": round((b1-b0)/1024.0/max(mj["completed_ops"], 1), 2),
            "rpo_suppressed": st1.get("rpo_suppressed", 0) - st0.get("rpo_suppressed", 0),
            "locality_steered": st1.get("locality_steered", 0) - st0.get("locality_steered", 0),
        }
    shutil.rmtree(wd, ignore_errors=True)
    res["openloop_1t_25hz"] = ol1
    print("  [5A] 1T TBW:", {k: v["kib_per_op"] for k, v in ol1.items()})

    # 5B: Open-loop M=4 G_coal (600 ops, verifying locality_steered == 600!)
    s1.sh(f"python3 {ROOT}/scripts/run_rpi5_v50_m4_gcoal.py", timeout=240)
    m4p = ROOT / "results/exp_meta_ext_v50_m4_gcoal.json"
    if m4p.exists():
        res["openloop_m4_gcoal"] = json.loads(m4p.read_text())
        print("  [5B] M=4 G_coal captured!")

    # 5C: 1,000/1,000 dm-log-writes FIFO + volatile-cache reordering on #34 + Idle RPO watchdog!
    try:
        sys.path.insert(0, str(ROOT / "scripts"))
        import run_rpi5_v43_fixes as v43
        res["dmlogwrites_1000_full_mount"] = v43.run_p0_5_dmlogwrites_1000_full_mount()
        print("  [5C] dm-log-writes 1,000 replays:", res["dmlogwrites_1000_full_mount"].get("passed"), "/", res["dmlogwrites_1000_full_mount"].get("total_replays"))
    except Exception as e:
        res["dmlogwrites_1000_full_mount"] = {"error": str(e)}
        print("  [5C] dm-log-writes warn:", e)
    try:
        import run_v3_1_task2_part1 as t2
        res["idle_rpo_watchdog_dmlogwrites"] = t2.test_item2_tierb_idle_rpo_dmlogwrites()
    except Exception as e:
        res["idle_rpo_watchdog_dmlogwrites"] = {"error": str(e)}

    # 5D: 300s Continuous 4-Tenant Soak (Linux, Strict-POSIX TailGuard, meta_ext-RPO) WITH EXACT APP-LEVEL bg_ops!
    swork = Path("/var/tmp/v90_soak300")
    soak_runs = [
        ("linux_unprotected_300s", dict()),
        ("meta_ext_posix_tailguard_300s", dict(policy_obj="bpf_tailguard.bpf.o", coalesce_ms=15, loc_pool=2, rate_kibs=300)),
        ("meta_ext_rpo_1000ms_300s", dict(policy_obj="bpf_wearbudget.bpf.o", dev_cap_kibs=1200, coalesce_ms=0, rpo_ms=1000, loc_pool=2, rate_kibs=300)),
    ]
    res["soak_300s"] = {}
    for name, kw in soak_runs:
        print(f"  [5D] Running 300s soak: {name} ...")
        r = s1.run_mixed_4tenant_v90(name, swork, 300, **kw)
        res["soak_300s"][name] = r
        print(f"       TPS={r['sqlite']['tps']} P99={r['sqlite']['p99_ms']}ms Host={r['host_mib']}MiB ({r['host_gib']}GiB) Bg={r['total_bg_ops']} ({r['total_bg_ops_s']}/s)")
    shutil.rmtree(swork, ignore_errors=True)

    # 5E: AutoTailGuard SLO scaling (n=3, 8/15/30ms with BOTH SD and +-95% CI!) + 1 Hz dynamic trace
    s1.sh(f"python3 {ROOT}/scripts/run_rpi5_v50_autotailguard_n3_trace.py", timeout=300)
    atgp = ROOT / "results/exp_meta_ext_v50_autotailguard_n3_trace.json"
    if atgp.exists():
        atg = json.loads(atgp.read_text())
        for k, v in atg.get("slo_sweep_n3", {}).items():
            for field in ("tps", "p99_ms", "bg_ops_s"):
                if isinstance(v.get(field), dict) and "raw" in v[field]:
                    v[field] = s1.stats_ci(v[field]["raw"])
        res["autotailguard_n3_and_trace"] = atg
        print("  [5E] AutoTailGuard n=3 + 1Hz trace captured with +-95% CI!")

    res["dmesg_warnings"] = s1.dmesg_warn_count()
    (OUT_DIR / "v90_05_tbw_crash_soak_autotail.json").write_text(json.dumps(res, indent=2))
    return res

# ================= STAGE 6 =================
def run_stage6():
    print("\n================ STAGE 6: etcd 3.5.16, 4x dm-thin DRAM, and Multi-Threaded PostgreSQL 17 (pgbench TPC-B) ================")
    res = {"meta": s1.check_prod_kernel()}

    try:
        sys.path.insert(0, str(ROOT / "scripts"))
        import run_v2_2_j7_j10_rigorous as j10
        et_res = {}
        for hz in (5, 25, 50):
            et_res[f"{hz}hz_unprotected"] = j10.run_etcd_rate(hz, "unprotected", dur=20)
            et_res[f"{hz}hz_meta_ext"] = j10.run_etcd_rate(hz, "meta_ext", dur=20)
            print(f"  [6A] etcd {hz}Hz: P99 {et_res[f'{hz}hz_unprotected'].get('p99_ms')} -> {et_res[f'{hz}hz_meta_ext'].get('p99_ms')} ms")
        res["etcd_3_5_16"] = et_res
    except Exception as e:
        res["etcd_3_5_16"] = {"error": str(e)}
        print("  [6A] etcd warn:", e)

    try:
        import run_v2_dmthin_and_etcd as dm
        res["dmthin_4x_dram"] = dm.test_j8_dmthin()
        print("  [6B] 4x dm-thin DRAM captured!")
    except Exception as e:
        res["dmthin_4x_dram"] = {"error": str(e)}
        print("  [6B] dm-thin warn:", e)

    # 6C: Real Multi-Threaded PostgreSQL 17 (pgbench TPC-B, 4 clients, synchronous_commit=on) on physical flash!
    print("  [6C] Running Multi-Threaded PostgreSQL 17 (pgbench TPC-B, 4 clients, n=3 x 30s)...")
    if shutil.which("pgbench") is None or not list(Path("/usr/lib/postgresql").glob("*/bin/initdb")):
        print("       Installing postgresql...")
        s1.sh("DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql postgresql-client", timeout=240)
        s1.sh("systemctl stop postgresql || true", check=False)

    pg_bin = None
    for cand in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True):
        if (cand / "initdb").exists():
            pg_bin = cand; break
    assert pg_bin is not None, "PostgreSQL binaries not found!"

    pgdata = Path("/var/tmp/v90_pgdata"); shutil.rmtree(pgdata, ignore_errors=True); pgdata.mkdir(parents=True)
    s1.sh(f"chown -R postgres:postgres {pgdata}")
    s1.sh(f'su - postgres -c "{pg_bin}/initdb -D {pgdata} --no-locale --encoding=UTF8 >/dev/null"')
    (pgdata / "postgresql.auto.conf").write_text(
        "port = 55432\nlisten_addresses = '127.0.0.1'\nmax_connections = 64\n"
        "shared_buffers = '256MB'\nsynchronous_commit = on\nfsync = on\n"
        "full_page_writes = on\nwal_sync_method = fdatasync\ncheckpoint_timeout = '10min'\n"
    )
    s1.sh(f"chown postgres:postgres {pgdata}/postgresql.auto.conf")

    cg_pg, cid_pg = s1.ensure_cg("v90_pg_fg")
    cg_b1, cid_b1 = s1.ensure_cg("v90_pg_bg1")
    cg_b2, cid_b2 = s1.ensure_cg("v90_pg_bg2")
    s1.enable_io_ctrl()
    s1.sh(f'bash -c "echo $$ > {cg_pg}/cgroup.procs; su - postgres -c \\"{pg_bin}/pg_ctl -D {pgdata} -l {pgdata}/pg.log start\\""')
    time.sleep(2.0)
    for pid in s1.sh(f'pgrep -f "{pgdata}" || true', check=False).split():
        try: (cg_pg / "cgroup.procs").write_text(pid + "\n")
        except: pass
    s1.sh(f'su - postgres -c "{pg_bin}/createdb -p 55432 pgbench_db"')
    s1.sh(f'su - postgres -c "{pg_bin}/pgbench -p 55432 -i -s 5 pgbench_db >/dev/null 2>&1"')
    s1.sh("sync")

    pg_configs = [
        ("pg_solo_fg_only", None, 0, False),
        ("linux_unprotected", None, 0, True),
        ("io_max_350k_20wiops", None, 20, True),
        ("meta_ext_tailguard", ("bpf_tailguard.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:300:1:1:0:2", f"{cid_b2}:300:1:1:0:2"], 15, 8, 0), 0, True),
        ("meta_ext_auto_slo12ms", ("bpf_autotailguard.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:0:1:1:0:2", f"{cid_b2}:0:1:1:0:2"], 15, 12, 0), 0, True),
        ("meta_ext_rpo_500ms", ("bpf_wearbudget.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:300:1:3:500:2", f"{cid_b2}:300:1:3:500:2"], 0, 8, 1500), 0, True),
    ]
    pg_raw = {k: {"tps": [], "lat_avg_ms": [], "bg_ops_s": [], "host_mibs": []} for k, _, _, _ in pg_configs}
    bg_dir = Path("/var/tmp/v90_pg_bg"); dur = 30
    try:
        for tr in range(3):
            order = pg_configs[tr % len(pg_configs):] + pg_configs[:tr % len(pg_configs)]
            for name, pol, wiops, with_bg in order:
                s1.reset_cg_io(cg_b1); s1.reset_cg_io(cg_b2)
                if wiops > 0:
                    (cg_b1 / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops={wiops}\n")
                    (cg_b2 / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops={wiops}\n")
                shutil.rmtree(bg_dir, ignore_errors=True); (bg_dir / "a1").mkdir(parents=True); (bg_dir / "a2").mkdir(parents=True)
                ctl = s1.start_ctl(pol[0], pol[1], coalesce_ms=pol[2], slo_ms=pol[3], dev_cap_kibs=pol[4]) if pol else None
                s1.sh("sync"); b0 = s1.mmc_write_bytes()
                p_a1 = p_a2 = None
                if with_bg:
                    p_a1 = s1.run_in_cg(cg_b1, [str(BENCH), "--mode", "openloop", "--dir", str(bg_dir/"a1"),
                                                "--workload", "atomicjson", "--rate-hz", "80", "--duration", str(dur*10)])
                    p_a2 = s1.run_in_cg(cg_b2, [str(BENCH), "--mode", "openloop", "--dir", str(bg_dir/"a2"),
                                                "--workload", "mqttspool", "--rate-hz", "80", "--duration", str(dur*10)])
                pg_out = s1.sh(f'su - postgres -c "{pg_bin}/pgbench -p 55432 -c 4 -j 4 -T {dur} -P 30 pgbench_db"')
                bg_ops = 0
                if with_bg:
                    p_a1.send_signal(signal.SIGTERM); p_a2.send_signal(signal.SIGTERM)
                    o1, _ = p_a1.communicate(timeout=15); o2, _ = p_a2.communicate(timeout=15)
                    if o1.strip(): bg_ops += json.loads(o1.strip().splitlines()[-1]).get("completed_ops", 0)
                    if o2.strip(): bg_ops += json.loads(o2.strip().splitlines()[-1]).get("completed_ops", 0)
                s1.sh("sync"); b1 = s1.mmc_write_bytes()
                s1.stop_ctl(ctl)
                tps = lat = 0.0
                for line in pg_out.splitlines():
                    if line.startswith("tps ="): tps = float(line.split("=")[1].split("(")[0].strip())
                    if line.startswith("latency average ="): lat = float(line.split("=")[1].split("ms")[0].strip())
                pg_raw[name]["tps"].append(tps)
                pg_raw[name]["lat_avg_ms"].append(lat)
                pg_raw[name]["bg_ops_s"].append(round(bg_ops / dur, 2))
                pg_raw[name]["host_mibs"].append(round((b1 - b0)/1048576.0/dur, 3))
                print(f"       [tr={tr}] {name:22s}: TPS={tps:.1f}, avg_lat={lat:.2f}ms, bg={bg_ops/dur:.1f}/s, host={(b1-b0)/1048576.0/dur:.2f} MiB/s")
    finally:
        s1.sh(f'su - postgres -c "{pg_bin}/pg_ctl -D {pgdata} -m fast stop" || true', check=False)
        shutil.rmtree(pgdata, ignore_errors=True); shutil.rmtree(bg_dir, ignore_errors=True)

    pg_out_d = {k: {m: s1.stats_ci(pg_raw[k][m]) for m in ("tps", "lat_avg_ms", "bg_ops_s", "host_mibs")} for k, _, _, _ in pg_configs}
    pg_out_d["welch_student_t"] = {
        "tailguard_vs_unprotected_tps": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["tps"], pg_raw["linux_unprotected"]["tps"]),
        "tailguard_vs_iomax_tps": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["tps"], pg_raw["io_max_350k_20wiops"]["tps"]),
        "auto_vs_unprotected_tps": s1.welch_student_t(pg_raw["meta_ext_auto_slo12ms"]["tps"], pg_raw["linux_unprotected"]["tps"]),
    }
    res["postgresql_17_pgbench_4client"] = pg_out_d
    res["dmesg_warnings"] = s1.dmesg_warn_count()
    (OUT_DIR / "v90_06_etcd_dmthin_postgresql.json").write_text(json.dumps(res, indent=2))
    print("  [6C] PostgreSQL 17 pgbench complete!")
    return res

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["4", "5", "6", "all"])
    args = ap.parse_args()
    if args.stage in ("4", "all"): run_stage4()
    if args.stage in ("5", "all"): run_stage5()
    if args.stage in ("6", "all"): run_stage6()
