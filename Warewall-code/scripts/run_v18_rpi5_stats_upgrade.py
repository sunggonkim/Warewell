#!/usr/bin/env python3
"""
run_v18_rpi5_stats_upgrade.py — ARM64 RPi 5 Statistical Upgrade Suite (v18)

Upgrades n=1 / noisy n=3 ARM64 microSD benchmarks on frozen Prod kernel to
interleaved multi-trial measurements with tight +-95% Student-t CIs:
  (A1) saturated_n3_30s:     n=3 x 30s interleaved 4-tenant 8-policy suite
                             (upgrades Fig. 1(a) & Fig. 8(a)-(b) from n=1 -> n=3)
  (A2) docker_overlay2_n3:   n=3 x 20s interleaved live Docker 26.1.5 overlay2
                             (upgrades Docker 4-container benchmark from n=1 -> n=3)
  (A3) pg17_n5_30s:          n=5 x 30s interleaved 4-client PostgreSQL 17 pgbench
                             with 5s pre-warm per trial (tightens RPO P99 CI)
  (A4) autotailguard_slo_n5: n=5 x (4s warm + 12s measure) meta_ext-Auto SLO sweep
                             at 8/15/30 ms (tightens Fig. 11(b)-(c) CIs)

Saves incremental checkpoints after each part to:
  Warewall-code/results/v9.0_frozen/exp_v18_rpi5_stats_upgrade.json
"""
import argparse
import glob
import json
import math
import os
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test")
SCRIPTS = ROOT / "Warewall-code" / "scripts"
BPF_DIR = ROOT / "Warewall-code" / "meta_ext_bpf"
CTL = BPF_DIR / "meta_ext_ctl"
BENCH = BPF_DIR / "bench_meta_ext"
OUT_PATH = ROOT / "Warewall-code" / "results" / "v9.0_frozen" / "exp_v18_rpi5_stats_upgrade.json"
BLK_DEV = "179:0"

sys.path.insert(0, str(SCRIPTS))
import run_v90_stage1_2_3 as s1
import run_v10_rpi5_addon as addon

T_CRIT_95 = {
    1: 12.7062047,
    2: 4.3026527,
    3: 3.1824463,
    4: 2.7764451,
    5: 2.5705818,
    6: 2.4469119,
    7: 2.3646243,
    8: 2.3060041,
    9: 2.2621572,
}


def ci_stats(vals):
    n = len(vals)
    if n == 0:
        return {"n": 0, "mean": 0.0, "sd": 0.0, "ci95": 0.0, "values": []}
    mean = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    t_crit = T_CRIT_95.get(n - 1, 1.959964) if n > 1 else 0.0
    ci95 = (t_crit * sd / math.sqrt(n)) if n > 1 else 0.0
    return {
        "n": n,
        "mean": round(mean, 3),
        "sd": round(sd, 3),
        "ci95": round(ci95, 3),
        "values": [round(float(v), 3) for v in vals],
    }


def save_ckpt(data: dict):
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(data, indent=2) + "\n")


def run_a1_saturated_n3(trials: int = 3, dur: int = 30):
    print(f"\n================ [A1] Saturated 4-Tenant 8-Policy (n={trials} x {dur}s interleaved) ================", flush=True)
    work = Path("/var/tmp/v18_a1_work")
    configs = [
        ("linux_unprotected", dict()),
        ("io_latency_5ms", dict(io_latency_us=5000)),
        ("blk_iocost_calibrated", dict(use_iocost=True, iocost_calibrated=True)),
        ("io_max_350k_20wiops", dict(io_max_wbps=350 * 1024, io_max_wiops=20)),
        ("meta_ext_tailguard", dict(policy_obj="bpf_tailguard.bpf.o", coalesce_ms=15, loc_pool=2)),
        ("meta_ext_wearbudget_posix", dict(policy_obj="bpf_wearbudget.bpf.o", dev_cap_kibs=1500, coalesce_ms=15, rpo_ms=0, loc_pool=2)),
        ("meta_ext_rpo_1000ms", dict(policy_obj="bpf_wearbudget.bpf.o", dev_cap_kibs=1500, coalesce_ms=0, rpo_ms=1000, loc_pool=2)),
        ("meta_ext_elasticfair", dict(policy_obj="bpf_elasticfair.bpf.o", dev_cap_kibs=1500, coalesce_ms=0, loc_pool=2)),
    ]
    metrics = ("tps", "p50_ms", "p99_ms", "host_mibs", "total_bg_ops_s", "atom_ops_s", "mqtt_ops_s", "bg_journal_mib")
    raw = {name: {m: [] for m in metrics} for name, _ in configs}

    try:
        for tr in range(trials):
            order = configs[tr % len(configs):] + configs[:tr % len(configs)]
            for name, kw in order:
                r = s1.run_mixed_4tenant_v90(f"v18_{name}_t{tr}", work, dur, **kw)
                sq = r["sqlite"]
                raw[name]["tps"].append(sq.get("tps", 0.0))
                raw[name]["p50_ms"].append(sq.get("p50_ms", 0.0))
                raw[name]["p99_ms"].append(sq.get("p99_ms", 0.0))
                raw[name]["host_mibs"].append(r.get("host_mibs", 0.0))
                raw[name]["total_bg_ops_s"].append(r.get("total_bg_ops_s", 0.0))
                raw[name]["atom_ops_s"].append(r.get("atom_ops_s", 0.0))
                raw[name]["mqtt_ops_s"].append(r.get("mqtt_ops_s", 0.0))
                raw[name]["bg_journal_mib"].append(r.get("bg_journal_mib", 0.0))
                print(
                    f"  [A1 tr={tr+1}/{trials}] {name:26s}: TPS={sq.get('tps',0):6.2f}, "
                    f"P99={sq.get('p99_ms',0):6.2f}ms, Host={r.get('host_mibs',0):5.2f} MiB/s, "
                    f"Bg={r.get('total_bg_ops_s',0):5.1f}/s",
                    flush=True,
                )
    finally:
        shutil.rmtree(work, ignore_errors=True)

    summary = {name: {m: ci_stats(raw[name][m]) for m in metrics} for name, _ in configs}
    return {"trials": trials, "duration_s": dur, "policies": summary}


def _docker_get_cgid(cname: str):
    cid = s1.sh(f"docker inspect -f '{{{{.Id}}}}' {cname}").strip()
    for p in (f"/sys/fs/cgroup/system.slice/docker-{cid}.scope", f"/sys/fs/cgroup/docker/{cid}"):
        if os.path.exists(p):
            return os.stat(p).st_ino, p
    raise RuntimeError(f"Cannot find cgroup for {cname}")


def _docker_single_trial(mode: str, duration_s: int = 20):
    names = ["meta_db", "meta_atom", "meta_mqtt", "meta_log"]
    for n in names:
        s1.sh(f"docker rm -f {n} 2>/dev/null || true", check=False)
    for n in names:
        s1.sh(f"docker run -d --name {n} alpine:latest sleep 120")

    id_db, db_cg_path = _docker_get_cgid("meta_db")
    id_a, _ = _docker_get_cgid("meta_atom")
    id_m, _ = _docker_get_cgid("meta_mqtt")
    id_l, _ = _docker_get_cgid("meta_log")

    ctl = None
    st0 = s1.read_kstats()
    try:
        if mode == "meta_ext":
            ctl = subprocess.Popen(
                [str(CTL), "--obj", str(BPF_DIR / "bpf_wearbudget.bpf.o"),
                 "--coalesce-ms", "15",
                 "--tenant", f"{id_db}:0:0:0:0",
                 "--tenant", f"{id_a}:350:1:2:500:1",
                 "--tenant", f"{id_m}:350:1:2:500:1",
                 "--tenant", f"{id_l}:350:1:2:500:1"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            time.sleep(0.8)

        db_file = "/var/tmp/v18_docker_wal.db"
        s1.sh(f"rm -f {db_file}*", check=False)
        conn = sqlite3.connect(db_file)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT);")
        for i in range(100):
            conn.execute("INSERT INTO kv VALUES (?,?)", (i, "X" * 200))
        conn.commit()
        conn.close()

        bg_procs = []
        for n in ["meta_atom", "meta_mqtt", "meta_log"]:
            p = subprocess.Popen(
                ["docker", "exec", n, "sh", "-c",
                 f"mkdir -p /var/data; t_end=$(($(date +%s)+{duration_s})); n=0; "
                 f"while [ $(date +%s) -lt $t_end ]; do "
                 f"  head -c 1024 /dev/zero > /var/data/a.tmp && (fsync /var/data/a.tmp 2>/dev/null || sync /var/data/a.tmp); "
                 f"  mv /var/data/a.tmp /var/data/a.json; n=$((n+1)); "
                 f"done; echo $n"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            bg_procs.append(p)

        w0 = s1.mmc_write_bytes()
        db_out = s1.sh(
            f"bash -c 'echo $$ > {db_cg_path}/cgroup.procs; python3 -c \""
            f"import sqlite3, time\n"
            f"c=sqlite3.connect(\\\"{db_file}\\\"); c.execute(\\\"PRAGMA synchronous=FULL;\\\")\n"
            f"lats=[]; t0=time.monotonic(); i=0\n"
            f"while time.monotonic()-t0<{duration_s}:\n"
            f"  ts=time.monotonic(); c.execute(\\\"INSERT OR REPLACE INTO kv VALUES (?,?)\\\", (i%100, \\\"V\\\"*200)); c.commit()\n"
            f"  lats.append((time.monotonic()-ts)*1000.0); i+=1\n"
            f"el=time.monotonic()-t0; lats.sort()\n"
            f"print(f\\\"{{i/el:.2f}} {{lats[int(len(lats)*0.99)]:.2f}}\\\")\"'"
        )
        bg_total = 0
        for p in bg_procs:
            o, _ = p.communicate(timeout=duration_s + 30)
            lines = [ln.strip() for ln in o.splitlines() if ln.strip().isdigit()]
            if lines:
                bg_total += int(lines[-1])
        s1.sh("sync")
        w1 = s1.mmc_write_bytes()
        st1 = s1.read_kstats()
        tps, p99 = map(float, db_out.splitlines()[-1].split())
        return {
            "tps": tps,
            "p99_ms": p99,
            "host_mibs": round((w1 - w0) / 1048576.0 / duration_s, 3),
            "bg_ops_s": round(bg_total / float(duration_s), 2),
            "admit_calls": st1.get("admit_calls", 0) - st0.get("admit_calls", 0),
            "lockdep_violations": st1.get("lockdep_violations", 0) - st0.get("lockdep_violations", 0),
        }
    finally:
        if ctl is not None:
            s1.stop_ctl(ctl)
        for n in names:
            s1.sh(f"docker rm -f {n} 2>/dev/null || true", check=False)
        s1.sh("rm -f /var/tmp/v18_docker_wal.db*", check=False)


def run_a2_docker_n3(trials: int = 3, dur: int = 20):
    print(f"\n================ [A2] Live Docker 26.1.5 overlay2 (n={trials} x {dur}s interleaved) ================", flush=True)
    metrics = ("tps", "p99_ms", "host_mibs", "bg_ops_s")
    raw = {m: {k: [] for k in metrics} for m in ("unprotected", "meta_ext")}
    for tr in range(trials):
        seq = ("meta_ext", "unprotected") if (tr % 2 == 1) else ("unprotected", "meta_ext")
        for mode in seq:
            r = _docker_single_trial(mode, dur)
            for k in metrics:
                raw[mode][k].append(r[k])
            print(
                f"  [A2 tr={tr+1}/{trials}] {mode:12s}: TPS={r['tps']:6.2f}, P99={r['p99_ms']:6.2f}ms, "
                f"Host={r['host_mibs']:5.2f} MiB/s, Bg={r['bg_ops_s']:5.1f}/s",
                flush=True,
            )
    u_tps = ci_stats(raw["unprotected"]["tps"])
    m_tps = ci_stats(raw["meta_ext"]["tps"])
    return {
        "trials": trials,
        "duration_s": dur,
        "unprotected": {k: ci_stats(raw["unprotected"][k]) for k in metrics},
        "meta_ext": {k: ci_stats(raw["meta_ext"][k]) for k in metrics},
        "tps_gain": round(m_tps["mean"] / max(u_tps["mean"], 1e-6), 2),
        "welch_tps": s1.welch_student_t(raw["meta_ext"]["tps"], raw["unprotected"]["tps"]),
    }


def run_a3_pg17_n5(trials: int = 5, dur: int = 30):
    print(f"\n================ [A3] PostgreSQL 17 4-Client pgbench (n={trials} x {dur}s interleaved + 5s prewarm) ================", flush=True)
    pg_bin = None
    for cand in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True):
        if (cand / "initdb").exists():
            pg_bin = cand
            break
    assert pg_bin is not None, "PostgreSQL binaries not found!"

    pgdata = Path("/var/tmp/v18_pgdata")
    log_dir = Path("/var/tmp/v18_pg_logs")
    bg_dir = Path("/var/tmp/v18_pg_bg")
    shutil.rmtree(pgdata, ignore_errors=True)
    shutil.rmtree(log_dir, ignore_errors=True)
    pgdata.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    s1.sh(f"chown -R postgres:postgres {pgdata} {log_dir}")

    s1.sh(f'su - postgres -c "{pg_bin}/initdb -D {pgdata} --no-locale --encoding=UTF8 >/dev/null"')
    (pgdata / "postgresql.auto.conf").write_text(
        "port = 55434\nlisten_addresses = '127.0.0.1'\nmax_connections = 64\n"
        "shared_buffers = '256MB'\nsynchronous_commit = on\nfsync = on\n"
        "full_page_writes = on\nwal_sync_method = fdatasync\ncheckpoint_timeout = '30min'\n"
        "max_wal_size = '2GB'\n"
    )
    s1.sh(f"chown postgres:postgres {pgdata}/postgresql.auto.conf")

    cg_pg, cid_pg = s1.ensure_cg("v18_pg_fg")
    cg_b1, cid_b1 = s1.ensure_cg("v18_pg_bg1")
    cg_b2, cid_b2 = s1.ensure_cg("v18_pg_bg2")
    s1.enable_io_ctrl()

    s1.sh(f'bash -c "echo $$ > {cg_pg}/cgroup.procs; su - postgres -c \\"{pg_bin}/pg_ctl -D {pgdata} -l {pgdata}/pg.log start\\""')
    time.sleep(2.0)
    for pid in s1.sh(f'pgrep -f "{pgdata}" || true', check=False).split():
        try:
            (cg_pg / "cgroup.procs").write_text(pid + "\n")
        except OSError:
            pass

    s1.sh(f'su - postgres -c "{pg_bin}/createdb -p 55434 pgbench_db"')
    s1.sh(f'su - postgres -c "{pg_bin}/pgbench -p 55434 -i -s 5 pgbench_db >/dev/null 2>&1"')
    # Run initial warm-up & checkpoint before timed trials
    s1.sh(f'su - postgres -c "{pg_bin}/pgbench -p 55434 -c 4 -j 4 -T 10 pgbench_db >/dev/null 2>&1"')
    s1.sh(f'su - postgres -c "{pg_bin}/psql -p 55434 -d pgbench_db -c CHECKPOINT >/dev/null 2>&1"')
    s1.sh("sync")

    pg_configs = [
        ("pg_solo_fg_only", None, 0, False),
        ("linux_unprotected", None, 0, True),
        ("io_max_350k_20wiops", None, 20, True),
        ("meta_ext_tailguard", ("bpf_tailguard.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:300:1:1:0:2", f"{cid_b2}:300:1:1:0:2"], 15, 8, 0), 0, True),
        ("meta_ext_auto_slo12ms", ("bpf_autotailguard.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:0:1:1:0:2", f"{cid_b2}:0:1:1:0:2"], 15, 12, 0), 0, True),
        ("meta_ext_rpo_500ms", ("bpf_wearbudget.bpf.o", [f"{cid_pg}:0:0:0:0", f"{cid_b1}:300:1:3:500:2", f"{cid_b2}:300:1:3:500:2"], 0, 8, 1500), 0, True),
    ]
    metrics = ("tps", "lat_avg_ms", "p50_ms", "p99_ms", "bg_ops_s", "host_mibs")
    pg_raw = {k: {m: [] for m in metrics} for k, _, _, _ in pg_configs}

    try:
        for tr in range(trials):
            order = pg_configs[tr % len(pg_configs):] + pg_configs[:tr % len(pg_configs)]
            for name, pol, wiops, with_bg in order:
                s1.reset_cg_io(cg_b1)
                s1.reset_cg_io(cg_b2)
                if wiops > 0:
                    (cg_b1 / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops={wiops}\n")
                    (cg_b2 / "io.max").write_text(f"{BLK_DEV} wbps=358400 wiops={wiops}\n")
                shutil.rmtree(bg_dir, ignore_errors=True)
                (bg_dir / "a1").mkdir(parents=True)
                (bg_dir / "a2").mkdir(parents=True)
                # Keep PG processes pinned in cg_pg
                for pid in s1.sh(f'pgrep -f "{pgdata}" || true', check=False).split():
                    try:
                        (cg_pg / "cgroup.procs").write_text(pid + "\n")
                    except OSError:
                        pass

                for old_l in glob.glob(f"{log_dir}/pg_{name}_{tr}.*"):
                    try:
                        os.unlink(old_l)
                    except OSError:
                        pass
                log_prefix = log_dir / f"pg_{name}_{tr}"

                ctl = s1.start_ctl(pol[0], pol[1], coalesce_ms=pol[2], slo_ms=pol[3], dev_cap_kibs=pol[4]) if pol else None
                s1.sh("sync")
                # 5s warm-up before measurement window
                s1.sh(f'su - postgres -c "{pg_bin}/pgbench -p 55434 -c 4 -j 4 -T 5 pgbench_db >/dev/null 2>&1"')
                s1.sh("sync")
                b0 = s1.mmc_write_bytes()
                p_a1 = p_a2 = None
                if with_bg:
                    p_a1 = s1.run_in_cg(
                        cg_b1,
                        [str(BENCH), "--mode", "openloop", "--dir", str(bg_dir / "a1"),
                         "--workload", "atomicjson", "--rate-hz", "80", "--duration", str(dur * 10)],
                    )
                    p_a2 = s1.run_in_cg(
                        cg_b2,
                        [str(BENCH), "--mode", "openloop", "--dir", str(bg_dir / "a2"),
                         "--workload", "mqttspool", "--rate-hz", "80", "--duration", str(dur * 10)],
                    )

                pg_out = s1.sh(
                    f'su - postgres -c "{pg_bin}/pgbench -p 55434 -c 4 -j 4 -T {dur} '
                    f'-l --log-prefix={log_prefix} -P {dur} pgbench_db"'
                )
                bg_ops = 0
                if with_bg:
                    p_a1.send_signal(signal.SIGTERM)
                    p_a2.send_signal(signal.SIGTERM)
                    o1, _ = p_a1.communicate(timeout=15)
                    o2, _ = p_a2.communicate(timeout=15)
                    if o1.strip():
                        bg_ops += json.loads(o1.strip().splitlines()[-1]).get("completed_ops", 0)
                    if o2.strip():
                        bg_ops += json.loads(o2.strip().splitlines()[-1]).get("completed_ops", 0)
                s1.sh("sync")
                b1 = s1.mmc_write_bytes()
                s1.stop_ctl(ctl)

                tps = lat = 0.0
                for line in pg_out.splitlines():
                    if line.startswith("tps ="):
                        tps = float(line.split("=")[1].split("(")[0].strip())
                    if line.startswith("latency average ="):
                        lat = float(line.split("=")[1].split("ms")[0].strip())

                pstats = addon.parse_pgbench_latencies_ms(log_prefix)
                for old_l in glob.glob(f"{log_prefix}.*"):
                    try:
                        os.unlink(old_l)
                    except OSError:
                        pass

                pg_raw[name]["tps"].append(tps)
                pg_raw[name]["lat_avg_ms"].append(lat)
                pg_raw[name]["p50_ms"].append(pstats["p50_ms"])
                pg_raw[name]["p99_ms"].append(pstats["p99_ms"])
                pg_raw[name]["bg_ops_s"].append(round(bg_ops / dur, 2))
                pg_raw[name]["host_mibs"].append(round((b1 - b0) / 1048576.0 / dur, 3))
                print(
                    f"  [A3 tr={tr+1}/{trials}] {name:22s}: TPS={tps:6.1f}, P50={pstats['p50_ms']:5.2f}ms, "
                    f"P99={pstats['p99_ms']:6.2f}ms, bg={bg_ops/dur:5.1f}/s, host={(b1-b0)/1048576.0/dur:.2f} MiB/s",
                    flush=True,
                )
    finally:
        s1.sh(f'su - postgres -c "{pg_bin}/pg_ctl -D {pgdata} -m fast stop" || true', check=False)
        shutil.rmtree(pgdata, ignore_errors=True)
        shutil.rmtree(log_dir, ignore_errors=True)
        shutil.rmtree(bg_dir, ignore_errors=True)

    out = {k: {m: ci_stats(pg_raw[k][m]) for m in metrics} for k, _, _, _ in pg_configs}
    out["welch_student_t"] = {
        "tailguard_vs_unprotected_tps": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["tps"], pg_raw["linux_unprotected"]["tps"]),
        "tailguard_vs_unprotected_p99": s1.welch_student_t(pg_raw["meta_ext_tailguard"]["p99_ms"], pg_raw["linux_unprotected"]["p99_ms"]),
        "rpo_vs_unprotected_tps": s1.welch_student_t(pg_raw["meta_ext_rpo_500ms"]["tps"], pg_raw["linux_unprotected"]["tps"]),
        "rpo_vs_unprotected_p99": s1.welch_student_t(pg_raw["meta_ext_rpo_500ms"]["p99_ms"], pg_raw["linux_unprotected"]["p99_ms"]),
    }
    return {"trials": trials, "duration_s": dur, "policies": out}


def run_a4_autotailguard_n5(trials: int = 5, warm_s: int = 4, dur_s: int = 12):
    print(f"\n================ [A4] AutoTailGuard SLO Sweep (n={trials} x ({warm_s}s warm + {dur_s}s)) ================", flush=True)
    fg_cg, fg_cgid = s1.ensure_cg("v18_atg_fg")
    bg_cg, bg_cgid = s1.ensure_cg("v18_atg_bg")
    work = Path("/var/tmp/v18_atg_work")
    dump_p = Path("/tmp/v18_atg_dump.json")
    slos = [8, 15, 30]
    raw = {slo: {"tps": [], "p99_ms": [], "bg_ops_s": [], "aimd_kibs": []} for slo in slos}

    try:
        for tr in range(trials):
            order = slos[tr % len(slos):] + slos[:tr % len(slos)]
            for slo in order:
                shutil.rmtree(work, ignore_errors=True)
                work.mkdir(parents=True, exist_ok=True)
                db = work / "fg.db"
                if dump_p.exists():
                    dump_p.unlink()
                ctl = s1.start_ctl(
                    "bpf_autotailguard.bpf.o",
                    [f"{fg_cgid}:0:0:1:0", f"{bg_cgid}:350:1:1:0"],
                    slo_ms=slo,
                    dump=dump_p,
                )
                bg_cnt = work / "bg_cnt"
                bg_cnt.write_text("0")
                bg_py = (
                    f"import os; open('{bg_cg}/cgroup.procs','w').write(str(os.getpid())); p=b'A'*4096; i=0\n"
                    f"while True:\n"
                    f" t='{work}/b_'+str(i&15)+'.tmp'; d='{work}/b_'+str(i&15)+'.json'\n"
                    f" fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644); os.write(fd,p); os.fsync(fd); os.close(fd)\n"
                    f" os.rename(t,d); i+=1\n"
                    f" if (i&1)==0: open('{bg_cnt}','w').write(str(i))\n"
                )
                bg_p = subprocess.Popen(["python3", "-c", bg_py])

                fg_code = f"""
import json, os, sqlite3, time
open({str(fg_cg)!r} + '/cgroup.procs', 'w').write(str(os.getpid()))
conn = sqlite3.connect({str(db)!r})
conn.execute("PRAGMA journal_mode=WAL;")
conn.execute("PRAGMA synchronous=FULL;")
conn.execute("CREATE TABLE IF NOT EXISTS kv(k INTEGER PRIMARY KEY, v TEXT);")
conn.commit()
# Steady-state AIMD warm-up
tw = time.monotonic()
k = 0
while time.monotonic() - tw < {warm_s}:
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (k & 255, "V" * 256))
    conn.commit()
    k += 1
bg0 = int(open({str(bg_cnt)!r}).read().strip() or "0")
lats = []
t0 = time.monotonic()
m = 0
while time.monotonic() - t0 < {dur_s}:
    ts = time.monotonic()
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", ((k + m) & 255, "V" * 256))
    conn.commit()
    lats.append((time.monotonic() - ts) * 1000.0)
    m += 1
el = time.monotonic() - t0
bg1 = int(open({str(bg_cnt)!r}).read().strip() or "0")
conn.close()
lats.sort()
p99 = lats[int(len(lats) * 0.99)] if lats else 0.0
print(json.dumps({{"tps": round(m/el, 2), "p99_ms": round(p99, 2), "bg_ops_s": round((bg1 - bg0)/el, 2)}}))
"""
                fg_p = subprocess.Popen(["python3", "-c", fg_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                fg_out, fg_err = fg_p.communicate(timeout=warm_s + dur_s + 30)
                bg_p.terminate()
                try:
                    bg_p.wait(timeout=3)
                except Exception:
                    bg_p.kill()
                s1.stop_ctl(ctl)
                if fg_p.returncode != 0:
                    raise RuntimeError(f"AutoTailGuard FG failed: {fg_err}")
                rec = json.loads(fg_out.strip().splitlines()[-1])
                aimd = 0.0
                if dump_p.exists():
                    try:
                        dj = json.loads(dump_p.read_text())
                        devs = dj.get("devices", [])
                        if devs:
                            best = max(devs, key=lambda x: x.get("total_commits", 0))
                            aimd = round(best.get("aimd_rate_bps", 0) / 1024.0, 1)
                    except Exception:
                        pass
                rec["aimd_kibs"] = aimd
                for k_m in ("tps", "p99_ms", "bg_ops_s", "aimd_kibs"):
                    raw[slo][k_m].append(rec[k_m])
                print(
                    f"  [A4 tr={tr+1}/{trials}] SLO={slo:2d}ms: TPS={rec['tps']:6.2f}, "
                    f"P99={rec['p99_ms']:5.2f}ms, Bg={rec['bg_ops_s']:5.1f}/s, AIMD={aimd:6.1f} KiB/s",
                    flush=True,
                )
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if dump_p.exists():
            dump_p.unlink()

    summary = {
        f"slo_{slo}ms": {k_m: ci_stats(raw[slo][k_m]) for k_m in ("tps", "p99_ms", "bg_ops_s", "aimd_kibs")}
        for slo in slos
    }
    return {"trials": trials, "warm_s": warm_s, "duration_s": dur_s, "slo_sweep_n5": summary}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parts", default="a1,a2,a3,a4", help="Comma-separated parts to run")
    args = ap.parse_args()
    parts = [p.strip().lower() for p in args.parts.split(",") if p.strip()]

    data = {}
    if OUT_PATH.exists():
        try:
            data = json.loads(OUT_PATH.read_text())
        except Exception:
            data = {}
    data["meta"] = s1.check_prod_kernel()
    data["meta"]["timestamp_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    if "a1" in parts:
        data["a1_saturated_n3_30s"] = run_a1_saturated_n3(trials=3, dur=30)
        save_ckpt(data)
    if "a2" in parts:
        data["a2_docker_overlay2_n3_20s"] = run_a2_docker_n3(trials=3, dur=20)
        save_ckpt(data)
    if "a3" in parts:
        data["a3_pg17_n5_30s"] = run_a3_pg17_n5(trials=5, dur=30)
        save_ckpt(data)
    if "a4" in parts:
        data["a4_autotailguard_slo_n5"] = run_a4_autotailguard_n5(trials=5, warm_s=4, dur_s=12)
        save_ckpt(data)

    data["dmesg_warnings"] = s1.dmesg_warn_count()
    save_ckpt(data)
    print(f"\nALL RPi5 v18 STATS UPGRADE PARTS DONE -> {OUT_PATH}", flush=True)


if __name__ == "__main__":
    main()
