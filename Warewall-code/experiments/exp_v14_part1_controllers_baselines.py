#!/usr/bin/env python3
"""
WearWall v14 Hardware Evaluation Suite — Part 1:
  1. Solo physical reference byte/op measurements on /dev/mmcblk0p2 (atomic_json,
     mqtt_spool, xattr_zero, fio_32k_fsync, sstable_64k).
  2. Matched-service calibration on Mix A to freeze --padll-diff-scale so PADLL-Diff
     delivers matched solo-inferred add-on throughput (~700 KiB/s) on Mix A.
  3. 60-Second Steady-State (>= 2x dirty_expire) Replicated Main Matrix:
     - n = 5 x 60s trials: unprotected, bfq_1000_1_plus_iomax, padll_diff_frozen, wearwall_qos
     - n = 3 x 60s trials: native_memcg_iomax, ext4_commit60_noatime, wearwall_fixed_res
     Outputs paired 95% CIs, two-sided paired t-test p-values, completed ops & P99s,
     solo-inferred vs ledger KiB/s (overcharge %), and post-sync drain %.

Intermediate checkpoints written to /dev/shm (tmpfs -> 0 disk interference);
final JSON saved to results/exp_v14_part1.json.
"""
import json
import math
import os
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
TMP  = ROOT / ".work_v14_p1"
SHM_CKPT = Path("/dev/shm/ww_v14_part1_ckpt.json")
OUT_JSON = ROOT / "results/exp_v14_part1.json"
CG_ROOT = Path("/sys/fs/cgroup/ww_v14_p1_cg")
SCHED_PATH = Path("/sys/block/mmcblk0/queue/scheduler")

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4


def read_mmc_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def get_active_scheduler():
    for tok in SCHED_PATH.read_text().split():
        if tok.startswith("[") and tok.endswith("]"):
            return tok[1:-1]
    return "mq-deadline"


def set_scheduler(name):
    SCHED_PATH.write_text(f"{name}\n")


def mean_ci95(vals):
    n = len(vals)
    if n == 0:
        return 0.0, 0.0
    m = sum(vals) / n
    if n < 2:
        return round(m, 3), 0.0
    s = math.sqrt(sum((x - m) ** 2 for x in vals) / (n - 1))
    tval = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776}.get(n - 1, 2.571)
    return round(m, 3), round(tval * s / math.sqrt(n), 3)


def _betainc_reg(a, b, x):
    """Regularized incomplete beta I_x(a, b) via Lentz continued fraction for exact student-t p-values."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    front = math.exp(math.log(x) * a + math.log(1.0 - x) * b + lbeta)
    if x > (a + 1.0) / (a + b + 2.0):
        return 1.0 - _betainc_reg(b, a, 1.0 - x)
    eps = 1e-12
    fpmin = 1e-30
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, 200):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return front * h / a


def paired_ttest_p(xs, ys):
    """Two-sided paired t-test p-value across min(len(xs), len(ys)) paired trials."""
    k = min(len(xs), len(ys))
    if k < 2:
        return 1.0
    diffs = [xs[i] - ys[i] for i in range(k)]
    md = sum(diffs) / k
    sd = math.sqrt(sum((d - md) ** 2 for d in diffs) / (k - 1))
    if sd < 1e-12:
        return 0.0 if abs(md) > 0 else 1.0
    t_stat = abs(md) / (sd / math.sqrt(k))
    df = k - 1
    x = df / (df + t_stat * t_stat)
    return round(_betainc_reg(0.5 * df, 0.5, x), 6)


def setup_cg_root():
    rsub = Path("/sys/fs/cgroup/cgroup.subtree_control")
    cur = rsub.read_text().strip()
    if "memory" not in cur or "io" not in cur:
        rsub.write_text("+memory +io\n")
    cleanup_cg_root()
    CG_ROOT.mkdir(exist_ok=True)
    (CG_ROOT / "cgroup.subtree_control").write_text("+memory +io\n")


def cleanup_cg_root():
    if CG_ROOT.exists():
        for ch in sorted(CG_ROOT.glob("*"), reverse=True):
            if ch.is_dir():
                try:
                    ch.rmdir()
                except OSError:
                    pass
        try:
            CG_ROOT.rmdir()
        except OSError:
            pass


def make_leaf_cg(name, wbps=None, bfq_weight=None):
    d = CG_ROOT / name
    if d.exists():
        try:
            d.rmdir()
        except OSError:
            pass
    d.mkdir(exist_ok=True)
    if wbps is not None:
        (d / "io.max").write_text(f"179:0 wbps={wbps}\n")
    if bfq_weight is not None and (d / "io.bfq.weight").exists():
        (d / "io.bfq.weight").write_text(f"{bfq_weight}\n")
    return d


def spawn_in_cg(cg_dir, cmd):
    return subprocess.Popen(cmd, preexec_fn=lambda: (cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n"))


def measure_solo_bop():
    print("=== [Step 1] Measuring Solo Physical Bytes/Op on /dev/mmcblk0p2 (12s each) ===", flush=True)
    refs = {}
    dur = 12
    for name, cmd_fn in [
        ("atomic_json", lambda wd: [WORK, "atomic_json", str(wd), str(dur), str(wd / "m.json")]),
        ("mqtt_spool",  lambda wd: [WORK, "mqtt_spool", str(wd), str(dur), str(wd / "m.json")]),
        ("xattr_zero",  lambda wd: [WORK, "xattr_zero", str(wd), str(dur), str(wd / "m.json")]),
    ]:
        wd = TMP / f"solo_{name}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        os.sync(); time.sleep(1.0)
        b0, t0 = read_mmc_bytes(), time.perf_counter()
        subprocess.run(cmd_fn(wd), check=True)
        os.sync()
        ws = time.perf_counter() - t0
        b1 = read_mmc_bytes()
        mj = json.loads((wd / "m.json").read_text())
        bop = (b1 - b0) / max(1, mj["ops"])
        refs[name] = {
            "ops": mj["ops"],
            "wall_s": round(ws, 2),
            "host_mib_s": round((b1 - b0) / 1048576.0 / ws, 3),
            "bytes_per_op": round(bop, 1),
        }
        shutil.rmtree(wd, ignore_errors=True)
        print(f"  [Solo {name:14s}] {refs[name]['bytes_per_op']:.1f} B/op ({refs[name]['host_mib_s']:.2f} MiB/s)", flush=True)

    # Solo fio --bs=32k --fsync=1
    wd = TMP / "solo_fio32k"
    shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
    os.sync(); time.sleep(1.0)
    b0, t0 = read_mmc_bytes(), time.perf_counter()
    subprocess.run([
        "/usr/bin/fio", "--ioengine=psync", "--name=w", f"--directory={wd}",
        "--rw=write", "--bs=32k", "--size=16m", "--fsync=1",
        "--time_based", f"--runtime={dur}", "--output-format=json", f"--output={wd}/fio.json"
    ], check=True, stdout=subprocess.DEVNULL)
    os.sync()
    ws = time.perf_counter() - t0
    b1 = read_mmc_bytes()
    fj = json.loads((wd / "fio.json").read_text())
    f_ops = fj["jobs"][0]["write"]["total_ios"]
    refs["fio_32k_fsync"] = {
        "ops": f_ops,
        "wall_s": round(ws, 2),
        "host_mib_s": round((b1 - b0) / 1048576.0 / ws, 3),
        "bytes_per_op": round((b1 - b0) / max(1, f_ops), 1),
    }
    shutil.rmtree(wd, ignore_errors=True)
    print(f"  [Solo fio_32k_fsync ] {refs['fio_32k_fsync']['bytes_per_op']:.1f} B/op ({refs['fio_32k_fsync']['host_mib_s']:.2f} MiB/s)", flush=True)

    # Solo bare warm-WAL SQLite (15s reference on /dev/mmcblk0p2)
    wd = TMP / "solo_sqlite"
    shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
    os.sync(); time.sleep(1.0)
    b0, t0 = read_mmc_bytes(), time.perf_counter()
    subprocess.run(["python3", SQLP, str(wd), "15", str(wd / "m.json"), "0", "WAL", "1"], check=True)
    os.sync()
    ws = time.perf_counter() - t0
    b1 = read_mmc_bytes()
    ms = json.loads((wd / "m.json").read_text())
    refs["bare_sqlite_warm_wal"] = {
        "tps": ms["tps"], "p50_ms": ms["p50_ms"], "p99_ms": ms["p99_ms"],
        "host_mib_s": round((b1 - b0) / 1048576.0 / ws, 3),
        "bytes_per_tx": round((b1 - b0) / max(1, ms["ops"]), 1),
    }
    shutil.rmtree(wd, ignore_errors=True)
    print(f"  [Solo SQLite WarmWAL] {ms['tps']:.1f} TPS (P99={ms['p99_ms']:.2f} ms, {refs['bare_sqlite_warm_wal']['host_mib_s']:.2f} MiB/s)", flush=True)
    return refs


def run_mix_a_gate(wd, dur, mode, solo_atom_bop, solo_mqtt_bop, extra_args=None):
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    oj = wd / "gate.json"
    os.sync(); time.sleep(1.2)
    cmd = [
        GATE, "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(oj),
    ]
    if extra_args:
        cmd += extra_args
    cmd += [
        "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
        "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
        "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
        "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
    ]
    subprocess.run(cmd, check=True)
    g = json.loads(oj.read_text())
    ms = json.loads((wd / "core.json").read_text())
    ma = json.loads((wd / "atom.json").read_text())
    mm = json.loads((wd / "mqtt.json").read_text())
    ml = json.loads((wd / "log.json").read_text())
    ws = g["wall_s"]
    tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
    host_mib_s = tot_b / 1048576.0 / ws
    drain_pct = 100.0 * g["post_sync_drain_bytes"] / max(1, tot_b)
    indep_atom = (ma["ops"] * solo_atom_bop) / 1024.0 / ws
    indep_mqtt = (mm["ops"] * solo_mqtt_bop) / 1024.0 / ws
    indep_addons = indep_atom + indep_mqtt
    led_atom = g["tenants"][1]["total_attributed_bytes"] / 1024.0 / ws
    led_mqtt = g["tenants"][2]["total_attributed_bytes"] / 1024.0 / ws
    led_addons = led_atom + led_mqtt
    shutil.rmtree(wd, ignore_errors=True)
    return {
        "wall_s": round(ws, 2),
        "core_tps": ms["tps"],
        "core_ops": ms["ops"],
        "core_p50_ms": ms["p50_ms"],
        "core_p99_ms": ms["p99_ms"],
        "atom_ops": ma["ops"],
        "atom_p99_ms": ma["p99_ms"],
        "mqtt_ops": mm["ops"],
        "mqtt_p99_ms": mm["p99_ms"],
        "addons_total_ops": ma["ops"] + mm["ops"],
        "addons_mean_p99_ms": round(0.5 * (ma["p99_ms"] + mm["p99_ms"]), 2),
        "logger_ops": ml["ops"],
        "indep_addons_kib_s": round(indep_addons, 1),
        "ledger_addons_kib_s": round(led_addons, 1),
        "overcharge_pct": round(100.0 * (led_addons - indep_addons) / max(1.0, indep_addons), 2),
        "quota_err_pct": round(100.0 * (indep_addons - 700.0) / 700.0, 2),
        "host_mib_s_incl_drain": round(host_mib_s, 3),
        "drain_pct": round(drain_pct, 3),
        "tx_per_gib": round(ms["ops"] / max(1e-6, tot_b / (1024.0 ** 3)), 1),
        "lambdas": [round(t["final_lambda"], 3) for t in g["tenants"]],
        "forced_releases": sum(t["forced_release_count"] for t in g["tenants"]),
        "cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / ws, 2),
    }


def run_mix_a_native_cg(wd, dur, use_iomax, use_bfq, solo_atom_bop, solo_mqtt_bop):
    orig_sched = get_active_scheduler()
    setup_cg_root()
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "mqtt", "log"]:
        (wd / s).mkdir(parents=True)
    try:
        if use_bfq:
            set_scheduler("bfq")
        wbps = 358400 if use_iomax else None
        cg_core = make_leaf_cg("core", wbps=None, bfq_weight=(1000 if use_bfq else None))
        cg_log  = make_leaf_cg("log",  wbps=None, bfq_weight=(1000 if use_bfq else None))
        cg_atom = make_leaf_cg("atom", wbps=wbps, bfq_weight=(1 if use_bfq else None))
        cg_mqtt = make_leaf_cg("mqtt", wbps=wbps, bfq_weight=(1 if use_bfq else None))

        os.sync(); time.sleep(1.2)
        b0, t0 = read_mmc_bytes(), time.perf_counter()
        ps = [
            spawn_in_cg(cg_core, ["python3", SQLP, str(wd / "core"), str(dur), str(wd / "core.json"), "0", "WAL", "1"]),
            spawn_in_cg(cg_atom, [WORK, "atomic_json", str(wd / "atom"), str(dur), str(wd / "atom.json")]),
            spawn_in_cg(cg_mqtt, [WORK, "mqtt_spool", str(wd / "mqtt"), str(dur), str(wd / "mqtt.json")]),
            spawn_in_cg(cg_log,  [WORK, "append_log", str(wd / "log"), str(dur), str(wd / "log.json"), "40"]),
        ]
        for p in ps:
            p.wait()
        b_pre = read_mmc_bytes()
        os.sync(); time.sleep(0.1)
        b1 = read_mmc_bytes()
        ws = time.perf_counter() - t0
        tot_b = b1 - b0
        drain_b = max(0, b1 - b_pre)
        ms = json.loads((wd / "core.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        mm = json.loads((wd / "mqtt.json").read_text())
        ml = json.loads((wd / "log.json").read_text())
        indep_addons = (ma["ops"] * solo_atom_bop + mm["ops"] * solo_mqtt_bop) / 1024.0 / ws
        # Read kernel io.stat accounted bytes on add-ons!
        acc_b = 0
        for cg_d in [cg_atom, cg_mqtt]:
            for ln in (cg_d / "io.stat").read_text().splitlines():
                if ln.startswith("179:0 "):
                    for tok in ln.split():
                        if tok.startswith("wbytes="):
                            acc_b += int(tok.split("=")[1])
        acc_kib_s = acc_b / 1024.0 / ws
        return {
            "wall_s": round(ws, 2),
            "core_tps": ms["tps"],
            "core_ops": ms["ops"],
            "core_p50_ms": ms["p50_ms"],
            "core_p99_ms": ms["p99_ms"],
            "atom_ops": ma["ops"],
            "atom_p99_ms": ma["p99_ms"],
            "mqtt_ops": mm["ops"],
            "mqtt_p99_ms": mm["p99_ms"],
            "addons_total_ops": ma["ops"] + mm["ops"],
            "addons_mean_p99_ms": round(0.5 * (ma["p99_ms"] + mm["p99_ms"]), 2),
            "logger_ops": ml["ops"],
            "indep_addons_kib_s": round(indep_addons, 1),
            "ledger_addons_kib_s": round(acc_kib_s, 1),
            "overcharge_pct": round(100.0 * (acc_kib_s - indep_addons) / max(1.0, indep_addons), 2),
            "quota_err_pct": round(100.0 * (indep_addons - 700.0) / 700.0, 2),
            "host_mib_s_incl_drain": round(tot_b / 1048576.0 / ws, 3),
            "drain_pct": round(100.0 * drain_b / max(1, tot_b), 3),
            "tx_per_gib": round(ms["ops"] / max(1e-6, tot_b / (1024.0 ** 3)), 1),
        }
    finally:
        if use_bfq:
            set_scheduler(orig_sched)
        cleanup_cg_root()
        shutil.rmtree(wd, ignore_errors=True)


def summarize_matrix_row(trials):
    def mc(k):
        return mean_ci95([t[k] for t in trials])
    tps_m, tps_ci = mc("core_tps")
    p99_m, p99_ci = mc("core_p99_ms")
    host_m, host_ci = mc("host_mib_s_incl_drain")
    ind_m, ind_ci = mc("indep_addons_kib_s")
    led_m, led_ci = mc("ledger_addons_kib_s")
    ops_m, ops_ci = mc("addons_total_ops")
    ap99_m, ap99_ci = mc("addons_mean_p99_ms")
    oc_m, oc_ci = mc("overcharge_pct")
    qe_m, qe_ci = mc("quota_err_pct")
    txg_m, txg_ci = mc("tx_per_gib")
    return {
        "n_trials": len(trials),
        "core_tps_mean": tps_m, "core_tps_ci95": tps_ci,
        "core_p99_ms_mean": p99_m, "core_p99_ms_ci95": p99_ci,
        "host_mib_s_mean": host_m, "host_mib_s_ci95": host_ci,
        "indep_addons_kib_s_mean": ind_m, "indep_addons_kib_s_ci95": ind_ci,
        "ledger_addons_kib_s_mean": led_m, "ledger_addons_kib_s_ci95": led_ci,
        "overcharge_pct_mean": oc_m, "overcharge_pct_ci95": oc_ci,
        "quota_err_pct_mean": qe_m, "quota_err_pct_ci95": qe_ci,
        "addons_total_ops_mean": ops_m, "addons_total_ops_ci95": ops_ci,
        "addons_p99_ms_mean": ap99_m, "addons_p99_ms_ci95": ap99_ci,
        "tx_per_gib_mean": txg_m, "tx_per_gib_ci95": txg_ci,
        "trials": trials,
    }


def main():
    orig_sched = get_active_scheduler()
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True, exist_ok=True)
    state = {"meta": {"kernel": os.uname().release, "duration_steady_s": 60}}

    try:
        refs = measure_solo_bop()
        state["solo_refs"] = refs
        SHM_CKPT.write_text(json.dumps(state, indent=2))
        s_atom = refs["atomic_json"]["bytes_per_op"]
        s_mqtt = refs["mqtt_spool"]["bytes_per_op"]

        # Step 2: Matched-service calibration for PADLL-Diff on Mix A (20s probe)
        print("\n=== [Step 2] Calibrating Frozen --padll-diff-scale for Matched Add-on Service on Mix A ===", flush=True)
        p_raw = run_mix_a_gate(TMP / "cal_padll1", 20, "padll_diff", s_atom, s_mqtt, ["--padll-diff-scale", "1.0"])
        # At scale=1.0, padll_diff charges unscaled prior (~31 KiB/op vs ~82 KiB/op physical), yielding ~2.5x 700 KiB/s.
        # Compute exact frozen multiplier so padll_diff delivers ~700 KiB/s solo-inferred add-on writes on Mix A!
        frozen_scale = round(p_raw["indep_addons_kib_s"] / 700.0, 4)
        if frozen_scale < 1.0:
            frozen_scale = 1.0
        p_chk = run_mix_a_gate(TMP / "cal_padll_chk", 20, "padll_diff", s_atom, s_mqtt, ["--padll-diff-scale", str(frozen_scale)])
        # One fine-tuning Newton step to lock matched-service within ~2-3% on Mix A
        frozen_scale = round(frozen_scale * (p_chk["indep_addons_kib_s"] / 700.0), 4)
        state["frozen_padll_diff_calibration"] = {
            "unscaled_indep_kib_s": p_raw["indep_addons_kib_s"],
            "frozen_padll_diff_scale": frozen_scale,
            "verify_20s_indep_kib_s": p_chk["indep_addons_kib_s"],
        }
        SHM_CKPT.write_text(json.dumps(state, indent=2))
        print(f"  [Frozen PADLL-Diff Scale] scale={frozen_scale} (unscaled={p_raw['indep_addons_kib_s']} KiB/s -> verify={p_chk['indep_addons_kib_s']} KiB/s)", flush=True)

        # Step 3: 60-Second Steady-State Replicated Main Matrix (interleaved rounds!)
        print("\n=== [Step 3] Running 60-Second Steady-State (>= 2x dirty_expire) Interleaved Replicated Matrix ===", flush=True)
        dur = 60
        raw_trials = {
            "unprotected": [],
            "native_memcg_iomax": [],
            "bfq_1000_1_plus_iomax": [],
            "ext4_commit60_noatime": [],
            "padll_diff_frozen": [],
            "wearwall_fixed_res": [],
            "wearwall_qos": [],
        }

        for r in range(5):
            print(f"  --- Round {r + 1}/5 (60s per policy) ---", flush=True)
            t_unp = run_mix_a_gate(TMP / f"r{r}_unp", dur, "none", s_atom, s_mqtt)
            raw_trials["unprotected"].append(t_unp)
            print(f"    unprotected          : {t_unp['core_tps']:6.1f} TPS (P99={t_unp['core_p99_ms']:5.2f} ms), host={t_unp['host_mib_s_incl_drain']:.3f} MiB/s, addons={t_unp['indep_addons_kib_s']:.1f} KiB/s", flush=True)

            if r < 3:
                t_iom = run_mix_a_native_cg(TMP / f"r{r}_iom", dur, True, False, s_atom, s_mqtt)
                raw_trials["native_memcg_iomax"].append(t_iom)
                print(f"    native_memcg_iomax   : {t_iom['core_tps']:6.1f} TPS (P99={t_iom['core_p99_ms']:5.2f} ms), host={t_iom['host_mib_s_incl_drain']:.3f} MiB/s, addons={t_iom['indep_addons_kib_s']:.1f} KiB/s", flush=True)

            t_bfq = run_mix_a_native_cg(TMP / f"r{r}_bfq", dur, True, True, s_atom, s_mqtt)
            raw_trials["bfq_1000_1_plus_iomax"].append(t_bfq)
            print(f"    bfq_1000_1_plus_iomax: {t_bfq['core_tps']:6.1f} TPS (P99={t_bfq['core_p99_ms']:5.2f} ms), host={t_bfq['host_mib_s_incl_drain']:.3f} MiB/s, addons={t_bfq['indep_addons_kib_s']:.1f} KiB/s", flush=True)

            if r < 3:
                try:
                    subprocess.run(["mount", "-o", "remount,commit=60,noatime", "/"], check=True)
                    t_c60 = run_mix_a_gate(TMP / f"r{r}_c60", dur, "none", s_atom, s_mqtt)
                finally:
                    subprocess.run(["mount", "-o", "remount,commit=5,relatime", "/"], check=True)
                raw_trials["ext4_commit60_noatime"].append(t_c60)
                print(f"    ext4_commit60_noatime: {t_c60['core_tps']:6.1f} TPS (P99={t_c60['core_p99_ms']:5.2f} ms), host={t_c60['host_mib_s_incl_drain']:.3f} MiB/s, addons={t_c60['indep_addons_kib_s']:.1f} KiB/s", flush=True)

            t_pad = run_mix_a_gate(TMP / f"r{r}_pad", dur, "padll_diff", s_atom, s_mqtt, ["--padll-diff-scale", str(frozen_scale)])
            raw_trials["padll_diff_frozen"].append(t_pad)
            print(f"    padll_diff_frozen    : {t_pad['core_tps']:6.1f} TPS (P99={t_pad['core_p99_ms']:5.2f} ms), host={t_pad['host_mib_s_incl_drain']:.3f} MiB/s, addons={t_pad['indep_addons_kib_s']:.1f} KiB/s (ops={t_pad['addons_total_ops']})", flush=True)

            if r < 3:
                t_fres = run_mix_a_gate(TMP / f"r{r}_fres", dur, "wearwall_fixed_res", s_atom, s_mqtt)
                raw_trials["wearwall_fixed_res"].append(t_fres)
                print(f"    wearwall_fixed_res   : {t_fres['core_tps']:6.1f} TPS (P99={t_fres['core_p99_ms']:5.2f} ms), host={t_fres['host_mib_s_incl_drain']:.3f} MiB/s, addons={t_fres['indep_addons_kib_s']:.1f} / led={t_fres['ledger_addons_kib_s']:.1f} KiB/s", flush=True)

            t_ww = run_mix_a_gate(TMP / f"r{r}_ww", dur, "wearwall", s_atom, s_mqtt)
            raw_trials["wearwall_qos"].append(t_ww)
            print(f"    wearwall_qos         : {t_ww['core_tps']:6.1f} TPS (P99={t_ww['core_p99_ms']:5.2f} ms), host={t_ww['host_mib_s_incl_drain']:.3f} MiB/s, addons={t_ww['indep_addons_kib_s']:.1f} / led={t_ww['ledger_addons_kib_s']:.1f} KiB/s (oc={t_ww['overcharge_pct']:+.1f}%)", flush=True)

            state["steady_60s_partial"] = {k: summarize_matrix_row(v) for k, v in raw_trials.items() if v}
            SHM_CKPT.write_text(json.dumps(state, indent=2))

        summary = {k: summarize_matrix_row(v) for k, v in raw_trials.items()}
        ww_tps = [t["core_tps"] for t in raw_trials["wearwall_qos"]]
        ww_host = [t["host_mib_s_incl_drain"] for t in raw_trials["wearwall_qos"]]
        ww_ind = [t["indep_addons_kib_s"] for t in raw_trials["wearwall_qos"]]
        pvals = {}
        for other in ["unprotected", "native_memcg_iomax", "bfq_1000_1_plus_iomax", "ext4_commit60_noatime", "padll_diff_frozen", "wearwall_fixed_res"]:
            ot_tps = [t["core_tps"] for t in raw_trials[other]]
            ot_host = [t["host_mib_s_incl_drain"] for t in raw_trials[other]]
            ot_ind = [t["indep_addons_kib_s"] for t in raw_trials[other]]
            pvals[f"wearwall_vs_{other}"] = {
                "p_core_tps": paired_ttest_p(ww_tps, ot_tps),
                "p_host_mib_s": paired_ttest_p(ww_host, ot_host),
                "p_indep_addons_kib_s": paired_ttest_p(ww_ind, ot_ind),
            }

        state.pop("steady_60s_partial", None)
        state["steady_60s_matrix"] = summary
        state["steady_60s_paired_pvalues"] = pvals
        OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUT_JSON.write_text(json.dumps(state, indent=2))
        print("\n=== [Part 1 Complete] Saved to", OUT_JSON, "===", flush=True)
    finally:
        set_scheduler(orig_sched)
        subprocess.run(["mount", "-o", "remount,commit=5,relatime", "/"], stderr=subprocess.DEVNULL)
        cleanup_cg_root()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
