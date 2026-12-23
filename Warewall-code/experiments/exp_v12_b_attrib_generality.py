#!/usr/bin/env python3
"""
Experiment v12-B: Attribution Generality under Lossless Kernel Tracepoint Ground Truth.
Tests 3 hard concurrency regimes requested by FAST/EuroSys reviewers:
  1) 8-Tenant Heterogeneous Concurrency (15s)
  2) 4-Tenant Identical Syscall Mix (4x AtomicJSON from t=0, 15s) — collinear symmetry & MAE
  3) 4-Tenant Dynamic Phase-Shift + Bursty Metadata (20s) — phase swap at t=10s
"""
import glob, json, os, re, shutil, subprocess, sys, time
from collections import defaultdict
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
TRC  = Path("/sys/kernel/tracing")
RES  = ROOT / "results/exp_v12_b_attrib_generality.json"
TMP  = ROOT / ".work_v12_b"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4


def ftrace_reset():
    (TRC / "tracing_on").write_text("0\n")
    (TRC / "set_event").write_text("\n")
    (TRC / "trace").write_text("\n")


def check_ftrace_overruns():
    ov, dr = 0, 0
    for sf in sorted(glob.glob(str(TRC / "per_cpu/cpu*/stats"))):
        txt = Path(sf).read_text()
        m1 = re.search(r"overrun:\s*(\d+)", txt)
        m2 = re.search(r"dropped events:\s*(\d+)", txt)
        if m1: ov += int(m1.group(1))
        if m2: dr += int(m2.group(1))
    return ov, dr


def run_ftrace_case(label, tenants):
    wd = TMP / label
    shutil.rmtree(wd, ignore_errors=True)
    for tname, _, _, _, _ in tenants:
        (wd / tname).mkdir(parents=True)
    oj = TMP / f"{label}_gate.json"
    os.sync(); time.sleep(1.5)

    cmd = [GATE, "--mode", "wearwall",
           "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
           "--out", str(oj)]
    for tname, q, b, dly, wcmd in tenants:
        cmd += ["--tenant", f"{tname}|{q}|{b}|{dly}|{wcmd.format(wd=wd / tname)}"]

    ftrace_reset()
    (TRC / "buffer_size_kb").write_text("65536\n")
    (TRC / "events/block/block_bio_queue/enable").write_text("1\n")
    (TRC / "events/jbd2/jbd2_handle_stats/enable").write_text("1\n")
    (TRC / "events/jbd2/jbd2_run_stats/enable").write_text("1\n")
    (TRC / "tracing_on").write_text("1\n")
    try:
        subprocess.run(cmd, check=True)
    finally:
        (TRC / "tracing_on").write_text("0\n")

    ov, dr = check_ftrace_overruns()
    g = json.loads(oj.read_text())
    pid_to_t = {t["pid"]: t["name"] for t in g["tenants"] if t.get("pid", 0) > 0}
    t_names = [t["name"] for t in g["tenants"]]

    bio_dev_t = {0: defaultdict(int), 2: defaultdict(int)}
    tid_dirty = defaultdict(lambda: defaultdict(int))
    tid_handles = defaultdict(lambda: defaultdict(int))
    tid_logged = {}

    re_prefix = re.compile(r"^\s*(.+?)-(\d+)\s+\[\d+\]\s+\S+\s+([\d.]+):\s+(\w+):\s+(.*)$")
    re_bio = re.compile(r"^179,([02])\s+([A-Z]+)\s+\d+\s+\+\s+(\d+)\s+\[([^\]]*)\]")
    re_hstat = re.compile(r"dev 179,2 tid (\d+) .* sync (\d+) requested_blocks \d+ dirtied_blocks (\d+)")
    re_rstat = re.compile(r"dev 179,2 tid (\d+) .* handle_count (\d+) blocks (\d+) blocks_logged (\d+)")

    with open(TRC / "trace", "r", errors="replace") as f:
        for line in f:
            if line.startswith("#"): continue
            mp = re_prefix.match(line)
            if not mp: continue
            pid_s, ev, rest = int(mp.group(2)), mp.group(4), mp.group(5)
            if ev == "block_bio_queue":
                mb = re_bio.match(rest)
                if not mb or "W" not in mb.group(2): continue
                nr = int(mb.group(3))
                if nr > 0 and pid_s in pid_to_t:
                    bio_dev_t[int(mb.group(1))][pid_to_t[pid_s]] += nr * 512
            elif ev == "jbd2_handle_stats":
                mh = re_hstat.match(rest)
                if not mh: continue
                tid, dblk = int(mh.group(1)), int(mh.group(3))
                owner = pid_to_t.get(pid_s, "host_bg")
                tid_handles[tid][owner] += 1
                if dblk > 0:
                    tid_dirty[tid][owner] += dblk
            elif ev == "jbd2_run_stats":
                mr = re_rstat.match(rest)
                if mr:
                    tid_logged[int(mr.group(1))] = int(mr.group(4))
    ftrace_reset()
    shutil.rmtree(wd, ignore_errors=True)

    use_minor = 0 if sum(bio_dev_t[0].values()) > 0 else 2
    bio_t = bio_dev_t[use_minor]
    jbd_t = defaultdict(float)
    for tid, blks in tid_logged.items():
        tx_b = blks * 4096.0
        dm = tid_dirty.get(tid)
        hm = tid_handles.get(tid)
        if dm and sum(dm.values()) > 0:
            s = float(sum(dm.values()))
            for o, v in dm.items(): jbd_t[o] += tx_b * (v / s)
        elif hm and sum(hm.values()) > 0:
            s = float(sum(hm.values()))
            for o, v in hm.items(): jbd_t[o] += tx_b * (v / s)

    gt_bytes = {tn: bio_t[tn] + jbd_t[tn] for tn in t_names}
    gt_tot = max(1.0, sum(gt_bytes.values()))
    ww_bytes = {t["name"]: float(t["total_attributed_bytes"]) for t in g["tenants"]}
    ww_tot = max(1.0, sum(ww_bytes.values()))
    lin_bytes = {t["name"]: float(t["exact_task_write_bytes"]) for t in g["tenants"]}
    lin_tot = max(1.0, sum(lin_bytes.values()))

    ww_mae = sum(abs(100.0 * ww_bytes[tn] / ww_tot - 100.0 * gt_bytes[tn] / gt_tot) for tn in t_names) / len(t_names)
    lin_mae = sum(abs(100.0 * lin_bytes[tn] / lin_tot - 100.0 * gt_bytes[tn] / gt_tot) for tn in t_names) / len(t_names)
    lambdas = {t["name"]: round(t.get("final_lambda", 1.0), 3) for t in g["tenants"]}
    lam_spread = round(max(lambdas.values()) - min(lambdas.values()), 3)

    res = {
        "n_tenants": len(t_names),
        "overruns": ov, "dropped": dr,
        "wearwall_mae_pp": round(ww_mae, 2),
        "linux_mae_pp": round(lin_mae, 2),
        "lambdas": lambdas,
        "lambda_spread": lam_spread,
        "gt_shares_pct": {tn: round(100.0 * gt_bytes[tn] / gt_tot, 1) for tn in t_names},
        "ww_shares_pct": {tn: round(100.0 * ww_bytes[tn] / ww_tot, 1) for tn in t_names},
    }
    print(f"  [{label:26s}] N={len(t_names)} ov={ov} | WW MAE={res['wearwall_mae_pp']:5.2f} pp vs Linux={res['linux_mae_pp']:5.2f} pp | lam_spread={lam_spread}", flush=True)
    return res


def main():
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True, exist_ok=True)
    out = {}

    # 1. 8-Tenant Heterogeneous Concurrency (15s)
    out["eight_tenant_hetero"] = run_ftrace_case("eight_tenant_hetero", [
        ("core_sqlite", 8388608, 524288, 0, f"{sys.executable} {SQLP} {{wd}} 15 {{wd}}/m.json 0 WAL 1"),
        ("atom1",        358400,  65536, 0, f"{WORK} atomic_json {{wd}} 15 {{wd}}/m.json"),
        ("atom2",        358400,  65536, 0, f"{WORK} atomic_json {{wd}} 15 {{wd}}/m.json"),
        ("mqtt1",        358400,  65536, 0, f"{WORK} mqtt_spool {{wd}} 15 {{wd}}/m.json"),
        ("mqtt2",        358400,  65536, 0, f"{WORK} mqtt_spool {{wd}} 15 {{wd}}/m.json"),
        ("smallf",       358400,  65536, 0, f"{WORK} small_files {{wd}} 15 {{wd}}/m.json"),
        ("rename",       358400,  65536, 0, f"{WORK} rename_heavy {{wd}} 15 {{wd}}/m.json"),
        ("logger",      1572864, 262144, 0, f"{WORK} append_log {{wd}} 15 {{wd}}/m.json 40"),
    ])

    # 2. 4-Tenant Identical Syscall Mix (4x AtomicJSON from t=0, 15s)
    out["four_tenant_identical"] = run_ftrace_case("four_tenant_identical", [
        ("atom_a", 358400, 65536, 0, f"{WORK} atomic_json {{wd}} 15 {{wd}}/m.json"),
        ("atom_b", 358400, 65536, 0, f"{WORK} atomic_json {{wd}} 15 {{wd}}/m.json"),
        ("atom_c", 358400, 65536, 0, f"{WORK} atomic_json {{wd}} 15 {{wd}}/m.json"),
        ("atom_d", 358400, 65536, 0, f"{WORK} atomic_json {{wd}} 15 {{wd}}/m.json"),
    ])

    # 3. 4-Tenant Dynamic Phase-Shift + Bursty Metadata (20s)
    out["phase_shift_bursty"] = run_ftrace_case("phase_shift_bursty", [
        ("core_sqlite", 8388608, 524288, 0, f"{sys.executable} {SQLP} {{wd}} 20 {{wd}}/m.json 0 WAL 1"),
        ("phase_a",      358400,  65536, 0, f"bash -c '{WORK} atomic_json {{wd}} 10 {{wd}}/m1.json && sleep 10'"),
        ("phase_b",      358400,  65536, 0, f"bash -c 'sleep 10 && {WORK} rename_heavy {{wd}} 10 {{wd}}/m2.json'"),
        ("logger",      1572864, 262144, 0, f"{WORK} append_log {{wd}} 20 {{wd}}/m.json 40"),
    ])

    shutil.rmtree(TMP, ignore_errors=True)
    RES.write_text(json.dumps(out, indent=2))
    print(f"SAVED {RES}", flush=True)


if __name__ == "__main__":
    main()
