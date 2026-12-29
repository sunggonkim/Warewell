#!/usr/bin/env python3
"""
run_v90_stage4b.py — Clean #34 Follow-up for:
  1) Ablation A (Provisional-only abl=1 vs Full Cross-Context Causal abl=0, with os.fsync(fd)!)
  2) Intermittent 20 Hz SQLite (n=3 interleaved x 30s with 5s FTL settle pause, +-95% CI!)
"""
import json, os, shutil, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_v90_stage1_2_3 as s1

OUT = s1.OUT_DIR / "v90_04b_20hz_abla.json"

def run_ablation_a():
    print("=== [4b-1] Ablation A (Provisional-only vs Full Cross-Context Causal, 2 MiB + fsync) ===")
    fg_cg, fg_id = s1.ensure_cg("v90_abla_fg")
    bg_cg, bg_id = s1.ensure_cg("v90_abla_bg")
    aw = Path("/var/tmp/v90_abla2"); shutil.rmtree(aw, ignore_errors=True); aw.mkdir(parents=True)
    res = {}
    for label, abl_mode in [("provisional_only", 1), ("full_cross_context", 0)]:
        ctl = s1.start_ctl("bpf_tailguard.bpf.o", [f"{fg_id}:0:0:0:0", f"{bg_id}:350:1:0:0"], coalesce_ms=15, abl=abl_mode)
        bg_code = f"""
import os, time
buf = b"A"*262144; t0 = time.monotonic(); n = 0
while time.monotonic() - t0 < 15:
    fd = os.open("{aw}/big_" + str(n&7) + ".dat", os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
    for _ in range(8): os.write(fd, buf)
    os.fsync(fd); os.close(fd); n += 1
print(n)
"""
        p_b = s1.run_in_cg(bg_cg, ["python3", "-c", bg_code])
        p_f = s1.run_sqlite_proc(aw / f"fg_{label}.db", fg_cg, 15)
        fo, _ = p_f.communicate(timeout=45); bo, _ = p_b.communicate(timeout=45)
        s1.stop_ctl(ctl)
        fg = json.loads(fo.strip().splitlines()[-1])
        res[label] = {"sqlite_tps": fg["tps"], "sqlite_p99_ms": fg["p99_ms"], "bg_2mib_files": int(bo.strip().splitlines()[-1] or "0")}
    res["tps_gain"] = round(res["full_cross_context"]["sqlite_tps"] / max(0.01, res["provisional_only"]["sqlite_tps"]), 2)
    shutil.rmtree(aw, ignore_errors=True)
    print("  Ablation A:", res)
    return res

def run_20hz_interleaved_n3():
    print("=== [4b-2] 20 Hz Intermittent SQLite (n=3 interleaved x 30s with 5s FTL settle) ===")
    work = Path("/var/tmp/v90_20hz_n3")
    specs = [
        ("linux_unprotected", dict(sqlite_hz=20)),
        ("blk_iocost_auto", dict(use_iocost=True, sqlite_hz=20)),
        ("io_max_350k_20wiops", dict(io_max_wbps=350*1024, io_max_wiops=20, sqlite_hz=20)),
        ("meta_ext_tailguard", dict(policy_obj="bpf_tailguard.bpf.o", coalesce_ms=15, loc_pool=2, sqlite_hz=20)),
        ("meta_ext_rpo_1000ms", dict(policy_obj="bpf_wearbudget.bpf.o", dev_cap_kibs=1200, coalesce_ms=0, rpo_ms=1000, loc_pool=2, sqlite_hz=20)),
    ]
    raw = {k: {"p50_ms": [], "p99_ms": [], "host_mibs": [], "bg_ops_s": [], "kworker": [], "ckpt_home": [], "commits": []} for k, _ in specs}
    trials_detail = {k: [] for k, _ in specs}
    for tr in range(3):
        order = specs[tr % len(specs):] + specs[:tr % len(specs)]
        for name, kw in order:
            s1.sh("sync")
            time.sleep(5.0)
            r = s1.run_mixed_4tenant_v90(f"20hz_tr{tr}_{name}", work, 30, **kw)
            raw[name]["p50_ms"].append(r["sqlite"]["p50_ms"])
            raw[name]["p99_ms"].append(r["sqlite"]["p99_ms"])
            raw[name]["host_mibs"].append(r["host_mibs"])
            raw[name]["bg_ops_s"].append(r["total_bg_ops_s"])
            raw[name]["kworker"].append(r["meta_ext_delta"].get("kworker_reattributed", 0))
            raw[name]["ckpt_home"].append(r["meta_ext_delta"].get("ckpt_home_charged", 0))
            raw[name]["commits"].append(r["meta_ext_delta"].get("commits_settled", 0))
            trials_detail[name].append(r)
            print(f"  [tr={tr}] {name:22s}: P50={r['sqlite']['p50_ms']:.2f}ms P99={r['sqlite']['p99_ms']:.2f}ms Host={r['host_mibs']:.3f}MiB/s Bg={r['total_bg_ops_s']:.2f}/s")
    shutil.rmtree(work, ignore_errors=True)
    summary = {}
    for name, _ in specs:
        summary[name] = {m: s1.stats_ci(raw[name][m]) for m in ("p50_ms", "p99_ms", "host_mibs", "bg_ops_s", "kworker", "ckpt_home", "commits")}
    return {"summary_n3": summary, "trials": trials_detail}

def main():
    res = {
        "meta": s1.check_prod_kernel(),
        "ablation_a_causal": run_ablation_a(),
        "intermittent_20hz_n3": run_20hz_interleaved_n3(),
        "dmesg_warnings": s1.dmesg_warn_count(),
    }
    OUT.write_text(json.dumps(res, indent=2))
    print("SAVED:", OUT)

if __name__ == "__main__":
    main()
