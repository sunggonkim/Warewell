#!/usr/bin/env python3
"""
Experiment v6-D:
  D1) Matched-Window (incl. Post-sync Drain) 3-Pair Asymmetric Strictly-Unseen 15s Bidirectional Shapley
      comparing BOTH Open-Loop AND Closed-Loop WearWall vs Linux Default (3x15s, 95% CI on all!):
      - Pair 1: AtomicJSON (20 Hz) + Warm SQLite WAL (60 Hz)
      - Pair 2: MQTTSpool  (25 Hz) + Warm SQLite WAL (60 Hz)
      - Pair 3: ASYMMETRIC AtomicJSON (35 Hz) + MQTTSpool (10 Hz)  [eliminates accidental 50/50 Linux symmetry!]
      - Directly answers SOSP review: matched observation+drain windows, open-vs-closed on Shapley,
        and uncertainty on final errors!
  D2) Loaded Tracee-Side RTT under N = 1, 8, 16, 32 Concurrent Containers (8s):
      - Distinguishes supervisor-internal (NOTIF_RECV->SEND) latency from ACTUAL tracee-side
        ftruncate() RTT on /dev/shm under live load up to N=32!
"""
import json, math, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v6_d_shapley_open_closed_and_n32_rtt.json"
TMP  = ROOT / ".work_v6_d"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
T_CRIT = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776}


def ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in vals) / (n - 1)
    return m, T_CRIT.get(n, 4.303) * math.sqrt(var / n)


def run_gate(mode, tenants):
    out_j = TMP / "gate.json"
    out_j.unlink(missing_ok=True)
    cmd = [
        GATE, "--mode", mode,
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(out_j),
    ]
    for t in tenants:
        cmd += ["--tenant", t]
    subprocess.run(cmd, check=True)
    return json.loads(out_j.read_text())


def measure_solo_incl_drain(key, cmd_tpl, dur=15):
    bops = []
    for tr in range(3):
        d = TMP / f"solo_{key}_{tr}"
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
        mj = d / "m.json"
        os.sync()
        time.sleep(1.5)
        g = run_gate("none", [f"{key}|16777216|524288|0|{cmd_tpl.format(d=d, m=mj, dur=dur)}"])
        ops = max(1, json.loads(mj.read_text())["ops"])
        tot_b = g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]
        bops.append(tot_b / ops)
        shutil.rmtree(d, ignore_errors=True)
    bm, bci = ci95(bops)
    print(f"  Solo {key:10s} (incl. drain, 3x{dur}s): {bm/1024:.2f} +/- {bci/1024:.2f} KiB/op")
    return {"bytes_per_op_mean": round(bm, 1), "bytes_per_op_ci95": round(bci, 1)}


def run_d1_shapley_open_vs_closed():
    print("\n=== v6-D1: Matched-Window (incl. Drain) 3-Pair Asymmetric Shapley: Open-Loop vs Closed-Loop ===")
    dur = 15
    cmds = {
        "atomic20": f"{WORK} atomic_json_rate {{d}} {{dur}} {{m}} 20",
        "atomic35": f"{WORK} atomic_json_rate {{d}} {{dur}} {{m}} 35",
        "mqtt25":   f"{WORK} mqtt_spool {{d}} {{dur}} {{m}} 25",
        "mqtt10":   f"{WORK} mqtt_spool {{d}} {{dur}} {{m}} 10",
        "sqlite60": f"python3 {SQLP} {{d}} {{dur}} {{m}} 60 WAL 1",
    }
    solo = {k: measure_solo_incl_drain(k, v, dur) for k, v in cmds.items()}

    pairs = [
        ("pair1_atomic20_sqlite60", "atomic20", "sqlite60"),
        ("pair2_mqtt25_sqlite60",   "mqtt25",   "sqlite60"),
        ("pair3_atomic35_mqtt10",   "atomic35", "mqtt10"),
    ]
    out_pairs = {}
    all_cl, all_op, all_lin = [], [], []

    for pname, ka, kb in pairs:
        ba = solo[ka]["bytes_per_op_mean"]
        bb = solo[kb]["bytes_per_op_mean"]
        pair_data = {}
        for mode_lbl, mode_arg in [("wearwall_open", "wearwall_open"), ("wearwall_closed", "wearwall")]:
            subs, shaps, ests, lins, errs, lerrs, hws = [], [], [], [], [], [], []
            for tr in range(3):
                da, db = TMP / f"{pname}_{mode_lbl}_{tr}_a", TMP / f"{pname}_{mode_lbl}_{tr}_b"
                shutil.rmtree(da, ignore_errors=True)
                shutil.rmtree(db, ignore_errors=True)
                da.mkdir(parents=True)
                db.mkdir(parents=True)
                ma, mb = da / "m.json", db / "m.json"
                os.sync()
                time.sleep(1.5)
                g = run_gate(mode_arg, [
                    f"{ka}|16777216|524288|0|{cmds[ka].format(d=da, m=ma, dur=dur)}",
                    f"{kb}|16777216|524288|0|{cmds[kb].format(d=db, m=mb, dur=dur)}",
                ])
                oa = json.loads(ma.read_text())["ops"]
                ob = json.loads(mb.read_text())["ops"]
                hb = float(g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"])
                sa, sb = oa * ba, ob * bb
                sub = hb / max(1.0, sa + sb)
                gt_f = max(0.0, min(100.0, 100.0 * (hb - sb) / max(1.0, hb)))
                gt_r = max(0.0, min(100.0, 100.0 * sa / max(1.0, hb)))
                gt_s = 0.5 * (gt_f + gt_r)
                ta, tb = g["tenants"][0], g["tenants"][1]
                tot_est = ta["total_attributed_bytes"] + tb["total_attributed_bytes"]
                est_sh = 100.0 * ta["total_attributed_bytes"] / max(1.0, tot_est)
                tot_lin = ta["exact_task_write_bytes"] + tb["exact_task_write_bytes"]
                lin_sh = 100.0 * ta["exact_task_write_bytes"] / max(1.0, tot_lin)
                subs.append(sub)
                shaps.append(gt_s)
                hws.append(abs(gt_r - gt_f) * 0.5)
                ests.append(est_sh)
                lins.append(lin_sh)
                errs.append(abs(est_sh - gt_s))
                lerrs.append(abs(lin_sh - gt_s))
                shutil.rmtree(da, ignore_errors=True)
                shutil.rmtree(db, ignore_errors=True)

            sm, sci = ci95(shaps)
            em, eci = ci95(ests)
            errm, errci = ci95(errs)
            lm, _ = ci95(lins)
            lerrm, lerrci = ci95(lerrs)
            pair_data[mode_lbl] = {
                "subadditivity": round(sum(subs) / 3.0, 3),
                "shapley_pct": round(sm, 2),
                "shapley_ci95": round(sci, 2),
                "interval_hw_pp": round(sum(hws) / 3.0, 2),
                "est_pct": round(em, 2),
                "est_ci95": round(eci, 2),
                "err_pp": round(errm, 2),
                "err_ci95": round(errci, 2),
                "linux_pct": round(lm, 2),
                "linux_err_pp": round(lerrm, 2),
                "linux_err_ci95": round(lerrci, 2),
            }
        all_op.append(pair_data["wearwall_open"]["err_pp"])
        all_cl.append(pair_data["wearwall_closed"]["err_pp"])
        all_lin.append(pair_data["wearwall_closed"]["linux_err_pp"])
        out_pairs[pname] = pair_data
        co = pair_data["wearwall_open"]
        cc = pair_data["wearwall_closed"]
        print(f"  {pname:24s}: Shapley={cc['shapley_pct']:.1f}+/-{cc['shapley_ci95']:.1f}% | "
              f"Open={co['est_pct']:.1f}% (err {co['err_pp']:.2f}+/-{co['err_ci95']:.2f}pp) | "
              f"Closed={cc['est_pct']:.1f}% (err {cc['err_pp']:.2f}+/-{cc['err_ci95']:.2f}pp) | "
              f"Linux={cc['linux_pct']:.1f}% (err {cc['linux_err_pp']:.2f}pp)")

    summary = {
        "open_loop_mean_err_pp": round(sum(all_op) / len(all_op), 2),
        "closed_loop_mean_err_pp": round(sum(all_cl) / len(all_cl), 2),
        "linux_mean_err_pp": round(sum(all_lin) / len(all_lin), 2),
    }
    print(f"  OVERALL 3-PAIR ASYM MEAN ERR: Open={summary['open_loop_mean_err_pp']:.2f}pp | "
          f"Closed={summary['closed_loop_mean_err_pp']:.2f}pp | Linux={summary['linux_mean_err_pp']:.2f}pp")
    return {"solo_incl_drain": solo, "pairs": out_pairs, "summary": summary}


def run_d2_loaded_tracee_rtt():
    print("\n=== v6-D2: Loaded Tracee-Side RTT (/dev/shm ftruncate) vs Supervisor-Internal Latency (N = 1 -> 32, 8s) ===")
    dur = 8
    out = {}
    for n in [1, 8, 16, 32]:
        wd = TMP / f"d2_n{n}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        tenants = []
        (wd / "t0").mkdir()
        # Tenant 0 runs tracee_rtt_probe (50 Hz /dev/shm ftruncate) measuring TRUE tracee-side RTT!
        tenants.append(f"rtt_probe|4194304|262144|0|{WORK} tracee_rtt_probe {wd}/t0 {dur} {wd}/t0.json 50")
        for k in range(1, n):
            (wd / f"t{k}").mkdir()
            if k % 2 == 1:
                tenants.append(f"addon{k}|102400|32768|0|{WORK} atomic_json {wd}/t{k} {dur} {wd}/t{k}.json")
            else:
                tenants.append(f"log{k}|4194304|262144|0|{WORK} append_log {wd}/t{k} {dur} {wd}/t{k}.json 10")
        os.sync()
        time.sleep(1.5)
        g = run_gate("wearwall", tenants)
        m0 = json.loads((wd / "t0.json").read_text())
        t0 = g["tenants"][0]
        ws = g["wall_s"]
        cpu_1core = round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / ws, 2)
        rec = {
            "num_tenants": n,
            "tracee_rtt_p50_us": round(m0["p50_ms"] * 1000.0, 2),
            "tracee_rtt_p95_us": round(m0["p95_ms"] * 1000.0, 2),
            "tracee_rtt_p99_us": round(m0["p99_ms"] * 1000.0, 2),
            "supervisor_internal_p50_us": t0["notif_ovhd_p50_us"],
            "supervisor_internal_p99_us": t0["notif_ovhd_p99_us"],
            "probe_paced": t0["paced_count"],
            "sum_max_heap_depth": sum(t["max_heap_depth"] for t in g["tenants"]),
            "total_re_deferred": sum(t["re_deferred_count"] for t in g["tenants"]),
            "supervisor_cpu_1core_pct": cpu_1core,
            "supervisor_cpu_4core_pct": round(cpu_1core / 4.0, 2),
            "supervisor_rss_mib": round(g["supervisor_maxrss_kb"] / 1024.0, 2),
        }
        out[f"n_{n}"] = rec
        print(f"  N={n:2d}: Tracee RTT P50={rec['tracee_rtt_p50_us']:5.1f}us P95={rec['tracee_rtt_p95_us']:5.1f}us P99={rec['tracee_rtt_p99_us']:6.1f}us | "
              f"SupInt P50={rec['supervisor_internal_p50_us']}us P99={rec['supervisor_internal_p99_us']}us | "
              f"heap={rec['sum_max_heap_depth']:2d} | CPU={rec['supervisor_cpu_1core_pct']:.2f}% (1-core) / {rec['supervisor_cpu_4core_pct']:.2f}% (4-core) | RSS={rec['supervisor_rss_mib']:.1f}MiB")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "d1_shapley_open_vs_closed": run_d1_shapley_open_vs_closed(),
        "d2_loaded_tracee_rtt_1_to_32": run_d2_loaded_tracee_rtt(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
