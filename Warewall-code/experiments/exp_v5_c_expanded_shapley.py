#!/usr/bin/env python3
"""
Experiment v5-C: Expanded Strictly-Unseen Bidirectional Anchor-Swap Shapley Analysis (3x15s)
Directly addresses Stanford OSDI Review:
  - Uses ONLY strictly unseen real edge workloads (ZERO calibration primitives like RenameHeavy!).
  - Uses longer 15-second windows (3 trials each) across THREE distinct concurrent pairs:
      Pair 1: Unseen AtomicJSON (20 Hz) + Warm SQLite WAL (60 Hz)
      Pair 2: Unseen MQTTSpool  (25 Hz) + Warm SQLite WAL (60 Hz)
      Pair 3: Unseen AtomicJSON (20 Hz) + Unseen MQTTSpool (20 Hz)
  - Reports 95% Student-t CI for BOTH the independent Shapley reference AND WearWall!
"""
import json, math, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v5_c_expanded_shapley.json"
TMP  = ROOT / ".work_v5_c"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
T_CRIT = {2: 4.303, 3: 3.182}


def ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in vals) / (n - 1)
    return m, T_CRIT.get(n, 3.182) * math.sqrt(var / n)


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


def measure_solo(key, cmd_tpl, dur=15):
    bops, tot_bytes = [], []
    for tr in range(3):
        d = TMP / f"solo_{key}_{tr}"
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
        mj = d / "m.json"
        os.sync()
        time.sleep(1.5)
        g = run_gate("none", [f"{key}|16777216|524288|0|{cmd_tpl.format(d=d, m=mj, dur=dur)}"])
        ops = max(1, json.loads(mj.read_text())["ops"])
        hb = g["host_visible_mmc_bytes"]
        bops.append(hb / ops)
        tot_bytes.append(hb)
        shutil.rmtree(d, ignore_errors=True)
    bm, bci = ci95(bops)
    print(f"  Solo {key:14s} (3x{dur}s): {bm/1024:.2f} +/- {bci/1024:.2f} KiB/op (mean host {sum(tot_bytes)/3/1048576:.2f} MiB)")
    return {"bytes_per_op_mean": round(bm, 1), "bytes_per_op_ci95": round(bci, 1)}


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    dur = 15
    cmds = {
        "atomic20": f"{WORK} atomic_json_rate {{d}} {{dur}} {{m}} 20",
        "mqtt25":   f"{WORK} mqtt_spool {{d}} {{dur}} {{m}} 25",
        "mqtt20":   f"{WORK} mqtt_spool {{d}} {{dur}} {{m}} 20",
        "sqlite60": f"python3 {SQLP} {{d}} {{dur}} {{m}} 60 WAL 1",
    }

    print(f"\n=== v5-C: Measuring Solo Anchors (3x{dur}s each) ===")
    solo = {k: measure_solo(k, v, dur) for k, v in cmds.items()}

    pairs = [
        ("pair1_atomic20_sqlite60", "atomic20", "sqlite60"),
        ("pair2_mqtt25_sqlite60",   "mqtt25",   "sqlite60"),
        ("pair3_atomic20_mqtt20",   "atomic20", "mqtt20"),
    ]

    print(f"\n=== v5-C: Bidirectional Anchor-Swap Shapley Across 3 Strictly Unseen Pairs (3x{dur}s) ===")
    pair_res = {}
    all_ww_errs, all_lin_errs = [], []

    for pname, ka, kb in pairs:
        sub_ratios, fwd_gt, rev_gt, shap_gt, ww_shares, lin_shares, ww_errs, lin_errs = [], [], [], [], [], [], [], []
        ba = solo[ka]["bytes_per_op_mean"]
        bb = solo[kb]["bytes_per_op_mean"]

        for tr in range(3):
            da, db = TMP / f"{pname}_{tr}_a", TMP / f"{pname}_{tr}_b"
            shutil.rmtree(da, ignore_errors=True)
            shutil.rmtree(db, ignore_errors=True)
            da.mkdir(parents=True)
            db.mkdir(parents=True)
            ma, mb = da / "m.json", db / "m.json"
            os.sync()
            time.sleep(1.5)
            # Non-throttling observation mode (generous 16 MiB/s cap) with full v5 closed-loop attribution!
            g = run_gate("wearwall", [
                f"{ka}|16777216|524288|0|{cmds[ka].format(d=da, m=ma, dur=dur)}",
                f"{kb}|16777216|524288|0|{cmds[kb].format(d=db, m=mb, dur=dur)}",
            ])
            ops_a = json.loads(ma.read_text())["ops"]
            ops_b = json.loads(mb.read_text())["ops"]
            hb = float(g["host_visible_mmc_bytes"])
            solo_a = ops_a * ba
            solo_b = ops_b * bb
            sub = hb / max(1.0, solo_a + solo_b)
            # Forward GT (anchor B): A gets hb - solo_b
            gt_f = max(0.0, min(100.0, 100.0 * (hb - solo_b) / max(1.0, hb)))
            # Reverse GT (anchor A): A gets solo_a
            gt_r = max(0.0, min(100.0, 100.0 * solo_a / max(1.0, hb)))
            gt_s = 0.5 * (gt_f + gt_r)

            ta, tb = g["tenants"][0], g["tenants"][1]
            tot_ww = ta["total_attributed_bytes"] + tb["total_attributed_bytes"]
            ww_sh = 100.0 * ta["total_attributed_bytes"] / max(1.0, tot_ww)
            tot_lin = ta["exact_task_write_bytes"] + tb["exact_task_write_bytes"]
            lin_sh = 100.0 * ta["exact_task_write_bytes"] / max(1.0, tot_lin)

            sub_ratios.append(sub)
            fwd_gt.append(gt_f)
            rev_gt.append(gt_r)
            shap_gt.append(gt_s)
            ww_shares.append(ww_sh)
            lin_shares.append(lin_sh)
            ww_errs.append(abs(ww_sh - gt_s))
            lin_errs.append(abs(lin_sh - gt_s))
            shutil.rmtree(da, ignore_errors=True)
            shutil.rmtree(db, ignore_errors=True)

        sm, sci = ci95(shap_gt)
        wm, wci = ci95(ww_shares)
        lm, lci = ci95(lin_shares)
        wem, weci = ci95(ww_errs)
        lem, leci = ci95(lin_errs)
        hw = abs(sum(rev_gt) / 3 - sum(fwd_gt) / 3) * 0.5
        all_ww_errs.append(wem)
        all_lin_errs.append(lem)

        pair_res[pname] = {
            "subadditivity_ratio": round(sum(sub_ratios) / 3, 3),
            "gt_forward_pct": round(sum(fwd_gt) / 3, 2),
            "gt_reverse_pct": round(sum(rev_gt) / 3, 2),
            "gt_shapley_mean_pct": round(sm, 2),
            "gt_shapley_ci95_pp": round(sci, 2),
            "gt_interval_halfwidth_pp": round(hw, 2),
            "wearwall_share_mean_pct": round(wm, 2),
            "wearwall_share_ci95_pp": round(wci, 2),
            "wearwall_mae_vs_shapley_pp": round(wem, 2),
            "wearwall_mae_ci95_pp": round(weci, 2),
            "linux_share_mean_pct": round(lm, 2),
            "linux_share_ci95_pp": round(lci, 2),
            "linux_mae_vs_shapley_pp": round(lem, 2),
        }
        r = pair_res[pname]
        print(f"  {pname:25s}: sub={r['subadditivity_ratio']:.3f} | Shapley={r['gt_shapley_mean_pct']:.1f} +/- {r['gt_shapley_ci95_pp']:.1f}% (interval +/-{r['gt_interval_halfwidth_pp']:.1f}) | "
              f"WW={r['wearwall_share_mean_pct']:.1f} +/- {r['wearwall_share_ci95_pp']:.1f}% (err {r['wearwall_mae_vs_shapley_pp']:.2f} pp) | "
              f"Linux={r['linux_share_mean_pct']:.1f}% (err {r['linux_mae_vs_shapley_pp']:.2f} pp)")

    summary = {
        "mean_ww_err_vs_shapley_pp": round(sum(all_ww_errs) / len(all_ww_errs), 2),
        "mean_linux_err_vs_shapley_pp": round(sum(all_lin_errs) / len(all_lin_errs), 2),
    }
    print(f"  Overall 3-Pair Mean Error vs Shapley: WearWall={summary['mean_ww_err_vs_shapley_pp']:.2f} pp vs Linux={summary['mean_linux_err_vs_shapley_pp']:.2f} pp")
    RES.write_text(json.dumps({"solo_anchors": solo, "pairs": pair_res, "summary": summary}, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"Saved {RES}")


if __name__ == "__main__":
    main()
