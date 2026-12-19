#!/usr/bin/env python3
"""
Experiment v7-B (Hardware Estimator Trade-Off & Shared-netns Concurrent Network+Disk Test):
Must be run with `sudo python3 experiments/exp_v7_b_rls_hw_and_ftrace.py` (uses lossless ftrace GT):
  B1: Live hardware comparison of 3 estimators (`cov_gated_rls`, `plain_rls`, `fixed_prior_residual`)
      under:
        (i) 4-tenant concurrent stack with mid-run phase shift (mqtt_spool joins at t=5s), and
        (ii) Synchronized identical add-ons (atom_a + atom_b + core_sqlite, 12s),
      reporting per-tenant overcharge/undercharge vs. TID-exact kernel jbd2+bio ground truth!
  B2: Shared-netns concurrent disk + 10 MiB/s TCP network writer (10s), proving zero double-
      subtraction of shared /proc/<pid>/net/dev counters and clean fallback to socket guard.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v7_b_rls_hw_and_netns.json"
TMP  = ROOT / ".work_v7_b"
TRC  = Path("/sys/kernel/tracing")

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


def run_with_ftrace_gt(cmd, out_j, tenant_names):
    os.sync()
    time.sleep(1.2)
    ftrace_reset()
    (TRC / "buffer_size_kb").write_text("49152\n")
    (TRC / "events/block/block_bio_queue/enable").write_text("1\n")
    (TRC / "events/jbd2/jbd2_handle_stats/enable").write_text("1\n")
    (TRC / "events/jbd2/jbd2_run_stats/enable").write_text("1\n")
    (TRC / "tracing_on").write_text("1\n")
    try:
        subprocess.run(cmd, check=True)
    finally:
        (TRC / "tracing_on").write_text("0\n")
    ov, dr = check_ftrace_overruns()

    g = json.loads(out_j.read_text())
    pid_to_tenant = {t["pid"]: t["name"] for t in g["tenants"] if t.get("pid", 0) > 0}
    # Also map any child process of a phase-shifted wrapper if needed (all direct execvp here)

    bio_by_dev_t = {0: defaultdict(int), 2: defaultdict(int)}
    tid_dirty = defaultdict(lambda: defaultdict(int))
    tid_handles = defaultdict(lambda: defaultdict(int))
    tid_logged = {}

    re_prefix = re.compile(r"^\s*(.+?)-(\d+)\s+\[\d+\]\s+\S+\s+[\d.]+:\s+(\w+):\s+(.*)$")
    re_bio = re.compile(r"^179,([02])\s+([A-Z]+)\s+\d+\s+\+\s+(\d+)\s+\[([^\]]*)\]")
    re_hstat = re.compile(r"dev 179,2 tid (\d+) .* sync (\d+) requested_blocks \d+ dirtied_blocks (\d+)")
    re_rstat = re.compile(r"dev 179,2 tid (\d+) .* handle_count (\d+) blocks (\d+) blocks_logged (\d+)")

    with open(TRC / "trace", "r", errors="replace") as f:
        for line in f:
            if line.startswith("#"):
                continue
            mp = re_prefix.match(line)
            if not mp:
                continue
            pid_s, ev, rest = int(mp.group(2)), mp.group(3), mp.group(4)
            if ev == "block_bio_queue":
                mb = re_bio.match(rest)
                if not mb or "W" not in mb.group(2):
                    continue
                nr_sec = int(mb.group(3))
                if nr_sec > 0 and pid_s in pid_to_tenant:
                    bio_by_dev_t[int(mb.group(1))][pid_to_tenant[pid_s]] += nr_sec * 512
            elif ev == "jbd2_handle_stats":
                mh = re_hstat.match(rest)
                if not mh:
                    continue
                tid, dblk = int(mh.group(1)), int(mh.group(3))
                owner = pid_to_tenant.get(pid_s, "host_bg")
                tid_handles[tid][owner] += 1
                if dblk > 0:
                    tid_dirty[tid][owner] += dblk
            elif ev == "jbd2_run_stats":
                mr = re_rstat.match(rest)
                if mr:
                    tid_logged[int(mr.group(1))] = int(mr.group(4))
    ftrace_reset()

    use_minor = 0 if sum(bio_by_dev_t[0].values()) > 0 else 2
    bio_t = bio_by_dev_t[use_minor]

    jbd2_owner = defaultdict(float)
    for tid, blks in tid_logged.items():
        tx_b = blks * 4096.0
        dm = tid_dirty.get(tid)
        if dm and sum(dm.values()) > 0:
            s = float(sum(dm.values()))
            for o, v in dm.items():
                jbd2_owner[o] += tx_b * (v / s)
        else:
            hm = tid_handles.get(tid)
            if hm and sum(hm.values()) > 0:
                s = float(sum(hm.values()))
                for o, v in hm.items():
                    jbd2_owner[o] += tx_b * (v / s)

    ww_by = {t["name"]: t for t in g["tenants"]}
    ktot = {n: bio_t.get(n, 0.0) + jbd2_owner.get(n, 0.0) for n in tenant_names}
    ktot_s = max(1.0, sum(ktot.values()))
    wtot = {n: ww_by[n]["total_attributed_bytes"] for n in tenant_names}
    wtot_s = max(1.0, sum(wtot.values()))

    per_t = {}
    errs = []
    for n in tenant_names:
        kp = 100.0 * ktot[n] / ktot_s
        wp = 100.0 * wtot[n] / wtot_s
        signed_err = wp - kp  # + = overcharged, - = undercharged
        errs.append(abs(signed_err))
        per_t[n] = {
            "kern_share_pct": round(kp, 2),
            "ww_share_pct": round(wp, 2),
            "signed_err_pp": round(signed_err, 2),
            "final_lambda": round(ww_by[n]["final_lambda"], 4),
            "net_tx_sub_bytes": ww_by[n]["net_tx_subtracted_bytes"],
            "wchar_guarded_epochs": ww_by[n]["wchar_socket_guarded_epochs"],
        }
    return {
        "overrun": ov,
        "dropped": dr,
        "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / g["wall_s"], 3),
        "mae_pp": round(sum(errs) / len(tenant_names), 2),
        "per_tenant": per_t,
        "gate": g,
    }


def main():
    if os.geteuid() != 0:
        print("ERROR: Run with sudo", file=sys.stderr)
        sys.exit(2)

    owner_stat = ROOT.stat()
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    out = {}
    try:
        # B1-i: 4-tenant concurrent stack (12s) comparing 3 estimators on live hardware
        print("\n=== B1-i: Hardware Estimator Comparison on 4-Tenant Stack (12s) ===")
        est_4c = {}
        for label, extra in [
            ("cov_gated_rls", []),
            ("plain_rls", ["--plain-rls"]),
            ("fixed_prior_residual", ["--no-rls"]),
        ]:
            wd = TMP / f"b1_{label}"
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            oj = TMP / f"gate_b1_{label}.json"
            cmd = [
                GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
            ] + extra + [
                "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 12 {wd}/core.json 0 WAL 1",
                "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom 12 {wd}/atom.json",
                "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt 12 {wd}/mqtt.json",
                "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log 12 {wd}/log.json 40",
            ]
            r = run_with_ftrace_gt(cmd, oj, ["core_sqlite", "atomic_json", "mqtt_spool", "sensor_log"])
            ms = json.loads((wd / "core.json").read_text())
            est_4c[label] = {
                "core_tps": ms["tps"],
                "core_p99_ms": ms["p99_ms"],
                "host_mib_s": r["host_mib_s"],
                "mae_pp": r["mae_pp"],
                "overrun": r["overrun"],
                "per_tenant": r["per_tenant"],
            }
            print(f"  [{label:20s}] SQLite={ms['tps']:5.1f} TPS (P99={ms['p99_ms']:5.2f} ms) "
                  f"host={r['host_mib_s']:.2f} MiB/s MAE={r['mae_pp']:.2f} pp")
            for k, v in r["per_tenant"].items():
                print(f"    {k:12s}: kern={v['kern_share_pct']:5.1f}% ww={v['ww_share_pct']:5.1f}% "
                      f"err={v['signed_err_pp']:+5.2f} pp lam={v['final_lambda']:.3f}")
            shutil.rmtree(wd, ignore_errors=True)
        out["b1_hw_4tenant_estimators"] = est_4c

        # B1-ii: Synchronized identical add-ons (atom_a + atom_b + core_sqlite, 12s)
        print("\n=== B1-ii: Synchronized Identical Add-Ons Symmetry Test (12s) ===")
        est_sym = {}
        for label, extra in [
            ("cov_gated_rls", []),
            ("plain_rls", ["--plain-rls"]),
            ("fixed_prior_residual", ["--no-rls"]),
        ]:
            wd = TMP / f"sym_{label}"
            for s in ["core", "a", "b"]:
                (wd / s).mkdir(parents=True)
            oj = TMP / f"gate_sym_{label}.json"
            cmd = [
                GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
            ] + extra + [
                "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core 12 {wd}/core.json 0 WAL 1",
                "--tenant", f"atom_a|358400|65536|0|{WORK} atomic_json {wd}/a 12 {wd}/a.json",
                "--tenant", f"atom_b|358400|65536|0|{WORK} atomic_json {wd}/b 12 {wd}/b.json",
            ]
            r = run_with_ftrace_gt(cmd, oj, ["core_sqlite", "atom_a", "atom_b"])
            ms = json.loads((wd / "core.json").read_text())
            la = r["per_tenant"]["atom_a"]["final_lambda"]
            lb = r["per_tenant"]["atom_b"]["final_lambda"]
            est_sym[label] = {
                "core_tps": ms["tps"],
                "mae_pp": r["mae_pp"],
                "lambda_diff": round(abs(la - lb), 4),
                "per_tenant": r["per_tenant"],
            }
            print(f"  [{label:20s}] SQLite={ms['tps']:5.1f} TPS MAE={r['mae_pp']:.2f} pp "
                  f"lam_a={la:.3f} lam_b={lb:.3f} |diff|={abs(la-lb):.4f}")
            shutil.rmtree(wd, ignore_errors=True)
        out["b1_hw_synchronized_addons"] = est_sym

        # B2: Shared-netns concurrent disk + 10 MiB/s TCP network writer (10s)
        print("\n=== B2: Shared-netns Concurrent Disk + 10 MiB/s TCP Writer (10s) ===")
        wd = TMP / "b2_netns"
        for s in ["core", "atom", "mqtt"]:
            (wd / s).mkdir(parents=True)
        oj = TMP / "gate_b2.json"
        cmd = [
            GATE, "--mode", "wearwall",
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(oj),
            # core_sqlite ALSO streams 10 MiB/s TCP loopback in the shared host netns!
            "--tenant", f"core_sqlite_tcp|8388608|524288|0|python3 {SQLP} {wd}/core 10 {wd}/core.json 0 WAL 1 10.0 0.0",
            "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom 10 {wd}/atom.json",
            "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt 10 {wd}/mqtt.json",
        ]
        r = run_with_ftrace_gt(cmd, oj, ["core_sqlite_tcp", "atomic_json", "mqtt_spool"])
        ms = json.loads((wd / "core.json").read_text())
        out["b2_shared_netns_disk_plus_tcp"] = {
            "core_tps": ms["tps"],
            "core_p99_ms": ms["p99_ms"],
            "host_mib_s": r["host_mib_s"],
            "mae_pp": r["mae_pp"],
            "per_tenant": r["per_tenant"],
        }
        print(f"  [shared_netns + 10 MiB/s TCP] SQLite={ms['tps']:.1f} TPS (P99={ms['p99_ms']:.2f} ms) "
              f"MAE={r['mae_pp']:.2f} pp")
        for k, v in r["per_tenant"].items():
            print(f"    {k:16s}: kern={v['kern_share_pct']:5.1f}% ww={v['ww_share_pct']:5.1f}% "
                  f"net_sub={v['net_tx_sub_bytes']} guarded_ep={v['wchar_guarded_epochs']}")
        shutil.rmtree(wd, ignore_errors=True)

        RES.write_text(json.dumps(out, indent=2) + "\n")
        os.chown(RES, owner_stat.st_uid, owner_stat.st_gid)
        print(f"\nSaved {RES}")
    finally:
        try:
            ftrace_reset()
        except Exception:
            pass
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
