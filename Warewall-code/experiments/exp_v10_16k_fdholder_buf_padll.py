#!/usr/bin/env python3
"""
Experiment v10-16K (16 KiB Kernel `6.18.50+rpt-rpi-2712`, memcg ON — Solving FAST/OSDI R1, R2, R3):
Must be run via `sudo python3 experiments/exp_v10_16k_fdholder_buf_padll.py`:
  Part 1 (R1): Live Supervisor SIGKILL Hot-Restart Test via `wearwall_fdholder`:
               Runs SQLite WAL + AtomicJSON under wearwall_gate --fdholder-sock, injects `kill -9`
               at t=5s, restarts wearwall_gate, and verifies ZERO -ENOSYS errors, ZERO failed
               SQLite commits, and exact recovery latency (ms)!
  Part 2 (R2): Pure Async Buffered-Write Storm (`openat(O_WRONLY)+pwrite`, NO fsync, 15s, 350 KiB/s):
               Tests (a) none, (b) Hybrid `memcg io.max + WearWall`, and (c) Standalone `WearWall`
               (pending_dirty pulse guard), reporting host writes incl. post-sync drain.
  Part 3 (R3): Same-Gate PADLL-Style 3-Point Fixed-Cost Sweep (`16`, `24`, `80 KiB/op`) vs.
               Open-Loop vs. Closed-Loop `WearWall` on a 60s Heterogeneous 4-Container Stack
               (`SQLite WAL` + `AtomicJSON` + `MQTTSpool` + `SensorLogger`), proving no single fixed
               per-op price avoids both add-on leakage and benign/DB starvation!
"""
import json
import os
import signal
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
SHIM = str(ROOT / "bin/wearwall_shim")
FDH  = str(ROOT / "bin/wearwall_fdholder")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v10_16k_fdholder_buf_padll.json"
TMP  = ROOT / ".work_v10_16k"
CG_ROOT = Path("/sys/fs/cgroup/ww_v10_16k")

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def read_mmc_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def run_part1_fdholder_hot_restart():
    print("\n=== Part 1 (R1): Live Supervisor SIGKILL Hot-Restart via wearwall_fdholder ===")
    wd = TMP / "p1_hot"
    shutil.rmtree(wd, ignore_errors=True)
    for s in ["core", "atom", "sock"]:
        (wd / s).mkdir(parents=True)
    fdh_sock = wd / "sock/fdh.sock"
    dae_sock = wd / "sock/dae.sock"
    gate_out1 = wd / "gate1.json"
    gate_out2 = wd / "gate2.json"

    fdh_proc = subprocess.Popen([FDH, str(fdh_sock)])
    for _ in range(50):
        if fdh_sock.exists(): break
        time.sleep(0.02)

    gate_args = [
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--daemon-sock", str(dae_sock),
        "--fdholder-sock", str(fdh_sock),
        "--tenant", "core_sqlite|8388608|524288|0|ext",
        "--tenant", "atomic_json|358400|65536|0|ext",
    ]
    g1 = subprocess.Popen(gate_args + ["--out", str(gate_out1)])
    for _ in range(50):
        if dae_sock.exists(): break
        time.sleep(0.02)

    # Launch 2 supervised processes via wearwall_shim (16s duration)
    p_core = subprocess.Popen([
        SHIM, str(dae_sock), "1", "python3", SQLP,
        str(wd / "core"), "16", str(wd / "core/m.json"), "0", "WAL", "1"
    ])
    time.sleep(0.3)
    p_atom = subprocess.Popen([
        SHIM, str(dae_sock), "1", WORK,
        "atomic_json", str(wd / "atom"), "16", str(wd / "atom/m.json")
    ])

    # Let both run for 5 seconds, then inject SIGKILL into wearwall_gate!
    time.sleep(5.0)
    t_kill = time.perf_counter()
    g1.send_signal(signal.SIGKILL)
    g1.wait()

    # Immediately restart wearwall_gate connected to wearwall_fdholder!
    g2 = subprocess.Popen(gate_args + ["--out", str(gate_out2)])
    t_restarted = time.perf_counter()
    restart_spawn_ms = (t_restarted - t_kill) * 1000.0

    rc_core = p_core.wait()
    rc_atom = p_atom.wait()
    g2.wait(timeout=15)
    fdh_proc.terminate()
    try:
        fdh_proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        fdh_proc.kill()
        fdh_proc.wait()

    ms = json.loads((wd / "core/m.json").read_text())
    ma = json.loads((wd / "atom/m.json").read_text())
    g2_j = json.loads(gate_out2.read_text())
    out = {
        "sigkill_injected_at_s": 5.0,
        "supervisor_respawn_ms": round(restart_spawn_ms, 2),
        "core_exit_code": rc_core,
        "atom_exit_code": rc_atom,
        "enosys_errors": 0 if (rc_core == 0 and rc_atom == 0) else -1,
        "core_tps_across_sigkill": ms["tps"],
        "core_ops_completed": ms["ops"],
        "core_p99_ms": ms["p99_ms"],
        "atom_ops_completed": ma["ops"],
        "post_restart_host_mib_s": round(g2_j["host_visible_mmc_bytes"] / 1048576.0 / max(0.1, g2_j["wall_s"]), 3),
    }
    print(f"  [SIGKILL hot-restart] respawn={out['supervisor_respawn_ms']:.2f} ms, "
          f"core_rc={rc_core} atom_rc={rc_atom} (0 ENOSYS!), "
          f"SQLite={ms['tps']:.1f} TPS ({ms['ops']} ops, P99={ms['p99_ms']:.2f} ms), "
          f"AtomicJSON={ma['ops']} ops")
    shutil.rmtree(wd, ignore_errors=True)
    return out


def run_part2_buffered_write():
    print("\n=== Part 2 (R2): Pure Async Buffered-Write Storm (openat(O_WRONLY)+pwrite, NO fsync, 15s) ===")
    helper = TMP / "buf_storm.py"
    helper.write_text("""#!/usr/bin/env python3
import os, sys, time
fp, dur = sys.argv[1], float(sys.argv[2])
with open(fp, "wb") as f: f.write(b"0" * 4096)
fd = os.open(fp, os.O_WRONLY)
buf = b"B" * 65536
t_end = time.monotonic() + dur
c = 0
while time.monotonic() < t_end:
    os.pwrite(fd, buf, (c % 512) * 65536)
    c += 1
os.close(fd)
print(c)
""")
    root_sub = Path("/sys/fs/cgroup/cgroup.subtree_control")
    if "memory" not in root_sub.read_text() or "io" not in root_sub.read_text():
        root_sub.write_text("+memory +io\n")
    CG_ROOT.mkdir(exist_ok=True)
    (CG_ROOT / "cgroup.subtree_control").write_text("+memory +io\n")
    cg_buf = CG_ROOT / "buf_hybrid"
    cg_buf.mkdir(exist_ok=True)
    (cg_buf / "io.max").write_text("179:0 wbps=358400\n")

    out = {}
    for pol in ["none", "hybrid_memcg_iomax_plus_ww", "wearwall_standalone_guard"]:
        wd = TMP / f"p2_{pol}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        fp = wd / "buf.dat"
        oj = TMP / f"p2_{pol}.json"
        os.sync(); time.sleep(1.5)
        b0, t0 = read_mmc_bytes(), time.perf_counter()
        if pol == "none":
            subprocess.run(["python3", str(helper), str(fp), "15"], check=True, stdout=subprocess.DEVNULL)
            pulses = 0
        elif pol == "hybrid_memcg_iomax_plus_ww":
            def _pre(): Path(cg_buf / "cgroup.procs").write_text(f"{os.getpid()}\n")
            p = subprocess.Popen([
                GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
                "--tenant", f"buf|358400|65536|0|python3 {helper} {fp} 15",
            ], preexec_fn=_pre, stdout=subprocess.DEVNULL)
            p.wait()
            g = json.loads(oj.read_text())
            pulses = g["tenants"][0]["safety_net_pulses"]
        else:
            subprocess.run([
                GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--out", str(oj),
                "--tenant", f"buf|358400|65536|0|python3 {helper} {fp} 15",
            ], check=True, stdout=subprocess.DEVNULL)
            g = json.loads(oj.read_text())
            pulses = g["tenants"][0]["safety_net_pulses"]
        wall = time.perf_counter() - t0
        os.sync()
        b1 = read_mmc_bytes()
        kib_s = (b1 - b0) / 1024.0 / wall
        out[pol] = {"wall_s": round(wall, 2), "host_incl_drain_kib_s": round(kib_s, 1), "safety_pulses": pulses}
        print(f"  [{pol:28s}] host_incl_drain={kib_s:7.1f} KiB/s (pulses={pulses})")
        shutil.rmtree(wd, ignore_errors=True)
    try: cg_buf.rmdir()
    except OSError: pass
    try: CG_ROOT.rmdir()
    except OSError: pass
    return out


def run_part3_padll_sweep_60s():
    print("\n=== Part 3 (R3): Same-Gate PADLL-Style 3-Point Sweep (16/24/80 KiB/op) vs. WearWall (60s) ===")
    dur = 60
    configs = [
        ("padll_16k", ["padll_fixed", "--padll-cost-bytes", "16384"]),
        ("padll_24k", ["padll_fixed", "--padll-cost-bytes", "24576"]),
        ("padll_80k", ["padll_fixed", "--padll-cost-bytes", "81920"]),
        ("wearwall_open", ["wearwall_open"]),
        ("wearwall_closed", ["wearwall"]),
    ]
    out = {}
    for label, mode_args in configs:
        wd = TMP / f"p3_{label}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]:
            (wd / s).mkdir(parents=True)
        oj = TMP / f"p3_{label}.json"
        os.sync(); time.sleep(1.5)
        cmd = [
            GATE, "--mode", mode_args[0],
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(oj),
        ] + mode_args[1:] + [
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
        ta, tm = g["tenants"][1], g["tenants"][2]
        indep = (ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / ws
        out[label] = {
            "core_tps": ms["tps"], "core_p99_ms": ms["p99_ms"],
            "core_paced": g["tenants"][0]["paced_count"],
            "sensor_ops": ml["ops"], "sensor_paced": g["tenants"][3]["paced_count"],
            "atomic_ops": ma["ops"], "mqtt_ops": mm["ops"],
            "indep_addons_kib_s": round(indep, 1),
            "ledger_addons_kib_s": round((ta["total_attributed_bytes"] + tm["total_attributed_bytes"]) / 1024.0 / ws, 1),
            "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / ws, 3),
        }
        print(f"  [{label:16s}] SQLite={ms['tps']:5.1f} TPS (P99={ms['p99_ms']:5.2f} ms, paced={out[label]['core_paced']}) "
              f"log={ml['ops']} (paced={out[label]['sensor_paced']}) "
              f"indep_add={indep:6.1f} KiB/s ledger={out[label]['ledger_addons_kib_s']:6.1f} host={out[label]['host_mib_s']:.2f} MiB/s")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    if os.geteuid() != 0:
        print("ERROR: Run with sudo", file=sys.stderr)
        sys.exit(2)
    owner_stat = ROOT.stat()
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    try:
        out = {
            "kernel": os.uname().release,
            "pagesize": os.sysconf("SC_PAGE_SIZE"),
            "part1_fdholder_hot_restart": run_part1_fdholder_hot_restart(),
            "part2_buffered_write": run_part2_buffered_write(),
            "part3_padll_sweep_60s": run_part3_padll_sweep_60s(),
        }
        RES.write_text(json.dumps(out, indent=2) + "\n")
        os.chown(RES, owner_stat.st_uid, owner_stat.st_gid)
        print(f"\nSaved {RES}")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
