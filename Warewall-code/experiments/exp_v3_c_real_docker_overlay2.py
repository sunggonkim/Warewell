#!/usr/bin/env python3
"""
Experiment v3-C: Real 4-Container Docker 26.1.5 (overlay2) End-to-End Case Study
                 + Real Kernel --device-write-bps Verification + OverlayFS copy_up

Runs 4 SEPARATE REAL DOCKER CONTAINERS backed by Linux overlay2:
  1. ha_core_sqlite     : ghcr.io/home-assistant/home-assistant:stable (Python 3.14, SQLite 3.53.2 WAL)
  2. atomic_state_addon : eclipse-mosquitto:latest (AtomicJSON on overlay2 upperdir)
  3. mqtt_spool_addon   : eclipse-mosquitto:latest (MQTTSpool on overlay2 upperdir)
  4. sensor_logger      : eclipse-mosquitto:latest (AppendLog 50 Hz on overlay2 upperdir)

Compares across 15-second runs:
  1. docker_alone      : Solo Home Assistant SQLite 3.53.2 container on overlay2
  2. docker_default    : All 4 real Docker overlay2 containers unprotected
  3. docker_real_iomax : Real Docker --device-write-bps /dev/mmcblk0:358400 on both add-ons
                         (captures real /sys/fs/cgroup/io.stat wbytes=0 on stock RPi OS cgroup_disable=memory)
  4. docker_wearwall   : All 4 real Docker overlay2 containers supervised by host wearwall_gate
                         --daemon-sock with stacked OCI seccomp profile (oci_stackable_seccomp.json)
                         and OCI listenerPath-compatible wearwall_shim!

Plus Part C2: Real OverlayFS copy_up + whiteout amplification (Unprotected vs WearWall 350 KiB/s cap).
"""
import json
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = ROOT / "bin" / "wearwall_gate"
SECCOMP_PROF = ROOT / "config" / "oci_stackable_seccomp.json"
RES_DIR = ROOT / "results"
TMP_DIR = RES_DIR / "_tmp_v3_docker"

IMG_HA = "ghcr.io/home-assistant/home-assistant:stable"
IMG_MQ = "eclipse-mosquitto:latest"

Q_CORE = 8388608   # 8.0 MiB/s
B_CORE = 524288
Q_ADDON = 358400   # 350 KiB/s each -> 700 KiB/s combined
B_ADDON = 65536
Q_LOG = 1572864    # 1.5 MiB/s
B_LOG = 262144


def load_prior():
    p = RES_DIR / "exp_v2_a_attribution.json"
    if p.exists():
        c = json.loads(p.read_text())["primitive_calibration"]
        return c["alpha"], c["beta"], c["gamma"]
    return 2094.9, 4234.7, 5955.4


def mmc_wbytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def jbd2_tx():
    return int(Path("/proc/fs/jbd2/mmcblk0p2-8/info").read_text().split()[0])


def run_docker_stack(tag, mode, dur_s, alpha, beta, gamma):
    sdir = TMP_DIR / tag
    shutil.rmtree(sdir, ignore_errors=True)
    sdir.mkdir(parents=True, exist_ok=True)
    # World-writable staging dir for metrics JSON & Unix socket
    sdir.chmod(0o777)

    sock_host = sdir / "gate.sock"
    gate_out = sdir / "gate_out.json"
    use_ww = (mode == "docker_wearwall")
    use_iomax = (mode == "docker_real_iomax")

    daemon_proc = None
    if use_ww:
        dcmd = [
            str(GATE), "--mode", "wearwall",
            "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
            "--include-data-budget", "1",
            "--daemon-sock", str(sock_host),
            "--out", str(gate_out),
            "--tenant", f"ha_core_sqlite|{Q_CORE}|{B_CORE}|40|external",
            "--tenant", f"atomic_state_addon|{Q_ADDON}|{B_ADDON}|40|external",
            "--tenant", f"mqtt_spool_addon|{Q_ADDON}|{B_ADDON}|40|external",
            "--tenant", f"sensor_logger|{Q_LOG}|{B_LOG}|40|external",
        ]
        daemon_proc = subprocess.Popen(dcmd)
        for _ in range(50):
            if sock_host.exists():
                break
            time.sleep(0.05)

    def mk_docker_cmd(cname, image, tenant_name, inner_cmd, is_addon=False):
        cmd = [
            "docker", "run", "--rm", "--name", f"ww_{tag}_{cname}",
            "--user", "1000:1000",
            "-v", f"{ROOT / 'bin'}:/wwbin:ro",
            "-v", f"{ROOT / 'bench'}:/wwbench:ro",
            "-v", f"{sdir}:/run/wearwall",
        ]
        if use_iomax and is_addon:
            cmd.extend(["--device-write-bps", f"/dev/mmcblk0:{Q_ADDON}"])
        if use_ww:
            cmd.extend([
                "--security-opt", f"seccomp={SECCOMP_PROF}",
                "--entrypoint", "/wwbin/wearwall_shim",
                image, "/run/wearwall/gate.sock", tenant_name,
            ] + inner_cmd)
        else:
            cmd.extend(["--entrypoint", inner_cmd[0], image] + inner_cmd[1:])
        return cmd

    subprocess.run(["sync"])
    time.sleep(0.5)
    m0, j0 = mmc_wbytes(), jbd2_tx()
    t0 = time.perf_counter()

    procs = []
    # 1. Home Assistant Core SQLite 3.53.2 container (DB lives inside container's overlay2 /tmp/ha_db!)
    procs.append(subprocess.Popen(mk_docker_cmd(
        "core", IMG_HA, "ha_core_sqlite",
        ["python3", "/wwbench/sqlite_victim.py", "/tmp/ha_db", str(dur_s), "/run/wearwall/core_m.json", "0", "WAL", "1"],
        is_addon=False,
    )))

    if mode != "docker_alone":
        # 2. AtomicJSON add-on on overlay2 /tmp/atom (+ capture cgroup io.stat if iomax)
        if use_iomax:
            procs.append(subprocess.Popen(mk_docker_cmd(
                "atom", IMG_MQ, "atomic_state_addon",
                ["sh", "-c", f"/wwbin/workloads_static atomic_json /tmp/atom {dur_s} /run/wearwall/atom_m.json && cat /sys/fs/cgroup/io.stat > /run/wearwall/atom_iostat.txt"],
                is_addon=True,
            )))
            procs.append(subprocess.Popen(mk_docker_cmd(
                "mqtt", IMG_MQ, "mqtt_spool_addon",
                ["sh", "-c", f"/wwbin/workloads_static mqtt_spool /tmp/mqtt {dur_s} /run/wearwall/mqtt_m.json && cat /sys/fs/cgroup/io.stat > /run/wearwall/mqtt_iostat.txt"],
                is_addon=True,
            )))
        else:
            procs.append(subprocess.Popen(mk_docker_cmd(
                "atom", IMG_MQ, "atomic_state_addon",
                ["/wwbin/workloads_static", "atomic_json", "/tmp/atom", str(dur_s), "/run/wearwall/atom_m.json"],
                is_addon=True,
            )))
            procs.append(subprocess.Popen(mk_docker_cmd(
                "mqtt", IMG_MQ, "mqtt_spool_addon",
                ["/wwbin/workloads_static", "mqtt_spool", "/tmp/mqtt", str(dur_s), "/run/wearwall/mqtt_m.json"],
                is_addon=True,
            )))
        # 4. SensorLogger on overlay2 /tmp/log
        procs.append(subprocess.Popen(mk_docker_cmd(
            "log", IMG_MQ, "sensor_logger",
            ["/wwbin/workloads_static", "append_log", "/tmp/log", str(dur_s), "/run/wearwall/log_m.json", "8"],
            is_addon=False,
        )))

    for p in procs:
        rc = p.wait()
        if rc != 0:
            raise RuntimeError(f"Docker container failed in {mode} (rc={rc})")
    if daemon_proc:
        daemon_proc.wait()

    wall = time.perf_counter() - t0
    m1, j1 = mmc_wbytes(), jbd2_tx()

    mc = json.loads((sdir / "core_m.json").read_text())
    res = {
        "wall_s": round(wall, 2),
        "core_tps": mc["tps"],
        "core_p50_ms": mc["p50_ms"],
        "core_p95_ms": mc["p95_ms"],
        "core_p99_ms": mc["p99_ms"],
        "host_mmc_mib_s": round((m1 - m0) / 1048576.0 / wall, 3),
        "jbd2_tx": j1 - j0,
    }
    if mode != "docker_alone":
        ma = json.loads((sdir / "atom_m.json").read_text())
        mm = json.loads((sdir / "mqtt_m.json").read_text())
        ml = json.loads((sdir / "log_m.json").read_text())
        res.update({
            "atomic_ops": ma["ops"],
            "mqtt_ops": mm["ops"],
            "sensor_logger_ops": ml["ops"],
        })
    if use_iomax:
        res["atom_cgroup_iostat"] = (sdir / "atom_iostat.txt").read_text().strip()
        res["mqtt_cgroup_iostat"] = (sdir / "mqtt_iostat.txt").read_text().strip()
    if use_ww:
        g = json.loads(gate_out.read_text())
        gw = max(0.1, g["wall_s"])
        tc, ta, tm, tl = g["tenants"]
        addons_kib_s = (ta["total_attributed_bytes"] + tm["total_attributed_bytes"]) / 1024.0 / gw
        res.update({
            "gate_wall_s": round(gw, 2),
            "addons_combined_kib_s": round(addons_kib_s, 1),
            "addons_quota_ratio": round(addons_kib_s / 700.0, 2),
            "core_paced": tc["paced_count"],
            "sensor_paced": tl["paced_count"],
            "atomic_lambda": ta["final_lambda"],
            "mqtt_lambda": tm["final_lambda"],
            "supervisor_cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / gw, 2),
            "supervisor_maxrss_kb": g["supervisor_maxrss_kb"],
        })
    return res


def run_overlay_copyup_test(alpha, beta, gamma):
    """Test real Docker overlay2 copy_up + whiteout amplification (Unprotected vs WearWall 350 KiB/s)."""
    out = {}
    for mode in ["none", "wearwall"]:
        sdir = TMP_DIR / f"copyup_{mode}"
        shutil.rmtree(sdir, ignore_errors=True)
        sdir.mkdir(parents=True, exist_ok=True)
        sdir.chmod(0o777)
        sock_host = sdir / "gate.sock"
        gate_out = sdir / "gate_out.json"
        dproc = None
        if mode == "wearwall":
            dproc = subprocess.Popen([
                str(GATE), "--mode", "wearwall",
                "--alpha", str(alpha), "--beta", str(beta), "--gamma", str(gamma),
                "--include-data-budget", "1",
                "--daemon-sock", str(sock_host),
                "--out", str(gate_out),
                "--tenant", f"ov_copyup|{Q_ADDON}|{B_ADDON}|40|external",
            ])
            for _ in range(50):
                if sock_host.exists():
                    break
                time.sleep(0.05)

        subprocess.run(["sync"])
        time.sleep(0.4)
        m0, j0 = mmc_wbytes(), jbd2_tx()
        t0 = time.perf_counter()

        # Run as container uid 0 (standard container root so /etc lower-layer files can trigger real copy_up!)
        cmd = [
            "docker", "run", "--rm", "--name", f"ww_copyup_{mode}",
            "-v", f"{ROOT / 'bin'}:/wwbin:ro",
            "-v", f"{sdir}:/run/wearwall",
        ]
        if mode == "wearwall":
            cmd.extend([
                "--security-opt", f"seccomp={SECCOMP_PROF}",
                "--entrypoint", "/wwbin/wearwall_shim",
                IMG_MQ, "/run/wearwall/gate.sock", "ov_copyup",
                "/wwbin/workloads_static", "overlay_copyup", "/tmp/ov", "8", "/run/wearwall/m.json",
            ])
        else:
            cmd.extend([
                "--entrypoint", "/wwbin/workloads_static",
                IMG_MQ, "overlay_copyup", "/tmp/ov", "8", "/run/wearwall/m.json",
            ])
        subprocess.run(cmd, check=True)
        if dproc:
            dproc.wait()
        wall = time.perf_counter() - t0
        m1, j1 = mmc_wbytes(), jbd2_tx()
        mj = json.loads((sdir / "m.json").read_text())
        out[mode] = {
            "wall_s": round(wall, 2),
            "host_mmc_kib_s": round((m1 - m0) / 1024.0 / wall, 1),
            "jbd2_tx": j1 - j0,
            "ops": mj["ops"],
        }
        if mode == "wearwall":
            g = json.loads(gate_out.read_text())
            t = g["tenants"][0]
            out[mode]["attrib_kib_s"] = round(t["total_attributed_bytes"] / 1024.0 / max(0.1, g["wall_s"]), 1)
            out[mode]["final_lambda"] = t["final_lambda"]
    out["host_reduction_pct"] = round(
        100.0 * (out["none"]["host_mmc_kib_s"] - out["wearwall"]["host_mmc_kib_s"]) / max(1.0, out["none"]["host_mmc_kib_s"]), 1
    )
    return out


def main():
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    alpha, beta, gamma = load_prior()

    print("[v3-C1] Real 4-Container Docker 26.1.5 overlay2 End-to-End Case Study (15s runs)...")
    stack = {}
    for m in ["docker_alone", "docker_default", "docker_real_iomax", "docker_wearwall"]:
        r = run_docker_stack(m, m, 15.0, alpha, beta, gamma)
        stack[m] = r
        extra = ""
        if m == "docker_real_iomax":
            extra = f" | io.stat='{r['atom_cgroup_iostat']}'"
        elif m == "docker_wearwall":
            extra = f" | Addons={r['addons_combined_kib_s']:.1f} KiB/s ({r['addons_quota_ratio']:.2f}x) | LogPaced={r['sensor_paced']}"
        print(f"  {m:18s} | Core TPS={r['core_tps']:5.1f} P99={r['core_p99_ms']:5.2f}ms | "
              f"Host={r['host_mmc_mib_s']:.2f} MiB/s | jbd2={r['jbd2_tx']}{extra}")

    print("\n[v3-C2] Real Docker overlay2 copy_up + Whiteout Amplification Test (8s, 350 KiB/s cap)...")
    cu = run_overlay_copyup_test(alpha, beta, gamma)
    print(f"  None={cu['none']['host_mmc_kib_s']:.1f} KiB/s ({cu['none']['jbd2_tx']} tx) -> "
          f"WearWall={cu['wearwall']['host_mmc_kib_s']:.1f} KiB/s ({cu['wearwall']['jbd2_tx']} tx, -{cu['host_reduction_pct']:.1f}%)")

    out = {
        "docker_env": "Docker 26.1.5+dfsg1, overlay2, runc 1.1.15, Home Assistant (SQLite 3.53.2) + Mosquitto Alpine",
        "c1_4container_docker_overlay2": stack,
        "c2_overlay2_copyup_whiteout": cu,
    }
    of = RES_DIR / "exp_v3_c_docker_overlay2.json"
    of.write_text(json.dumps(out, indent=2))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print(f"\nSaved -> {of}")


if __name__ == "__main__":
    main()
