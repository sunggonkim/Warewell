#!/usr/bin/env python3
"""
Experiment v6-A:
  A1) Full 300-Second (5-Minute) Continuous Run on Final v6 Binary (none vs wearwall_v6):
      - Synchronizes 300s endurance results with final v6 engine (eliminates v3 version drift!).
      - Verifies independent per-add-on physical wear (AtomicJSON & MQTTSpool individually),
        exact ledger recurrence identity (B_i + R_eff - T_end + clip == D_ledger),
        post-sync drain, 1s peak, forced releases, AND paced application cost (ops + P50/P99 ms).
  A2) Live 4-Container Docker 26.1.5 overlay2 Case Study on Final v6 Binary:
      - Synchronizes Docker overlay2 results with final v6 engine (Home Assistant SQLite 3.53.2
        + 3 Mosquitto Alpine containers), reporting Core TPS/P99 + paced add-on ops/latency!
"""
import json, os, shutil, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
SHIM = str(ROOT / "bin/wearwall_shim")
WORK = str(ROOT / "bin/workloads")
WORK_S = str(ROOT / "bin/workloads_static")
SQLP = str(ROOT / "bench/sqlite_victim.py")
SECCOMP_PROF = str(ROOT / "config/oci_stackable_seccomp.json")
RES  = ROOT / "results/exp_v6_a_300s_and_docker_v6.json"
TS300 = ROOT / "results/ts_v6_300s_wearwall.csv"
TMP  = ROOT / ".work_v6_a"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
# Solo physical costs incl. drain from exp_v5_a_independent_quota_and_matched.json
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def run_300s():
    print("\n=== v6-A1: 300-Second (5-Minute) Continuous Run on Final v6 Binary ===")
    dur = 300
    out = {}
    for mode in ["none", "wearwall"]:
        wd = TMP / f"dur300_{mode}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log"]:
            (wd / s).mkdir(parents=True)
        out_j = wd / "gate.json"
        os.sync()
        time.sleep(2.0)
        cmd = [
            GATE, "--mode", mode,
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--out", str(out_j),
            "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
            "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
            "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
            "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
        ]
        if mode == "wearwall":
            cmd += ["--timeseries", str(TS300)]
        subprocess.run(cmd, check=True)
        g = json.loads(out_j.read_text())
        ms = json.loads((wd / "core.json").read_text())
        ma = json.loads((wd / "atom.json").read_text())
        mm = json.loads((wd / "mqtt.json").read_text())
        ml = json.loads((wd / "log.json").read_text())
        ws = g["wall_s"]
        ta, tm, tl = g["tenants"][1], g["tenants"][2], g["tenants"][3]
        indep_a = ma["ops"] * SOLO_ATOM_BOP / 1024.0 / ws
        indep_m = mm["ops"] * SOLO_MQTT_BOP / 1024.0 / ws
        led_a = ta["total_attributed_bytes"] / 1024.0 / ws
        led_m = tm["total_attributed_bytes"] / 1024.0 / ws
        host_gib = g["host_visible_mmc_bytes"] / (1024.0 ** 3)
        host_mib_s = g["host_visible_mmc_bytes"] / 1048576.0 / ws
        drain_kib = g["post_sync_drain_bytes"] / 1024.0
        drain_pct = 100.0 * g["post_sync_drain_bytes"] / max(1, g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"])
        # Verify exact ledger recurrence identity for atomic_json & mqtt_spool:
        # RHS = burst + total_refilled - terminal_tokens + clipped_debt
        rhs_a = ta["burst_bytes"] + ta["total_refilled_bytes"] - ta["terminal_tokens_bytes"] + ta["clipped_debt_bytes"]
        rhs_m = tm["burst_bytes"] + tm["total_refilled_bytes"] - tm["terminal_tokens_bytes"] + tm["clipped_debt_bytes"]
        out[mode] = {
            "wall_s": round(ws, 2),
            "core_tps": ms["tps"],
            "core_ops": ms["ops"],
            "core_p50_ms": ms["p50_ms"],
            "core_p99_ms": ms["p99_ms"],
            "atomic_ops": ma["ops"],
            "atomic_p50_ms": ma["p50_ms"],
            "atomic_p99_ms": ma["p99_ms"],
            "mqtt_ops": mm["ops"],
            "mqtt_p50_ms": mm["p50_ms"],
            "mqtt_p99_ms": mm["p99_ms"],
            "logger_ops": ml["ops"],
            "logger_paced": tl["paced_count"],
            "indep_atom_kib_s": round(indep_a, 1),
            "indep_atom_ratio": round(indep_a / 350.0, 3),
            "indep_mqtt_kib_s": round(indep_m, 1),
            "indep_mqtt_ratio": round(indep_m / 350.0, 3),
            "indep_addons_kib_s": round(indep_a + indep_m, 1),
            "ledger_atom_kib_s": round(led_a, 1),
            "ledger_mqtt_kib_s": round(led_m, 1),
            "ledger_addons_kib_s": round(led_a + led_m, 1),
            "host_gib": round(host_gib, 3),
            "host_mib_s": round(host_mib_s, 3),
            "peak_1s_host_mib_s": g["peak_1s_host_mib_s"],
            "post_sync_drain_kib": round(drain_kib, 1),
            "post_sync_drain_pct": round(drain_pct, 3),
            "shared_bg_kib": round(g["shared_bg_overhead_bytes"] / 1024.0, 1),
            "re_deferred_total": ta["re_deferred_count"] + tm["re_deferred_count"],
            "forced_releases_total": ta["forced_release_count"] + tm["forced_release_count"],
            "forced_release_kib": round((ta["forced_release_bytes"] + tm["forced_release_bytes"]) / 1024.0, 1),
            "clipped_debt_kib": round((ta["clipped_debt_bytes"] + tm["clipped_debt_bytes"]) / 1024.0, 1),
            "terminal_tokens_kib": round((ta["terminal_tokens_bytes"] + tm["terminal_tokens_bytes"]) / 1024.0, 1),
            "ledger_identity_atom_kib": {"lhs_attrib": round(ta["total_attributed_bytes"]/1024.0, 1), "rhs_recurrence": round(rhs_a/1024.0, 1)},
            "ledger_identity_mqtt_kib": {"lhs_attrib": round(tm["total_attributed_bytes"]/1024.0, 1), "rhs_recurrence": round(rhs_m/1024.0, 1)},
            "supervisor_cpu_pct": round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / ws, 2),
            "supervisor_rss_mib": round(g["supervisor_maxrss_kb"] / 1024.0, 2),
            "tx_per_gib": round(ms["ops"] / max(1e-6, host_gib), 1),
            "productive_write_pct": round(100.0 * (1.0 - (indep_a + indep_m) / max(1.0, host_mib_s * 1024.0)), 1),
        }
        r = out[mode]
        print(f"  300s {mode:10s}: SQL={r['core_tps']:5.1f} TPS (p99={r['core_p99_ms']:5.2f}ms) | "
              f"INDEP Atom={r['indep_atom_kib_s']:6.1f} ({r['indep_atom_ratio']:.2f}x) MQTT={r['indep_mqtt_kib_s']:6.1f} ({r['indep_mqtt_ratio']:.2f}x) | "
              f"LEDGER={r['ledger_addons_kib_s']:6.1f} | host={r['host_gib']:.3f} GiB | drain={r['post_sync_drain_pct']:.2f}% | "
              f"AtomP99={r['atomic_p99_ms']:.1f}ms | forced={r['forced_releases_total']} | CPU={r['supervisor_cpu_pct']}% RSS={r['supervisor_rss_mib']}MiB")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def read_mmc_bytes():
    vals = Path("/sys/block/mmcblk0/stat").read_text().split()
    return int(vals[6]) * 512


def run_docker_v6():
    print("\n=== v6-A2: Live 4-Container Docker 26.1.5 overlay2 on Final v6 Binary (15s) ===")
    dur = 15
    uid = os.getuid()
    gid = os.getgid()
    out = {}

    for label in ["docker_alone", "docker_default", "docker_wearwall_v6"]:
        wd = TMP / f"dk_{label}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["sock", "ha", "a1", "a2", "a3"]:
            (wd / s).mkdir(parents=True)
            os.chmod(wd / s, 0o777)
        sock_path = wd / "sock/ww.sock"
        gate_json = wd / "gate.json"

        os.sync()
        time.sleep(2.0)

        gate_proc = None
        if label == "docker_wearwall_v6":
            gate_proc = subprocess.Popen([
                GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--daemon-sock", str(sock_path),
                "--out", str(gate_json),
                "--tenant", "ha_sqlite|8388608|524288|0|ext",
                "--tenant", "mosq_atomic|358400|65536|0|ext",
                "--tenant", "mosq_mqtt|358400|65536|0|ext",
                "--tenant", "mosq_log|1572864|262144|0|ext",
            ])
            for _ in range(50):
                if sock_path.exists():
                    break
                time.sleep(0.05)

        b0 = read_mmc_bytes()
        t0 = time.monotonic()

        def mk_docker(name, image, work_host, cmd_inner, use_shim=False):
            c = [
                "docker", "run", "--rm", "--name", name,
                "--user", f"{uid}:{gid}",
                "-v", f"{work_host}:/work",
                "-v", f"{SQLP}:/bench/sqlite_victim.py:ro",
                "-v", f"{WORK_S}:/usr/local/bin/workloads:ro",
            ]
            if use_shim:
                c += [
                    "--security-opt", f"seccomp={SECCOMP_PROF}",
                    "-v", f"{SHIM}:/usr/local/bin/wearwall_shim:ro",
                    "-v", f"{wd}/sock:/wwsock",
                    "--entrypoint", "/usr/local/bin/wearwall_shim",
                    image, "/wwsock/ww.sock", "1",
                ] + cmd_inner
            else:
                c += ["--entrypoint", cmd_inner[0], image] + cmd_inner[1:]
            return c

        use_shim = (label == "docker_wearwall_v6")
        procs = []
        procs.append(subprocess.Popen(mk_docker(
            f"wwv6_ha_{label}", "ghcr.io/home-assistant/home-assistant:stable",
            wd / "ha", ["python3", "/bench/sqlite_victim.py", "/work", str(dur), "/work/m.json", "0", "WAL", "1"], use_shim
        ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

        if label != "docker_alone":
            if use_shim:
                time.sleep(1.2)  # Ensure HA connects to slot 0 (8 MiB/s) before Alpine add-ons
            procs.append(subprocess.Popen(mk_docker(
                f"wwv6_a1_{label}", "eclipse-mosquitto:latest",
                wd / "a1", ["/usr/local/bin/workloads", "atomic_json", "/work", str(dur), "/work/m.json"], use_shim
            ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            if use_shim:
                time.sleep(0.3)
            procs.append(subprocess.Popen(mk_docker(
                f"wwv6_a2_{label}", "eclipse-mosquitto:latest",
                wd / "a2", ["/usr/local/bin/workloads", "mqtt_spool", "/work", str(dur), "/work/m.json"], use_shim
            ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            if use_shim:
                time.sleep(0.3)
            procs.append(subprocess.Popen(mk_docker(
                f"wwv6_a3_{label}", "eclipse-mosquitto:latest",
                wd / "a3", ["/usr/local/bin/workloads", "append_log", "/work", str(dur), "/work/m.json", "40"], use_shim
            ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

        for p in procs:
            p.wait()
        if gate_proc:
            gate_proc.wait()

        wall = time.monotonic() - t0
        b1 = read_mmc_bytes()
        os.sync()
        time.sleep(0.1)
        b2 = read_mmc_bytes()

        ms = json.loads((wd / "ha/m.json").read_text())
        rec = {
            "wall_s": round(wall, 2),
            "core_tps": ms["tps"],
            "core_p50_ms": ms["p50_ms"],
            "core_p99_ms": ms["p99_ms"],
            "host_mmc_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
            "post_sync_drain_kib": round((b2 - b1) / 1024.0, 1),
        }
        if label != "docker_alone":
            ma = json.loads((wd / "a1/m.json").read_text())
            mm = json.loads((wd / "a2/m.json").read_text())
            ml = json.loads((wd / "a3/m.json").read_text())
            rec["atomic_ops"] = ma["ops"]
            rec["atomic_p99_ms"] = ma["p99_ms"]
            rec["mqtt_ops"] = mm["ops"]
            rec["mqtt_p99_ms"] = mm["p99_ms"]
            rec["logger_ops"] = ml["ops"]
            rec["indep_atom_kib_s"] = round(ma["ops"] * SOLO_ATOM_BOP / 1024.0 / wall, 1)
            rec["indep_mqtt_kib_s"] = round(mm["ops"] * SOLO_MQTT_BOP / 1024.0 / wall, 1)
        out[label] = rec
        print(f"  {label:20s}: HA={rec['core_tps']:5.1f} TPS (p99={rec['core_p99_ms']:5.2f}ms) | "
              f"host={rec['host_mmc_mib_s']:.2f} MiB/s | drain={rec['post_sync_drain_kib']} KiB"
              + (f" | Atom={rec['atomic_ops']}ops ({rec['indep_atom_kib_s']} KiB/s, p99={rec['atomic_p99_ms']:.1f}ms) | MQTT={rec['mqtt_ops']}ops ({rec['indep_mqtt_kib_s']} KiB/s)" if label != "docker_alone" else ""))
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    res = {
        "a1_300s_v6_endurance": run_300s(),
        "a2_docker_overlay2_v6": run_docker_v6(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
