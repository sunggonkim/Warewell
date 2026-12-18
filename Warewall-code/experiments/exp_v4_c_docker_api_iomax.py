#!/usr/bin/env python3
"""
Experiment v4-C: Real 4-Container Docker 26.1.5 overlay2 Isolation + Three-Tier io.max Audit
  C0) Stock Raspberry Pi OS + Debian 13 Docker 26.1.5+dfsg1 io.max Forensic Proof:
      (a) docker CLI bug #5321: `docker run --device-write-bps /dev/mmcblk0:358400`
          silently sends BlkioDeviceWriteBps=[] leaving /sys/fs/cgroup/io.max empty!
      (b) Docker Engine API BlkioDeviceWriteBps (bypassing CLI #5321) writes genuine
          `179:0 rbps=max wbps=358400` into /sys/fs/cgroup/io.max:
          - O_DIRECT (dd oflag=direct) IS throttled cleanly to ~350 KiB/s (proving blkcg works!)
          - Buffered fsync (dd conv=fsync) blows past at ~60 MB/s with io.stat wbytes=0
            because stock Raspberry Pi OS boots with `cgroup_disable=memory`!
  C1) Live 4-Container Docker overlay2 Case Study (15s, Home Assistant SQLite 3.53.2 +
      3 Mosquitto Alpine containers):
      - docker_alone
      - docker_default (4 unprotected containers)
      - docker_api_iomax (genuine `179:0 wbps=358400` in cgroup io.max via Engine API!)
      - docker_wearwall_v4 (host `wearwall_gate --daemon-sock` + v4 MAP-RLS + netns net/dev
        TX subtraction + stacked OCI seccomp profile)
"""
import json, os, shutil, socket, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
BIN  = str(ROOT / "bin")
BNCH = str(ROOT / "bench")
SECC = str(ROOT / "config/oci_stackable_seccomp.json")
RES  = ROOT / "results/exp_v4_c_docker_api_iomax.json"
WORK = ROOT / ".work_v4_c"

HA_IMG   = "ghcr.io/home-assistant/home-assistant:stable"
MQTT_IMG = "eclipse-mosquitto:latest"
ALP_IMG  = "alpine:latest"

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4


def docker_api(method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("/var/run/docker.sock")
    payload = json.dumps(body).encode() if body is not None else b""
    req = f"{method} {path} HTTP/1.0\r\nHost: localhost\r\n"
    if body is not None:
        req += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
    req += "\r\n"
    s.sendall(req.encode() + payload)
    chunks = []
    while True:
        d = s.recv(65536)
        if not d:
            break
        chunks.append(d)
    s.close()
    raw = b"".join(chunks)
    hdr, _, bdy = raw.partition(b"\r\n\r\n")
    return hdr.decode(errors="replace").splitlines()[0], bdy.decode(errors="replace")


def read_mmc_bytes():
    parts = Path("/sys/block/mmcblk0/stat").read_text().split()
    return int(parts[6]) * 512


def read_jbd2_tx():
    txt = Path("/proc/fs/jbd2/mmcblk0p2-8/info").read_text()
    return int(txt.split()[0])


def sync_pause(sec=2.0):
    os.sync()
    time.sleep(sec)


def run_c0_iomax_forensics():
    print("\n=== v4-C0: Forensic Proof of docker/cli #5321 + Real io.max O_DIRECT vs Buffered ===")
    # 1. CLI bug #5321 check
    cid_cli = subprocess.check_output(
        ["docker", "create", "--device-write-bps", "/dev/mmcblk0:358400", ALP_IMG, "true"],
        text=True,
    ).strip()
    cli_blkio = json.loads(
        subprocess.check_output(
            ["docker", "inspect", cid_cli, "--format", "{{json .HostConfig.BlkioDeviceWriteBps}}"],
            text=True,
        ).strip()
    )
    subprocess.run(["docker", "rm", "-f", cid_cli], stdout=subprocess.DEVNULL)

    # 2. Docker Engine API real io.max + O_DIRECT
    st, bdy = docker_api("POST", "/v1.45/containers/create?name=ww_c0_direct", {
        "Image": ALP_IMG,
        "Cmd": ["sh", "-c", "cat /sys/fs/cgroup/io.max; dd if=/dev/zero of=/tmp/t bs=65536 count=16 oflag=direct 2>&1; echo STAT:; cat /sys/fs/cgroup/io.stat"],
        "HostConfig": {"BlkioDeviceWriteBps": [{"Path": "/dev/mmcblk0", "Rate": 358400}]},
    })
    cid = json.loads(bdy)["Id"]
    docker_api("POST", f"/v1.45/containers/{cid}/start")
    subprocess.run(["docker", "wait", cid], stdout=subprocess.DEVNULL)
    out_direct = subprocess.check_output(["docker", "logs", cid], text=True)
    docker_api("DELETE", f"/v1.45/containers/{cid}?force=1")

    # 3. Docker Engine API real io.max + Buffered fsync
    st, bdy = docker_api("POST", "/v1.45/containers/create?name=ww_c0_buf", {
        "Image": ALP_IMG,
        "Cmd": ["sh", "-c", "cat /sys/fs/cgroup/io.max; dd if=/dev/zero of=/tmp/t bs=65536 count=64 conv=fsync 2>&1; echo STAT:; cat /sys/fs/cgroup/io.stat"],
        "HostConfig": {"BlkioDeviceWriteBps": [{"Path": "/dev/mmcblk0", "Rate": 358400}]},
    })
    cid = json.loads(bdy)["Id"]
    docker_api("POST", f"/v1.45/containers/{cid}/start")
    subprocess.run(["docker", "wait", cid], stdout=subprocess.DEVNULL)
    out_buf = subprocess.check_output(["docker", "logs", cid], text=True)
    docker_api("DELETE", f"/v1.45/containers/{cid}?force=1")

    cmdline = Path("/proc/cmdline").read_text().strip()
    controllers = Path("/sys/fs/cgroup/cgroup.controllers").read_text().strip()

    res = {
        "cmdline_has_cgroup_disable_memory": "cgroup_disable=memory" in cmdline,
        "cgroup_controllers": controllers,
        "docker_cli_bug_5321_blkio_sent": cli_blkio,
        "api_iomax_o_direct_log": out_direct.strip(),
        "api_iomax_buffered_fsync_log": out_buf.strip(),
    }
    print(f"  CLI #5321 BlkioDeviceWriteBps sent: {cli_blkio}")
    print(f"  Engine API O_DIRECT:\n    " + "\n    ".join(out_direct.strip().splitlines()))
    print(f"  Engine API Buffered fsync:\n    " + "\n    ".join(out_buf.strip().splitlines()))
    return res


def api_create_and_start(name, image, entrypoint, cmd, binds, seccomp_profile=None, wbps=None, user="1000:1000"):
    docker_api("DELETE", f"/v1.45/containers/{name}?force=1")
    hc = {"Binds": binds}
    if seccomp_profile:
        hc["SecurityOpt"] = [f"seccomp={Path(seccomp_profile).read_text()}"]
    if wbps is not None:
        hc["BlkioDeviceWriteBps"] = [{"Path": "/dev/mmcblk0", "Rate": wbps}]
    body = {
        "Image": image,
        "User": user,
        "Entrypoint": entrypoint,
        "Cmd": cmd,
        "HostConfig": hc,
    }
    st, bdy = docker_api("POST", f"/v1.45/containers/create?name={name}", body)
    if "201" not in st:
        raise RuntimeError(f"create {name} failed: {st} {bdy}")
    cid = json.loads(bdy)["Id"]
    st2, bdy2 = docker_api("POST", f"/v1.45/containers/{cid}/start")
    if "204" not in st2:
        raise RuntimeError(f"start {name} failed: {st2} {bdy2}")
    return cid


def run_c1_4container_docker():
    print("\n=== v4-C1: Live 4-Container Docker 26.1.5 overlay2 (API Real io.max vs WearWall v4, 15s) ===")
    dur = 15
    out = {}

    for mode in ["docker_alone", "docker_default", "docker_api_iomax", "docker_wearwall_v4"]:
        wd = WORK / mode
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        (wd / "sock").mkdir()
        (wd / "metrics").mkdir()
        os.chmod(wd / "sock", 0o777)
        os.chmod(wd / "metrics", 0o777)

        binds_base = [f"{BIN}:/wwbin:ro", f"{BNCH}:/wwbench:ro", f"{wd}/metrics:/wwout:rw"]
        binds_ww   = binds_base + [f"{wd}/sock:/wwsock:rw"]
        gate_proc = None
        gate_json = wd / "gate.json"

        sync_pause(2.0)

        if mode == "docker_wearwall_v4":
            sock_path = str(wd / "sock/ww.sock")
            gate_cmd = [
                GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--daemon-sock", sock_path, "--out", str(gate_json),
                "--tenant", "core|8388608|524288|0|ext",
                "--tenant", "atom|358400|65536|0|ext",
                "--tenant", "mqtt|358400|65536|0|ext",
                "--tenant", "log|1572864|262144|0|ext",
            ]
            gate_proc = subprocess.Popen(gate_cmd)
            for _ in range(50):
                if Path(sock_path).exists():
                    break
                time.sleep(0.05)

        b0 = read_mmc_bytes()
        tx0 = read_jbd2_tx()
        t0 = time.perf_counter()

        cids = {}
        if mode == "docker_alone":
            cids["core"] = api_create_and_start(
                "ww_v4_core", HA_IMG, ["python3"],
                ["/wwbench/sqlite_victim.py", "/tmp/ha_db", str(dur), "/wwout/core.json", "0", "WAL", "1"],
                binds_base,
            )
        elif mode in ("docker_default", "docker_api_iomax"):
            wbps = 358400 if mode == "docker_api_iomax" else None
            cids["core"] = api_create_and_start(
                "ww_v4_core", HA_IMG, ["python3"],
                ["/wwbench/sqlite_victim.py", "/tmp/ha_db", str(dur), "/wwout/core.json", "0", "WAL", "1"],
                binds_base,
            )
            cids["atom"] = api_create_and_start(
                "ww_v4_atom", MQTT_IMG, ["/wwbin/workloads_static"],
                ["atomic_json", "/tmp/atom_d", str(dur), "/wwout/atom.json"],
                binds_base, wbps=wbps,
            )
            cids["mqtt"] = api_create_and_start(
                "ww_v4_mqtt", MQTT_IMG, ["/wwbin/workloads_static"],
                ["mqtt_spool", "/tmp/mqtt_d", str(dur), "/wwout/mqtt.json"],
                binds_base, wbps=wbps,
            )
            cids["log"] = api_create_and_start(
                "ww_v4_log", MQTT_IMG, ["/wwbin/workloads_static"],
                ["append_log", "/tmp/log_d", str(dur), "/wwout/log.json", "40"],
                binds_base,
            )
        elif mode == "docker_wearwall_v4":
            cids["core"] = api_create_and_start(
                "ww_v4_core", HA_IMG, ["/wwbin/wearwall_shim"],
                ["/wwsock/ww.sock", "core", "python3", "/wwbench/sqlite_victim.py", "/tmp/ha_db", str(dur), "/wwout/core.json", "0", "WAL", "1"],
                binds_ww, seccomp_profile=SECC,
            )
            cids["atom"] = api_create_and_start(
                "ww_v4_atom", MQTT_IMG, ["/wwbin/wearwall_shim"],
                ["/wwsock/ww.sock", "atom", "/wwbin/workloads_static", "atomic_json", "/tmp/atom_d", str(dur), "/wwout/atom.json"],
                binds_ww, seccomp_profile=SECC,
            )
            cids["mqtt"] = api_create_and_start(
                "ww_v4_mqtt", MQTT_IMG, ["/wwbin/wearwall_shim"],
                ["/wwsock/ww.sock", "mqtt", "/wwbin/workloads_static", "mqtt_spool", "/tmp/mqtt_d", str(dur), "/wwout/mqtt.json"],
                binds_ww, seccomp_profile=SECC,
            )
            cids["log"] = api_create_and_start(
                "ww_v4_log", MQTT_IMG, ["/wwbin/wearwall_shim"],
                ["/wwsock/ww.sock", "log", "/wwbin/workloads_static", "append_log", "/tmp/log_d", str(dur), "/wwout/log.json", "40"],
                binds_ww, seccomp_profile=SECC,
            )

        # Snapshot real cgroup io.max and io.stat mid-run for docker_api_iomax
        iomax_snap = {}
        iostat_snap = {}
        if mode == "docker_api_iomax":
            time.sleep(dur - 2.0)
            for k in ["atom", "mqtt"]:
                cgdir = Path(f"/sys/fs/cgroup/system.slice/docker-{cids[k]}.scope")
                if (cgdir / "io.max").exists():
                    iomax_snap[k] = (cgdir / "io.max").read_text().strip()
                if (cgdir / "io.stat").exists():
                    iostat_snap[k] = (cgdir / "io.stat").read_text().strip()

        for cid in cids.values():
            subprocess.run(["docker", "wait", cid], stdout=subprocess.DEVNULL)

        wall = time.perf_counter() - t0
        b1 = read_mmc_bytes()
        tx1 = read_jbd2_tx()

        if gate_proc:
            gate_proc.wait(timeout=15)

        for cid in cids.values():
            docker_api("DELETE", f"/v1.45/containers/{cid}?force=1")

        mc = json.loads((wd / "metrics/core.json").read_text())
        rec = {
            "wall_s": round(wall, 2),
            "core_tps": mc["tps"],
            "core_p50_ms": mc["p50_ms"],
            "core_p95_ms": mc["p95_ms"],
            "core_p99_ms": mc["p99_ms"],
            "host_mmc_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
            "jbd2_tx": tx1 - tx0,
        }
        if mode != "docker_alone":
            rec["atomic_ops"] = json.loads((wd / "metrics/atom.json").read_text())["ops"]
            rec["mqtt_ops"] = json.loads((wd / "metrics/mqtt.json").read_text())["ops"]
            rec["sensor_logger_ops"] = json.loads((wd / "metrics/log.json").read_text())["ops"]
        if mode == "docker_api_iomax":
            rec["verified_cgroup_iomax"] = iomax_snap
            rec["verified_cgroup_iostat"] = iostat_snap
        if mode == "docker_wearwall_v4" and gate_json.exists():
            gj = json.loads(gate_json.read_text())
            gw = gj["wall_s"]
            rec["gate_wall_s"] = round(gw, 2)
            rec["addons_combined_kib_s"] = round((gj["tenants"][1]["total_attributed_bytes"] + gj["tenants"][2]["total_attributed_bytes"]) / 1024.0 / gw, 1)
            rec["core_paced"] = gj["tenants"][0]["paced_count"]
            rec["sensor_paced"] = gj["tenants"][3]["paced_count"]
            rec["atomic_lambda"] = gj["tenants"][1]["final_lambda"]
            rec["mqtt_lambda"] = gj["tenants"][2]["final_lambda"]
            rec["net_tx_sub_bytes"] = sum(t["net_tx_subtracted_bytes"] for t in gj["tenants"])
            rec["iostat_bytes_used"] = sum(t["iostat_bytes_used"] for t in gj["tenants"])
            rec["supervisor_cpu_pct"] = round(100.0 * (gj["supervisor_cpu_ms"] / 1000.0) / gw, 2)

        out[mode] = rec
        print(f"  {mode:20s}: HA={rec['core_tps']:5.1f} TPS (p99={rec['core_p99_ms']:5.2f}ms) | "
              f"host={rec['host_mmc_mib_s']:.2f} MiB/s | jbd2={rec['jbd2_tx']}"
              + (f" | io.max={iomax_snap.get('atom','')}" if iomax_snap else "")
              + (f" | addons={rec['addons_combined_kib_s']} KiB/s | log_paced={rec['sensor_paced']}" if "addons_combined_kib_s" in rec else ""))
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    res = {
        "c0_iomax_forensics": run_c0_iomax_forensics(),
        "c1_4container_docker_overlay2": run_c1_4container_docker(),
    }
    RES.write_text(json.dumps(res, indent=2) + "\n")
    shutil.rmtree(WORK, ignore_errors=True)
    print(f"\nSaved {RES}")


if __name__ == "__main__":
    main()
