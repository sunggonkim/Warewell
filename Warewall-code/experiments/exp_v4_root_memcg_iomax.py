#!/usr/bin/env python3
"""
Turnkey Root/Reboot Experiment v4-Root-1: Real cgroup v2 `io.max` WITH `memory+io` Enabled
Prerequisites (requires host root + 1 reboot on Raspberry Pi 5):
  1) Append `cgroup_enable=memory cgroup_memory=1` to /boot/firmware/cmdline.txt and reboot.
  2) Confirm `grep -w memory /sys/fs/cgroup/cgroup.controllers` succeeds.
  3) Run: python3 experiments/exp_v4_root_memcg_iomax.py
Uses the Docker Engine API (bypassing Debian 13 docker/cli #5321) to verify genuine
buffered cgroup writeback throttling under `memcg+blkcg`, directly measuring the residual
3-5x `jbd2` leakage on AtomicJSON/MQTTSpool and 100% leakage on ZeroXattr/RenameHeavy.
"""
import json, os, shutil, socket, subprocess, sys, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
BIN  = str(ROOT / "bin")
BNCH = str(ROOT / "bench")
RES  = ROOT / "results/exp_v4_root_memcg_iomax.json"
WORK = ROOT / ".work_v4_root_memcg"

HA_IMG   = "ghcr.io/home-assistant/home-assistant:stable"
MQTT_IMG = "eclipse-mosquitto:latest"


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
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def read_jbd2_tx():
    return int(Path("/proc/fs/jbd2/mmcblk0p2-8/info").read_text().split()[0])


def api_run(name, image, ep, cmd, binds, wbps=None):
    docker_api("DELETE", f"/v1.45/containers/{name}?force=1")
    hc = {"Binds": binds}
    if wbps is not None:
        hc["BlkioDeviceWriteBps"] = [{"Path": "/dev/mmcblk0", "Rate": wbps}]
    st, bdy = docker_api("POST", f"/v1.45/containers/create?name={name}", {
        "Image": image, "User": "1000:1000", "Entrypoint": ep, "Cmd": cmd, "HostConfig": hc,
    })
    if "201" not in st:
        raise RuntimeError(f"create failed: {st} {bdy}")
    cid = json.loads(bdy)["Id"]
    docker_api("POST", f"/v1.45/containers/{cid}/start")
    return cid


def main():
    ctrls = Path("/sys/fs/cgroup/cgroup.controllers").read_text().strip()
    if "memory" not in ctrls.split():
        print(f"ERROR: memory cgroup controller is NOT active (controllers='{ctrls}').", file=sys.stderr)
        print("Add `cgroup_enable=memory cgroup_memory=1` to /boot/firmware/cmdline.txt and reboot first.", file=sys.stderr)
        sys.exit(2)

    WORK.mkdir(parents=True, exist_ok=True)
    dur = 15
    out = {"cgroup_controllers": ctrls, "cmdline": Path("/proc/cmdline").read_text().strip()}

    # 1. 4-container Docker overlay2 with REAL memcg+blkcg io.max (350 KiB/s per add-on)
    wd = WORK / "stack_memcg_iomax"
    shutil.rmtree(wd, ignore_errors=True)
    (wd / "metrics").mkdir(parents=True)
    os.chmod(wd / "metrics", 0o777)
    binds = [f"{BIN}:/wwbin:ro", f"{BNCH}:/wwbench:ro", f"{wd}/metrics:/wwout:rw"]
    os.sync()
    time.sleep(2.0)
    b0, tx0, t0 = read_mmc_bytes(), read_jbd2_tx(), time.perf_counter()
    cids = {
        "core": api_run("ww_rm_core", HA_IMG, ["python3"], ["/wwbench/sqlite_victim.py", "/tmp/ha_db", str(dur), "/wwout/core.json", "0", "WAL", "1"], binds),
        "atom": api_run("ww_rm_atom", MQTT_IMG, ["/wwbin/workloads_static"], ["atomic_json", "/tmp/atom_d", str(dur), "/wwout/atom.json"], binds, wbps=358400),
        "mqtt": api_run("ww_rm_mqtt", MQTT_IMG, ["/wwbin/workloads_static"], ["mqtt_spool", "/tmp/mqtt_d", str(dur), "/wwout/mqtt.json"], binds, wbps=358400),
        "log":  api_run("ww_rm_log",  MQTT_IMG, ["/wwbin/workloads_static"], ["append_log", "/tmp/log_d", str(dur), "/wwout/log.json", "40"], binds),
    }
    time.sleep(dur - 2.0)
    iostat_snap = {}
    for k in ["atom", "mqtt"]:
        p = Path(f"/sys/fs/cgroup/system.slice/docker-{cids[k]}.scope/io.stat")
        if p.exists():
            iostat_snap[k] = p.read_text().strip()
    for cid in cids.values():
        subprocess.run(["docker", "wait", cid], stdout=subprocess.DEVNULL)
    wall = time.perf_counter() - t0
    b1, tx1 = read_mmc_bytes(), read_jbd2_tx()
    for cid in cids.values():
        docker_api("DELETE", f"/v1.45/containers/{cid}?force=1")
    mc = json.loads((wd / "metrics/core.json").read_text())
    out["docker_memcg_real_iomax_4container"] = {
        "wall_s": round(wall, 2),
        "core_tps": mc["tps"],
        "core_p99_ms": mc["p99_ms"],
        "host_mmc_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
        "jbd2_tx": tx1 - tx0,
        "atomic_ops": json.loads((wd / "metrics/atom.json").read_text())["ops"],
        "mqtt_ops": json.loads((wd / "metrics/mqtt.json").read_text())["ops"],
        "iostat_snap": iostat_snap,
    }

    # 2. Pure-metadata leakage under real memcg+blkcg io.max (ZeroXattr & RenameHeavy)
    for wl in ["zero_xattr", "rename_heavy", "atomic_json"]:
        wd2 = WORK / f"solo_{wl}"
        shutil.rmtree(wd2, ignore_errors=True)
        (wd2 / "metrics").mkdir(parents=True)
        os.chmod(wd2 / "metrics", 0o777)
        b_wl = [f"{BIN}:/wwbin:ro", f"{wd2}/metrics:/wwout:rw"]
        os.sync()
        time.sleep(1.5)
        b0, tx0, t0 = read_mmc_bytes(), read_jbd2_tx(), time.perf_counter()
        cid = api_run(f"ww_rm_{wl}", MQTT_IMG, ["/wwbin/workloads_static"], [wl, f"/tmp/{wl}", "8", "/wwout/m.json"], b_wl, wbps=358400)
        time.sleep(6.5)
        p = Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope/io.stat")
        st_txt = p.read_text().strip() if p.exists() else ""
        subprocess.run(["docker", "wait", cid], stdout=subprocess.DEVNULL)
        wall = time.perf_counter() - t0
        b1, tx1 = read_mmc_bytes(), read_jbd2_tx()
        docker_api("DELETE", f"/v1.45/containers/{cid}?force=1")
        out[f"solo_memcg_iomax_{wl}"] = {
            "host_kib_s": round((b1 - b0) / 1024.0 / wall, 1),
            "quota_ratio_vs_350kib": round(((b1 - b0) / 1024.0 / wall) / 350.0, 2),
            "jbd2_tx": tx1 - tx0,
            "ops": json.loads((wd2 / "metrics/m.json").read_text())["ops"],
            "iostat": st_txt,
        }

    shutil.rmtree(WORK, ignore_errors=True)
    RES.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    print(f"Saved {RES}")


if __name__ == "__main__":
    main()
