#!/usr/bin/env python3
"""
WearWall v14 Hardware Evaluation Suite — Part 3:
  1. 300-Second (5-Minute) Replicated Endurance Evaluation (n = 3 x 300s trials for
     Unprotected Linux and WearWall v14 QoS, combining exp_v11 none Trial 0 with 2 new
     300s none trials + 3 fresh 300s WearWall v14 trials).
  2. Real Open-Source 4-Container Docker 26.1.5 overlay2 Case Study (memcg ENABLED, 60s x 3):
     - Container 1: Home Assistant Core image (SQLite 3.53 WAL inside overlay2 /tmp/ha_db)
     - Container 2: Eclipse Mosquitto image (live /usr/sbin/mosquitto broker serving
       continuous TCP MQTT QoS-1 publishes + durable persistence on overlay2 /tmp/mosq)
     - Container 3: Home Assistant Core image (Python 3.14 stdlib json.dump + os.fsync +
       os.replace + dir fsync .storage atomic writer on overlay2 /tmp/ha_storage)
     - Container 4: Alpine container executing real /usr/bin/fio-3.39 (--ioengine=psync
       --rw=write --bs=4k --rate_iops=35 --fsync=1 on overlay2 /tmp/fio_log)
     Evaluates: docker_alone_memcg_on, docker_default_memcg_on, docker_api_iomax_memcg_on,
     and docker_wearwall_memcg_on (all 60s x 3 trials!).
  3. Steady-State 30s Docker overlay2 copy_up (pre-started container: Unprotected vs WearWall),
     Process-Targeted SIGSTOP Liveness (live Mosquitto QoS-1 broker + co-located O_DIRECT
     writer in SAME container + same-tgid multi-thread heartbeat pause disclosure),
     ext4 FastCommit /proc/fs/ext4/<loop>/fc_info breakdown, and live ftrace CPU% comparison.
"""
import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

from exp_v14_part1_controllers_baselines import (
    ALPHA, BETA, GAMMA, GATE, ROOT, SQLP, WORK,
    mean_ci95, paired_ttest_p, read_mmc_bytes, run_mix_a_gate,
)
from exp_v14_part2_transfer_regime_intermittent import summarize_dict_list

SHIM = str(ROOT / "bin/wearwall_shim")
WORK_S = str(ROOT / "bin/workloads_static")
SECCOMP_PROF = str(ROOT / "config/oci_stackable_seccomp.json")
P1_JSON = ROOT / "results/exp_v14_part1.json"
V11_300S = ROOT / "results/exp_v11_300s_unified.json"
TMP = ROOT / ".work_v14_p3"
SHM_CKPT = Path("/dev/shm/ww_v14_part3_ckpt.json")
OUT_JSON = ROOT / "results/exp_v14_part3.json"

IMG_HA = "ghcr.io/home-assistant/home-assistant:stable"
IMG_MQ = "eclipse-mosquitto:latest"
IMG_AL = "alpine:latest"


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path):
        super().__init__("localhost")
        self._sock_path = sock_path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self._sock_path)
        self.sock = s


def docker_api(method, path, body=None):
    c = UnixHTTPConnection("/var/run/docker.sock")
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=hdrs)
    r = c.getresponse()
    data = r.read().decode("utf-8", errors="replace")
    c.close()
    return r.status, data


def read_jbd2_tx():
    return int(Path("/proc/fs/jbd2/mmcblk0p2-8/info").read_text().split()[0])


def _mqtt_enc_len(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            break
    return bytes(out)


def mqtt_qos1_load_driver(host, port, duration_s, stop_evt, out_dict, interval_s=0.05):
    """Continuous TCP MQTT v3.1.1 QoS-1 publisher + keepalive PINGREQ/PINGRESP driver."""
    deadline = time.monotonic() + 8.0
    s = None
    while time.monotonic() < deadline:
        try:
            s = socket.create_connection((host, port), timeout=4.0)
            break
        except OSError:
            time.sleep(0.1)
    if s is None:
        out_dict.update({"error": "connect_failed", "puback_ok": 0, "disconnects": 1})
        return

    cid = b"ww_v14_mqtt"
    vh = b"\x00\x04MQTT\x04\x02" + struct.pack("!H", 5)  # 5s keepalive!
    pl = struct.pack("!H", len(cid)) + cid
    s.sendall(b"\x10" + _mqtt_enc_len(len(vh) + len(pl)) + vh + pl)
    ca = s.recv(4)
    if len(ca) < 4 or ca[0] != 0x20 or ca[3] != 0x00:
        s.close()
        out_dict.update({"error": "bad_connack", "puback_ok": 0, "disconnects": 1})
        return

    topic = b"ha/sensor/power"
    lats = []
    pings = 0
    disc = 0
    t_end = time.monotonic() + duration_s
    last_ping = time.monotonic()
    pkt_id = 1
    while time.monotonic() < t_end and not stop_evt.is_set():
        try:
            if time.monotonic() - last_ping >= 2.0:
                s.sendall(b"\xC0\x00")
                pr = s.recv(2)
                if pr == b"\xD0\x00":
                    pings += 1
                last_ping = time.monotonic()
            msg = f'{{"seq":{pkt_id},"w":41.2,"pad":"{"x"*80}"}}'.encode()
            p_vh = struct.pack("!H", len(topic)) + topic + struct.pack("!H", (pkt_id % 65000) + 1)
            pkt = b"\x32" + _mqtt_enc_len(len(p_vh) + len(msg)) + p_vh + msg  # QoS=1, Retain=1 -> 0x33!
            pkt = b"\x33" + pkt[1:]  # Retain=1 triggers persistent mosquitto.db autosave!
            t0 = time.perf_counter()
            s.sendall(pkt)
            ack = s.recv(4)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if len(ack) == 4 and ack[0] == 0x40:
                lats.append(dt_ms)
            else:
                disc += 1
                break
            pkt_id += 1
            if interval_s > 0:
                time.sleep(interval_s)
        except OSError:
            disc += 1
            break
    try:
        s.sendall(b"\xE0\x00")
        s.close()
    except OSError:
        pass
    lats.sort()
    n = len(lats)
    out_dict.update({
        "puback_ok": n,
        "pings_ok": pings,
        "disconnects": disc,
        "puback_p50_ms": round(lats[int(0.50 * n)], 3) if n else 0.0,
        "puback_p99_ms": round(lats[min(n - 1, int(0.99 * n))], 3) if n else 0.0,
    })


def write_docker_helper_scripts(sdir):
    """Write Python .storage atomic writer and Mosquitto broker+spool wrapper into shared staging dir."""
    ha_stor = sdir / "ha_storage_writer.py"
    ha_stor.write_text("""#!/usr/bin/env python3
import json, os, sys, time
wdir, dur_s, out_json = sys.argv[1], float(sys.argv[2]), sys.argv[3]
os.makedirs(wdir, exist_ok=True)
dfd = os.open(wdir, os.O_RDONLY)
t0 = time.perf_counter()
t_end = t0 + dur_s
lats = []
ops = 0
while time.perf_counter() < t_end:
    ts = time.perf_counter()
    tp = os.path.join(wdir, ".core.entity_registry.tmp")
    fp = os.path.join(wdir, "core.entity_registry")
    payload = json.dumps({"version": 1, "seq": ops, "entity": "sensor.rpi5_pmic", "pad": "s" * 160}).encode()
    fd = os.open(tp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    os.write(fd, payload)
    os.fsync(fd)
    os.close(fd)
    os.replace(tp, fp)
    os.fsync(dfd)
    lats.append((time.perf_counter() - ts) * 1000.0)
    ops += 1
os.close(dfd)
lats.sort()
n = len(lats)
json.dump({
    "ops": ops,
    "p50_ms": round(lats[int(0.50 * n)], 3) if n else 0.0,
    "p99_ms": round(lats[min(n - 1, int(0.99 * n))], 3) if n else 0.0,
}, open(out_json, "w"))
""")
    mosq_conf = sdir / "mosquitto.conf"
    mosq_conf.write_text(
        "listener 18884 0.0.0.0\nallow_anonymous true\npersistence true\n"
        "persistence_location /tmp/mosq_data/\nautosave_interval 1\nautosave_on_changes true\n"
    )
    mosq_sh = sdir / "run_mosquitto_container.sh"
    mosq_sh.write_text("""#!/bin/sh
mkdir -p /tmp/mosq_data /tmp/mosq_spool
/usr/sbin/mosquitto -c /run/wearwall/mosquitto.conf &
MPID=$!
/ww/workloads_static mqtt_spool /tmp/mosq_spool "$1" /run/wearwall/mosq_spool.json
kill $MPID 2>/dev/null || true
wait $MPID 2>/dev/null || true
""")
    os.chmod(mosq_sh, 0o755)

    fio_sh = sdir / "run_fio_container.sh"
    fio_sh.write_text("""#!/bin/sh
mkdir -p /tmp/fio_log
exec /hostlib/ld-linux-aarch64.so.1 --library-path /hostlib/aarch64-linux-gnu:/hostusrlib/aarch64-linux-gnu:/hostusrlib/aarch64-linux-gnu/ceph \
  /usr/bin/fio --ioengine=psync --name=w --directory=/tmp/fio_log --rw=write --bs=4k --size=8m \
  --rate_iops=40 --fsync=1 --time_based --runtime="$1" --output-format=json --output=/run/wearwall/fio.json >/dev/null
""")
    os.chmod(fio_sh, 0o755)


def run_real_docker_overlay2_trial(tag, policy, dur_s):
    """
    policy in {'docker_alone', 'docker_default', 'docker_api_iomax', 'docker_wearwall'}
    All container files reside inside each container's REAL overlay2 /tmp/* upperdir!
    """
    sdir = TMP / f"dk_{tag}"
    shutil.rmtree(sdir, ignore_errors=True)
    sdir.mkdir(parents=True, exist_ok=True)
    os.chmod(sdir, 0o777)
    write_docker_helper_scripts(sdir)

    sock_path = sdir / "ww.sock"
    gate_out = sdir / "gate.json"
    use_ww = (policy == "docker_wearwall")
    use_iomax = (policy == "docker_api_iomax")
    is_alone = (policy == "docker_alone")
    sec_json = Path(SECCOMP_PROF).read_text() if use_ww else None

    gate_proc = None
    cids = []
    mqtt_res = {}
    stop_evt = threading.Event()
    mqtt_th = None

    try:
        if use_ww:
            gcmd = [
                GATE, "--mode", "wearwall",
                "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                "--daemon-sock", str(sock_path),
                "--out", str(gate_out),
                "--tenant", "ha_sqlite|8388608|524288|0|external",
            ]
            if not is_alone:
                gcmd += [
                    "--tenant", "mosquitto_broker|358400|65536|0|external",
                    "--tenant", "ha_storage|358400|65536|0|external",
                    "--tenant", "fio_logger|1572864|262144|0|external",
                ]
            gate_proc = subprocess.Popen(gcmd)
            for _ in range(50):
                if sock_path.exists():
                    break
                time.sleep(0.05)

        def wrap_cmd(tname, argv):
            if use_ww:
                return ["/ww/wearwall_shim", "/run/wearwall/ww.sock", tname] + argv
            return argv

        specs = [
            ("core", IMG_HA, "ha_sqlite",
             wrap_cmd("ha_sqlite", ["python3", "/ww/sqlite_victim.py", "/tmp/ha_db", str(dur_s), "/run/wearwall/core.json", "0", "WAL", "1"]),
             None, []),
        ]
        if not is_alone:
            specs += [
                ("mosq", IMG_MQ, "mosquitto_broker",
                 wrap_cmd("mosquitto_broker", ["/bin/sh", "/run/wearwall/run_mosquitto_container.sh", str(dur_s)]),
                 358400, ["18884"]),
                ("stor", IMG_HA, "ha_storage",
                 wrap_cmd("ha_storage", ["python3", "/run/wearwall/ha_storage_writer.py", "/tmp/ha_storage", str(dur_s), "/run/wearwall/stor.json"]),
                 358400, []),
                ("fio", IMG_AL, "fio_logger",
                 wrap_cmd("fio_logger", ["/bin/sh", "/run/wearwall/run_fio_container.sh", str(dur_s)]),
                 None, ["fio_binds"]),
            ]

        for cname, img, tname, cmd, wbps, flags in specs:
            full_name = f"ww_v14_{tag}_{cname}"
            subprocess.run(["docker", "rm", "-f", full_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            binds = [
                f"{sdir}:/run/wearwall",
                f"{SHIM}:/ww/wearwall_shim:ro",
                f"{WORK_S}:/ww/workloads_static:ro",
                f"{SQLP}:/ww/sqlite_victim.py:ro",
            ]
            if "fio_binds" in flags:
                binds += [
                    "/usr/bin/fio:/usr/bin/fio:ro",
                    "/lib:/hostlib:ro",
                    "/usr/lib:/hostusrlib:ro",
                ]
            hc = {"Binds": binds}
            cfg = {"Image": img, "Entrypoint": cmd[:1], "Cmd": cmd[1:], "HostConfig": hc}
            if "18884" in flags:
                cfg["ExposedPorts"] = {"18884/tcp": {}}
                hc["PortBindings"] = {"18884/tcp": [{"HostPort": "18884"}]}
            if use_iomax and wbps is not None:
                hc["BlkioDeviceWriteBps"] = [{"Path": "/dev/mmcblk0", "Rate": wbps}]
            if sec_json:
                hc["SecurityOpt"] = [f"seccomp={sec_json}"]
            st, resp = docker_api("POST", f"/containers/create?name={full_name}", cfg)
            if st not in (200, 201):
                raise RuntimeError(f"Docker create {full_name} failed: {st} {resp}")
            cids.append((cname, full_name, json.loads(resp)["Id"]))

        os.sync(); time.sleep(1.2)
        b0, tx0, t0 = read_mmc_bytes(), read_jbd2_tx(), time.perf_counter()
        for cname, full_name, cid in cids:
            st, resp = docker_api("POST", f"/containers/{cid}/start")
            if st not in (204, 304):
                raise RuntimeError(f"Docker start {full_name} failed: {st} {resp}")

        if not is_alone:
            mqtt_th = threading.Thread(
                target=mqtt_qos1_load_driver,
                args=("127.0.0.1", 18884, max(5.0, dur_s - 3.0), stop_evt, mqtt_res, 0.08),
                daemon=True,
            )
            mqtt_th.start()

        iomax_verified = ""
        time.sleep(2.0)
        if use_iomax:
            for cname, _, cid in cids:
                if cname == "stor":
                    cgp = Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope/io.max")
                    if cgp.exists():
                        iomax_verified = cgp.read_text().strip()

        for _, _, cid in cids:
            docker_api("POST", f"/containers/{cid}/wait")
        stop_evt.set()
        if mqtt_th:
            mqtt_th.join(timeout=3.0)
        if gate_proc:
            gate_proc.wait(timeout=15.0)
        os.sync(); time.sleep(0.1)
        ws = time.perf_counter() - t0
        b1, tx1 = read_mmc_bytes(), read_jbd2_tx()

        mc = json.loads((sdir / "core.json").read_text())
        out = {
            "wall_s": round(ws, 2),
            "core_tps": mc["tps"],
            "core_p50_ms": mc["p50_ms"],
            "core_p99_ms": mc["p99_ms"],
            "host_mib_s_incl_drain": round((b1 - b0) / 1048576.0 / ws, 3),
            "jbd2_tps": round((tx1 - tx0) / ws, 2),
        }
        if not is_alone:
            ms_sp = json.loads((sdir / "mosq_spool.json").read_text())
            mst = json.loads((sdir / "stor.json").read_text())
            fj = json.loads((sdir / "fio.json").read_text())
            out.update({
                "mosq_spool_ops": ms_sp["ops"],
                "mosq_spool_p99_ms": ms_sp["p99_ms"],
                "mqtt_qos1_puback_ok": mqtt_res.get("puback_ok", 0),
                "mqtt_qos1_disconnects": mqtt_res.get("disconnects", 0),
                "mqtt_puback_p99_ms": mqtt_res.get("puback_p99_ms", 0.0),
                "ha_storage_ops": mst["ops"],
                "ha_storage_p99_ms": mst["p99_ms"],
                "addons_total_ops": ms_sp["ops"] + mst["ops"],
                "fio_write_ios": fj["jobs"][0]["write"]["total_ios"],
            })
        if use_iomax:
            out["verified_cgroup_iomax"] = iomax_verified
        if use_ww:
            g = json.loads(gate_out.read_text())
            gw = max(0.1, g["wall_s"])
            if not is_alone:
                led_kib_s = (g["tenants"][1]["total_attributed_bytes"] + g["tenants"][2]["total_attributed_bytes"]) / 1024.0 / gw
                out["ledger_addons_kib_s"] = round(led_kib_s, 1)
            out["supervisor_cpu_pct"] = round(100.0 * (g["supervisor_cpu_ms"] / 1000.0) / gw, 2)
            out["ebpf_jbd2_active"] = bool(g.get("ebpf_jbd2_active", False))
            out["ebpf_jbd2_tx_captured"] = int(g.get("ebpf_jbd2_tx_captured", 0))
        return out
    finally:
        stop_evt.set()
        for _, full_name, _ in cids:
            subprocess.run(["docker", "rm", "-f", full_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(sdir, ignore_errors=True)


def run_steady_overlay_copyup_30s():
    print("\n=== [Part 3.3A] Steady-State 30s Docker overlay2 copy_up (Pre-Started Container) ===", flush=True)
    out = {}
    dur = 30
    for mode in ["none", "wearwall"]:
        sdir = TMP / f"cu30_{mode}"
        shutil.rmtree(sdir, ignore_errors=True)
        sdir.mkdir(parents=True); os.chmod(sdir, 0o777)
        cname = f"ww_cu30_{mode}"
        subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            cmd = [
                "docker", "run", "-d", "--name", cname,
                "-v", f"{ROOT / 'bin'}:/wwbin:ro", "-v", f"{sdir}:/run/wearwall",
            ]
            if mode == "wearwall":
                cmd += ["--security-opt", f"seccomp={SECCOMP_PROF}"]
            cmd += ["--entrypoint", "/bin/sh", IMG_MQ, "-c", "sleep 120"]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            dproc = None
            if mode == "wearwall":
                dproc = subprocess.Popen([
                    GATE, "--mode", "wearwall",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--daemon-sock", str(sdir / "gate.sock"),
                    "--out", str(sdir / "gate.json"),
                    "--tenant", "ov_copyup|358400|65536|0|external",
                ])
                for _ in range(50):
                    if (sdir / "gate.sock").exists():
                        break
                    time.sleep(0.05)
            os.sync(); time.sleep(0.6)
            m0, t0 = read_mmc_bytes(), time.perf_counter()
            if mode == "wearwall":
                subprocess.run([
                    "docker", "exec", cname, "/wwbin/wearwall_shim", "/run/wearwall/gate.sock",
                    "ov_copyup", "/wwbin/workloads_static", "overlay_copyup", "/tmp/ov", str(dur), "/run/wearwall/m.json"
                ], check=True)
                dproc.wait(timeout=10)
            else:
                subprocess.run([
                    "docker", "exec", cname, "/wwbin/workloads_static", "overlay_copyup", "/tmp/ov", str(dur), "/run/wearwall/m.json"
                ], check=True)
            os.sync()
            ws = time.perf_counter() - t0
            m1 = read_mmc_bytes()
            mj = json.loads((sdir / "m.json").read_text())
            row = {
                "wall_s": round(ws, 2),
                "ops": mj["ops"],
                "p99_ms": mj["p99_ms"],
                "host_mmc_kib_s": round((m1 - m0) / 1024.0 / ws, 1),
            }
            if mode == "wearwall":
                g = json.loads((sdir / "gate.json").read_text())
                row["ledger_kib_s"] = round(g["tenants"][0]["total_attributed_bytes"] / 1024.0 / max(0.1, g["wall_s"]), 1)
            out[mode] = row
            print(f"  [overlay2 copy_up 30s {mode:8s}] host={row['host_mmc_kib_s']} KiB/s, ops={row['ops']}", flush=True)
        finally:
            subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.rmtree(sdir, ignore_errors=True)
    out["reduction_pct"] = round(100.0 * (out["none"]["host_mmc_kib_s"] - out["wearwall"]["host_mmc_kib_s"]) / max(1.0, out["none"]["host_mmc_kib_s"]), 2)
    return out


def run_sigstop_sibling_vs_sametgid_liveness():
    print("\n=== [Part 3.3B] Process-Targeted SIGSTOP Liveness: Co-located Mosquitto QoS-1 + Same-TGID Thread Disclosure ===", flush=True)
    out = {}
    # Test 1: Inside ONE Docker container, run real /usr/sbin/mosquitto broker (sibling process!)
    # alongside a bypass_odirect process throttled at ~87% SIGSTOP duty cycle (350 KiB/s cap)!
    sdir = TMP / "sigstop_mosq"
    shutil.rmtree(sdir, ignore_errors=True)
    sdir.mkdir(parents=True); os.chmod(sdir, 0o777)
    (sdir / "mosquitto.conf").write_text("listener 18885 0.0.0.0\nallow_anonymous true\npersistence false\n")
    (sdir / "run_both.sh").write_text(
        "#!/bin/sh\n"
        "/usr/sbin/mosquitto -c /run/wearwall/mosquitto.conf &\n"
        "MPID=$!\n"
        "/wwbin/workloads_static bypass_odirect /run/wearwall/od_data 15 /run/wearwall/od.json 1\n"
        "kill $MPID 2>/dev/null || true\n"
        "wait $MPID 2>/dev/null || true\n"
    )
    os.chmod(sdir / "run_both.sh", 0o755)
    (sdir / "od_data").mkdir(); os.chmod(sdir / "od_data", 0o777)
    cname = "ww_sigstop_mosq"
    subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mqtt_res = {}
    stop_evt = threading.Event()
    try:
        dproc = subprocess.Popen([
            GATE, "--mode", "wearwall",
            "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
            "--daemon-sock", str(sdir / "gate.sock"),
            "--out", str(sdir / "gate.json"),
            "--tenant", "mosq_plus_odirect|358400|65536|0|external",
        ])
        for _ in range(50):
            if (sdir / "gate.sock").exists():
                break
            time.sleep(0.05)
        cproc = subprocess.Popen([
            "docker", "run", "--rm", "--name", cname,
            "-p", "18885:18885",
            "-v", f"{ROOT / 'bin'}:/wwbin:ro", "-v", f"{sdir}:/run/wearwall",
            "--security-opt", f"seccomp={SECCOMP_PROF}",
            "--entrypoint", "/wwbin/wearwall_shim",
            IMG_MQ, "/run/wearwall/gate.sock", "mosq_plus_odirect", "/bin/sh", "/run/wearwall/run_both.sh",
        ])
        mth = threading.Thread(target=mqtt_qos1_load_driver, args=("127.0.0.1", 18885, 12.5, stop_evt, mqtt_res, 0.05), daemon=True)
        mth.start()
        cproc.wait()
        stop_evt.set()
        mth.join(timeout=3.0)
        dproc.wait(timeout=10)
        g = json.loads((sdir / "gate.json").read_text())
        ws = g["wall_s"]
        t0_st = g["tenants"][0]
        out["sibling_process_mosquitto_under_odirect_sigstop"] = {
            "odirect_host_kib_s": round((g["host_visible_mmc_bytes"] + g["post_sync_drain_bytes"]) / 1024.0 / ws, 1),
            "sigstop_pulses": t0_st["safety_net_pulses"],
            "sigstop_duty_pct": round(100.0 * (t0_st.get("paced_sleep_ms", 0.0) / 1000.0) / ws, 1),
            "mosquitto_qos1_pubacks": mqtt_res.get("puback_ok", 0),
            "mosquitto_keepalive_pings": mqtt_res.get("pings_ok", 0),
            "mosquitto_disconnects": mqtt_res.get("disconnects", -1),
            "mosquitto_puback_p50_ms": mqtt_res.get("puback_p50_ms", 0.0),
            "mosquitto_puback_p99_ms": mqtt_res.get("puback_p99_ms", 0.0),
        }
        print("  [Sibling Mosquitto + O_DIRECT SIGSTOP]", out["sibling_process_mosquitto_under_odirect_sigstop"], flush=True)
    finally:
        stop_evt.set()
        subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(sdir, ignore_errors=True)

    # Test 2: Honest disclosure — same-tgid multi-threaded O_DIRECT writer + heartbeat thread in SAME process!
    sdir = TMP / "sigstop_tgid"
    shutil.rmtree(sdir, ignore_errors=True); sdir.mkdir(parents=True)
    c_src = sdir / "mt_odirect_hb.c"
    c_bin = sdir / "mt_odirect_hb"
    c_src.write_text("""
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static volatile int stop_flag = 0;
static double max_hb_gap_ms = 0.0;
static int hb_ticks = 0;
static double now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec * 1e-6;
}
static void *hb_thread(void *arg) {
    (void)arg;
    double prev = now_ms();
    struct timespec sl = {0, 10000000L}; /* 10 ms heartbeat */
    while (!stop_flag) {
        nanosleep(&sl, NULL);
        double cur = now_ms();
        double gap = cur - prev;
        if (gap > max_hb_gap_ms) max_hb_gap_ms = gap;
        prev = cur;
        hb_ticks++;
    }
    return NULL;
}
int main(int argc, char **argv) {
    pthread_t th; pthread_create(&th, NULL, hb_thread, NULL);
    int fd = open(argv[1], O_CREAT | O_RDWR | O_DIRECT, 0644);
    void *buf = NULL;
    if (posix_memalign(&buf, 4096, 65536) != 0) return 1;
    memset(buf, 'D', 65536);
    double t_end = now_ms() + 10000.0;
    int ops = 0;
    while (now_ms() < t_end) {
        if (pwrite(fd, buf, 65536, (ops % 32) * 65536) > 0) ops++;
    }
    stop_flag = 1;
    pthread_join(th, NULL);
    close(fd);
    FILE *f = fopen(argv[2], "w");
    fprintf(f, "{\\"ops\\":%d,\\"hb_ticks\\":%d,\\"max_same_tgid_pause_ms\\":%.2f}\\n", ops, hb_ticks, max_hb_gap_ms);
    fclose(f);
    return 0;
}
""")
    subprocess.run(["gcc", "-O2", "-pthread", str(c_src), "-o", str(c_bin)], check=True)
    subprocess.run([
        GATE, "--mode", "wearwall",
        "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
        "--out", str(sdir / "g.json"),
        "--tenant", f"same_tgid|358400|65536|0|{c_bin} {sdir}/od.bin {sdir}/m.json",
    ], check=True)
    mj = json.loads((sdir / "m.json").read_text())
    gj = json.loads((sdir / "g.json").read_text())
    mj["host_kib_s"] = round((gj["host_visible_mmc_bytes"] + gj["post_sync_drain_bytes"]) / 1024.0 / gj["wall_s"], 1)
    out["same_tgid_multithread_honest_disclosure"] = mj
    shutil.rmtree(sdir, ignore_errors=True)
    print("  [Same-TGID Thread Pause Disclosure]", mj, flush=True)
    return out


def run_fc_info_and_ftrace_cpu():
    print("\n=== [Part 3.3C] ext4 FastCommit fc_info Breakdown & Live ftrace Pipe Consumer CPU% ===", flush=True)
    out = {}
    # 1. FastCommit /proc/fs/ext4/<loop>/fc_info across (a) AtomicJSON+MQTTSpool vs (b) +ZeroXattr
    for label, with_xattr in [("atomic_plus_mqtt", False), ("atomic_plus_mqtt_plus_xattr", True)]:
        wd = TMP / f"fc_{label}"
        shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
        img = wd / "fc.img"; mnt = wd / "mnt"; mnt.mkdir()
        subprocess.run(["truncate", "-s", "128M", str(img)], check=True)
        subprocess.run(["mkfs.ext4", "-F", "-O", "fast_commit", "-b", "4096", str(img)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        lo = subprocess.check_output(["losetup", "-f", "--show", str(img)], text=True).strip()
        lo_name = Path(lo).name
        try:
            subprocess.run(["mount", lo, str(mnt)], check=True)
            for s in ["a", "m", "x"]:
                (mnt / s).mkdir()
            ps = [
                subprocess.Popen([WORK, "atomic_json", str(mnt / "a"), "12", str(wd / "a.json")]),
                subprocess.Popen([WORK, "mqtt_spool", str(mnt / "m"), "12", str(wd / "m.json")]),
            ]
            if with_xattr:
                ps.append(subprocess.Popen([WORK, "xattr_zero", str(mnt / "x"), "12", str(wd / "x.json")]))
            for p in ps:
                p.wait()
            os.sync()
            fc_txt = Path(f"/proc/fs/ext4/{lo_name}/fc_info").read_text()
            jbd_txt = Path(f"/proc/fs/jbd2/{lo_name}-8/info").read_text().splitlines()[0]
            out[f"fc_info_{label}"] = {"fc_info_raw": fc_txt, "jbd2_info_line0": jbd_txt}
            print(f"  [fc_info {label}] jbd2='{jbd_txt}' |", fc_txt.splitlines()[1:4], flush=True)
        finally:
            subprocess.run(["umount", str(mnt)], stderr=subprocess.DEVNULL)
            subprocess.run(["losetup", "-d", lo], stderr=subprocess.DEVNULL)
            shutil.rmtree(wd, ignore_errors=True)

    # 2. Live /sys/kernel/tracing/trace_pipe consumer CPU% during 20s 4-container load
    tr_root = Path("/sys/kernel/tracing")
    wd = TMP / "ftrace_cpu"
    shutil.rmtree(wd, ignore_errors=True); wd.mkdir(parents=True)
    cons_py = wd / "consume_trace.py"
    cons_py.write_text("""#!/usr/bin/env python3
import json, os, resource, sys, time
dur = float(sys.argv[1])
outp = sys.argv[2]
fd = os.open("/sys/kernel/tracing/trace_pipe", os.O_RDONLY | os.O_NONBLOCK)
t0 = time.perf_counter()
lines = 0
bytes_rd = 0
while time.perf_counter() - t0 < dur:
    try:
        chunk = os.read(fd, 65536)
        if chunk:
            bytes_rd += len(chunk)
            lines += chunk.count(b"\\n")
        else:
            time.sleep(0.005)
    except BlockingIOError:
        time.sleep(0.005)
os.close(fd)
ws = time.perf_counter() - t0
ru = resource.getrusage(resource.RUSAGE_SELF)
cpu_s = ru.ru_utime + ru.ru_stime
json.dump({
    "wall_s": round(ws, 2),
    "events_parsed": lines,
    "bytes_read": bytes_rd,
    "ftrace_consumer_cpu_pct": round(100.0 * cpu_s / ws, 2),
}, open(outp, "w"))
""")
    try:
        (tr_root / "tracing_on").write_text("0\n")
        (tr_root / "trace").write_text("")
        (tr_root / "events/jbd2/jbd2_handle_stats/enable").write_text("1\n")
        (tr_root / "events/block/block_bio_queue/enable").write_text("1\n")
        (tr_root / "tracing_on").write_text("1\n")
        cproc = subprocess.Popen(["python3", str(cons_py), "20", str(wd / "ft.json")])
        ww_run = run_mix_a_gate(wd / "mix", 20, "wearwall", 82201.3, 83198.6)
        cproc.wait(timeout=10)
        ftj = json.loads((wd / "ft.json").read_text())
        ftj["wearwall_counter_supervisor_cpu_pct"] = ww_run["cpu_pct"]
        out["ftrace_vs_counter_cpu_20s"] = ftj
        print("  [ftrace vs counter CPU%]", ftj, flush=True)
    finally:
        (tr_root / "tracing_on").write_text("0\n")
        (tr_root / "events/jbd2/jbd2_handle_stats/enable").write_text("0\n")
        (tr_root / "events/block/block_bio_queue/enable").write_text("0\n")
        (tr_root / "trace").write_text("")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    import sys
    resume = ("--resume-ckpt" in sys.argv) and SHM_CKPT.exists()
    p1 = json.loads(P1_JSON.read_text())
    s_atom = p1["solo_refs"]["atomic_json"]["bytes_per_op"]
    s_mqtt = p1["solo_refs"]["mqtt_spool"]["bytes_per_op"]
    shutil.rmtree(TMP, ignore_errors=True); TMP.mkdir(parents=True, exist_ok=True)
    state = {}

    try:
        if resume:
            ckpt = json.loads(SHM_CKPT.read_text())
            state["endurance_300s_replicated"] = ckpt["endurance_300s_replicated"]
            dk_raw = ckpt["docker_partial"]
            print("=== [Part 3 Resume] Loaded 300s x 3 & Docker 60s x 3 from checkpoint ===", flush=True)
        else:
            # 1. 300s x 3 Endurance Replicated QoS Evaluation
            print("=== [Part 3.1] 300-Second (5-Minute) Replicated QoS Evaluation (n = 3 x 300s) ===", flush=True)
            none_300 = []
            if V11_300S.exists():
                v11 = json.loads(V11_300S.read_text())["none"]
                none_300.append({
                    "wall_s": v11["wall_s"],
                    "core_tps": v11["core_tps"],
                    "core_ops": v11["core_ops"],
                    "core_p50_ms": v11["core_p50_ms"],
                    "core_p99_ms": v11["core_p99_ms"],
                    "addons_total_ops": v11["atomic_ops"] + v11["mqtt_ops"],
                    "addons_mean_p99_ms": round(0.5 * (v11["atomic_p99_ms"] + v11["mqtt_p99_ms"]), 2),
                    "logger_ops": v11["logger_ops"],
                    "indep_addons_kib_s": v11["indep_addons_kib_s"],
                    "ledger_addons_kib_s": v11["ledger_addons_kib_s"],
                    "overcharge_pct": round(100.0 * (v11["ledger_addons_kib_s"] - v11["indep_addons_kib_s"]) / max(1.0, v11["indep_addons_kib_s"]), 2),
                    "host_mib_s_incl_drain": v11["host_mib_s"],
                    "drain_pct": v11["post_sync_drain_pct"],
                    "tx_per_gib": v11["tx_per_gib"],
                    "forced_releases": v11["forced_releases_total"],
                    "cpu_pct": v11["supervisor_cpu_pct"],
                })
            while len(none_300) < 3:
                idx = len(none_300)
                tr = run_mix_a_gate(TMP / f"none300_{idx}", 300, "none", s_atom, s_mqtt)
                none_300.append(tr)
                print(f"  [Unprotected 300s r{idx}] TPS={tr['core_tps']:.1f}, host={tr['host_mib_s_incl_drain']:.3f} MiB/s", flush=True)

            ww_300 = []
            for idx in range(3):
                tr = run_mix_a_gate(TMP / f"ww300_{idx}", 300, "wearwall", s_atom, s_mqtt)
                ww_300.append(tr)
                print(f"  [WearWall 300s r{idx}]    TPS={tr['core_tps']:.1f} (P99={tr['core_p99_ms']:.2f} ms), host={tr['host_mib_s_incl_drain']:.3f} MiB/s, indep={tr['indep_addons_kib_s']:.1f} / led={tr['ledger_addons_kib_s']:.1f} KiB/s (oc={tr['overcharge_pct']:+.1f}%)", flush=True)
                SHM_CKPT.write_text(json.dumps({"none_300_partial": none_300, "ww_300_partial": ww_300}, indent=2))

            k300 = [
                "core_tps", "core_p50_ms", "core_p99_ms", "addons_total_ops", "addons_mean_p99_ms",
                "logger_ops", "indep_addons_kib_s", "ledger_addons_kib_s", "overcharge_pct",
                "host_mib_s_incl_drain", "drain_pct", "tx_per_gib", "forced_releases", "cpu_pct",
            ]
            state["endurance_300s_replicated"] = {
                "unprotected": summarize_dict_list(none_300, k300),
                "wearwall_qos": summarize_dict_list(ww_300, k300),
                "pvalues": {
                    "p_core_tps": paired_ttest_p([t["core_tps"] for t in ww_300], [t["core_tps"] for t in none_300]),
                    "p_host_mib_s": paired_ttest_p([t["host_mib_s_incl_drain"] for t in ww_300], [t["host_mib_s_incl_drain"] for t in none_300]),
                },
            }
            SHM_CKPT.write_text(json.dumps(state, indent=2))

            # 2. Real Open-Source 4-Container Docker overlay2 (memcg ENABLED, 60s x 3 trials)
            print("\n=== [Part 3.2] Real Open-Source 4-Container Docker overlay2 (memcg ON, 60s x 3) ===", flush=True)
            dk_raw = {"docker_alone": [], "docker_default": [], "docker_api_iomax": [], "docker_wearwall": []}
            for r in range(3):
                print(f"  --- Docker overlay2 Round {r + 1}/3 (60s per mode) ---", flush=True)
                for pol in ["docker_alone", "docker_default", "docker_api_iomax", "docker_wearwall"]:
                    tr = run_real_docker_overlay2_trial(f"{pol}_r{r}", pol, 60)
                    dk_raw[pol].append(tr)
                    print(f"    {pol:17s}: TPS={tr['core_tps']:6.1f} (P99={tr['core_p99_ms']:5.2f} ms), host={tr['host_mib_s_incl_drain']:.3f} MiB/s", flush=True)
                SHM_CKPT.write_text(json.dumps({**state, "docker_partial": dk_raw}, indent=2))

        state["docker_overlay2_memcg_on_60s"] = {
            "docker_alone": summarize_dict_list(dk_raw["docker_alone"], ["core_tps", "core_p50_ms", "core_p99_ms", "host_mib_s_incl_drain", "jbd2_tps"]),
            "docker_default": summarize_dict_list(dk_raw["docker_default"], ["core_tps", "core_p50_ms", "core_p99_ms", "host_mib_s_incl_drain", "jbd2_tps", "mosq_spool_ops", "ha_storage_ops", "addons_total_ops", "mqtt_qos1_puback_ok", "mqtt_qos1_disconnects", "fio_write_ios"]),
            "docker_api_iomax": summarize_dict_list(dk_raw["docker_api_iomax"], ["core_tps", "core_p50_ms", "core_p99_ms", "host_mib_s_incl_drain", "jbd2_tps", "mosq_spool_ops", "ha_storage_ops", "addons_total_ops", "mqtt_qos1_puback_ok", "mqtt_qos1_disconnects", "fio_write_ios"]),
            "docker_wearwall": summarize_dict_list(dk_raw["docker_wearwall"], ["core_tps", "core_p50_ms", "core_p99_ms", "host_mib_s_incl_drain", "jbd2_tps", "mosq_spool_ops", "ha_storage_ops", "addons_total_ops", "mqtt_qos1_puback_ok", "mqtt_qos1_disconnects", "fio_write_ios", "ledger_addons_kib_s", "supervisor_cpu_pct"]),
            "pvalues_ww_vs_api_iomax": {
                "p_core_tps": paired_ttest_p([t["core_tps"] for t in dk_raw["docker_wearwall"]], [t["core_tps"] for t in dk_raw["docker_api_iomax"]]),
                "p_host_mib_s": paired_ttest_p([t["host_mib_s_incl_drain"] for t in dk_raw["docker_wearwall"]], [t["host_mib_s_incl_drain"] for t in dk_raw["docker_api_iomax"]]),
            },
        }

        # 3. Steady 30s overlay2 copy_up, Process-targeted SIGSTOP liveness, fc_info & ftrace CPU%
        state["overlay2_copyup_30s"] = run_steady_overlay_copyup_30s()
        state["sigstop_liveness"] = run_sigstop_sibling_vs_sametgid_liveness()
        state["fc_info_and_ftrace"] = run_fc_info_and_ftrace_cpu()

        OUT_JSON.write_text(json.dumps(state, indent=2))
        print("\n=== [Part 3 Complete] Saved to", OUT_JSON, "===", flush=True)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
