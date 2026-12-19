#!/usr/bin/env python3
"""
Experiment v8: Real Native Kernel cgroup v2 (`+memory +io`) io.max Baselines (with memcg ENABLED!)
Must be run via `sudo python3 experiments/exp_v8_native_memcg_iomax.py` after booting with
`cgroup_enable=memory cgroup_memory=1`:

  Part A: Kernel cgroup-writeback sanity + solo metadata leakage under REAL `179:0 wbps=358400`:
    - Verifies buffered `dd conv=fsync` IS throttled by native kernel io.max (~350 KiB/s, io.stat > 0).
    - Measures solo `atomic_json`, `mqtt_spool`, `xattr_zero` inside the EXACT SAME `179:0 wbps=358400`
      cgroup, proving real kernel io.max still leaks 5x-18x past cap through shared `jbd2`.

  Part B: 4-Container Concurrent Stack (3x20s interleaved) with REAL kernel cgroup v2 (`+memory +io`):
    - Compares `none`, `native_memcg_iomax` (real kernel `179:0 wbps=358400` on atom & mqtt),
      and `wearwall` (verifying WearWall's Tier-1 `cgroup v2 io.stat` activation!).

  Part C: Live 4-Container Docker 26.1.5 overlay2 with Engine API `io.max` (memcg ENABLED, 15s):
    - Compares `docker_default`, `docker_api_iomax_memcg_on`, and `docker_wearwall_memcg_on`.
"""
import http.client
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
GATE = str(ROOT / "bin/wearwall_gate")
SHIM = str(ROOT / "bin/wearwall_shim")
WORK = str(ROOT / "bin/workloads")
WORK_S = str(ROOT / "bin/workloads_static")
SQLP = str(ROOT / "bench/sqlite_victim.py")
SECCOMP_PROF = str(ROOT / "config/oci_stackable_seccomp.json")
RES  = ROOT / "results/exp_v8_native_memcg_iomax.json"
TMP  = ROOT / ".work_v8_memcg"
CG_ROOT = Path("/sys/fs/cgroup/ww_v8_test")

ALPHA, BETA, GAMMA = 2094.9, 4234.7, 5955.4
SOLO_ATOM_BOP = 82201.3
SOLO_MQTT_BOP = 83198.6


def read_mmc_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def read_jbd2_tx():
    txt = Path("/proc/fs/jbd2/mmcblk0p2-8/info").read_text()
    return int(txt.split()[0])


def read_cg_iostat_wbytes(cg_dir):
    p = cg_dir / "io.stat"
    if not p.exists():
        return 0
    for line in p.read_text().splitlines():
        if line.startswith("179:0 "):
            for tok in line.split():
                if tok.startswith("wbytes="):
                    return int(tok.split("=")[1])
    return 0


def setup_cg_root():
    # Ensure +memory +io are delegated at root cgroup
    root_sub = Path("/sys/fs/cgroup/cgroup.subtree_control")
    cur = root_sub.read_text().strip()
    if "memory" not in cur or "io" not in cur:
        root_sub.write_text("+memory +io\n")
    if CG_ROOT.exists():
        for ch in list(CG_ROOT.iterdir()):
            if ch.is_dir():
                try:
                    ch.rmdir()
                except OSError:
                    pass
        try:
            CG_ROOT.rmdir()
        except OSError:
            pass
    CG_ROOT.mkdir(exist_ok=True)
    (CG_ROOT / "cgroup.subtree_control").write_text("+memory +io\n")


def make_leaf_cg(name, wbps=None):
    d = CG_ROOT / name
    if d.exists():
        try:
            d.rmdir()
        except OSError:
            pass
    d.mkdir(exist_ok=True)
    if wbps is not None:
        (d / "io.max").write_text(f"179:0 wbps={wbps}\n")
    else:
        (d / "io.max").write_text("179:0 wbps=max\n")
    return d


def cleanup_cg_root():
    if CG_ROOT.exists():
        for ch in list(CG_ROOT.iterdir()):
            if ch.is_dir():
                try:
                    ch.rmdir()
                except OSError:
                    pass
        try:
            CG_ROOT.rmdir()
        except OSError:
            pass


def spawn_in_cg(cg_dir, cmd):
    def _preexec():
        Path(cg_dir / "cgroup.procs").write_text(f"{os.getpid()}\n")
    return subprocess.Popen(cmd, preexec_fn=_preexec)


def mean_ci95(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return round(m, 2), 0.0
    s = math.sqrt(sum((x - m) ** 2 for x in vals) / (n - 1))
    # t_0.975 for df=2 is 4.303, df=4 is 2.776
    tval = {2: 4.303, 3: 3.182, 4: 2.776}.get(n - 1, 2.571)
    return round(m, 2), round(tval * s / math.sqrt(n), 2)


def run_part_a():
    print("\n=== Part A: Native Kernel memcg io.max (179:0 wbps=358400) Sanity & Solo Leakage ===")
    out = {}
    # A1: Buffered 4 MiB write + fsync via dd (proves memcg cgroup writeback throttling WORKS!)
    cg_dd = make_leaf_cg("dd_buf", wbps=358400)
    os.sync()
    time.sleep(1.2)
    f_dd = TMP / "dd_buf.bin"
    b0, i0, t0 = read_mmc_bytes(), read_cg_iostat_wbytes(cg_dd), time.perf_counter()
    p = spawn_in_cg(cg_dd, ["dd", "if=/dev/zero", f"of={f_dd}", "bs=64K", "count=32", "conv=fsync"])
    p.wait()
    wall = time.perf_counter() - t0
    b1, i1 = read_mmc_bytes(), read_cg_iostat_wbytes(cg_dd)
    f_dd.unlink(missing_ok=True)
    out["buffered_fsync_sanity_2mib"] = {
        "wall_s": round(wall, 3),
        "io_max_wbps": 358400,
        "cg_iostat_wbytes": i1 - i0,
        "cg_iostat_kib_s": round((i1 - i0) / 1024.0 / wall, 1),
        "mmc_kib_s": round((b1 - b0) / 1024.0 / wall, 1),
        "throttled_ok": ((b1 - b0) / 1024.0 / wall < 600.0 and (i1 - i0) > 1000000),
    }
    print(f"  [buffered 2 MiB dd+fsync under io.max=350 KiB/s] wall={wall:.2f}s "
          f"io.stat={out['buffered_fsync_sanity_2mib']['cg_iostat_kib_s']:.1f} KiB/s "
          f"mmc={out['buffered_fsync_sanity_2mib']['mmc_kib_s']:.1f} KiB/s "
          f"(throttled_ok={out['buffered_fsync_sanity_2mib']['throttled_ok']})")

    # A2: Solo metadata-heavy workloads under EXACT SAME real kernel 179:0 wbps=358400!
    for wl in ["atomic_json", "mqtt_spool", "xattr_zero", "rename_heavy"]:
        cg_w = make_leaf_cg(f"solo_{wl}", wbps=358400)
        wd = TMP / f"solo_{wl}"
        shutil.rmtree(wd, ignore_errors=True)
        wd.mkdir(parents=True)
        mj = wd / "m.json"
        os.sync()
        time.sleep(1.2)
        b0, i0, tx0, t0 = read_mmc_bytes(), read_cg_iostat_wbytes(cg_w), read_jbd2_tx(), time.perf_counter()
        p = spawn_in_cg(cg_w, [WORK, wl, str(wd), "10", str(mj)])
        p.wait()
        wall = time.perf_counter() - t0
        b1, i1, tx1 = read_mmc_bytes(), read_cg_iostat_wbytes(cg_w), read_jbd2_tx()
        m = json.loads(mj.read_text())
        mmc_kib_s = (b1 - b0) / 1024.0 / wall
        iost_kib_s = (i1 - i0) / 1024.0 / wall
        leak_ratio = mmc_kib_s / 350.0
        unacc_pct = 100.0 * max(0, (b1 - b0) - (i1 - i0)) / max(1, b1 - b0)
        out[wl] = {
            "wall_s": round(wall, 2),
            "ops": m["ops"],
            "cg_iostat_kib_s": round(iost_kib_s, 1),
            "mmc_kib_s": round(mmc_kib_s, 1),
            "mmc_mib_s": round(mmc_kib_s / 1024.0, 2),
            "leak_multiple_vs_350kib": round(leak_ratio, 2),
            "unaccounted_pct": round(unacc_pct, 1),
            "jbd2_tx": tx1 - tx0,
        }
        print(f"  [solo {wl:12s} under REAL io.max=350 KiB/s] io.stat={iost_kib_s:6.1f} KiB/s "
              f"mmc={mmc_kib_s:7.1f} KiB/s ({mmc_kib_s/1024.0:.2f} MiB/s = {leak_ratio:.2f}x cap! "
              f"unacc={unacc_pct:.1f}%, jbd2_tx={tx1-tx0})")
        shutil.rmtree(wd, ignore_errors=True)
    return out


def run_part_b():
    print("\n=== Part B: 4-Container Stack (3x20s Interleaved) — none vs. REAL native memcg io.max vs. WearWall ===")
    dur = 20
    trials = {"none": [], "native_memcg_iomax": [], "wearwall": []}

    for tr in range(3):
        for pol in ["none", "native_memcg_iomax", "wearwall"]:
            wd = TMP / f"b_{pol}_t{tr}"
            shutil.rmtree(wd, ignore_errors=True)
            for s in ["core", "atom", "mqtt", "log"]:
                (wd / s).mkdir(parents=True)
            os.sync()
            time.sleep(1.5)

            if pol in ("none", "native_memcg_iomax"):
                wbps_core = 8388608 if pol == "native_memcg_iomax" else None
                wbps_add  = 358400  if pol == "native_memcg_iomax" else None
                wbps_log  = 1572864 if pol == "native_memcg_iomax" else None
                cg_c = make_leaf_cg(f"c_{tr}_{pol}", wbps_core)
                cg_a = make_leaf_cg(f"a_{tr}_{pol}", wbps_add)
                cg_m = make_leaf_cg(f"m_{tr}_{pol}", wbps_add)
                cg_l = make_leaf_cg(f"l_{tr}_{pol}", wbps_log)
                b0, tx0, t0 = read_mmc_bytes(), read_jbd2_tx(), time.perf_counter()
                ia0, im0 = read_cg_iostat_wbytes(cg_a), read_cg_iostat_wbytes(cg_m)
                p1 = spawn_in_cg(cg_c, ["python3", SQLP, str(wd / "core"), str(dur), str(wd / "core.json"), "0", "WAL", "1"])
                p2 = spawn_in_cg(cg_a, [WORK, "atomic_json", str(wd / "atom"), str(dur), str(wd / "atom.json")])
                p3 = spawn_in_cg(cg_m, [WORK, "mqtt_spool", str(wd / "mqtt"), str(dur), str(wd / "mqtt.json")])
                p4 = spawn_in_cg(cg_l, [WORK, "append_log", str(wd / "log"), str(dur), str(wd / "log.json"), "40"])
                for p in [p1, p2, p3, p4]:
                    p.wait()
                wall = time.perf_counter() - t0
                b1, tx1 = read_mmc_bytes(), read_jbd2_tx()
                ia1, im1 = read_cg_iostat_wbytes(cg_a), read_cg_iostat_wbytes(cg_m)
                ms = json.loads((wd / "core.json").read_text())
                ma = json.loads((wd / "atom.json").read_text())
                mm = json.loads((wd / "mqtt.json").read_text())
                ml = json.loads((wd / "log.json").read_text())
                rec = {
                    "wall_s": round(wall, 2),
                    "core_tps": ms["tps"],
                    "core_p99_ms": ms["p99_ms"],
                    "atomic_ops": ma["ops"],
                    "mqtt_ops": mm["ops"],
                    "sensor_ops": ml["ops"],
                    "solo_inferred_addons_kib_s": round((ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / wall, 1),
                    "cg_iostat_addons_kib_s": round(((ia1 - ia0) + (im1 - im0)) / 1024.0 / wall, 1),
                    "host_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
                    "jbd2_tx": tx1 - tx0,
                }
            else:
                out_j = TMP / f"gate_ww_t{tr}.json"
                cmd = [
                    GATE, "--mode", "wearwall",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--out", str(out_j),
                    "--tenant", f"core_sqlite|8388608|524288|0|python3 {SQLP} {wd}/core {dur} {wd}/core.json 0 WAL 1",
                    "--tenant", f"atomic_json|358400|65536|0|{WORK} atomic_json {wd}/atom {dur} {wd}/atom.json",
                    "--tenant", f"mqtt_spool|358400|65536|0|{WORK} mqtt_spool {wd}/mqtt {dur} {wd}/mqtt.json",
                    "--tenant", f"sensor_log|1572864|262144|0|{WORK} append_log {wd}/log {dur} {wd}/log.json 40",
                ]
                subprocess.run(cmd, check=True)
                g = json.loads(out_j.read_text())
                ms = json.loads((wd / "core.json").read_text())
                ma = json.loads((wd / "atom.json").read_text())
                mm = json.loads((wd / "mqtt.json").read_text())
                ml = json.loads((wd / "log.json").read_text())
                wall = g["wall_s"]
                ta, tm = g["tenants"][1], g["tenants"][2]
                rec = {
                    "wall_s": round(wall, 2),
                    "core_tps": ms["tps"],
                    "core_p99_ms": ms["p99_ms"],
                    "atomic_ops": ma["ops"],
                    "mqtt_ops": mm["ops"],
                    "sensor_ops": ml["ops"],
                    "solo_inferred_addons_kib_s": round((ma["ops"] * SOLO_ATOM_BOP + mm["ops"] * SOLO_MQTT_BOP) / 1024.0 / wall, 1),
                    "ledger_addons_kib_s": round((ta["total_attributed_bytes"] + tm["total_attributed_bytes"]) / 1024.0 / wall, 1),
                    "host_mib_s": round(g["host_visible_mmc_bytes"] / 1048576.0 / wall, 3),
                    "jbd2_tx": g.get("jbd2_transactions", g.get("jbd2_tx_delta", 0)),
                }
            trials[pol].append(rec)
            print(f"  [trial {tr+1} {pol:18s}] SQLite={rec['core_tps']:5.1f} TPS (P99={rec['core_p99_ms']:5.2f} ms) "
                  f"host={rec['host_mib_s']:.2f} MiB/s indep_add={rec['solo_inferred_addons_kib_s']:6.1f} KiB/s "
                  f"jbd2_tx={rec['jbd2_tx']}"
                  + (f" cg_iostat_add={rec['cg_iostat_addons_kib_s']:.1f}" if "cg_iostat_addons_kib_s" in rec else ""))
            shutil.rmtree(wd, ignore_errors=True)

    summary = {}
    for pol, lst in trials.items():
        tps_m, tps_ci = mean_ci95([x["core_tps"] for x in lst])
        p99_m, p99_ci = mean_ci95([x["core_p99_ms"] for x in lst])
        host_m, host_ci = mean_ci95([x["host_mib_s"] for x in lst])
        ind_m, ind_ci = mean_ci95([x["solo_inferred_addons_kib_s"] for x in lst])
        summary[pol] = {
            "core_tps_mean": tps_m, "core_tps_ci95": tps_ci,
            "core_p99_mean": p99_m, "core_p99_ci95": p99_ci,
            "host_mib_s_mean": host_m, "host_mib_s_ci95": host_ci,
            "solo_inferred_addons_mean": ind_m, "solo_inferred_addons_ci95": ind_ci,
            "trials": lst,
        }
        print(f"  => SUMMARY [{pol:18s}]: SQLite={tps_m} +/- {tps_ci} TPS, P99={p99_m} +/- {p99_ci} ms, "
              f"host={host_m} +/- {host_ci} MiB/s, indep_add={ind_m} +/- {ind_ci} KiB/s")
    return summary


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost")
        self._unix_path = path
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._unix_path)


def docker_api(method, path, body=None):
    c = UnixHTTPConnection("/var/run/docker.sock")
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=hdrs)
    r = c.getresponse()
    data = r.read().decode("utf-8", errors="replace")
    c.close()
    return r.status, data


def run_part_c():
    print("\n=== Part C: Live 4-Container Docker 26.1.5 overlay2 with Engine API io.max (memcg ENABLED, 15s) ===")
    dur = 15
    out = {}
    for pol in ["docker_default", "docker_api_iomax_memcg_on", "docker_wearwall_memcg_on"]:
        wd = TMP / f"dk_{pol}"
        shutil.rmtree(wd, ignore_errors=True)
        for s in ["core", "atom", "mqtt", "log", "sock"]:
            (wd / s).mkdir(parents=True)
        os.chmod(wd / "sock", 0o777)
        sock_path = wd / "sock/ww.sock"
        gate_out = TMP / f"dk_gate_{pol}.json"
        gate_proc = None
        cids = []
        os.sync()
        time.sleep(1.5)
        try:
            if pol == "docker_wearwall_memcg_on":
                gate_cmd = [
                    GATE, "--mode", "wearwall",
                    "--alpha", str(ALPHA), "--beta", str(BETA), "--gamma", str(GAMMA),
                    "--daemon-sock", str(sock_path),
                    "--out", str(gate_out),
                    "--tenant", "ha_sqlite|8388608|524288|0|external",
                    "--tenant", "mqtt_atom|358400|65536|0|external",
                    "--tenant", "mqtt_spool|358400|65536|0|external",
                    "--tenant", "mqtt_log|1572864|262144|0|external",
                ]
                gate_proc = subprocess.Popen(gate_cmd)
                for _ in range(50):
                    if sock_path.exists():
                        break
                    time.sleep(0.05)

            sec_json = Path(SECCOMP_PROF).read_text() if pol == "docker_wearwall_memcg_on" else None
            specs = [
                ("ha_core", "ghcr.io/home-assistant/home-assistant:stable",
                 (["/ww/wearwall_shim", "/sock/ww.sock", "1", "python3", "/ww/sqlite_victim.py", "/data", str(dur), "/data/core.json", "0", "WAL", "1"]
                  if pol == "docker_wearwall_memcg_on" else
                  ["python3", "/ww/sqlite_victim.py", "/data", str(dur), "/data/core.json", "0", "WAL", "1"]),
                 str(wd / "core"), 8388608),
                ("dk_atom", "eclipse-mosquitto:latest",
                 (["sh", "-c", f"sleep 1.2 && /ww/wearwall_shim /sock/ww.sock 1 /ww/workloads_static atomic_json /data {dur} /data/atom.json"]
                  if pol == "docker_wearwall_memcg_on" else
                  ["/ww/workloads_static", "atomic_json", "/data", str(dur), "/data/atom.json"]),
                 str(wd / "atom"), 358400),
                ("dk_mqtt", "eclipse-mosquitto:latest",
                 (["sh", "-c", f"sleep 1.5 && /ww/wearwall_shim /sock/ww.sock 1 /ww/workloads_static mqtt_spool /data {dur} /data/mqtt.json"]
                  if pol == "docker_wearwall_memcg_on" else
                  ["/ww/workloads_static", "mqtt_spool", "/data", str(dur), "/data/mqtt.json"]),
                 str(wd / "mqtt"), 358400),
                ("dk_log", "eclipse-mosquitto:latest",
                 (["sh", "-c", f"sleep 1.8 && /ww/wearwall_shim /sock/ww.sock 1 /ww/workloads_static append_log /data {dur} /data/log.json 40"]
                  if pol == "docker_wearwall_memcg_on" else
                  ["/ww/workloads_static", "append_log", "/data", str(dur), "/data/log.json", "40"]),
                 str(wd / "log"), 1572864),
            ]

            for cname, img, cmd, dpath, rate in specs:
                subprocess.run(["docker", "rm", "-f", f"ww_v8_{cname}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                hc = {
                    "Binds": [
                        f"{dpath}:/data",
                        f"{SHIM}:/ww/wearwall_shim:ro",
                        f"{WORK_S}:/ww/workloads_static:ro",
                        f"{SQLP}:/ww/sqlite_victim.py:ro",
                        f"{wd}/sock:/sock",
                    ]
                }
                if pol == "docker_api_iomax_memcg_on":
                    hc["BlkioDeviceWriteBps"] = [{"Path": "/dev/mmcblk0", "Rate": rate}]
                if sec_json:
                    hc["SecurityOpt"] = [f"seccomp={sec_json}"]
                st, resp = docker_api("POST", f"/containers/create?name=ww_v8_{cname}", {
                    "Image": img, "Entrypoint": cmd[:1], "Cmd": cmd[1:], "HostConfig": hc
                })
                assert st in (200, 201), f"create {cname} failed: {st} {resp}"
                cids.append((cname, json.loads(resp)["Id"]))

            b0, tx0, t0 = read_mmc_bytes(), read_jbd2_tx(), time.perf_counter()
            for cname, cid in cids:
                st, resp = docker_api("POST", f"/containers/{cid}/start")
                assert st in (204, 304), f"start {cname} failed: {st} {resp}"
            # Verify cgroup io.max & io.stat on dk_atom while running!
            atom_iomax_str = ""
            atom_iostat_bytes = 0
            time.sleep(2.0)
            for cname, cid in cids:
                if cname == "dk_atom":
                    cg_p = Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope")
                    if cg_p.exists():
                        atom_iomax_str = (cg_p / "io.max").read_text().strip()
            for cname, cid in cids:
                docker_api("POST", f"/containers/{cid}/wait")
                if cname == "dk_atom":
                    cg_p = Path(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope")
                    if cg_p.exists():
                        atom_iostat_bytes = read_cg_iostat_wbytes(cg_p)
            wall = time.perf_counter() - t0
            b1, tx1 = read_mmc_bytes(), read_jbd2_tx()
            if gate_proc:
                gate_proc.wait(timeout=15)

            ms = json.loads((wd / "core/core.json").read_text())
            ma = json.loads((wd / "atom/atom.json").read_text())
            mm = json.loads((wd / "mqtt/mqtt.json").read_text())
            ml = json.loads((wd / "log/log.json").read_text())
            iostat_used_ww = 0
            if gate_out.exists():
                g = json.loads(gate_out.read_text())
                iostat_used_ww = sum(t.get("iostat_bytes_used", 0) for t in g["tenants"])
            out[pol] = {
                "wall_s": round(wall, 2),
                "ha_tps": ms["tps"],
                "ha_p99_ms": ms["p99_ms"],
                "atomic_ops": ma["ops"],
                "mqtt_ops": mm["ops"],
                "sensor_ops": ml["ops"],
                "host_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
                "jbd2_tx": tx1 - tx0,
                "atom_io_max": atom_iomax_str,
                "atom_iostat_kib": round(atom_iostat_bytes / 1024.0, 1),
                "ww_tier1_iostat_kib": round(iostat_used_ww / 1024.0, 1),
            }
            print(f"  [{pol:26s}] HA={ms['tps']:5.1f} TPS (P99={ms['p99_ms']:5.2f} ms) "
                  f"atom={ma['ops']} mqtt={mm['ops']} log={ml['ops']} "
                  f"host={out[pol]['host_mib_s']:.2f} MiB/s io.max='{atom_iomax_str}' "
                  f"ww_tier1_iostat={out[pol]['ww_tier1_iostat_kib']:.1f} KiB")
        finally:
            if gate_proc and gate_proc.poll() is None:
                gate_proc.terminate()
            for cname, cid in cids:
                subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    if os.geteuid() != 0:
        print("ERROR: Run with sudo", file=sys.stderr)
        sys.exit(2)
    ctrls = Path("/sys/fs/cgroup/cgroup.controllers").read_text().strip()
    if "memory" not in ctrls:
        print(f"ERROR: memory controller still missing ({ctrls})", file=sys.stderr)
        sys.exit(2)

    owner_stat = ROOT.stat()
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    setup_cg_root()
    try:
        out = {
            "kernel": os.uname().release,
            "pagesize": os.sysconf("SC_PAGE_SIZE"),
            "cgroup_controllers": ctrls,
            "part_a_solo_native_iomax": run_part_a(),
            "part_b_4c_native_iomax_3x20s": run_part_b(),
            "part_c_docker_memcg_on": run_part_c(),
        }
        RES.write_text(json.dumps(out, indent=2) + "\n")
        os.chown(RES, owner_stat.st_uid, owner_stat.st_gid)
        print(f"\nSaved {RES}")
    finally:
        cleanup_cg_root()
        shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
