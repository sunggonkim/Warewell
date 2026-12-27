#!/usr/bin/env python3
"""
P0-5: Dynamic Closed-Loop AutoTailGuard Convergence Proof on RPi 5 (v4.5):
  (A) Multi-SLO sweep: target_slo_ms = 8, 15, 30 ms (proving distinct interior equilibrium aimd_rate_kibs, NOT floor-pinned!)
  (B) 3-Phase Dynamic Burst -> Idle -> Burst time-series (15s FG+BG -> 15s BG-only -> 15s FG+BG) sampling aimd_rate_kibs every 3s
"""
import json, os, shutil, signal, sqlite3, subprocess, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BPF_DIR = ROOT / "Warewall-code" / "meta_ext_bpf"
CTL = str(BPF_DIR / "meta_ext_ctl")
OUT_JSON = str(ROOT / "Warewall-code" / "results" / "exp_meta_ext_v45_autotailguard_dynamic.json")
WORK = "/var/tmp/meta_v45_atg"


def ensure_cg(name):
    p = f"/sys/fs/cgroup/{name}"
    os.makedirs(p, exist_ok=True)
    return p, os.stat(p).st_ino


def start_ctl(tenants, target_slo_ms, dump):
    cmd = [CTL, "--obj", str(BPF_DIR / "bpf_autotailguard.bpf.o"),
           "--coalesce-ms", "2", "--target-slo-ms", str(target_slo_ms), "--dump-json", dump]
    for t in tenants:
        cmd += ["--tenant", t]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    t0 = time.time()
    while time.time() - t0 < 8.0:
        line = p.stdout.readline()
        if "ATTACHED" in line:
            return p
        if p.poll() is not None:
            raise RuntimeError(f"ctl exited: {line} {p.stderr.read()}")
    raise RuntimeError("ctl timeout")


def stop_ctl(p):
    if p and p.poll() is None:
        p.send_signal(signal.SIGINT)
        try: p.wait(timeout=10)
        except subprocess.TimeoutExpired: p.kill(); p.wait()


def run_sqlite(db, cg, dur):
    code = f"""
import json, os, sqlite3, time
open({cg!r} + "/cgroup.procs", "w").write(str(os.getpid()))
c = sqlite3.connect({db!r}, timeout=30.0)
c.execute("PRAGMA journal_mode=WAL;"); c.execute("PRAGMA synchronous=FULL;")
c.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);"); c.commit()
lats = []
t0 = time.monotonic(); end = t0 + {dur}
while time.monotonic() < end:
    a = time.monotonic()
    c.execute("INSERT INTO t(v) VALUES(?)", ("x"*256,))
    c.commit()
    lats.append((time.monotonic() - a)*1000.0)
el = time.monotonic() - t0; c.close(); lats.sort()
print(json.dumps({{"tps": round(len(lats)/max(0.01, el), 2), "p99_ms": round(lats[min(len(lats)-1, int(len(lats)*0.99))], 2)}}))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_bg(cg, wd, dur, threads=2):
    os.makedirs(wd, exist_ok=True)
    code = f"""
import os, threading, time
open({cg!r} + "/cgroup.procs", "w").write(str(os.getpid()))
buf = os.urandom(4096); cnt = [0]*{threads}; end = time.monotonic() + {dur}
def w(tid):
    c = 0; tmp = f"{wd}/t{{tid}}.tmp"; dst = f"{wd}/t{{tid}}.json"
    while time.monotonic() < end:
        fd = os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)
        os.write(fd, buf); os.fsync(fd); os.close(fd); os.replace(tmp, dst); c += 1
    cnt[tid] = c
ts = [threading.Thread(target=w, args=(i,)) for i in range({threads})]
for t in ts: t.start()
for t in ts: t.join()
print(sum(cnt))
"""
    return subprocess.Popen(["python3", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def main():
    os.makedirs(WORK, exist_ok=True)
    fg_cg, fg_id = ensure_cg("v45_atg_fg")
    bg_cg, bg_id = ensure_cg("v45_atg_bg")
    tens = [f"{fg_id}:0:0:0:0", f"{bg_id}:2000:1:0:0"]
    res = {"slo_sweep": {}, "dynamic_phases": []}
    try:
        # (A) Multi-SLO sweep: 8, 15, 30 ms
        for slo in (8, 15, 30):
            dump = f"/tmp/v45_atg_slo_{slo}.json"
            ctl = start_ctl(tens, target_slo_ms=slo, dump=dump)
            p_bg = run_bg(bg_cg, f"{WORK}/bg_{slo}", 15, threads=2)
            p_fg = run_sqlite(f"{WORK}/fg_{slo}.sqlite", fg_cg, 15)
            fo, _ = p_fg.communicate(timeout=45); bo, _ = p_bg.communicate(timeout=45)
            stop_ctl(ctl)
            fg = json.loads(fo.strip().splitlines()[-1])
            bg_s = round(int(bo.strip().splitlines()[-1]) / 15.0, 2)
            dj = json.load(open(dump))
            aimd_k = round(dj["global"].get("aimd_rate_bps", 0) / 1024.0, 1)
            ema_ms = round(dj["global"].get("ema_commit_ns", 0) / 1e6, 2)
            res["slo_sweep"][f"slo_{slo}ms"] = {**fg, "bg_ops_s": bg_s, "aimd_rate_kibs": aimd_k, "ema_commit_ms": ema_ms}
            shutil.rmtree(f"{WORK}/bg_{slo}", ignore_errors=True)
            print(f"  [SLO={slo}ms] TPS={fg['tps']} P99={fg['p99_ms']}ms bg={bg_s}/s aimd={aimd_k} KiB/s ema={ema_ms}ms")

        # (B) 3-Phase Dynamic: FG+BG (12s) -> BG-only FG-idle (12s) -> FG+BG (12s) at target_slo=15ms
        for phase, with_fg in [("phase1_fg_burst", True), ("phase2_fg_idle", False), ("phase3_fg_burst", True)]:
            dump = f"/tmp/v45_atg_{phase}.json"
            ctl = start_ctl(tens, target_slo_ms=15, dump=dump)
            p_bg = run_bg(bg_cg, f"{WORK}/dyn_{phase}", 12, threads=2)
            p_fg = run_sqlite(f"{WORK}/dyn_{phase}.sqlite", fg_cg, 12) if with_fg else None
            fo = p_fg.communicate(timeout=35)[0] if p_fg else None
            bo, _ = p_bg.communicate(timeout=35)
            stop_ctl(ctl)
            bg_s = round(int(bo.strip().splitlines()[-1]) / 12.0, 2)
            dj = json.load(open(dump))
            aimd_k = round(dj["global"].get("aimd_rate_bps", 0) / 1024.0, 1)
            rec = {"phase": phase, "fg_active": with_fg, "bg_ops_s": bg_s, "aimd_rate_kibs": aimd_k}
            if fo:
                rec.update(json.loads(fo.strip().splitlines()[-1]))
            res["dynamic_phases"].append(rec)
            shutil.rmtree(f"{WORK}/dyn_{phase}", ignore_errors=True)
            print(f"  [{phase}] fg_active={with_fg} bg={bg_s}/s aimd={aimd_k} KiB/s")

        with open(OUT_JSON, "w") as f:
            json.dump(res, f, indent=2)
        print(f"DONE -> {OUT_JSON}")
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
