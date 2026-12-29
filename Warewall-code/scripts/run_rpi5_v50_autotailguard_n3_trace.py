#!/usr/bin/env python3
"""v5.0 AutoTailGuard n=3 Multi-Trial SLO Sweep + 1 Hz Transient Trace (FG burst -> FG idle -> FG burst)."""
import json, math, os, sqlite3, subprocess, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
CTL = ROOT / "meta_ext_bpf/meta_ext_ctl"
POL = ROOT / "meta_ext_bpf/bpf_autotailguard.bpf.o"
OUT = ROOT / "results/exp_meta_ext_v50_autotailguard_n3.json"

def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, text=True, capture_output=True)

def ensure_cg(name):
    p = Path(f"/sys/fs/cgroup/{name}")
    p.mkdir(parents=True, exist_ok=True)
    return p, os.stat(p).st_ino

def start_atg(fg_cgid, bg_cgid, slo_ms, dump_path):
    sh("pkill -f meta_ext_ctl || true", check=False)
    time.sleep(0.2)
    if dump_path.exists(): dump_path.unlink()
    args = [str(CTL), "--obj", str(POL),
            "--target-slo-ms", str(slo_ms),
            "--tenant", f"{fg_cgid}:0:0:1:0",
            "--tenant", f"{bg_cgid}:350:1:1:0",
            "--dump-json", str(dump_path)]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.9)
    assert proc.poll() is None, proc.stderr.read()
    return proc

def read_aimd_kibs(dump_path):
    if not dump_path.exists(): return 0.0
    try:
        d = json.loads(dump_path.read_text())
        devs = d.get("devices", [])
        if devs:
            best = max(devs, key=lambda x: x.get("commits", 0))
            return round(best.get("aimd_rate_bps", 0) / 1024.0, 1)
    except Exception:
        pass
    return 0.0

def run_slo_trial(fg_cg, bg_cg, fg_cgid, bg_cgid, slo_ms, dur=12):
    dump_p = Path("/tmp/v50_atg_dump.json")
    work = Path("/home/bigdatalab/skim/Test/results/.v50_atg_work")
    work.mkdir(parents=True, exist_ok=True)
    db = work / "fg.db"
    if db.exists(): db.unlink()
    proc = start_atg(fg_cgid, bg_cgid, slo_ms, dump_p)
    bg_cnt = work / "bg_cnt"
    bg_cnt.write_text("0")
    bg_py = f"import os; open(\x27{bg_cg}/cgroup.procs\x27,\x27w\x27).write(str(os.getpid())); p=b\x27A\x27*4096; i=0\nwhile True:\n t=\x27{work}/b_\x27+str(i&15)+\x27.tmp\x27; d=\x27{work}/b_\x27+str(i&15)+\x27.json\x27; fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644); os.write(fd,p); os.fsync(fd); os.close(fd); os.rename(t,d); i+=1\n if (i&3)==0: open(\x27{bg_cnt}\x27,\x27w\x27).write(str(i))"
    bg_p = subprocess.Popen(["python3", "-c", bg_py])
    Path(f"{fg_cg}/cgroup.procs").write_text(str(os.getpid()))
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS kv(k INTEGER PRIMARY KEY, v TEXT);")
    conn.commit()
    lats = []
    t0 = time.monotonic()
    k = 0
    while time.monotonic() - t0 < dur:
        ts = time.monotonic()
        conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (k & 255, "V" * 256))
        conn.commit()
        lats.append((time.monotonic() - ts) * 1000.0)
        k += 1
    el = time.monotonic() - t0
    bg_p.terminate()
    try: bg_p.wait(timeout=3)
    except: bg_p.kill()
    conn.close()
    proc.terminate()
    try: proc.wait(timeout=3)
    except: proc.kill()
    lats.sort()
    p99 = round(lats[int(len(lats)*0.99)], 2) if lats else 0.0
    bg_ops = int(bg_cnt.read_text().strip() or "0")
    aimd = read_aimd_kibs(dump_p)
    return {"tps": round(k/el, 2), "p99_ms": p99, "bg_ops_s": round(bg_ops/el, 2), "aimd_kibs": aimd}

def run_1hz_trace(fg_cg, bg_cg, fg_cgid, bg_cgid, slo_ms=12):
    """36-second 1 Hz trace: 0-12s FG burst, 12-24s FG idle, 24-36s FG burst."""
    dump_p = Path("/tmp/v50_atg_trace_dump.json")
    work = Path("/home/bigdatalab/skim/Test/results/.v50_atg_trace")
    work.mkdir(parents=True, exist_ok=True)
    db = work / "fg.db"
    if db.exists(): db.unlink()
    bg_cnt = work / "bg_cnt"
    bg_cnt.write_text("0")
    proc = start_atg(fg_cgid, bg_cgid, slo_ms, dump_p)
    bg_py = f"import os; open(\x27{bg_cg}/cgroup.procs\x27,\x27w\x27).write(str(os.getpid())); p=b\x27A\x27*4096; i=0\nwhile True:\n t=\x27{work}/b_\x27+str(i&15)+\x27.tmp\x27; d=\x27{work}/b_\x27+str(i&15)+\x27.json\x27; fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644); os.write(fd,p); os.fsync(fd); os.close(fd); os.rename(t,d); i+=1\n open(\x27{bg_cnt}\x27,\x27w\x27).write(str(i))"
    bg_p = subprocess.Popen(["python3", "-c", bg_py])
    Path(f"{fg_cg}/cgroup.procs").write_text(str(os.getpid()))
    conn = sqlite3.connect(str(db))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("CREATE TABLE IF NOT EXISTS kv(k INTEGER PRIMARY KEY, v TEXT);")
    conn.commit()
    trace = []
    prev_bg = 0
    k = 0
    for sec in range(36):
        fg_active = (sec < 12) or (sec >= 24)
        phase = "burst1" if sec < 12 else ("idle" if sec < 24 else "burst2")
        lats = []
        t0 = time.monotonic()
        if fg_active:
            while time.monotonic() - t0 < 1.0:
                ts = time.monotonic()
                conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?)", (k & 255, "V" * 256))
                conn.commit()
                lats.append((time.monotonic() - ts) * 1000.0)
                k += 1
        else:
            time.sleep(1.0)
        cur_bg = int(bg_cnt.read_text().strip() or "0")
        db_bg = cur_bg - prev_bg
        prev_bg = cur_bg
        # Query live aimd via SIGUSR1 or bpftool map dump
        aimd = 0.0
        try:
            out = sh("/usr/sbin/bpftool -j map dump name global_state_ma", check=False).stdout
            if out:
                arr = json.loads(out)
                best_c, best_r = -1, 0
                for ent in arr:
                    fv = ent.get("formatted", ent).get("value", {}) if isinstance(ent.get("formatted", ent).get("value", {}), dict) else {}
                    c = int(fv.get("commits", 0))
                    if c > best_c:
                        best_c = c; best_r = int(fv.get("aimd_rate_bps", 0))
                aimd = round(best_r / 1024.0, 1)
        except Exception:
            pass
        lats.sort()
        p99 = round(lats[int(len(lats)*0.99)], 2) if lats else 0.0
        pt = {"sec": sec+1, "phase": phase, "fg_tps": len(lats), "fg_p99_ms": p99, "bg_ops_s": db_bg}
        trace.append(pt)
        print(f"t={sec+1:2d}s [{phase:6s}] fg_tps={len(lats):3d} p99={p99:5.2f}ms bg={db_bg:3d}/s aimd={aimd:7.1f} KiB/s")
    bg_p.terminate()
    try: bg_p.wait(timeout=3)
    except: bg_p.kill()
    conn.close()
    proc.terminate()
    try: proc.wait(timeout=3)
    except: proc.kill()
    return trace

def stats(vals):
    m = sum(vals)/len(vals)
    sd = math.sqrt(sum((x-m)**2 for x in vals)/max(len(vals)-1, 1))
    ci = 4.303 * sd / math.sqrt(len(vals)) if len(vals) == 3 else 1.96 * sd / math.sqrt(len(vals))
    return {"mean": round(m, 2), "sd": round(sd, 2), "ci95": round(ci, 2), "raw": vals}

def main():
    fg_cg, fg_cgid = ensure_cg("v50_atg_fg")
    bg_cg, bg_cgid = ensure_cg("v50_atg_bg")
    sweep = {8: [], 15: [], 30: []}
    for trial in range(3):
        for slo in [8, 15, 30]:
            r = run_slo_trial(fg_cg, bg_cg, fg_cgid, bg_cgid, slo, dur=12)
            sweep[slo].append(r)
            print(f"[n={trial+1} SLO={slo}ms] {r}")
    summary = {}
    for slo, arr in sweep.items():
        summary[f"slo_{slo}ms"] = {
            "tps": stats([x["tps"] for x in arr]),
            "p99_ms": stats([x["p99_ms"] for x in arr]),
            "bg_ops_s": stats([x["bg_ops_s"] for x in arr]),
            "aimd_kibs": stats([x["aimd_kibs"] for x in arr]),
        }
    trace = run_1hz_trace(fg_cg, bg_cg, fg_cgid, bg_cgid, slo_ms=12)
    res = {"kernel": sh("uname -a").stdout.strip(), "slo_sweep_n3": summary, "trace_1hz_36s": trace}
    OUT.write_text(json.dumps(res, indent=2))
    print("SAVED:", OUT)

if __name__ == "__main__":
    main()
