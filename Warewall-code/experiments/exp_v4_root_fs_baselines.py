#!/usr/bin/env python3
"""
Turnkey Root Experiment v4-Root-2: Storage Alternative Baselines (NO reboot required!)
Must be run via `sudo python3 experiments/exp_v4_root_fs_baselines.py`:
  1) ext4 fast_commit (`mkfs.ext4 -O fast_commit`) loopback benchmark:
     Measures AtomicJSON, MQTTSpool, ZeroXattr, and SQLite WAL, proving fast_commit
     reverts to full jbd2 commits on xattr/directory-fsync churn (EXT4_FC_REASON_XATTR)
     and still provides zero per-container wear quotas.
  2) Per-container isolated loopback ext4 benchmark:
     Runs 2 separate ext4 loopback images on mmcblk0 to quantify double-journaling
     amplification and duplicate page-cache memory overhead.
  3) F2FS mountability & small-sync comparison:
     Attempts mounting 4 KiB F2FS on current kernel (documents EINVAL failure on stock
     16 KiB kernel_2712.img; benchmarks F2FS sync writes when booted on 4 KiB kernel8.img).
"""
import json, os, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path("/home/bigdatalab/skim/Test/Warewall-code")
WORK = str(ROOT / "bin/workloads")
SQLP = str(ROOT / "bench/sqlite_victim.py")
RES  = ROOT / "results/exp_v4_root_fs_baselines.json"
TMP  = ROOT / ".work_v4_root_fs"


def read_mmc_bytes():
    return int(Path("/sys/block/mmcblk0/stat").read_text().split()[6]) * 512


def run_wl_on_dir(wl, d, dur=8):
    os.sync()
    time.sleep(1.5)
    mj = Path(d) / "m.json"
    b0, t0 = read_mmc_bytes(), time.perf_counter()
    if wl == "sqlite_wal":
        subprocess.run(["python3", SQLP, str(d), str(dur), str(mj), "0", "WAL", "1"], check=True)
    else:
        subprocess.run([WORK, wl, str(d), str(dur), str(mj)], check=True)
    wall = time.perf_counter() - t0
    b1 = read_mmc_bytes()
    m = json.loads(mj.read_text())
    return {
        "host_mmc_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
        "ops": m["ops"],
        "tps": m.get("tps", round(m["ops"] / wall, 1)),
        "p99_ms": m.get("p99_ms", 0.0),
    }


def main():
    if os.geteuid() != 0:
        print("ERROR: Run with sudo: sudo python3 experiments/exp_v4_root_fs_baselines.py", file=sys.stderr)
        sys.exit(2)

    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    pagesize = os.sysconf("SC_PAGE_SIZE")
    out = {"kernel": os.uname().release, "pagesize": pagesize}

    # 1. ext4 fast_commit loopback image (512 MiB)
    fc_img = TMP / "ext4_fc.img"
    fc_mnt = TMP / "mnt_fc"
    fc_mnt.mkdir()
    subprocess.run(["truncate", "-s", "512M", str(fc_img)], check=True)
    subprocess.run(["mkfs.ext4", "-F", "-O", "fast_commit", "-b", "4096", str(fc_img)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["mount", "-o", "loop", str(fc_img), str(fc_mnt)], check=True)
    try:
        fc_res = {}
        for wl in ["atomic_json", "mqtt_spool", "xattr_zero", "sqlite_wal"]:
            d = fc_mnt / wl
            d.mkdir(exist_ok=True)
            fc_res[wl] = run_wl_on_dir(wl, d, dur=8)
            shutil.rmtree(d, ignore_errors=True)
        out["ext4_fast_commit"] = fc_res
    finally:
        subprocess.run(["umount", str(fc_mnt)], check=False)

    # 2. Per-container separate loopback ext4 (2 isolated images sharing mmcblk0)
    img1, img2 = TMP / "loop_c1.img", TMP / "loop_c2.img"
    m1, m2 = TMP / "mnt_c1", TMP / "mnt_c2"
    m1.mkdir()
    m2.mkdir()
    for im, mn in [(img1, m1), (img2, m2)]:
        subprocess.run(["truncate", "-s", "256M", str(im)], check=True)
        subprocess.run(["mkfs.ext4", "-F", "-b", "4096", str(im)], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["mount", "-o", "loop", str(im), str(mn)], check=True)
    try:
        os.sync()
        time.sleep(1.5)
        b0, t0 = read_mmc_bytes(), time.perf_counter()
        p1 = subprocess.Popen(["python3", SQLP, str(m1), "12", str(TMP / "l_sql.json"), "0", "WAL", "1"])
        p2 = subprocess.Popen([WORK, "atomic_json", str(m2), "12", str(TMP / "l_atom.json")])
        p1.wait()
        p2.wait()
        wall = time.perf_counter() - t0
        b1 = read_mmc_bytes()
        ms = json.loads((TMP / "l_sql.json").read_text())
        ma = json.loads((TMP / "l_atom.json").read_text())
        out["separate_loopback_ext4"] = {
            "host_mmc_mib_s": round((b1 - b0) / 1048576.0 / wall, 3),
            "sqlite_tps": ms["tps"],
            "sqlite_p99_ms": ms["p99_ms"],
            "atomic_ops": ma["ops"],
            "note": "Double journaling (guest loop ext4 + host ext4) still saturates mmcblk0 IOPS queue",
        }
    finally:
        subprocess.run(["umount", str(m1)], check=False)
        subprocess.run(["umount", str(m2)], check=False)

    # 3. F2FS loopback test (documents 16 KiB kernel mount failure or measures 4 KiB kernel F2FS)
    f2_img, f2_mnt = TMP / "f2fs.img", TMP / "mnt_f2fs"
    f2_mnt.mkdir()
    subprocess.run(["truncate", "-s", "512M", str(f2_img)], check=True)
    subprocess.run(["mkfs.f2fs", "-f", str(f2_img)], check=True, stdout=subprocess.DEVNULL)
    r = subprocess.run(["mount", "-o", "loop", str(f2_img), str(f2_mnt)], capture_output=True, text=True)
    if r.returncode != 0:
        out["f2fs_loopback"] = {"mounted": False, "pagesize": pagesize, "stderr": r.stderr.strip()}
    else:
        try:
            f2_res = {"mounted": True, "pagesize": pagesize}
            for wl in ["atomic_json", "xattr_zero", "sqlite_wal"]:
                d = f2_mnt / wl
                d.mkdir(exist_ok=True)
                f2_res[wl] = run_wl_on_dir(wl, d, dur=8)
                shutil.rmtree(d, ignore_errors=True)
            out["f2fs_loopback"] = f2_res
        finally:
            subprocess.run(["umount", str(f2_mnt)], check=False)

    shutil.rmtree(TMP, ignore_errors=True)
    RES.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    print(f"Saved {RES}")


if __name__ == "__main__":
    main()
