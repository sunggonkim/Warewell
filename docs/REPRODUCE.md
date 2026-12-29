# `meta_ext` SOSP Artifact Evaluation 재현 플레이북 (`v10.0`, `REPRODUCE.md`)

본 문서는 `meta_ext` v10.0 논문의 모든 주장(§4.1–§4.5, Table 5–8, Fig. 1–11)을 단일 동결 Linux 7.4.0 커널(`#34`) 및 두 아키텍처(ARM64 RPi 5 microSD, `x86_64` PCIe Gen4 NVMe + SATA SSD)에서 독립적으로 재현·검증하기 위한 절차서이다.

---

## 1. 커널 빌드 프로파일 2종 (`.config`)

모든 성능 벤치마크는 단일 동결 프로덕션 빌드(`CONFIG_LOCKDEP=n`), 모든 동시성·락 안전성 검증은 동일 커밋의 디버그 빌드(`CONFIG_PROVE_LOCKING=y`)로 엄격히 분리해 실행한다.

```bash
# Linux 7.4.0 소스 트리에 패치 적용 (48개 파일, +2,448 / -27 LOC)
git apply Warewall-code/kernel/meta_ext_linux74.patch

# [프로파일 A] 동결 프로덕션 커널 (#34, 성능 벤치마크 전용)
scripts/config --disable LOCKDEP --disable PROVE_LOCKING \
  --enable BPF_SYSCALL --enable DEBUG_INFO_BTF \
  --enable CGROUP_WRITEBACK --enable BLK_CGROUP_IOCOST \
  --module DM_LOG_WRITES --module DM_THIN_PROVISIONING
make olddefconfig && make -j$(nproc) Image
make -j$(nproc) M=fs/xfs modules && make -j$(nproc) M=fs/btrfs modules && make -j$(nproc) M=fs/overlayfs modules

# [프로파일 B] Lockdep 검증 커널 (#34-lockdep, 14-Path Suite 전용)
scripts/config --enable LOCKDEP --enable PROVE_LOCKING \
  --enable DEBUG_ATOMIC_SLEEP --enable PROVE_RCU
make olddefconfig && make -j$(nproc) Image
make -j$(nproc) M=fs/xfs modules && make -j$(nproc) M=fs/btrfs modules && make -j$(nproc) M=fs/overlayfs modules
```

### SLUB 객체 크기 0% 증가 검증 (`jbd2_journal_head == 128 B`, `io_kiocb == 256 B`)
```bash
sudo awk '$1=="jbd2_journal_head" || $1=="io_kiocb" {print $1, "objsize=" $4 "B"}' /proc/slabinfo
```

---

## 2. eBPF 정책 빌드 및 `blk-iocost` 수동 캘리브레이션

```bash
cd Warewall-code/meta_ext_bpf
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
make clean && make
sudo ./meta_ext_ctl attach bpf_tailguard.bpf.o
cat /sys/kernel/meta_ext/stats

# Linux 7.4 blk-iocost flushiops 수동 플래시 캘리브레이션 (RPi 5 microSD 179:0)
echo "179:0 rbps=83400000 wbps=17600000 rseqiops=15000 rrandiops=3200 wseqiops=4200 wrandiops=735 flushiops=218" \
  | sudo tee /sys/fs/cgroup/io.cost.model
echo "179:0 enable=1 ctrl=user rpct=95.00 rlat=10000 wpct=95.00 wlat=10000 min=50.00 max=100.00" \
  | sudo tee /sys/fs/cgroup/io.cost.qos
```

---

## 3. 단일 동결 빌드(`#34`) Claim-to-JSON 1:1 재현 매핑 테이블

| 논문 주장 / 섹션 | 실행 스크립트 (`Warewall-code/scripts/`) | 출력 원본 JSON (`results/v10.0_frozen/`) | 핵심 기대 수치 (`#34`) |
| :--- | :--- | :--- | :--- |
| **마이크로·`io_uring`·`mmap`·64-cg (§4.1)** | `run_v90_stage1_2_3.py` (프로파일 A) | `v90_01_micro_uring_mmap.json` | `tmpfs +95.8±179.5 ns`, `READ P99 15.7 µs`, `IOSQE_IO_LINK 32.36×`, `59.9k fsync/s` |
| **`0 B` 보존 원장·`ovl_setattr`·Docker (§4.1, §4.5)** | `run_v90_stage1_2_3.py` (프로파일 A) | `v90_02_delalloc_ledger_ovl.json` | `77,824 B (0 B err)`, `ovl_setattr -96.4% (120/120)`, Docker `3.62×` |
| **Table 6 (10행 전수 배경)·`n=5` Pareto (§4.2)** | `run_v90_stage1_2_3.py` (프로파일 A) | `v90_03_saturated_pareto.json` | `TailGuard 512.52 TPS (3.07×)`, `RPO 70.24 bg/s`, `AppAware 241.5×` |
| **20 Hz (`n=3`)·4-FS (Table 7)·Ablation A–D (§4.3)** | `run_v90_stage4_5_6.py` + `run_v90_stage4b.py` | `v90_04_20hz_4fs_ablations.json`, `v90_04b_20hz_abla.json` | `20 Hz -87.9%`, 4-FS `2.57/1.42/4.97/1.37×`, Ablation A `9.13×`, C `-40.5%` |
| **오픈루프 TBW·1,000회 크래시·300 s Soak (§4.4)** | `run_v90_stage4_5_6.py` + `run_rpi5_v50_autotailguard_n3_trace.py` | `v90_05_tbw_crash_soak_autotail.json`, `v90_05b_autotailguard_n3.json` | `M=4 -29.8%`, `RPO 5.85–7.45×`, `1,000/1,000 PASS`, 300 s `521.35 TPS` (`2.001 GiB`) |
| **`PostgreSQL 17` (4c)·`etcd`·`dm-thin` (§4.5)** | `run_v90_stage4_5_6.py` (프로파일 A) | `v90_06_etcd_dmthin_postgresql.json` | **`PG17 856.45 TPS (3.23× (-76.5% P99), p=3e-6)`**, `etcd -81.3% P99`, `dm-thin 7.78× DRAM` |
| **14-Path Full Lockdep 검증 (§4.1)** | `run_v90_lockdep_14path.py` (프로파일 B) | `v90_07_lockdep_14path.json` | **`14/14 PASS`, `0` lockdep 위반, `0` dmesg splat** |
| **`x86_64` Gen4 NVMe·2-SSD·30분 Soak (Table 8)** | `run_phase2_x86_nvme.py`, `run_phase2_soak_1800s.py` | `results/exp_meta_ext_phase2_*.json` | `2.02×`, 2-SSD `-2.5%`, `4× DRAM`, 30m `9.7322 GiB` (`1.95×` steady) |

---

## 4. IEC 이진 단위 (`1 GiB = 1,024 MiB`) 자동 무결성 검증

```bash
python3 - << 'EOF'
import json
j = json.load(open("results/v10.0_frozen/v90_05_tbw_crash_soak_autotail.json"))
for k, v in j["soak_300s"].items():
    if isinstance(v, dict) and "host_mib" in v:
        calc = v["host_mib"] / 1024.0
        err = abs(calc - v["host_gib"])
        assert err < 1e-5, f"IEC mismatch on {k}: {err}"
        print(f"OK {k:32s}: {v['host_mib']:.3f} MiB == {calc:.4f} GiB (err={err:.2e})")
EOF
```
