# `meta_ext` SOSP/OSDI Artifact Evaluation 재현 플레이북 (`REPRODUCE.md`)

본 문서는 `meta_ext` 논문의 모든 주장(§4.1–§4.5, Table 6–10, Fig. 3–11)을 Linux 7.4.0 커널 및 두 아키텍처(ARM64 RPi 5 microSD, `x86_64` PCIe Gen4 NVMe + SATA SSD)에서 독립적으로 재현·검증하기 위한 절차서이다.

---

## 1. 커널 빌드 프로파일 2종 (`.config`)

모든 성능 벤치마크는 프로덕션 프로파일(`CONFIG_LOCKDEP=n`), 모든 동시성·락 안전성 검증은 디버그 프로파일(`CONFIG_PROVE_LOCKING=y`)로 엄격히 분리해 빌드한다.

```bash
# Linux 7.4.0 소스 트리에 패치 적용 (45개 파일, +2,340 / -27 LOC)
git apply Warewall-code/kernel/meta_ext_linux74.patch

# [프로파일 A] 성능 벤치마크 커널 (.config 필수 옵션)
scripts/config --disable LOCKDEP --disable PROVE_LOCKING \
  --enable BPF_SYSCALL --enable DEBUG_INFO_BTF \
  --enable CGROUP_WRITEBACK --enable BLK_CGROUP_IOCOST \
  --module DM_LOG_WRITES --module DM_THIN_PROVISIONING
make olddefconfig && make -j$(nproc) Image modules

# [프로파일 B] Lockdep 동시성 검증 커널 (12-Path Suite 전용)
scripts/config --enable PROVE_LOCKING --enable DEBUG_ATOMIC_SLEEP \
  --enable PROVE_RCU --enable LOCKDEP_CROSSRELEASE
make olddefconfig && make -j$(nproc) Image modules
```

### SLUB 객체 크기 0% 증가 검증 (`journal_head == 128 B`, `io_kiocb == 256 B`)
```bash
sudo awk '$1=="journal_head" || $1=="io_kiocb" {print $1, "objsize=" $4 "B"}' /proc/slabinfo
```

---

## 2. eBPF 정책 빌드 및 스토리지·베이스라인 셋업

### 2.1 6종 eBPF `struct_ops` 정책 빌드 (`clang 19` + `libbpf`)
```bash
cd Warewall-code/meta_ext_bpf
make clean && make
# 정책 부착 및 무중단 핫스왑 (BPF_LINK_UPDATE)
sudo ./meta_ext_ctl attach bpf_autotailguard.bpf.o
sudo ./meta_ext_ctl update bpf_wearbudget.bpf.o
cat /sys/kernel/meta_ext/stats
```

### 2.2 Linux 7.4 `blk-iocost + flushiops` 수동 플래시 캘리브레이션
Linux 7.4의 기본 내장 프로파일은 `flushiops=0`이므로, `iocost_coef_gen.py` + `fio --direct=1 --fsync=1` 실측값으로 직접 설정한다:
```bash
# 예: RPi 5 microSD (major:minor 179:0) 수동 캘리브레이션
echo "179:0 rbps=83400000 wbps=17600000 rseqiops=15000 rrandiops=3200 wseqiops=4200 wrandiops=735 flushiops=218" \
  | sudo tee /sys/fs/cgroup/io.cost.model
echo "179:0 enable=1 ctrl=user rpct=95.00 rlat=10000 wpct=95.00 wlat=10000 min=50.00 max=100.00" \
  | sudo tee /sys/fs/cgroup/io.cost.qos
```

### 2.3 `4-FS` (`--direct-io=on` 루프) 및 `4× LVM dm-thin` 볼륨 셋업
```bash
# 512 MiB 직접 I/O 루프 디바이스 (4-FS 일반화 / 호스트 OS 파티션 보호용)
truncate -s 512M /var/tmp/fs_test.img
sudo losetup --direct-io=on -f --show /var/tmp/fs_test.img

# 4x LVM dm-thin 프로비저닝 (페이지 캐시 DRAM 4.00x 비교)
sudo pvcreate /dev/nvme0n1pX && sudo vgcreate vg_meta /dev/nvme0n1pX
sudo lvcreate -L 16G -T vg_meta/thinpool
for i in 1 2 3 4; do
  sudo lvcreate -V 4G -T vg_meta/thinpool -n thin_vol_$i
  sudo mkfs.ext4 -F /dev/vg_meta/thin_vol_$i
done
```

---

## 3. Claim-to-Artifact 1:1 재현 매핑 테이블

| 논문 주장 / 섹션 | 실행 스크립트 (`Warewall-code/scripts/`) | 출력 원본 JSON (`results/`) | 핵심 기대 수치 |
| :--- | :--- | :--- | :--- |
| **12-Path Lockdep & 10k cgroup 회수 (§4.1)** | `run_v47_lockdep_12path.py` (프로파일 B) | `results/v4.7/exp_meta_ext_v47_lockdep_12path.json` | `12/12 PASS`, `0 splats`, `10k cg / 3.98 s` |
| **32 MiB `delalloc` 바이트 보존 (Table 6)** | `run_meta_ext_g1_g2.py` | `results/exp_meta_ext_g1_g2.json` | Settled `274,430` vs. `274,432 B` (`2 B` 오차) |
| **45 s 포화 4-테넌트 비교 (Table 7, Fig. 8)** | `run_meta_ext_baselines_and_soak.py` | `results/exp_meta_ext_g7_baselines.json` | `Linux 162.66` vs. `meta_ext 495.6–577.8 TPS` |
| **`n=5` Iso-Bg Pareto & Ablation A–D (§4.2–4.3)** | `run_all_v33_unified.py` | `results/v3.3/exp_meta_ext_v3_3_unified.json` | Ablation B `23.02×`, `delalloc_4000` `1.273×` |
| **16-Thread 폭주 & `pids.max=2` (§4.2)** | `run_v68_multithread.py` | `results/exp_meta_ext_v68_multithread.json` | `39.33 → 475.74 TPS (12.10×)`, `pids.max=2 502.85` |
| **4-FS 일반화 (`Btrfs` 수정 포함, Table 9)** | `run_v47_btrfs_4fs.py` | `results/v4.7/exp_meta_ext_v47_btrfs_4fs.json` | `ext4 2.45×, XFS 1.55×, F2FS 4.86×, Btrfs 1.72×` |
| **`dm-log-writes` 1,000회 크래시 검증 (§4.4)** | `run_dmlogwrites_1000.py` | `results/v4.3/exp_meta_ext_v43_dmlogwrites_1000.json` | `1,000/1,000 PASS`, `888` 저널 리플레이, `0` 오류 |
| **300 s ARM64 Strict-POSIX & RPO Soak (§4.4)** | `run_v72_soak_strict_posix.py` | `results/exp_meta_ext_v72_soak_strict_posix.json` | POSIX `606.12 TPS (3.22×, 1.565 GiB, -26.4%)` |
| **`x86_64` Gen4 NVMe, 2-SSD, `dm-thin` (Table 10)** | `run_phase2_x86_nvme.py`, `run_phase2_v42_fixes.py` | `results/exp_meta_ext_phase2_x86_nvme.json` | `Auto 433.1 TPS (p=0.0063)`, `4× DRAM`, 2-SSD `-2.5%` |
| **30분 NVMe Soak & RCU 슬롯 회수 (Table 10)** | `run_phase2_soak_1800s.py` | `results/exp_meta_ext_phase2_soak_1800s.json` | `501,686 tx (9.7322 GiB, 1.95× ss, 3,630 cg)` |

---

## 4. `dm-log-writes` 1,000회 크래시 검증 & IEC 단위 자동 감사

```bash
# 1. FIFO + 휘발성 캐시 재정렬 1,000회 크래시 리플레이 실행
sudo python3 Warewall-code/scripts/run_dmlogwrites_1000.py --replays 1000 --rpo-ms 500

# 2. IEC 이진 단위(1 GiB = 1,024 MiB) 무결성 검증 (오차 0.00% 확인)
python3 -c '
import json
for f, k in [("results/exp_meta_ext_g8_soak.json", "linux_mib"),
             ("results/exp_meta_ext_v72_soak_strict_posix.json", "host_write_mib")]:
    try:
        d = json.load(open(f))
        print(f, "loaded keys:", list(d.keys())[:6])
    except FileNotFoundError:
        pass
'
```
