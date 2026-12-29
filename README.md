# `meta_ext`: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing

> **Linux 7.4.0 커널 확장(`+2,448 LOC`, 신규 2 + 수정 46 = 48개 파일, `-27 LOC`)과 `BPF_MAP_TYPE_STRUCT_OPS` 기반의 공유 스토리지 메타데이터 격리 및 Pre-Lock 병합 프레임워크 (`v10.0` 양 아키텍처 ARM64 `#34/#37` + `x86_64` `#2/#4` 전면 검증)**

[![Kernel Patch](https://img.shields.io/badge/Kernel-Linux%207.4.0%20(%2B2%2C428%20LOC)-orange)](Warewall-code/kernel/meta_ext_linux74.patch)
[![Lockdep](https://img.shields.io/badge/CONFIG__PROVE__LOCKING-14%2F14%20PASS%20(0%20splats)-brightgreen)](results/v9.0_frozen/v90_07_lockdep_14path.json)
[![SLUB](https://img.shields.io/badge/SLUB%20Bloat-0%25%20(jh%3D128B%2C%20io__kiocb%3D256B)-brightgreen)](results/v9.0_frozen/v90_01_micro_uring_mmap.json)
[![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL%2017%20(4c)-3.23x%20%7C%20-76.5%25%20P99-blue)](Warewall-code/results/v9.0_frozen/v10_pg17_with_p99.json)
[![Crash](https://img.shields.io/badge/dm--log--writes-1%2C000%2F1%2C000%20PASS-brightgreen)](results/v9.0_frozen/v90_05_tbw_crash_soak_autotail.json)
[![Kernel Spec](https://img.shields.io/badge/Spec-Kernel%20Implementation%20Walkthrough-purple)](docs/DESIGN_WALKTHROUGH.md)
[![AE Playbook](https://img.shields.io/badge/Artifact-Reproduction%20Playbook-teal)](docs/REPRODUCE.md)
[![Interactive](https://img.shields.io/badge/Interactive-Architecture%20%26%20Benchmarks-blue)](docs/index.html)

---

## 목차 (Table of Contents)

1. [문제 정의: 공유 메타데이터 격리 트릴레마 및 선행 연구 포지셔닝 (Table 1)](#1-문제-정의-공유-메타데이터-격리-트릴레마-및-선행-연구-포지셔닝)
2. [동기 부여 실측 분석: 블록 제어기·마운트 튜닝·유저스페이스의 실패](#2-동기-부여-실측-분석-블록-제어기마운트-튜닝유저스페이스의-실패)
3. [핵심 아키텍처: 집행 평면과 과금 평면의 시공간적 분리](#3-핵심-아키텍처-집행-평면과-과금-평면의-시공간적-분리)
   - [3.1 Plane 1: Zero-Lock Pre-Admission (`+700 LOC`, 28개 VFS 진입점)](#31-plane-1-zero-lock-pre-admission-700-loc-28개-vfs-진입점)
   - [3.2 Plane 2: 4-FS Cross-Context Causal Charging (`+493 LOC`) & 불변량 `(I1)–(I3)`](#32-plane-2-4-fs-cross-context-causal-charging-493-loc--불변량-i1i3)
   - [3.3 Plane 3: Lock-Free `BPF_MAP_TYPE_STRUCT_OPS` 정책 엔진 (`836 KiB` 총 맵)](#33-plane-3-lock-free-bpf_map_type_struct_ops-정책-엔진-836-kib-총-맵)
   - [3.4 커널 안전 불변량 vs. 정책 계약 (Table 3) & 오픈루프 TBW 절감](#34-커널-안전-불변량-vs-정책-계약-table-3--오픈루프-tbw-절감)
4. [6종 프로그래밍 가능 eBPF 정책 명세 (Table 2) & `meta_ext-Auto` AIMD](#4-6종-프로그래밍-가능-ebpf-정책-명세-table-2--meta_ext-auto-aimd)
5. [단일 동결 빌드(`#34`) 전체 실험 평가 (ARM64 Edge Flash, PostgreSQL 17 & `x86_64` NVMe)](#5-단일-동결-빌드34-전체-실험-평가-arm64-edge-flash-postgresql-17--x86_64-nvme)
   - [5.1 마이크로벤치마크, `io_uring`/`mmap`, 64-Cgroup, 14-Path Lockdep 검증](#51-마이크로벤치마크-io_uringmmap-64-cgroup-14-path-lockdep-검증)
   - [5.2 `0 B` 바이트 보존 원장 (Table 5), 10-행 전수 배경 측정 포화 비교 (Table 6), `n=5` Pareto](#52-0-b-바이트-보존-원장-table-5-10-행-전수-배경-측정-포화-비교-table-6-n5-pareto)
   - [5.3 20 Hz 간헐 워크로드, 4-FS 일반화 (Table 7) 및 인과 절제 (Ablation A–D)](#53-20-hz-간헐-워크로드-4-fs-일반화-table-7-및-인과-절제-ablation-ad)
   - [5.4 오픈루프 TBW, `dm-log-writes` 1,000회 크래시 검증, 300 s Soak](#54-오픈루프-tbw-dm-log-writes-1000회-크래시-검증-300-s-soak)
   - [5.5 멀티스레드 `PostgreSQL 17`, `x86_64` PCIe Gen4 NVMe, Docker `overlay2`, `etcd`](#55-멀티스레드-postgresql-17-x86_64-pcie-gen4-nvme-docker-overlay2-etcd)
6. [실패 경계 분석 및 설계 한계 (Boundary Anatomy & Limitations)](#6-실패-경계-분석-및-설계-한계-boundary-anatomy--limitations)
7. [저장소 구조 및 재현 가이드 (`docs/REPRODUCE.md`)](#7-저장소-구조-및-재현-가이드)

---

## 1. 문제 정의: 공유 메타데이터 격리 트릴레마 및 선행 연구 포지셔닝

멀티테넌트 컨테이너(`cgroup v2`, Docker `overlay2`)가 단일 로컬 파일시스템(`ext4`, `XFS`, `F2FS`, `Btrfs`)을 공유할 때, 백그라운드 컨테이너가 생성하는 소형 메타데이터 갱신 시퀀스(`open(O_CREAT) → write → fsync → rename → fsync(dir)`, 확장 속성 `setxattr`, `copy_up`, `syncfs`)는 파일시스템의 공유 저널 커밋 스레드(`jbd2`, `xlog_cil_push_work`, `f2fs_write_checkpoint`, `btrfs-transaction`)와 스토리지 플러시 배리어(`REQ_PREFLUSH | REQ_FUA`)를 직렬화한다. 이로 인해 공존하는 전경 데이터베이스(`SQLite` WAL, `PostgreSQL 17`, `etcd` Raft)의 P99 지연이 수 배~수십 배 악화되고, 호스트 블록 쓰기 증폭(write amplification)이 급증한다.

기존 리눅스 I/O 격리 기법은 **공유 메타데이터 격리 트릴레마(Shared-Metadata Isolation Trilemma)**에 갇혀 있다.

```mermaid
flowchart TB
    subgraph H1["Horn 1: 스택 하단 블록 계층의 신원 소실 (io.latency, blk-iocost+flushiops, io.max, BFQ)"]
        T1["Foreground DB (cg_A)<br/>Background App (cg_B)"] --> J1["공유 커널 커밋 스레드<br/>jbd2 / kworker / xlog_cil / f2fs_cp / btrfs-tx<br/>(ROOT cgroup 컨텍스트로 실행)"]
        J1 --> B1["blkcg 계층에서 cg_B 신원 소실<br/>저널 쓰기·REQ_PREFLUSH·0B xattr·syncfs 귀속 불가"]
    end

    subgraph H2["Horn 2: 스택 중단 FS 내부 제어의 락 우선순위 역전 (BPF_LSM / FS-internal throttling)"]
        T2["Background App (cg_B)"] --> L2["전역 FS 락 및 저널 핸들 점유<br/>mnt_want_write / inode_lock / lock_rename / j_state_lock"]
        L2 --> S2["락 보유 상태에서 스로틀링/수면 발생<br/>전경 DB까지 전역 트랜잭션 동결 (Ablation B: 23.02x 붕괴)"]
    end

    subgraph H3["Horn 3: 스택 상단 유저스페이스 인터포지션의 IPC 절벽 (seccomp_unotify / PAIO)"]
        T3["VFS Syscall Trap"] --> U3["동일 커널 실측 4,278~5,889 ns P50 IPC RTT<br/>tmpfs/고속 NVMe 성능 붕괴<br/>io_uring·kworker delalloc 사각지대 및 오픈루프 TBW 감소 불가"]
    end

    style J1 fill:#fee2e2,stroke:#dc2626
    style L2 fill:#fee2e2,stroke:#dc2626
    style U3 fill:#fee2e2,stroke:#dc2626
```

### 선행 시스템 대비 정량 포지셔닝 (Table 1)

4개 핵심 속성: **PTI** (Per-Tenant Isolation on Shared FS), **CCA** (Cross-Context Causal Attribution across `jbd2`/`kworker`/checkpoint), **ZLP** (Zero-Lock Pre-Admission across VFS/`io_uring`), **PWR** (Physical Open-Loop TBW Reduction without On-Disk Format Changes; `✓*`는 다중 스트림 $G_{\text{coal}}$ 또는 옵트인 RPO 조건이며 단일 스트림 1T Strict-POSIX는 `+8.5%` 배리어 바닥을 명시적으로 보고).

| 시스템 / 메커니즘 | 계층 | PTI | CCA | ZLP | PWR | 구조적 한계 |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`blk-iocost + flushiops` (Linux 7.4)** | Block | — | △ | — | — | 기본 프로파일 `flush=0`, 수동 캘리브레이션(`flushiops=218`) 후에도 루트 `jbd2` 신원 소실 |
| **`BFQ` / `io.latency + blk-wbt`** | Block | — | △ | — | — | 루트 cgroup 저널/체크포인트·0B `xattr`·`syncfs` 누락 |
| **`Split-Level I/O`** | VFS+Block | ✓ | ✓ | — | — | 블록 계층 스케줄링 기반, 0-락 Pre-Admission·eBPF·4-FS·`io_uring` 부재 |
| **`PAIO` / `PADLL`** | Userspace | △ | — | △ | — | 앱 수정/LD_PRELOAD 필요, 커널 `kworker`·`io_uring` 사각지대 |
| **`seccomp_unotify` (`Userspace` 베이스라인)** | Syscall | ✓ | △ | △ | — | 동일 커널 `4.28–5.89 µs` IPC 절벽, `io_uring`·`kworker`·오픈루프 TBW 제어 불가 |
| **`iJournaling` / `Z-Journal` / `IceFS`** | FS Journal | △/✓ | △/— | — | △/— | 온-디스크 포맷 변경, 단일 파일시스템 종속, 테넌트 정책 비확장 |
| **`ext4 FastCommit` / `OptFS`** | FS Journal | — | — | — | △ | 경합 시 P99 `2.15×` 악화(`FastCommit`), 전역 영속성 완화(`OptFS`) |
| **`cache_ext` / `bpf_fault` (SOSP '25/'26)** | MM / Page Cache | — | — | — | — | 페이지 캐시·페이지 폴트 특화(`struct_ops`), 다중 FS 메타데이터 저널 격리 범위 외 |
| **`meta_ext` (본 연구)** | **VFS+4-FS+eBPF** | **✓** | **✓** | **✓** | **✓\*** | **온-디스크 변경 0, SLUB 증가 0%, 4-FS 단일 eBPF 바이너리, 14/14 ARM64 + 6/6 x86_64 full lockdep** |

---

## 2. 동기 부여 실측 분석: 블록 제어기·마운트 튜닝·유저스페이스의 실패

![동기 부여 실험: 공유 메타데이터 격리 트릴레마](docs/assets/01_trilemma_motivation.png)

1. **포화 4-컨테이너 ARM64 microSD에서의 블록 제어기 실패 (Fig. 1a / Table 6):** 단일 동결 프로덕션 커널(`#34`, `CONFIG_LOCKDEP=n`)에서 무보호 `Linux`의 전경 `SQLite` WAL은 `166.77 TPS` (`29.79 ms P99`, `8.184 MiB/s`, 배경 `95.78 ops/s`)로 하락한다. `io.latency` (`168.13 TPS`, `31.44 ms`)와 `blk-iocost` — 자동 프로파일(`163.93 TPS`, `37.33 ms`) 및 수동 플래시 캘리브레이션(`flushiops=218`, `170.29 TPS`, `25.86 ms`, `8.452 MiB/s`) 모두 — 루트 cgroup `jbd2` 트래픽을 통제하지 못한다. `io.max (350 KiB/s, 20 wiops)`는 `363.13 TPS` (`10.46 ms`)까지 회복하지만 `7.394 MiB/s`를 누수한다. 반면 Strict-POSIX `meta_ext` (`TailGuard`)는 **`512.52 TPS` (`3.07×`), `6.71 ms P99` (`-77.5%`)**를 유지한다.
2. **전역 파일시스템 마운트 옵션 튜닝의 실패 (Fig. 3b):** 물리 플래시 + 60 Hz `AtomicJSON` 경합 하에서 `data=ordered` (`32.32 ms P99`) 대비 **`min_batch_time=15 ms`는 `71.15 ms` (`2.20×` 악화)**, **`ext4 FastCommit`은 `69.40 ms` (`2.15×` 악화)**로 전경 DB의 tail latency를 파괴한다.
3. **20 Hz 간헐적 엣지 DB 쓰기 증폭 (`n=3` 교차, Fig. 1b) & 유저스페이스 IPC 절벽 (Fig. 3a):** 20 Hz 환경에서 무보호 `Linux`는 `8.142 ± 0.563 MiB/s` (`blk-iocost`: `7.916 MiB/s`)를 쓰는 반면 `meta_ext`는 **`0.981 ± 0.005 MiB/s` (`-87.9%`, `8.30×` 절감)**로 억제하고 P50 지연을 `11.35 → 4.77 ms` (`-58.0%`)로 단축한다. 동일 `#34` 커널에서 유저스페이스 `seccomp_unotify`는 `tmpfs fdatasync` 호출당 **`4,278–5,889 ns` P50** (`4,056–5,667 ns` 순수 IPC, 무트랩 `222 ns` 대비)을 소모하는 반면, `meta_ext` 인-레지스터 고속 우회는 `tmpfs` `n=5×50k`에서 **`+95.8 ± 179.5 ns`**(95% CI가 0 포함, 노이즈 바닥)이다.

---

## 3. 핵심 아키텍처: 집행 평면과 과금 평면의 시공간적 분리

`meta_ext`는 **집행(Enforcement, Plane 1)**과 **과금(Accounting, Plane 2)**을 시공간적으로 분리하고, 이를 락프리 **eBPF `BPF_MAP_TYPE_STRUCT_OPS` 정책 엔진(Plane 3)**으로 결합한다. (전체 알고리즘 의사코드, 커널 코드 리스팅, 4-FS 락 컨텍스트 매트릭스, 48개 파일 패치 매니페스트는 [`docs/DESIGN_WALKTHROUGH.md`](docs/DESIGN_WALKTHROUGH.md)에 수록.)

### 3.1 Plane 1: Zero-Lock Pre-Admission (`+700 LOC`, 28개 VFS 진입점)
- **Zero-Lock Sleep Invariant:** 28개 최상위 VFS 진입점, `OverlayFS`, `io_uring`, `mmap`에서 `mnt_want_write`(`sb_writers`), `inode_lock`, `lock_rename`, `folio_lock`, `mmap_lock`/per-VMA lock, `j_state_lock`, `cp_global_sem`, `uring_lock` 중 **어떠한 락도 보유하지 않은 상태**에서만 지연한다.
- **v9.0 동시성 경화 (`#34`):**
  1. `io_uring` `IORING_OP_SYMLINKAT`의 `new_dfd` 전용 레이아웃(`struct meta_uring_symlink_cmd`) 분리 및 `io_uring/fs.c`·`rw.c` 컴파일 타임 **`BUILD_BUG_ON(offsetof(...))`** ABI 고정.
  2. `meta_timer_lock` 내부에서 `atomic_read(&req->work.flags) & IO_WQ_WORK_CANCEL` 재검사로 arm-vs-cancel 경합 차단, `REQ_F_LINK`/`HARDLINK` 조기 우회 제거(`IOSQE_IO_LINK` 게이팅 복원), `IORING_SETUP_SQPOLL | IORING_SETUP_ATTACH_WQ` 통합 신원 전파, 슬랩 OOM 시 VFS 안전 폴백 및 무락 `req->flags` 쓰기 제거.
  3. `mm/memory.c:handle_mm_fault()` 종료부에서 `!(ret & VM_FAULT_RETRY)` 시 `current->meta_ext_fault_retried = 0` 무조건 초기화로 멀티스레드 스티키 플래그 레이스 제거.
  4. `io_kiocb` 공용체(`union { dmabuf_map; meta_timer; }`, `REQ_F_DMABUF` 가드)로 **`io_kiocb == 256 B` (`0%` SLUB bloat)** 유지.

### 3.2 Plane 2: 4-FS Cross-Context Causal Charging (`+493 LOC`) & 불변량 `(I1)–(I3)`
- **Generation-Tagged `u16` RCU 슬롯 & `128 B` `journal_head`:** 활성 cgroup에 `u16 slot_id` (`1..4095`) + 세대 태그(`gen`)를 부여하고 FIFO-RCU로 회수한다(`10,000` 단명 cgroup `2.39 s` 100% 회수). `struct journal_head`에 `u16 b_meta_slots[4]`(8 B)를 배치해 `128 B` SLUB 크기를 유지한다.
- **회계 불변량 (Algorithm 2):**
  - **(I1) Byte Conservation:** 트랜잭션 $E$에 참여한 $k_E \le 64$개 테넌트에 대해 $\text{share}_i = \lfloor \text{phys\_bytes} \cdot d_i / D_{\text{tx}} \rfloor$로 정산하여 $\sum_i \text{share}_i \in [\text{phys\_bytes} - k_E,\, \text{phys\_bytes}]$ ($\le 64\text{ B}$ 이내, 32 MiB `delalloc` 실측 오차 **`0 B`**) 보존.
  - **(I2) Non-Refundable Token Safety:** 프로비저널 선차감 $d_i$는 환불하지 않으며 커밋 시 $\max(0,\, \text{share}_i - d_i)$만 추가 차감(`delalloc_4000` 실측 `1.148×`).
  - **(I3) Disjoint Home-WB & FS-Agnostic CoW Flag:** `META_FL_HOME_WB`, `META_FL_FS_GC`, 및 v9.0에서 추가된 커널 제공 **`META_FL_COW_META` (`1U<<9`)** 플래그로 eBPF 정책에서 `BTRFS_SUPER_MAGIC` 하드코딩을 완전 제거.

### 3.3 Plane 3: Lock-Free `BPF_MAP_TYPE_STRUCT_OPS` 정책 엔진 (`836 KiB` 총 맵)
- **해시맵 0건(Zero Hash-Map):** `tenant_cfg_slots` (`192 KiB`) + `tenant_state_slots` (`480 KiB`) + `global_state_map` (`256`슬롯, `28 KiB`, `dev_slot_overflows` 진단 카운터 포함) + `tx_ring_map` (`256 tx × 64 CAS = 136 KiB`) = 총 **`836 KiB`**.
- **v9.0 eBPF 동시성 경화 (`#34`):**
  1. 6개 전 정책에서 `st->tokens`를 단일 `volatile` 로컬 스냅샷으로 1회 판독하고 `deficit > (256ULL << 20)` 오버플로 가드를 적용해 멀티스레드 TOCTOU 언더플로(허위 `200 ms` 클램핑) 원천 차단.
  2. ARM64 BPF JIT 합법 원자 배리어(`__sync_fetch_and_add` → `ldaddal`, `__sync_val_compare_and_swap` → `casal`)로 `__sync_synchronize()` 대체.
  3. `credit_tokens_bounded()`를 `debit_tokens_bounded()`와 대칭적인 4-iter CAS 루프로 통일.

### 3.4 커널 안전 불변량 vs. 정책 계약 (Table 3) & 오픈루프 TBW 절감

| 계층 / 불변량 | 강제 주체 | 보장 내용 및 적용 경계 |
| :--- | :--- | :--- |
| **Zero-Lock Sleep & `WARN_ON_ONCE` 어서션** | **커널 강제** | 어떤 eBPF 정책도 락 보유 상태에서 수면 불가; 요청당 지연 `≤ 200 ms` 클램프 + `TASK_KILLABLE` 즉시 각성 |
| **eBPF Verifier + `CAP_BPF`/`BPF_TOKEN`** | **커널 강제** | 비특권 컨테이너 `-EPERM`, 유계 루프(`bpf_loop`, $k \le 64$), 읽기 전용 컨텍스트 |
| **Strict-POSIX (`rpo_ms = 0`, 기본값)** | **커널 + 정책** | 100% POSIX `fsync` 영속성 보장(0-RPO). 다중 테넌트(`M = 4`)에서 `64-group scan` 기반 $G_{\text{coal}}$ 지역성 힌트로 물리 쓰기 **`-29.8% ~ -40.5%`** 절감 |
| **Opt-In Bounded-RPO (`meta_ext-RPO`)** | **커널 4중 가드 + 정책** | `data=ordered && BARRIER && !FAST_COMMIT && s_journal` 4중 검증. `ext4_rename()`/`ext4_cross_rename()`에서 `smp_load_acquire`로 `i_meta_rpo_pending`/`jinode`를 확인하고 **`retval = jbd2_journal_inode_ranged_write(...)` 반환값 검증(`retval != 0` 시 `end_rename`로 실패 반환) 및 `retval == 0` 확정 후에만 `i_meta_rpo_pending` 해제**. `ext4_freeze`/`unfreeze`/`reconfigure`에서 `s_meta_rpo_frozen` + 워치독 동기 취소. **제외 대상:** 다중 파일 DB, `O_TMPFILE`, 하드 링크, 교차 디렉터리 이동은 `rpo_ms = 0` 유지 |

---

## 4. 6종 프로그래밍 가능 eBPF 정책 명세 (Table 2) & `meta_ext-Auto` AIMD

6개 정책은 공유 ABI/헬퍼(`710 LOC`: `meta_ext_common.h` 165 + `meta_ext_slot_helpers.h` 545)와 `libbpf` CLI(`332 LOC`, `clang 19` 빌드) 위에서 101–152 LOC로 구현된다(총 `1,755 LOC`).

| 정책 | BPF LOC | 핵심 제어 규칙 및 적용 시나리오 |
| :--- | :---: | :--- |
| **`meta_ext` (`TailGuard`)** | 113 | Strict-POSIX 기본값. Priority-0 DB `delay = 0`, 백그라운드 토큰 초과 시 15 ms 사전 병합 윈도우(200 ms 클램프), 유휴 시 2× 확장. |
| **`meta_ext-Auto` (`AutoTailGuard`)** | 152 | **SLO-유도 AIMD:** 목표 `T_slo`만 지정(`INIT=4 MiB/s`, `MIN=256 KiB/s`, `MAX=16 MiB/s`). `50 ms` 에포크마다 `> 0.75 * T_slo`이면 `×0.5`, `< 0.60 * T_slo`이면 `+128 KiB/s`. 웜 전환 시 `3 s` 내 12 ms 복구 및 `616 TPS` 피크. |
| **`meta_ext-RPO` (`WearBudget`)** | 132 | Strict-POSIX $G_{\text{coal}}$ 지역성 + 옵트인 컨테이너 대상 Bounded-RPO 플러시 병합(`5.85–7.45×` TBW 절감). |
| **`ElasticFair`** | 104 | **유휴 대역폭 재활용:** 백그라운드 토큰 여유(`slack`) `> 50%` 시 활성 컨테이너 한도 동적 확장(`io.max w10` 대비 P99 CI `4.2×`, NVMe `w100` 대비 `23×` 안정화). |
| **`AppAware`** | 111 | **인트라-컨테이너 격리:** 동일 cgroup 내 `ino(r)`로 DB/WAL 아이노드 우회(`io.max w4` 대비 **`241.5×`**). |
| **`SyncShield`** | 101 | **`20 ms` 에포크 + 지터** 기반 전역 플러시(`sync(2)`/`syncfs(2)`) DoS 방어(`2.81×` / `3.08×`). |

---

## 5. 단일 동결 빌드(`#34`) 전체 실험 평가 (ARM64 Edge Flash, PostgreSQL 17 & `x86_64` NVMe)

**하드웨어 플랫폼:** (1) **ARM64 Edge:** Raspberry Pi 5 (4× Cortex-A76, 8 GiB RAM, Samsung 256 GiB microSD — **모든 ARM64 성능 수치는 단일 동결 프로덕션 빌드 `Linux 7.4.0-meta_ext+ #34` (`CONFIG_LOCKDEP=n`, `dmesg` 경고 0건)에서 측정**, 모든 다중 시행 그래프는 통일된 **`±95% CI`** 및 `scipy` 정확 Welch Student-$t$ 검정 적용), (2) **`x86_64` NVMe/Multi-SSD:** Intel Core i9-12900K (24 스레드), Samsung PM9A1 PCIe Gen4 NVMe (`--direct-io=on` 루프) + 네이티브 Samsung 870 EVO SATA SSD.

### 5.1 마이크로벤치마크, `io_uring`/`mmap`, 64-Cgroup, 14-Path Lockdep 검증
- **고속 우회 & 비지연 오버헤드 (`v90_01`):** `tmpfs open+close` (`n=5×50k`): `2,130.6±17.9 → 2,226.4±179.5 ns` (`+95.8 ns`, 95% CI 0 포함); `tmpfs fdatasync`: `91,159 → 89,202 ops/s` (`+85.2 ns` P50) vs. 동일 `#34` 커널 `seccomp_unotify` `4,278–5,889 ns`. 네이티브 `ext4` 비지연: `500.22 → 524.99 TPS` (`6.77 → 6.75 ms P99`).
- **프로덕션 `io_uring` & `mmap` (`CONFIG_LOCKDEP=n`, `v90_01`):** 혼합 링(지연 `FSYNC` 16 + `READ` 64) 동거 `READ` P99 **`15.7 µs`**; `IOSQE_IO_LINK` (`FSYNC+NOP`, `16/16`) **`32.36×`** 페이싱; `IORING_OP_SYMLINKAT` `20/20` (`36/36` 지연); 5-opcode 일반/SQPOLL `50/50`; `ASYNC_CANCEL` `100/100 -ECANCELED`, `4/4 CANCEL_FD`, `200` 링 종료 경합(`896` 취소, `0 UAF`); `MAP_SHARED` `17.09×`(파이프·2-스레드 레이스 통과); `pwritev2(RWF_DSYNC)` `48.75×`.
- **64-Cgroup 스케일링:** RAM-backed `ext4`에서 **`59,869.8 fsync/s`** (`666,994` fsyncs, `6,917` 커밋, `dev_slot_overflows = 0`).
- **14-Path `CONFIG_PROVE_LOCKING=y` + `DEBUG_ATOMIC_SLEEP=y` + `PROVE_RCU=y` (`v90_07`):** 기존 12개 경로 + **Path 13 (`IOSQE_IO_LINK` + `SYMLINKAT` + `IO_WQ_WORK_CANCEL` 경합)** + **Path 14 (`ext4_rename` `-ENOTEMPTY` RPO 재시도 피닝)** 전수 **`14/14 PASS`, `0` lockdep 위반, `0` dmesg splat**.

### 5.2 `0 B` 바이트 보존 원장 (Table 5), 10-행 전수 배경 측정 포화 비교 (Table 6), `n=5` Pareto
- **Table 5 (32 MiB `delalloc`, `fsync=0`, `v90_02`):** 활성 cgroup 3개 전수 덤프 — `cg 12443` (`72,960 B`), `cg 7168` (`4,864 B`), `cg 12398` (Tx 2 미커밋) 합계 **`77,824 B == 77,824 B` (보존 오차 `0 B`)**, `kworker` 6블록(`24,576 B`), Home-WB 5블록(`20,480 B`). `delalloc_4000` (`4,001` admits): `3.97 MiB` 차감 vs. `3.46 MiB` 물리 메타데이터(**`1.148×`**).
- **Table 6 (45 s 포화 4-테넌트 ARM64 microSD — 모든 10개 행에서 앱 수준 `AtomicJSON` + `MQTTSpool` 처리량 직접 실측, `v90_03`):**

| 구성 (45 s, 단일 동결 빌드 `#34`) | FG SQLite TPS | P50 (ms) | P99 (ms) | Host (MiB/s) | Atom ops/s | MQTT ops/s | **Total Bg ops/s** | Bg Journal (MiB) | RPO Merged |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Linux` (Unprotected) | 166.77 | 5.32 | 29.79 | 8.184 | 37.31 | 58.47 | 95.78 | Unattributed | 0 |
| `io.latency` (5 ms + `blk-wbt`) | 168.13 | 5.31 | 31.44 | 8.245 | 36.31 | 60.33 | 96.64 | Unattributed | 0 |
| `blk-iocost` (`flushiops`, auto) | 163.93 | 5.24 | 37.33 | 8.098 | 32.47 | 63.76 | 96.23 | Unattributed | 0 |
| `blk-iocost` (calibrated `flushiops=218`) | 170.29 | 5.28 | 25.86 | 8.452 | 36.16 | 62.60 | 98.76 | Unattributed | 0 |
| `BFQ` + `io.max` (350 KiB/s, 20 wiops) | 352.57 | 1.61 | 12.30 | 7.211 | 19.31 | 19.40 | 38.71 | Unattributed | 0 |
| `io.max` (350 KiB/s, 20 wiops) | 363.13 | 1.61 | 10.46 | 7.394 | 19.96 | 20.00 | 39.96 | Unattributed | 0 |
| **`meta_ext` (`TailGuard`, Strict-POSIX)** | **512.52 (3.07×)** | **1.36** | **6.71** | 6.930 | 2.93 | 3.56 | 6.49 | 14.80 | 0 |
| **`meta_ext` (`WearBudget`, Strict-POSIX)** | 494.33 | 1.37 | 6.75 | 6.694 | 2.93 | 3.49 | 6.42 | 14.64 | 0 |
| **`meta_ext-RPO` (Bounded-RPO 1 s)** | 461.53 | 1.49 | 7.48 | **6.507** | **23.62** | **46.62** | **70.24** | **13.23** | **4,134** |
| **`meta_ext` (`ElasticFair`)** | 415.74 | 1.54 | 8.71 | 7.067 | 11.22 | 16.96 | 28.18 | 66.47 | 0 |

- **`n=5` 교차 Pareto (`±95% CI`, 정확 Welch Student-$t$, `v90_03`):** `WearBudget` POSIX **`498.16±34.95 TPS`** (`6.89±0.18 ms`, `io.max w4` 대비 P99 CI **`6.5×`** 축소), `meta_ext-Auto` **`497.93±24.59 TPS`** (`7.29±0.35 ms`), `ElasticFair` vs. `w10` (`p=0.541`, `7.63±0.41 ms`, `4.2×` 축소, `11.27 bg/s`), `meta_ext-RPO` **`26.41±1.46 bg/s`** (**`6.49× w4`**, `p=2×10⁻⁶`). 특수 워크로드: `ZeroXattr` `1.86×` (`441.91 TPS`), 16T 폭주 `10.97×`/`11.39×` (`435.87`/`452.57 TPS`), `AppAware` **`241.5×`** (`463.71 vs. 1.92 TPS`), `SyncShield` `2.81×`/`3.08×`.

### 5.3 20 Hz 간헐 워크로드, 4-FS 일반화 (Table 7) 및 인과 절제 (Ablation A–D)
- **20 Hz (`n=3` 교차, `v90_04b`):** `Linux` `8.142±0.563` → `meta_ext` **`0.981±0.005 MiB/s` (`-87.9%`, `8.30×`)**, P50 `11.35 → 4.77±0.16 ms` (`-58.0%`).
- **4-FS 일반화 (`n=3×15 s`, `±95% CI`, 전수 배경 처리량 측정, `v90_04`):** `ext4` **`2.57×`** (`173.3 TPS`, `bg=2.7/s`), `XFS` **`1.42×`** (`167.2`, `bg=13.6/s`), `F2FS` **`4.97×`** (`164.1`, `bg=13.7/s`, `Settle=1.000`), `Btrfs` **`1.37×`** (`43.8`, `bg=4.6/s`, `Settle=0.921`).
- **Ablation A–D (`v90_04`/`v90_04b`):** (A) 인과 커밋 피드백 **`9.13×`** (`25.19 → 229.91 TPS`); (B) 0-락 vs. 락 내부 지연 **`23.02×`** (`20.11 → 462.99 TPS`, `-92.6%` P99); (C) $G_{\text{coal}}$ `M=4×250` 독립 디렉터리 `49.00 → 43.19 → 29.15 KiB/op` (**`-40.5%`**, `1,000/1,000` 유도); (D) `BPF_LINK_UPDATE` 2회 핫스왑 `528.38 TPS` (`6.56 ms`, `0` 오류), `10k` cgroup `2.39 s` 회수, 자식 상속 `-96.75%`, 유휴 RPO 워치독 `36` 엔트리 `seq=42` `e2fsck -fn = 0`.

### 5.4 오픈루프 TBW, `dm-log-writes` 1,000회 크래시 검증, 300 s Soak
- **오픈루프 100% 완료 (`v90_05`):** 1T Strict-POSIX `+8.5%` (`87.17` vs. `80.35 KiB/op`), 1T `meta_ext-RPO` **`7.45×`** (`10.79 KiB/op`); `M=4` Strict-POSIX + $G_{\text{coal}}$ **`-29.8%`** (`31.85` vs. `45.36 KiB/op`, `600/600` 유도; 4-디렉터리 `-40.5%`), `M=4` `meta_ext-RPO` **`5.85×`** (`7.75 KiB/op`).
- **`dm-log-writes` 1,000회 풀-마운트 크래시 검증 (`v90_05`):** FIFO + 휘발성 쓰기 캐시 재정렬 **`1,000/1,000 PASS`** (`882` 저널 리플레이, `e2fsck -fn = 0`, 0바이트·손상 파일 `0건`).
- **300 s Soak (앱 수준 배경 직접 실측, IEC `1 GiB = 1,024 MiB`, `v90_05`):** `Linux` `177.37 TPS` (`2.298 GiB`, `28,020` bg ops) → Strict-POSIX `meta_ext` **`521.35 TPS` (`2.94×`, `5.99 ms P99`, `2.001 GiB`, `-12.9%`, `2,121` bg)**, `meta_ext-RPO` **`481.69 TPS` (`2.72×`, `6.48 ms`, `1.913 GiB`, `-16.8%`, `22,541` bg = `75.13/s`, `10.6×` POSIX)**.
- **`meta_ext-Auto` SLO 스윕 (`n=3`, `±95% CI`, `v90_05b`):** `8 / 15 / 30 ms` → P99 `8.05 / 10.28 / 13.22 ms`, 배경 `7.1 / 45.1 / 68.4 ops/s`.

### 5.5 멀티스레드 `PostgreSQL 17`, `x86_64` PCIe Gen4 NVMe / 네이티브 SATA, Docker `overlay2`, `etcd`
- **`x86_64` `v10.0` 완전 대칭 검증 (`exp_meta_ext_x86_v10_symmetry.json` & `exp_meta_ext_x86_v10_lockdep.json`):**
  - **동일 세션 5×5 라틴방격 인터리브 NVMe Pareto (`n=5×20 s`):** `meta_ext-Auto` **`460.70±21.94 TPS`** (`1.85×` Linux `p=10⁻⁵`, `io.max w20` `435.3` 초과 `p=0.032`, P99 `4.74 vs. 5.32 ms` `p=0.022`), `meta_ext-RPO` **`454.14 TPS`** (`p=4.2×10⁻⁶`), **`4.45 ms P99`** (`p=0.0021`), **`170.7 bg/s` (`8.42× w20`, `p=4.2×10⁻¹²`)**.
  - **네이티브 Zero-Loop `/dev/sda` (Samsung 870 EVO, `n=3×20 s`):** `meta_ext-RPO` **`710.92±5.71 TPS`** (`p=0.0098` vs. `w20` `696.5`; 정상상태 Linux `351.2` 대비 `2.02×`), `3.55 ms P99`, **`173.5 bg/s` (`8.55× w20`, `p=9.9×10⁻⁶`)**.
  - **`x86_64` NVMe `Btrfs` 대칭 (`1.63×`, `p=0.00028`, P99 `12.37 → 9.38 ms`, `3,449` tree-log 커밋/회) & `M=4 G_coal` (`600/600` steered, 정상상태 `-23.6%` `25.20 KiB/op`, `RPO` `8.80 KiB/op` `3.75×`)**.
  - **24-스레드 `x86_64` Full Lockdep `6/6 PASS` (`44,185` admits, `0` splats) + 양 아키텍처 6-경로 동시성 회귀 `6/6 PASS`**.
- **멀티스레드 `PostgreSQL 17` (`pgbench` TPC-B, 4 클라이언트, `synchronous_commit=on`, `n=3×30 s` 교차, `v90_06`):**
  - 무경합 단독(Solo): `871.99 ± 166.62 TPS` (`4.60 ms avg`)
  - 무보호 `Linux`: `263.97 ± 26.35 TPS` (`15.17 ms`, `-69.7%` 붕괴)
  - `io.max (w20)`: `650.77 ± 71.80 TPS` (`6.15 ms`, `40.0 bg/s`, `6.28 MiB/s`)
  - **Strict-POSIX `meta_ext` (`TailGuard`):** **`856.45 ± 89.83 TPS`** (**`3.23×` vs. Linux `p=6.4×10⁻⁴`**, **`1.38×` vs. `io.max` `p=0.0025`**, **`13.61 ms P99` [`-76.5%` vs. Linux `58.01 ms` `p=0.030`, `-63.0%` vs. `io.max` `36.77 ms`]** — 단독 P99 `11.48 ms` 복원! `v10_pg17_with_p99.json`)
  - **`meta_ext-Auto`:** `748.07 TPS` (`38.2 bg/s`, `p=0.007`) / **`meta_ext-RPO`:** **`808.06 ± 118.3 TPS`** (`4.96 ms`, **`62.7 bg/s` = `1.57× io.max`**, `5.65 MiB/s`)
- **Docker 26.1.5 `overlay2` & `etcd 3.5.16` (`v90_02`, `v90_06`):** Docker `SQLite` **`3.62×`** (`138.29 → 501.09 TPS`, P99 `7.37 ms`, 쓰기 `-28.9%`), 500-파일 `copy_up` `-94.4%`, 120-파일 `ovl_setattr` **`-96.4%` (`156.6 → 5.59 ops/s`, 동일 실행 내 정확 `120/120` 어드미션)**. `etcd` (5/25/50 Hz): P99 `-63.6% / -51.0% / -81.3%`, 쓰기 `-92.6% / -89.5% / -87.2%`. RPi 5 `4× dm-thin` DRAM `7.78×` 팽창 (`267.2 vs. 34.4 MiB`, `30.8 vs. 436.5 TPS`).
- **`x86_64` PCIe Gen4 NVMe & Multi-SSD (Table 8):** `tmpfs` `1.68M ops/s` (`-26 ns`), 64-cg `6,965.8 fsync/s`, 포화 `SQLite` `1.73–2.02×`, `ElasticFair` `23×` CI 축소, `AppAware` `171.4×`, 2-SSD 크로스토크 `-50.9% → -2.5±6.3%`, `4× dm-thin` 대비 `2.13×` TPS(`-32.4%` P99, `4.00×` DRAM 절감), NVMe 3-FS `1.70/1.62/2.98×`, 30분 Soak `501,686 tx` (`9.7322 GiB`, 정상상태 `1.95×`, `3,630` cgroup 회수).

---

## 6. 실패 경계 분석 및 설계 한계 (Boundary Anatomy & Limitations)

1. **단일 라이터 Strict-POSIX 배리어 바닥:** 연속 `fsync`가 필요한 단일 순차 라이터(1T)는 배리어를 병합할 수 없어 소폭 오버헤드(`+8.5%`)가 발생하며, $M \ge 4$ 다중 라이터($G_{\text{coal}}$) 또는 옵트인 `meta_ext-RPO`(다중 파일 DB·`O_TMPFILE`·하드 링크·교차 디렉터리 이동 제외)에서 물리 쓰기 절감이 발현된다.
2. **요청당 200 ms 클램프와 고병렬 멀티스레드:** 기아 방지를 위한 요청당 `200 ms` 클램프 하에서 $N$-스레드 폭주는 `pids.max` 또는 향후 cgroup당 직렬 대기 큐와 결합해야 총 처리량을 엄격히 제한할 수 있다.
3. **NVMe SLC 캐시 동역학 & 하드웨어 범위:** 호스트 블록 쓰기 계측 기준이며, 향후 128코어 네이티브 NVMe 파티션·`XFS`/`F2FS` 블록 그룹 지역성·cgroup당 대기 큐로 확장할 예정이다.

---

## 7. 저장소 구조 및 재현 가이드

```text
Warewell/
├── README.md                          # 본 문서 (석사·시스템 연구자용 v9.0 전체 기술 명세)
├── docs/
│   ├── DESIGN_WALKTHROUGH.md          # 커널 패치 48개 파일·알고리즘 1/2·동시성 수정 심층 명세
│   ├── REPRODUCE.md                   # SOSP AE 재현 플레이북 (.config 2종, Claim-to-JSON 매핑)
│   ├── index.html                     # 인터랙티브 아키텍처 & 벤치마크 대시보드
│   └── assets/                        # 실측 JSON 기반 고해상도 평가 차트
├── Warewall-code/
│   ├── kernel/meta_ext_linux74.patch  # Linux 7.4.0 커널 패치 (48개 파일, +2,448/-27 LOC)
│   ├── meta_ext_bpf/                  # 6종 eBPF struct_ops 정책, 슬롯 헬퍼, meta_ext_ctl (1,755 LOC)
│   └── scripts/                       # v9.0 단일 빌드 벤치마크, 14-path Lockdep, dm-log-writes 1,000회
├── Warewall-Paper/                    # SOSP '27 LaTeX 원고 (12.00p) 및 TikZ 벡터 소스
└── results/v9.0_frozen/               # 단일 동결 빌드 #34 원본 JSON 전수 (v90_01 ~ v90_07)
```

전체 커널 빌드(`.config` 2종), `blk-iocost` 수동 캘리브레이션, `PostgreSQL 17` (`pgbench`), 14-Path Lockdep 및 `dm-log-writes` 1,000회 크래시 검증, Claim-to-JSON 1:1 재현 절차는 **[`docs/REPRODUCE.md`](docs/REPRODUCE.md)**를 참고하라.
