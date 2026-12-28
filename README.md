# `meta_ext`: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing

> **Linux 7.4.0 커널 확장(`+2,340 LOC`, 신규 2 + 수정 43 = 45개 파일, `-27 LOC`)과 `BPF_MAP_TYPE_STRUCT_OPS` 기반의 공유 스토리지 메타데이터 격리 및 Pre-Lock 병합 프레임워크**

[![Kernel Patch](https://img.shields.io/badge/Kernel-Linux%207.4.0%20(%2B2%2C340%20LOC)-orange)](Warewall-code/kernel/meta_ext_linux74.patch)
[![Lockdep](https://img.shields.io/badge/CONFIG__PROVE__LOCKING-12%2F12%20PASS%20(0%20splats)-brightgreen)](results/v4.7/exp_meta_ext_v47_lockdep_12path.json)
[![SLUB](https://img.shields.io/badge/SLUB%20Bloat-0%25%20(jh%3D128B%2C%20io__kiocb%3D256B)-brightgreen)](results/v4.7/exp_meta_ext_v47_lockdep_12path.json)
[![Crash](https://img.shields.io/badge/dm--log--writes-1%2C000%2F1%2C000%20PASS-brightgreen)](results/v4.3/exp_meta_ext_v43_dmlogwrites_1000.json)
[![Kernel Spec](https://img.shields.io/badge/Spec-Kernel%20Implementation%20Walkthrough-purple)](docs/DESIGN_WALKTHROUGH.md)
[![AE Playbook](https://img.shields.io/badge/Artifact-Reproduction%20Playbook-teal)](docs/REPRODUCE.md)
[![Interactive](https://img.shields.io/badge/Interactive-Architecture%20%26%20Benchmarks-blue)](docs/index.html)

---

## 목차 (Table of Contents)

1. [문제 정의: 공유 메타데이터 격리 트릴레마 및 선행 연구 포지셔닝 (Table 1)](#1-문제-정의-공유-메타데이터-격리-트릴레마-및-선행-연구-포지셔닝)
2. [동기 부여 실측 분석: 블록 제어기·마운트 튜닝·유저스페이스의 실패](#2-동기-부여-실측-분석-블록-제어기마운트-튜닝유저스페이스의-실패)
3. [핵심 아키텍처: 집행 평면과 과금 평면의 시공간적 분리](#3-핵심-아키텍처-집행-평면과-과금-평면의-시공간적-분리)
   - [3.1 Plane 1: Zero-Lock Pre-Admission (`+660 LOC`, 28개 VFS 진입점)](#31-plane-1-zero-lock-pre-admission-660-loc-28개-vfs-진입점)
   - [3.2 Plane 2: 4-FS Cross-Context Causal Charging (`+448 LOC`) & 불변량 `(I1)–(I3)`](#32-plane-2-4-fs-cross-context-causal-charging-448-loc--불변량-i1i3)
   - [3.3 Plane 3: Lock-Free `BPF_MAP_TYPE_STRUCT_OPS` 정책 엔진 (`834 KiB` 총 맵)](#33-plane-3-lock-free-bpf_map_type_struct_ops-정책-엔진-834-kib-총-맵)
   - [3.4 커널 안전 불변량 vs. 정책 계약 (Table 3) & 오픈루프 TBW 절감](#34-커널-안전-불변량-vs-정책-계약-table-3--오픈루프-tbw-절감)
4. [6종 프로그래밍 가능 eBPF 정책 명세 (Table 2) & `meta_ext-Auto` AIMD](#4-6종-프로그래밍-가능-ebpf-정책-명세-table-2--meta_ext-auto-aimd)
5. [전체 실험 평가 (ARM64 Edge Flash & `x86_64` PCIe Gen4 NVMe)](#5-전체-실험-평가-arm64-edge-flash--x86_64-pcie-gen4-nvme)
   - [5.1 워크로드 명세 (Table 5) 및 12-Path Lockdep 검증·적발된 4개 커널 버그](#51-워크로드-명세-table-5-및-12-path-lockdep-검증적발된-4개-커널-버그)
   - [5.2 바이트 보존 감사 (Table 6), 4-열 분리 포화 비교 (Table 7), `n=5` Pareto](#52-바이트-보존-감사-table-6-4-열-분리-포화-비교-table-7-n5-pareto)
   - [5.3 4-FS 일반화 (Table 9) 및 인과 절제 실험 (Ablation A–D)](#53-4-fs-일반화-table-9-및-인과-절제-실험-ablation-ad)
   - [5.4 오픈루프 TBW, `dm-log-writes` 1,000회 크래시 검증, 300 s Soak](#54-오픈루프-tbw-dm-log-writes-1000회-크래시-검증-300-s-soak)
   - [5.5 `x86_64` PCIe Gen4 NVMe, 2-SSD 샤딩, `4× dm-thin`, 30분 Soak](#55-x86_64-pcie-gen4-nvme-2-ssd-샤딩-4-dm-thin-30분-soak)
6. [설계 경계 및 한계 (Scope & Limitations)](#6-설계-경계-및-한계-scope--limitations)
7. [저장소 구조 및 재현 가이드 (`docs/REPRODUCE.md`)](#7-저장소-구조-및-재현-가이드)

---

## 1. 문제 정의: 공유 메타데이터 격리 트릴레마 및 선행 연구 포지셔닝

멀티테넌트 컨테이너(`cgroup v2`, Docker `overlay2`)가 단일 로컬 파일시스템(`ext4`, `XFS`, `F2FS`, `Btrfs`)을 공유할 때, 백그라운드 컨테이너가 생성하는 소형 메타데이터 갱신 시퀀스(`open(O_CREAT) → write → fsync → rename → fsync(dir)`, 확장 속성 `setxattr`, `copy_up`, `syncfs`)는 파일시스템의 공유 저널 커밋 스레드(`jbd2`, `xlog_cil_push_work`, `f2fs_write_checkpoint`, `btrfs-transaction`)와 스토리지 플러시 배리어(`REQ_PREFLUSH | REQ_FUA`)를 직렬화한다. 이로 인해 공존하는 전경 데이터베이스(`SQLite` WAL, `etcd` Raft)의 P99 지연이 수 배~수십 배 악화되고, 호스트 블록 쓰기 증폭(write amplification)이 급증한다.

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
        T3["VFS Syscall Trap"] --> U3["호출당 7,280~10,420 ns IPC RTT<br/>tmpfs/고속 NVMe 성능 붕괴<br/>io_uring·kworker delalloc 사각지대 및 오픈루프 TBW 감소 불가"]
    end

    style J1 fill:#fee2e2,stroke:#dc2626
    style L2 fill:#fee2e2,stroke:#dc2626
    style U3 fill:#fee2e2,stroke:#dc2626
```

### 선행 시스템 대비 정량 포지셔닝 (Table 1)

4개 핵심 속성: **PTI** (Per-Tenant Isolation on Shared FS), **CCA** (Cross-Context Causal Attribution across `jbd2`/`kworker`/checkpoint), **ZLP** (Zero-Lock Pre-Admission without Lock Inversion), **PWR** (Programmable eBPF Policy & Open-Loop Physical Write Reduction without On-Disk Format Changes).

| 시스템 / 메커니즘 | 계층 | PTI | CCA | ZLP | PWR | 구조적 한계 |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`io.max` / `BFQ` / `io.latency + blk-wbt`** | Block | △ | ✗ | ✓ | ✗ | 루트 cgroup `jbd2`/`kworker` 및 0B `xattr`·`syncfs` 누락 |
| **`blk-iocost + flushiops` (Linux 7.4)** | Block | △ | ✗ | ✓ | ✗ | 기본 내장 프로파일 `flush=0`, 수동 캘리브레이션(`flushiops=218`) 후에도 `jbd2` 신원 소실 |
| **`Split-Level I/O`** | VFS+Block | △ | △ | ✗ | ✗ | 블록 계층 스케줄링 기반, eBPF 프로그래밍성·4-FS·`io_uring` 부재 |
| **`PAIO` / `PADLL`** | Userspace | ✓ | ✗ | ✓ | △ | 앱 수정/LD_PRELOAD 필요, 커널 `kworker`·`io_uring` 및 비협조 테넌트 사각지대 |
| **`seccomp_unotify` (`Userspace` 베이스라인)** | Syscall | ✓ | ✗ | ✓ | ✗ | 호출당 `7,280–10,420 ns` IPC 절벽, `io_uring`·`kworker`·오픈루프 TBW 제어 불가 |
| **`iJournaling` / `Z-Journal` / `IceFS`** | FS Journal | △ | ✗ | — | △ | 온-디스크 포맷 변경 필요, 단일 파일시스템 종속, 테넌트 정책 비확장 |
| **`ext4 FastCommit`** | FS Journal | ✗ | ✗ | — | △ | 경합 시 전역 커밋 직렬화로 P99 오히려 **`2.15×` 악화** |
| **`OptFS`** | FS Journal | ✗ | ✗ | — | △ | 전역 마운트 수준 ordering/durability 분리, 컨테이너별 격리 부재 |
| **`cache_ext` (SOSP '25)** | Page Cache | ✓ | — | — | ✓ | 페이지 캐시 축출 정책 특화 (`BPF_MAP_TYPE_STRUCT_OPS`), 메타데이터 저널 격리 범위 외 |
| **`meta_ext` (본 연구)** | **VFS+4-FS+eBPF** | **✓** | **✓** | **✓** | **✓** | **온-디스크 변경 0, SLUB 증가 0%, 4-FS 단일 eBPF 바이너리, 12/12 full lockdep** |

---

## 2. 동기 부여 실측 분석: 블록 제어기·마운트 튜닝·유저스페이스의 실패

![동기 부여 실험: 공유 메타데이터 격리 트릴레마](docs/assets/01_trilemma_motivation.png)

1. **포화 4-컨테이너 ARM64 microSD에서의 블록 제어기 실패 (Fig. 3a / 좌측):** 무보호 Linux에서 전경 `SQLite` WAL은 `162.66 TPS` (`P99 32.52 ms`)로 하락한다. `io.latency`(`168.93 TPS`)와 `blk-iocost`(`167.24 TPS`)는 루트 cgroup `jbd2` 트래픽을 통제하지 못한다. 특히 Linux 7.4 `blk-iocost`는 내장 디바이스 프로파일의 기본 flush 비용이 `0`이며, 수동 플래시 캘리브레이션(`rbps=83.4M`, `wbps=17.6M`, `wrandiops=735`, `flushiops=218`)을 적용해도 **`120.56 ± 5.41 TPS` (`59.98 ± 3.53 ms P99`)**로 격리에 실패한다. `BFQ + io.max` 역시 `289.25 TPS` (`18.35 ms P99`)에 머문다.
2. **전역 파일시스템 마운트 옵션 튜닝의 실패 (Fig. 3b):** 물리 플래시 + 60 Hz `AtomicJSON` 경합 환경에서:
   - `data=ordered` (기본): `54.88 TPS`, `32.32 ms P99`, `6.58 MiB/s`
   - `data=writeback`: `56.85 TPS`, `30.91 ms P99` (미미한 차이)
   - **`min_batch_time=15 ms`:** `50.88 TPS`, **`71.15 ms P99` (`2.20×` 악화)** — 모든 테넌트의 트랜잭션을 무차별 지연시켜 전경 DB의 tail latency를 파괴함.
   - **`ext4 FastCommit`:** `63.77 TPS`, **`69.40 ms P99` (`2.15×` 악화)** — 소형 메타데이터 폭풍 하에서 fast-commit 인플레이션 및 full-commit 폴백 유발.
3. **20 Hz 간헐적 엣지 DB 쓰기 증폭 (중앙) & 유저스페이스 IPC 절벽 (우측):** 20 Hz 환경에서 무보호 Linux는 `7.714 MiB/s`(`blk-iocost`: `8.171 MiB/s`)를 쓰는 반면 `meta_ext`는 **`0.957 MiB/s` (`-87.6%`, `8.06×` 절감)**로 억제한다. 한편 유저스페이스 `seccomp_unotify`는 호출당 **`7,280–10,420 ns`** P50 오버헤드를 유발하는 반면, `meta_ext` 고속 우회는 `tmpfs`에서 **`<10 ns`**(ARM64 `451k`, `x86_64` `1.68M ops/s`)이다.

---

## 3. 핵심 아키텍처: 집행 평면과 과금 평면의 시공간적 분리

`meta_ext`는 **집행(Enforcement, Plane 1)**과 **과금(Accounting, Plane 2)**을 시공간적으로 분리하고, 이를 락프리 **eBPF `BPF_MAP_TYPE_STRUCT_OPS` 정책 엔진(Plane 3)**으로 결합한다. (전체 알고리즘 의사코드, 구조체 메모리 레이아웃, 4-FS 락 컨텍스트 매트릭스, 45개 파일 패치 매니페스트는 [`docs/DESIGN_WALKTHROUGH.md`](docs/DESIGN_WALKTHROUGH.md)에 수록.)

### 3.1 Plane 1: Zero-Lock Pre-Admission (`+660 LOC`, 28개 VFS 진입점)
- **Zero-Lock Sleep Invariant:** 28개 최상위 VFS 진입점(`fs/sync.c`, `fs/namei.c`, `fs/open.c`, `fs/read_write.c`, `fs/attr.c`), `OverlayFS`, `io_uring`, `mmap`에서 `mnt_want_write`(`sb_writers`), `inode_lock`, `lock_rename`, `folio_lock`, `mmap_lock`/per-VMA lock, `j_state_lock`, `cp_global_sem`, `uring_lock` 중 **어떠한 락도 보유하지 않은 상태**에서만 지연한다.
- **버퍼드 `write(2)` 비지연 설계:** 일반 버퍼드 `write(2)`는 VFS 진입부에서 지연하지 않는다. 대신 후속 `kworker` 지연 할당(`delalloc`) 시점에 Plane 2가 원래 테넌트의 토큰 버킷을 소진시켜, 다음 메타데이터/동기화 진입 시 자연스럽게 페이싱한다.
- **6-튜플 입력 / 3-튜플 반환 & 권한 모델:** `BPF_ADMIT`은 `(cg(r), dev(sb), fs(sb), op(r), ino(r), hint)`를 입력받아 packed 64-bit verdict `(Δt, g_loc, rpo)`를 반환하며, 정책 등록·교체는 `CAP_BPF` / `BPF_TOKEN` 권한을 요구한다(비특권 컨테이너 `-EPERM`).
- **4대 경로 특화 기법:** (1) `open_last_lookups()` 내 `LOOKUP_RCU` 우선 질의 + 지연 시에만 `try_to_unlazy()`, (2) `OverlayFS` `.meta_backing_dev` 및 `ovl_open()`/`setattr` 0-락 `copy_up` 사전 제어 + `current->meta_ext_admitted_depth` 재진입 차단, (3) `io_uring` `union { dmabuf_map; meta_timer; }` (`256 B`, `0%` SLUB bloat) + `!(req->flags & REQ_F_DMABUF)` 가드 + 3-상태 CAS(`ARMED → FIRED | CANCELING`) + `SQPOLL` `ctx->meta_cgid`, (4) `mmap` `wp_page_shared()`/`do_shared_fault()` `folio_unlock` 직후 `folio_put` + `release_fault_lock(vmf)` + `VM_FAULT_RETRY` 단일 재시도 가드.

### 3.2 Plane 2: 4-FS Cross-Context Causal Charging (`+448 LOC`) & 불변량 `(I1)–(I3)`
- **Generation-Tagged `u16` RCU 슬롯 & `128 B` `journal_head`:** 활성 cgroup에 `u16 slot_id` (`1..4095`) + 세대 태그(`gen`)를 부여하고 FIFO-RCU로 회수한다(`10,000` 단명 cgroup `3.98 s` 100% 회수). `struct journal_head`에 `u16 b_meta_slots[4]`(8 B)를 배치해 `128 B` SLUB 크기를 유지한다. 동일 블록을 5번째 이상 테넌트가 수정해도 즉각적인 `charge_dirty`/`charge_commit` 정산은 누락 없이 수행되며, 체크포인트 홈 쓰기만 상위 4개 슬롯으로 분할된다.
- **회계 불변량 (Algorithm 2):**
  - **(I1) Byte Conservation:** 트랜잭션 $E$에 참여한 $k_E \le 64$개 테넌트에 대해 정수 내림 $\text{share}_i = \lfloor \text{phys\_bytes} \cdot d_i / D_{\text{tx}} \rfloor$를 적용해 $\sum_i \text{share}_i \in [\text{phys\_bytes} - k_E,\, \text{phys\_bytes}]$ ($\le 64\text{ B}$ 반올림 오차 이내)를 보존한다.
  - **(I2) Non-Refundable Token Safety:** `charge_dirty` 시점의 프로비저널 선차감 $d_i$는 환불하지 않으며, 커밋 정산 시 $\max(0,\, \text{share}_i - d_i)$만 추가 차감한다(덮어쓰기·병합 시 공짜 메타데이터 악용 원천 차단; 실측 debit-to-physical 비율 `1.273×–1.60×`).
  - **(I3) Disjoint Home-WB & Generation-Tagged RCU Slots:** `Journal Dirty`, `Committed Journal`, `Checkpoint Home-WB` (`META_FL_HOME_WB` via `b_meta_slots[4]` / `xfsaild_push`), `F2FS GC` (`META_FL_FS_GC`)를 상호 배타적 카운터로 분리 계상한다.

### 3.3 Plane 3: Lock-Free `BPF_MAP_TYPE_STRUCT_OPS` 정책 엔진 (`834 KiB` 총 맵)
- **해시맵 0건(Zero Hash-Map):** `j_list_lock`/`xc_cil_lock` 하에서의 안전한 $O(1)$ 정산을 위해 모든 상태를 `BPF_MAP_TYPE_ARRAY`로 구성한다:
  - **Active Transaction Ring:** `256 active transactions × 64 atomic-CAS participants = 136 KiB`
  - **Per-Device Sharded State Table:** `256`-slot linear-probed(최대 8-probe) + `60 s` 유휴 슬롯 sentinel-CAS(`0xFFFFFFFFU`) 회수
  - **Tenant Slots (`4,096` slots) 포함 총 BPF 맵 메모리:** **`834 KiB`**
- **원자적 무중단 핫스왑:** `BPF_F_LINK` + `BPF_LINK_UPDATE`(`.update` 콜백)로 정책 전환 시 비보호 공백 `0 ms`, 오류 `0건`.

### 3.4 커널 안전 불변량 vs. 정책 계약 (Table 3) & 오픈루프 TBW 절감

| 계층 / 불변량 | 강제 주체 | 보장 내용 및 적용 경계 |
| :--- | :--- | :--- |
| **Zero-Lock Sleep & `WARN_ON_ONCE` 어서션** | **커널 강제** | 어떤 eBPF 정책도 락 보유 상태에서 수면 불가; 요청당 지연 `≤ 200 ms` 클램프 + `TASK_KILLABLE` 즉시 각성 |
| **eBPF Verifier + `CAP_BPF`/`BPF_TOKEN`** | **커널 강제** | 비특권 컨테이너 `-EPERM`, 유계 루프(`bpf_loop`, $k \le 64$), 읽기 전용 컨텍스트 |
| **Strict-POSIX (`rpo_ms = 0`, 기본값)** | **커널 + 정책** | 100% POSIX `fsync` 영속성 보장(0-RPO). 다중 테넌트(`M ≥ 4`)에서 `64-group free-space scan` 기반 $G_{\text{coal}}$ 지역성 힌트로 물리 쓰기 **`-34.6%~-41.5%`** 절감 |
| **Opt-In Bounded-RPO (`meta_ext-RPO`)** | **커널 4중 가드 + 정책** | `data=ordered && BARRIER && !FAST_COMMIT && s_journal` 4중 검증 통과 시에만 허용. `s_meta_rpo_frozen` 시 동기 커밋 폴백. `ext4_rename()`/`ext4_cross_rename()`에서 `ext4_inode_attach_jinode()` + `jbd2_journal_inode_ranged_write(handle, jinode, 0, LLONG_MAX)`로 소스 데이터 피닝. 유휴 워치독이 `rpo_ms` 경과 후 비동기 플러시(롤백 상한 `= rpo_ms + device flush latency`). Priority-0 커밋이 공존 RPO 핸들을 조기 플러시해도 원자성 보존. **명시적 제외 대상:** 다중 파일 DB, `O_TMPFILE`, 하드 링크, 교차 디렉터리 이동은 반드시 `rpo_ms = 0` 유지 |

---

## 4. 6종 프로그래밍 가능 eBPF 정책 명세 (Table 2) & `meta_ext-Auto` AIMD

6개 정책 모두 공통 헬퍼(`674 LOC`)와 `libbpf` CLI(`330 LOC`, `clang 19` 빌드) 위에서 100–148 LOC로 구현된다(비교용 순정 커널 Userspace 베이스라인은 `3,439 LOC`).

| 정책 | BPF LOC | 핵심 제어 규칙 및 적용 시나리오 |
| :--- | :---: | :--- |
| **`meta_ext` (`TailGuard`)** | 107 | Strict-POSIX 기본값. Priority-0 DB `delay = 0`, 백그라운드 토큰 초과 시 15 ms 사전 병합 윈도우(200 ms 클램프). |
| **`meta_ext-Auto` (`AutoTailGuard`)** | 148 | **SLO-유도 AIMD:** 목표 `T_slo`만 지정(`AIMD_INIT=4 MiB/s`, `MIN=256 KiB/s`, `MAX=16 MiB/s`). `50 ms` 에포크마다 `max(commit_ns, ema) > 0.75 * T_slo`이면 `×0.5` 승법 감소, `< 0.6 * T_slo`이면 `+128 KiB/s` 가법 증가. 콜드 스타트 `≤ 7 s` 수렴, 웜 전환 시 **`1 s` 내 P99 복구 및 `2 s` 내 `578 TPS` (`626` 피크)** 도달. |
| **`meta_ext-RPO` (`WearBudget`)** | 131 | Strict-POSIX $G_{\text{coal}}$ 지역성 + 옵트인 컨테이너 대상 Bounded-RPO 플러시 병합(`6.62–12.02×` TBW 절감). |
| **`ElasticFair`** | 100 | **유휴 대역폭 재활용:** 백그라운드 토큰 여유(`slack`) `> 50%`일 때 활성 컨테이너의 대역폭 한도를 동적 확장(`io.max wiops=100` 대비 P99 CI **`23×`** 안정화). |
| **`AppAware`** | 107 | **인트라-컨테이너 격리:** 동일 cgroup 내부에서 `admit(ctx)`에 전달되는 아이노드 번호 **`ino(r)`**로 DB/WAL 아이노드를 우회(0-지연)하고 동거 Compaction/로거만 페이싱(`io.max wiops=4` 대비 **`238.4×`**). |
| **`SyncShield`** | 101 | **`20 ms` 에포크 + 지터(jitter)** 기반 전역 플러시(`sync(2)`/`syncfs(2)`) 페이싱으로 DoS 폭풍 차단(`3.00×` / `4.16×`). |

```mermaid
flowchart LR
    COMMIT["Plane 2: charge_commit()<br/>dev_id, phys_bytes, flushes, commit_ns"] -->|"256-slot linear-probed table"| EMA["Latency Estimator<br/>max(commit_ns, EMA) vs target_slo_ns<br/>(50 ms damped epoch)"]
    EMA -->|"> 0.75 * T_slo"| MD["Multiplicative Decrease (x0.5)<br/>floor: 256 KiB/s<br/>(warm P99 recovery: 1 s, 578 TPS in 2 s)"]
    EMA -->|"< 0.60 * T_slo"| AI["Additive Increase (+128 KiB/s)<br/>ceiling: 16 MiB/s<br/>(cold convergence: <= 7 s)"]
    MD & AI --> BUCKET["tenant_slots[u16] Token Bucket<br/>(per-device sharded)"]
    BUCKET -->|"Plane 1: admit(ctx)"| VERDICT["u64 Verdict: delay_ns <= 200 ms<br/>(Prio-0 DB = 0 delay)"]
```

- **`meta_ext-Auto` SLO 스윕 실측 (Fig. 11, ARM64 microSD, `n=3`):** 타깃 `8 / 15 / 30 ms`에서 P99 **`7.62 / 10.81 / 11.44 ms`**, 백그라운드 처리량 **`8.6 / 46.9 / 50.6 ops/s`**로 단조 스케일링(microSD 포화 근접 구간에서 `15 ms`·`30 ms` 중첩).

---

## 5. 전체 실험 평가 (ARM64 Edge Flash & `x86_64` PCIe Gen4 NVMe)

**하드웨어 플랫폼:** (1) **ARM64 Edge:** Raspberry Pi 5 (4× Cortex-A76, 8 GB RAM, Samsung 256 GB microSD), (2) **`x86_64` NVMe/Multi-SSD:** Intel Core i9-12900K (24 스레드), Samsung PM9A1 PCIe Gen4 NVMe + Samsung 870 EVO SATA SSD. 모든 비교는 동일 Linux 7.4.0 커널(`CONFIG_LOCKDEP=n` 성능, `CONFIG_PROVE_LOCKING=y` 검증)에서 수행되었다.

![이중 아키텍처 벤치마크 대시보드](docs/assets/02_benchmarks_dual_arch.png)

![프로그래밍 가능한 eBPF 정책 및 인과 절제 실험](docs/assets/03_policies_and_ablations.png)

### 5.1 워크로드 명세 (Table 5) 및 12-Path Lockdep 검증·적발된 4개 커널 버그

| 워크로드 | Persistence Idiom | Admit/Op | 특성 |
| :--- | :--- | :---: | :--- |
| **`SQLite` WAL (FG)** | `pwrite(WAL) → fdatasync` | 1 | 지연 민감 전경 DB (Priority-0) |
| **`etcd 3.5.16` Raft (FG)** | `WAL fdatasync` (5/25/50 Hz Put) | 1 | 분산 합의 전경 DB (Priority-0) |
| **`AtomicJSON` (BG)** | `open(O_CREAT) → write → fsync → rename → fsync(dir)` | 4 | 소형 1–4 KiB 원자적 파일 교체 폭풍 |
| **`MQTTSpool` (BG)** | `open(O_APPEND) → write → fdatasync` | 2 | 지속적 로그/스풀 동기화 |
| **`ZeroXattr` / `delalloc`** | `setxattr`+`fsync` (0 B 데이터) / `write(fsync=0)` | 1–2 | 블록 제어기 사각지대 워크로드 |

- **12-Path `CONFIG_PROVE_LOCKING=y` + `DEBUG_ATOMIC_SLEEP=y` + `PROVE_RCU=y` 스위트 (`12/12 PASS`, `0 splats`):** (1) 32-스레드 VFS 스트레스, (2) `120/120` `ovl_setattr` copy-up, (3) `io_uring` `100/100 -ECANCELED` + `4/4 CANCEL_FD` + `200`회 ring-exit 경합(`896` 타이머 취소, `0 UAF`), (4) `sync`/`syncfs`/`xattr`/`linkat`, (5) `F2FS` roll-forward, (6) 동적 `rpo_ms=300` 워치독, (7) 6종 BPF 정책, (8) 20회 `BPF_LINK_UPDATE` 핫스왑, (9) 16-스레드 30 s `MAP_SHARED` `FOLL_NOWAIT`, (10) `10,000` 단명 cgroup `3.98 s` 100% 회수, (11) `50×` `fsfreeze`/RO 리마운트, (12) `XFS`/`Btrfs`/`ovl_open`.
- **프로덕션 커널에서 마스킹되었다가 Lockdep 스위트로 실제 적발·수정한 4개의 커널 버그:** ① 동기 쓰기(`pwritev2(RWF_DSYNC)`) 내부의 재진입 `vfs_fsync_range()`, ② `OverlayFS copy_up` 내부 `ovl_inode_lock` 하 재진입 sync, ③ 비-RCU 컨텍스트 cgroup 포인터 읽기, ④ 스핀락 보유 상태에서의 `static_branch` 변경.

### 5.2 바이트 보존 감사 (Table 6), 4-열 분리 포화 비교 (Table 7), `n=5` Pareto

- **Table 6 (32 MiB 버퍼드 `delalloc`, `fsync=0`, 6개 cgroup):** 총 Dirty `192,512 B`, `kworker` `61,440 B` (`15 blk`), Home-WB `49,152 B` (`12 blk`), Settled **`274,430 B` vs. 실제 커밋 `274,432 B` (오차 `2 B`)**. `cg 8096` 단독: Dirty `36,864 B`, `kworker` `4,096 B` (`1 blk`), Home-WB `4,096 B` (`1 blk`), Settled `84,898 B`. 4,000-파일 `delalloc` 단일 실행 감사에서는 `4,001`회 진입에 대해 `3.99 MiB` 차감 vs. `2.20 MiB` 커밋 + `0.94 MiB` Home-WB = `3.13 MiB` 물리 메타데이터(**`1.273×`**, Commit 1 병합 시 최대 `1.60×`, 미커밋 Tx #3 9블록으로 일부 cgroup에서 `Settled < Dirty`).
- **Table 7 (45 s 포화 4-테넌트 ARM64 microSD — 4-열 분리 회계):**

| 구성 | FG SQLite TPS | P99 (ms) | Host (MiB/s) | Total Bg (ops/s) | RPO Merged |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `Linux` (Unprotected) | 162.66 | 32.52 | 6.84 | 62.7 | 0 |
| `io.latency` / `blk-iocost` | 168.93 / 167.24 | 31.4 / 32.1 | 6.7 / 6.9 | 60+ | 0 |
| `io.max` (`350 KiB/s`) | 397.62 | 11.4 | 2.6 | 14.2 | 0 |
| `ElasticFair` | 496.50 | 7.12 | 2.1 | 23.94 (49.97 MiB) | 0 |
| **`meta_ext` (`TailGuard`, Strict-POSIX)** | **495.64–573.62 (3.05–3.53×)** | **6.86–6.96** | **1.6–1.9** | **4.8–10.6** | **0** |
| **`meta_ext-RPO` (`WearBudget`)** | **577.79 (3.55×)** | **6.31** | **1.5** | **41.37** | **2,682** |

- **`n=5` Iso-Bg Pareto (20 s × 5, ARM64):** `Linux` `191.54±4.00`, `io.max w4` `484.69±32.01` (`4.11 bg/s`), `w10` `436.31±46.99` (`10.88 ms`, `10.05 bg/s`), **`TailGuard` `486.66±27.92` (`7.08 ms`)**, **`ElasticFair` `442.27±31.39` (`7.70 ms`, `10.62 bg/s`)**, **`meta_ext-RPO` `469.21±20.57` (`26.30 bg/s`)**.
- **16-Thread 폭주 & 특수 워크로드:** 16T `AtomicJSON`에서 무보호 `39.33 TPS` (`80.91 ms P99`, `539.7 bg/s`) → `meta_ext` **`475.74 TPS` (`12.10×`, `7.69 ms`, `29.1 bg/s`)**, `+pids.max=2` 결합 시 **`502.85 TPS` (`12.79×`, `4.47 bg/s`)**. `ZeroXattr` `3.03×` (`475.5 TPS`), `AppAware` **`238.4×`** (`534.08 vs 2.24 TPS`), `SyncShield` `3.00× / 4.16×`, Docker `overlay2` **`3.85×`** (`124.65 → 479.69 TPS`, `copy_up` `96.9%` / `setattr` `97.0%` 억제), `etcd 3.5.16` (5/25/50 Hz) P99 **`-84.0% / -44.8% / -84.5%`** 및 쓰기량 **`-94.1% / -91.7% / -88.3%`**. Native `ext4` 비지연 오버헤드: `stock_ext4` `494.70 TPS` (`6.857 ms`) vs. `meta_ext` 활성 `515.51 TPS` (`7.103 ms`, `0%` 손실).

### 5.3 4-FS 일반화 (Table 9) 및 인과 절제 실험 (Ablation A–D)

- **Table 9 (4-FS 일반화, `--direct-io=on` 512 MiB 플래시 이미지, 동일 eBPF 바이너리):**
  - **`ext4`:** **`2.45×`** (`175.77 TPS`), Settle Ratio `1.007` (윈도우 스큐)
  - **`XFS`:** **`1.55×`** (`173.10 TPS`), Settle Ratio `0.941` (15 s 종료 시점 미커밋 CIL)
  - **`F2FS`:** **`4.86×`** (`163.13 TPS`), Settle Ratio `1.000` (roll-forward fsync vs. checkpoint/GC 분리)
  - **`Btrfs`:** **`1.72×`** (`49.02 TPS`, `.meta_backing_dev` 수정 전 `1.01×` → 수정 후 `1.72×`), Settle Ratio `0.927` (미커밋 CoW)
- **인과 절제 실험 (Ablation A–D):**
  - **Ablation A (인과 커밋 피드백 유무):** 2 MiB 버퍼드 `delalloc` 라이터 하에서 프로비저널 더티만 사용 시 `28.33 TPS`로 붕괴 → 교차 컨텍스트 인과 과금 적용 시 **`194.99 TPS` (`6.88×`)**.
  - **Ablation B (0-락 vs. 락 내부 지연, 일치된 백그라운드 속도 `3.33` vs. `3.13 bg/s`):** 락 내부 지연 `20.11 TPS` (`105.06 ms P99`) → 0-락 Pre-Admission **`462.99 TPS` (`23.02×`, `7.76 ms P99`, `-92.6%`)**.
  - **Ablation C ($G_{\text{coal}}$ 지역성 분리, `M=4×250` 독립 디렉터리):** 무보호 `69.88 KiB/op` → 병합 단독 `54.64 KiB/op` → `+$G_{\text{coal}}$` **`40.90 KiB/op` (추가 `-25.1%`, 전체 `-41.5%`, `1,000/1,000` 유도)**.
  - **Ablation D (핫스왑·상속·워치독):** `t=10 s`, `t=20 s` 2회 `BPF_LINK_UPDATE` 중 **`474.89 TPS` (`7.40 ms P99`, `0` 위반)**; 자식 cgroup 탈출 `530 → 16 ops/5 s` (`97.0%` 차단); 유휴 RPO 워치독 `36`개 `dm-log-writes` 엔트리 리플레이 및 최신 JSON `seq=42` `100%` 복구.

### 5.4 오픈루프 TBW, `dm-log-writes` 1,000회 크래시 검증, 300 s Soak

- **오픈루프 100% 완료 TBW:** `1T` Strict-POSIX `+5.86%` (`88.2` vs. `83.3 KiB/op`, 단일 스트림 경계), `1T` `meta_ext-RPO` **`12.02×`** (`6.93 KiB/op`); `M=4` microSD Strict-POSIX + $G_{\text{coal}}$ **`-34.6%`** (`32.09` vs. `49.07 KiB/op`), `M=4` `meta_ext-RPO` **`6.62×`** (`7.41 KiB/op`).
- **`dm-log-writes` 1,000회 크래시 검증:** `rpo_ms=500`, 55개 병합 배리어, 30개 에포크에 대해 FIFO 및 **휘발성 쓰기 캐시 재정렬(volatile-cache reordering)** 조합 **`1,000/1,000 PASS`**: `e2fsck -p` (`888`회 저널 리플레이), `e2fsck -fn` (`0` 오류), RO 마운트 JSON 검증 (`0`바이트·손상 `0건`).
- **300 s ARM64 4-테넌트 Soak (IEC `1 GiB = 1,024 MiB`):** `Linux` `56,483 tx` (`188.28 TPS`, `19.08 ms`, `2.126 GiB`) → **Strict-POSIX `meta_ext` `181,836 tx` (`606.12 TPS`, `3.22×`, `5.60 ms P99`, `1.565 GiB`, `-26.4%`, `0.03%` drop)**, **`meta_ext-RPO` `176,212 tx` (`587.37 TPS`, `3.12×`, `5.81 ms`, `1.498 GiB`, `-29.5%`, `46.85 bg/s`)**.

### 5.5 `x86_64` PCIe Gen4 NVMe, 2-SSD 샤딩, `4× dm-thin`, 30분 Soak

- **단일 스트림 NVMe vs. microSD TPS 해석:** `x86_64` PM9A1 NVMe를 호스트 OS 파티션 보호를 위해 `--direct-io=on /dev/loop20` 위에서 평가함에 따라, 루프 간접화 + 엄격한 NVMe Flush 배리어가 순차 WAL sync당 `2.0–2.3 ms`를 추가하여 단일 스트림 TPS(`370.9–455.2 TPS`, SLC 캐시 포화 후 `268 TPS` 수렴)가 직접 microSD(`1.24 ms P50`, `495.6–587.4 TPS`)보다 낮게 관측된다(네이티브 `/dev/sda` 870 EVO SATA SSD로 보완 검증).
- **NVMe 핵심 수치:** `64-cgroup` 스케일링 `/dev/zram0` `12,455.5 fsync/s` (`48,238` 커밋) 및 NVMe `6,965.8 fsync/s` (`0` 드롭, `6` 링 덮어쓰기); `meta_ext-Auto` **`433.1 TPS` (`4.88 ms P99`, `w20` 대비 `p=0.0063`)**; `meta_ext-RPO` `w20` 대비 P99 **`-31.2%` (`p=0.016`)**; NVMe 3-FS(`ext4/XFS/F2FS`) **`1.70× / 1.62× / 2.98×`**; 30분 NVMe Soak **`501,686 tx` (`9.7322 GiB`, 정상상태 `1.95×` vs. `137.7 TPS`, RCU 리해시 포함 `3,630` cgroup 회수, `0` 오류)**.
- **2-SSD 크로스토크 격리 (`PM9A1` + `870 EVO`, `n=3` 교차):** 미샤딩 `-50.9 ± 0.9%` → 256-slot 디바이스 샤딩 **`-2.5 ± 6.3%`** (Trial 1 SLC 캐시 전이 `-42.2%`, 정상상태 Trials 2–3 FG 드리프트 `-2.8% ~ -4.3%`).
- **`4× LVM dm-thin` vs. 공유 FS + `meta_ext`:** `meta_ext-RPO` `455.2 TPS` (`4.36 ms`, `263.6 bg/s`, uncapped `dm-thin` 대비 **`2.13×`**, P99 `-73.7%`, 쓰기 `-55.6%`) 및 Strict-POSIX `TailGuard` `433.1 TPS` (`4.48 ms`, `io.max`-capped `dm-thin` `412.1 TPS`/`6.63 ms` 대비 P99 **`-32.4%`**, `1.60×` bg/s), 페이지 캐시 DRAM **`4.00×` 절감** (`64.0` vs. `256.0 MiB`; RPi 5 **`3.96×`**, `32.44` vs. `128.37 MiB`).
- **순정 커널 `Userspace` 베이스라인 비교:** Docker `overlay2` `2.16×`, `etcd` 쓰기 `-73.6%~-84.5%`, 2시간 `35.33 GiB` 소크 `2.44×` (`1.53%` CPU)를 달성하나 `7.28 µs` IPC 절벽 및 `io_uring`/`kworker`/다중 FS 미지원 한계가 명확하다.

---

## 6. 설계 경계 및 한계 (Scope & Limitations)

1. **호스트 블록 쓰기 vs. 내부 NAND FTL WAF:** `/sys/block/*/stat` 기반 호스트 쓰기량 계측이며 벤더 비공개 FTL 내부 GC WAF는 직접 측정하지 않는다.
2. **200 ms 요청당 클램프와 무제한 멀티스레드:** `pids.max`를 강제할 수 없는 JVM/Go 멀티스레드 컨테이너에서는 요청당 200 ms 클램프가 총 백그라운드 처리량을 증폭시킬 수 있으며, cgroup당 직렬 대기 큐(per-cgroup serialized wait queue)로의 확장이 향후 과제이다.
3. **워크로드 및 `io_uring` 범위:** 128코어 다중 스레드 `PostgreSQL`/`RocksDB`의 글로벌 저널 직렬화 병목 자체, `IOSQE_IO_LINK` 체인 지연 전파, `XFS`/`F2FS` 지역성 힌트는 향후 확장 범위이다.

---

## 7. 저장소 구조 및 재현 가이드

```text
Warewell/
├── README.md                          # 본 문서 (석사·시스템 연구자용 전체 논문 기술 명세)
├── docs/
│   ├── DESIGN_WALKTHROUGH.md          # 커널 패치 45개 파일·알고리즘 1/2·4-FS 락 매트릭스 심층 명세
│   ├── REPRODUCE.md                   # SOSP/OSDI AE 재현 플레이북 (.config, Claim-to-JSON 매핑)
│   ├── index.html                     # 인터랙티브 아키텍처 & 벤치마크 대시보드
│   └── assets/                        # 실측 JSON 기반 고해상도 평가 차트
├── Warewall-code/
│   ├── kernel/meta_ext_linux74.patch  # Linux 7.4.0 커널 패치 (45개 파일, +2,340/-27 LOC)
│   ├── meta_ext_bpf/                  # 6종 eBPF struct_ops 정책, 슬롯 헬퍼, meta_ext_ctl
│   └── scripts/                       # Lockdep 12-path, dm-log-writes 1,000회, 벤치마크 스크립트
├── Warewall-Paper/                    # SOSP '27 LaTeX 원고 및 TikZ 벡터 소스
└── results/                           # ARM64 & x86_64 원본 JSON 측정 로그
```

전체 커널 빌드(`.config` 2종), `blk-iocost` 수동 캘리브레이션, `4× dm-thin` 셋업, 12-Path Lockdep 및 `dm-log-writes` 1,000회 크래시 검증, Claim-to-JSON 1:1 재현 절차는 **[`docs/REPRODUCE.md`](docs/REPRODUCE.md)**를 참고하라.
