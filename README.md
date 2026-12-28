# `meta_ext`: 리눅스 컨테이너 환경을 위한 확장형 스토리지 메타데이터 격리 및 Pre-Lock 병합 프레임워크

> **시끄러운 이웃 컨테이너가 데이터베이스를 멈추게 하고 SSD 수명을 깎아먹는 문제를, 단 2,340줄의 리눅스 커널 확장과 프로그래밍 가능한 eBPF 정책으로 해결합니다.**

[![Kernel Patch](https://img.shields.io/badge/Kernel-Linux%207.4.0%20Patch%20(2%2C340%20LOC)-orange)](Warewall-code/kernel/meta_ext_linux74.patch)
[![Lockdep](https://img.shields.io/badge/CONFIG__PROVE__LOCKING-12%2F12%20PASS%20(0%20splats)-brightgreen)](results/v4.7/exp_meta_ext_v47_lockdep_12path.json)
[![Crash](https://img.shields.io/badge/dm--log--writes-1%2C000%2F1%2C000%20PASS-brightgreen)](results/v4.3/exp_meta_ext_v43_dmlogwrites_1000.json)
[![Interactive Demo](https://img.shields.io/badge/인터랙티브-웹%20시뮬레이터%20(docs%2Findex.html)-blue)](docs/index.html)
[![Design Guide](https://img.shields.io/badge/가이드-학부생용%20커널%20수정%20심층%20해설-purple)](docs/DESIGN_WALKTHROUGH.md)

---

## 1. `meta_ext`가 뭔가요? (60초 만에 이해하기)

**하나의 공유 마트 계산대**에서 두 명의 손님이 동시에 장을 보고 있다고 상상해 보세요.
- **손님 A (중요 데이터베이스, 예: SQLite / etcd):** 몇 밀리초마다 핵심 물건 1개씩을 아주 빠르게 계산해야 합니다.
- **손님 B (시끄러운 백그라운드 앱, 예: 텔레메트리 / JSON 로거):** 1 KiB짜리 아주 작은 물건을 수십 개씩 쏟아내면서, 물건 **하나하나마다 영수증 출력(`fsync`)**을 요구합니다.

Docker와 `cgroup v2`가 손님 A와 B를 서로 다른 통로(컨테이너)로 격리해 주더라도, **파일 생성(`open`), 이름 변경(`rename`), 삭제(`unlink`), 동기화(`fsync`) 같은 모든 파일시스템 메타데이터 작업은 결국 단 하나의 공유 계산대**—즉, 파일시스템의 **저널 스레드**(`ext4`의 `jbd2`, `XFS`의 CIL, `F2FS`의 체크포인트, `Btrfs`의 트랜잭션 커미터)—를 통과해야 합니다.

### 왜 기존 리눅스는 이 문제를 못 풀까요? (공유 메타데이터 격리 트릴레마)

```mermaid
flowchart TB
    subgraph H1["한계 1: 블록 계층 (io.latency, blk-iocost, BFQ)"]
        A1[DB 컨테이너] --> J1["공유 저널 스레드 (jbd2)<br/>ROOT cgroup으로 실행됨!"]
        A2[시끄러운 앱] --> J1
        J1 --> B1["블록 제어기는 눈이 먼 상태!<br/>(누가 발생시킨 저널 쓰기인지 모름)"]
    end

    subgraph H2["한계 2: 파일시스템 내부 제어 (BPF_LSM / 락 획득 후 지연)"]
        B2[시끄러운 앱이 FS 진입] --> L2["디렉터리 락 + 열린 저널 핸들 점유"]
        L2 --> S2["여기서 재우면 DB까지<br/>통째로 멈춤! (23배 성능 폭락)"]
    end

    subgraph H3["한계 3: 유저스페이스 가로채기 (seccomp_unotify / PAIO)"]
        C1[모든 시스템 콜을 유저스페이스로 트랩] --> U1["호출당 7.3~10.4 µs IPC 절벽!<br/>io_uring·kworker 누락<br/>오픈루프 플래시 마모(TBW) 감소 불가"]
    end

    style J1 fill:#fee2e2,stroke:#dc2626
    style L2 fill:#fee2e2,stroke:#dc2626
    style U1 fill:#fee2e2,stroke:#dc2626
```

1. **스택 하단 (블록 계층: `io.latency`, `blk-iocost`, `io.max`)은 범인을 모릅니다:** 데이터가 SSD에 도달할 때쯤이면 공유 저널 스레드(`jbd2`)가 **"루트(root) cgroup" 명찰**을 달고 I/O를 보냅니다. 따라서 블록 제어기는 어떤 컨테이너가 40 KiB짜리 저널 커밋과 플러시 배리어(`REQ_PREFLUSH`)를 유발했는지 전혀 알 수 없습니다.
2. **스택 중단 (파일시스템 내부 지연)은 락 우선순위 역전(Lock Priority Inversion)을 일으킵니다:** 손님 B를 *계산대 앞에서*(디렉터리 락이나 열린 저널 핸들을 잡은 채로) 멈춰 세우면, 뒤에 서 있던 중요한 데이터베이스(손님 A)까지 통째로 얼어붙습니다.
3. **스택 상단 (유저스페이스 `seccomp_unotify`)은 너무 느리고 사각지대가 큽니다:** 시스템 콜마다 유저스페이스를 왕복하면 **7,280~10,420 ns**의 지연이 발생해 메모리 기반 `tmpfs`나 고속 NVMe 성능을 무너뜨리며, 최신 비동기 인터페이스인 `io_uring`과 백그라운드 `kworker` 쓰기(delayed allocation)를 아예 감지하지 못합니다.

### `meta_ext`의 핵심 아이디어: **"기다리는 위치"**와 **"요금을 청구하는 위치"**의 분리

`meta_ext`는 계산대 줄 서기 *직전*에 **락 없는 스마트 안내원(Plane 1: Zero-Lock Pre-Admission)**을 두고, 계산대 *내부*에는 **흐름을 막지 않는 영수증 스캐너(Plane 2: Cross-Context Causal Charging)**를 둔 뒤, 둘을 **프로그래밍 가능한 eBPF 정책(Plane 3: `BPF_MAP_TYPE_STRUCT_OPS`)**으로 연결합니다.

- **어떠한 락도 잡기 전에 진입 제어:** 최우선(Priority-0) 데이터베이스는 **0 ns 지연**으로 즉시 통과합니다. 디스크가 없는 가상 파일시스템(`tmpfs`, `procfs`)은 **`<10 ns`** 초고속 우회 경로를 탑니다. 할당량을 초과한 백그라운드 앱만 *락 바깥 구역*에서 안전하게 대기합니다.
- **저널 커밋·체크포인트 시점에 정확한 원인 과금:** `ext4`, `XFS`, `F2FS`, `Btrfs` 내부의 경량 훅은 절대 스레드를 멈추지 않고 $O(1)$으로 실행되며, `jbd2` 저널 쓰기와 `kworker` 지연 할당 쓰기까지 모두 원래 컨테이너에 정확히 청구합니다.

---

## 2. 동기 부여 실험 (Motivational Evaluation): 숫자로 보는 문제의 심각성

![동기 부여 실험: 공유 메타데이터 격리 트릴레마](docs/assets/01_trilemma_motivation.png)

* **왼쪽 (a) — 포화 상태 4-컨테이너 SQLite 처리량 (실제 microSD 플래시):** 보호 없는 리눅스에서는 SQLite가 **162.7 TPS**(P99 32.5 ms)로 추락합니다. `io.latency`(**168.9 TPS**)나 Meta의 프로덕션 제어기인 `blk-iocost + flushiops`(**167.2 TPS**)를 켜도 루트 cgroup `jbd2` 쓰기를 막지 못해 효과가 없습니다. 반면 `meta_ext`는 **573.6~577.8 TPS (3.55×)**, **P99 6.31 ms**로 성능을 완벽히 복구합니다.
* **가운데 (b) — 현실적인 20 Hz 엣지 데이터베이스 환경:** 보호 없는 리눅스는 초당 **7.71 MiB/s**(`blk-iocost`: **8.17 MiB/s**)의 불필요한 플래시 쓰기를 쏟아냅니다. `meta_ext`는 이를 **0.96 MiB/s (-87.6%)**로 줄여 플래시 수명을 **8배 이상** 연장합니다.
* **오른쪽 (c) — 유저스페이스 IPC 오버헤드 절벽:** 유저스페이스 `seccomp_unotify`는 호출당 **7,280~10,420 ns**가 드는 반면, `meta_ext`의 커널 내부 고속 우회는 **`<10 ns`**(ARM64 451k ops/s, `x86_64` 1.68M ops/s에서 노이즈 수준)로 700배 이상 빠릅니다.

---

## 3. 전체 아키텍처 한눈에 보기

```mermaid
flowchart LR
    subgraph U["컨테이너 테넌트 (cgroup v2)"]
        DB["Priority-0 DB<br/>(SQLite / etcd)<br/>지연 0 ms"]
        BG["시끄러운 백그라운드 앱<br/>(1 KiB JSON -> 40 KiB 저널)"]
        UR["비동기 io_uring / mmap"]
        TMP["tmpfs / procfs"]
    end

    subgraph P1["Plane 1: 락 없는 사전 진입 제어 (Zero-Lock Pre-Admission)"]
        ADMIT["VFS / OverlayFS (안전 대기)<br/>io_uring (분리형 소프트 타이머)<br/>mmap (락 해제 후 폴트 재시도)"]
        BYPASS["초고속 우회 (<10 ns)"]
    end

    subgraph P3["Plane 3: eBPF struct_ops 정책 엔진"]
        BPF["admit() | charge_dirty()<br/>charge_commit() | slot_release()<br/>무중단 교체 가능한 6종 정책"]
    end

    subgraph P2["Plane 2: 4-FS 교차 컨텍스트 원인 과금 (O(1) RCU)"]
        FS["ext4/jbd2 · XFS · F2FS · Btrfs<br/>kworker 지연할당 + 체크포인트 홈 쓰기"]
    end

    DB --> ADMIT
    BG --> ADMIT
    UR --> ADMIT
    TMP --> BYPASS
    ADMIT <-->|"1. 정책 질의 / 2. 지연 <= 200ms"| BPF
    FS -->|"3. Dirty 기록 / 4. Commit 비례 정산"| BPF
    FS --> SSD[("공유 플래시 SSD / NVMe")]

    style P1 fill:#fff1eb,stroke:#e05a1e
    style P3 fill:#fde2d4,stroke:#b83a08
    style P2 fill:#ecfdf5,stroke:#059669
```

### 심층 학습 가이드 & 인터랙티브 시각화 도구
- **인터랙티브 웹 시뮬레이터:** [`docs/index.html`](docs/index.html)을 브라우저에서 열면 **공유 메타데이터 트릴레마 시뮬레이터**, **클릭형 3-Plane 커널 아키텍처 탐색기**, **실측 벤치마크 대시보드**를 직접 조작해 볼 수 있습니다!
- **학부생용 커널 수정 심층 해설:** [`docs/DESIGN_WALKTHROUGH.md`](docs/DESIGN_WALKTHROUGH.md)에서 VFS, OverlayFS, `io_uring`, `mmap`, `ext4/jbd2`, `XFS`, `F2FS`, `Btrfs`, eBPF `struct_ops`의 **각 커널 수정 이유와 원리**를 시퀀스 다이어그램과 주석 달린 코드로 쉽게 따라갈 수 있습니다.

---

## 4. 핵심 실험 결과 (ARM64 엣지 플래시 & `x86_64` PCIe Gen4 NVMe)

![이중 아키텍처 벤치마크 대시보드](docs/assets/02_benchmarks_dual_arch.png)

![프로그래밍 가능한 eBPF 정책 및 인과 절제 실험](docs/assets/03_policies_and_ablations.png)

### 주요 성과 요약

| 평가 항목 | 기존 경쟁 스킴 / 베이스라인 | `meta_ext` 결과 | 핵심 의의 |
| :--- | :--- | :--- | :--- |
| **`tmpfs` 고속 우회 오버헤드** | `Userspace`: 7,280~10,420 ns | **`<10 ns`** (ARM64 451k / `x86_64` 1.68M ops/s) | 유저스페이스 IPC 절벽 완전 제거 (700배 이상 빠름) |
| **락 안전성 (`PROVE_LOCKING=y`)** | 락 내부 지연(Post-Entry): 20.1 TPS | **12/12 PASS (경고 0건)**, **463.0 TPS (23.0×)** | 데드락·우선순위 역전 원천 차단 증명 |
| **포화 플래시 격리 (ARM64 microSD)** | `Linux`: 162.7 / `blk-iocost`: 167.2 TPS | **577.8 TPS (3.55×)**, **P99 6.31 ms** | DB 보호 + 백그라운드 **41.4 ops/s** 동시 달성 |
| **간헐적 20 Hz 엣지 DB 쓰기량** | `Linux`: 7.71 / `blk-iocost`: 8.17 MiB/s | **0.96 MiB/s (-87.6%)**, **P99 8.49 ms** | 불필요한 플래시 마모 8배 이상 절감 |
| **4대 파일시스템 일반화** | 보호 없는 `ext4/XFS/F2FS/Btrfs` | **2.45× / 1.55× / 4.86× / 1.72×** | 단일 eBPF 바이너리로 4개 파일시스템 모두 가속 |
| **0바이트 메타데이터 / 컨테이너 내부** | `io.max wiops=4`: 156.9 / 2.24 TPS | **475.5 TPS (3.03×)** / **534.1 TPS (238.4×)** | 블록 제어기가 못 보는 워크로드 완벽 격리 |
| **전역 플러시 DoS (`sync`/`syncfs`)** | 보호 없음: 129.2 / 97.1 TPS | **387.4 (3.00×)** / **404.2 TPS (4.16×)** | `SyncShield`로 악의적 전역 플러시 공격 방어 |
| **오픈루프 TBW 절감 & 크래시 안전성** | `Linux`: 49.1 (`M=4`) / 83.3 KiB/op (1T) | **-34.6%~-41.5%** (POSIX) / **12.0×** (RPO) | **1,000/1,000** `dm-log-writes` 크래시 리플레이 통과 |
| **베어메탈 `x86_64` Gen4 NVMe** | `4× dm-thin`: 213.3 TPS, DRAM 4배 | **455.2 TPS (2.13×)**, **P99 -73.7%**, **DRAM 4배 절감** | 정적 볼륨 분할보다 속도·지연·메모리 모두 우위 |
| **다중 SSD 간섭(Crosstalk) 차단** | 미샤딩 2-SSD: -50.9% 백그라운드 저하 | **-2.5% 이내** (256-슬롯 장치별 샤딩) | NVMe 포화가 독립된 SATA SSD에 영향을 주지 않음 |
| **30분 NVMe 장기 부하 & 슬롯 회수** | 보호 없음 정상상태: 137.7 TPS | **501,686 tx (1.95×)**, **10k/10k 슬롯 회수** | 슬랩 메모리 증가 **0%** (`io_kiocb=256 B`, `jh=128 B`) |

---

## 5. 포함된 6가지 프로그래밍 가능 eBPF 정책

| 정책 이름 | 소스 파일 | 언제 사용하나요? |
| :--- | :--- | :--- |
| **`meta_ext` (`TailGuard`)** | `meta_ext_tailguard.bpf.c` | 기본 Strict-POSIX 보호: Priority-0 DB는 지연 0 ms, 백그라운드는 15 ms 사전 병합. |
| **`meta_ext-Auto` (`AutoTailGuard`)** | `meta_ext_autotailguard.bpf.c` | **무튜닝(Zero-Tuning)** 자동 제어: 목표 P99(예: 12 ms)만 주면 1초 만에 자동 적응! |
| **`meta_ext-RPO` (`WearBudget`)** | `meta_ext_wearbudget.bpf.c` | 플래시 수명 보호: Strict-POSIX $G_{\text{coal}}$ 지역성 + 옵트인 Bounded-RPO 플러시 병합. |
| **`ElasticFair`** | `meta_ext_elasticfair.bpf.c` | 유휴 대역폭 재활용: 다른 컨테이너가 쉴 때 활성 컨테이너가 남은 대역폭을 자동 활용. |
| **`AppAware`** | `meta_ext_appaware.bpf.c` | **컨테이너 내부 격리**: 같은 컨테이너 안의 DB WAL 쓰기와 백그라운드 Compaction을 분리. |
| **`SyncShield`** | `meta_ext_syncshield.bpf.c` | 악의적·과도한 `sync(2)` / `syncfs(2)` 전역 플러시 DoS 폭풍 방어. |

---

## 6. 저장소 구조 및 5분 빠른 시작 (Quickstart)

```text
Warewell/
├── README.md                          # 지금 읽고 있는 한국어 입문 가이드 + 시각화
├── docs/
│   ├── index.html                     # 인터랙티브 트릴레마 시뮬레이터 & 벤치마크 탐색기
│   ├── DESIGN_WALKTHROUGH.md          # 학부생용 커널 수정 심층 해설 (한국어)
│   └── assets/                        # 실측 JSON 기반 고해상도 PNG 대시보드
├── Warewall-code/
│   ├── kernel/meta_ext_linux74.patch  # 리눅스 7.4.0 커널 패치 (45개 파일, +2,340 LOC)
│   ├── bpf/                           # 6종 Atomic eBPF struct_ops 정책 + 헬퍼 + CLI
│   └── scripts/                       # 자동화 벤치마크, Lockdep, dm-log-writes 검증 스크립트
├── Warewall-Paper/                    # SOSP '27 LaTeX 논문 소스 및 TikZ 그림
├── results/                           # ARM64 & x86_64 실측 JSON 원본 로그
└── Warewall-code/scripts/                   # 전체 아티팩트 재현 매뉴얼
```

### 빠른 실행 방법

```bash
# 1. 리눅스 7.4.0 커널 소스에 패치 적용 후 BTF 활성화 상태로 부팅
git apply Warewall-code/kernel/meta_ext_linux74.patch

# 2. 6종 eBPF 정책 및 제어 유틸리티(meta_ext_ctl) 빌드
cd Warewall-code/bpf
make

# 3. 무튜닝 자동 SLO 정책(meta_ext-Auto) 로드
sudo ./meta_ext_ctl attach meta_ext_autotailguard.bpf.o

# 4. 서비스 중단 없이 WearBudget 정책으로 라이브 핫스왑
sudo ./meta_ext_ctl update meta_ext_wearbudget.bpf.o

# 5. 실시간 커널 통계 확인
cat /sys/kernel/meta_ext/stats
```

전체 실험 재현 방법(12-경로 `CONFIG_PROVE_LOCKING=y` 검증 및 1,000회 `dm-log-writes` 크래시 리플레이 포함)은 [`Warewall-code/scripts/`](Warewall-code/scripts/)를 참고하세요.
