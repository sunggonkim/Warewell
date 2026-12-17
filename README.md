<div align="center">

# 🧱 WearWall

### **분리되지만 안 분리된 파일 쓰기: 엣지 컨테이너 환경의 공유 파일시스템 메타데이터 비용 격리**
*Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage*

[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%205%20%7C%20Linux%206.18-C51A4A?logo=raspberrypi&logoColor=white)](Warewall-code/)
[![Kernel Mod](https://img.shields.io/badge/Kernel%20Mod-Zero%20(eBPF%20%2B%20seccomp__unotify)-2563EB)](Warewall-code/src/wearwall_gate.c)
[![Paper](https://img.shields.io/badge/Paper-USENIX%20Draft%20(10p%20PDF)-EA580C?logo=latex&logoColor=white)](Warewall-Paper/main.pdf)
[![Style Check](https://img.shields.io/badge/Style%20Checker-0%20Findings-059669)](Warewall-Paper/scripts/check_style.py)
[![Experiments](https://img.shields.io/badge/Empirical%20Suites-Exp%20A--E%20Verified-7C3AED)](Warewall-code/results/REPORT.md)

[📄 논문 PDF 보기](Warewall-Paper/main.pdf) · [📐 아키텍처 문서](Warewall-code/docs/ARCHITECTURE.md) · [💻 구현 코드](Warewall-code/) · [📊 전체 실측 리포트](Warewall-code/results/REPORT.md)

</div>

---

## 🎯 핵심 문제: "논리적으로는 분리됐지만, 물리적으로는 안 분리된 파일 쓰기"

**Home Assistant Add-ons · `k3s` · Docker Compose · balenaOS** 같은 실제 엣지 리눅스 노드에서는 핵심 DB(`SQLite`), 상태 저장 애드온, MQTT 메시지 스풀, 로거가 **서로 다른 컨테이너·디렉터리·`cgroup v2` 제한** 아래 실행됩니다.

하지만 이 컨테이너들이 **단일 `ext4` 파티션과 단일 microSD/eMMC**를 공유하는 순간, 크래시 일관성(`fsync`/`rename`/`unlink`)을 보장하는 모든 파일 업데이트가 **전역 공유 저널 스레드(`jbd2`) 하나로 합쳐집니다.**

```mermaid
flowchart LR
    subgraph VFS["✅ 논리적 분리 (별도 컨테이너 · 디렉터리 · Mount NS)"]
        C1["🟢 Core SQLite DB<br/>WAL + fdatasync"]
        C2["🟠 Atomic JSON Add-on<br/>20.4 KB/s (write→fsync→rename→dir fsync)"]
        C3["🟠 MQTT Spool Add-on<br/>55.0 KB/s (create→fsync→unlink→dir fsync)"]
    end

    CG["🟦 cgroup v2 io.max<br/>데이터 페이지만 관측<br/>(AtomicJSON의 20.5%만 포착)"]
    JBD["🔴 공유 ext4 / jbd2 스레드<br/>root cgroup 실행 (무제한!)<br/>전역 저널 락 · 79.5% 회계 누수"]
    SD["💾 단일 microSD / eMMC (mmcblk0)<br/>~700 IOPS · 유한 P/E 수명<br/>687 GB/일 마모 + Core P99 3.4× 폭증"]

    C1 -->|"data"| CG
    C2 -->|"data (20.5%)"| CG
    CG -->|"accounted"| SD

    C1 -->|"fsync commit"| JBD
    C2 -->|"metadata/dir fsync (79.5%)"| JBD
    C3 -->|"metadata/unlink (77.9%)"| JBD
    JBD ==>|"unaccounted (655~687 GB/일!)"| SD
```

> **악성 해커의 공격이 아닙니다.** Home Assistant `.storage` JSON 저장이나 IoT MQTT 스풀처럼 **교과서적인 POSIX 크래시-세이프 코드**만으로도 하루 **655~687 GB**가 microSD에 쏟아지며, 그중 **77.9~79.5%가 `cgroup v2` 장부에서 증발**합니다.

<div align="center">
<table>
<tr>
<td align="center" width="50%">
<img src="docs/assets/fig1_intro_a.png" width="96%" alt="Real-App Accounting Leak"/><br/>
<sub><b>(a) 비악의적 실제 엣지 앱의 <code>jbd2</code> 회계 누수 (최대 79.5%)</b></sub>
</td>
<td align="center" width="50%">
<img src="docs/assets/fig1_intro_b.png" width="96%" alt="4-Container Edge Stack TPS"/><br/>
<sub><b>(b) 4-컨테이너 동시 실행 시 핵심 SQLite 처리량 회복 (+109%)</b></sub>
</td>
</tr>
</table>
</div>

---

## ⚡ 한눈에 보는 실측 성과 (Raspberry Pi 5 · Linux 6.18 · `mmcblk0`)

| 핵심 지표 | 기존 Linux 기본 (`none`) | 단순 `fsync` 제한 (`naive`) | `jbd2` 전역 제한 (`global`) | **🧱 WearWall (Ours)** | 개선 효과 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **다중 테넌트 귀속 오차 (MAE)** | 26.74 pp (최대 67.21) | — | 7.07 pp *(핸들 비례)* | **2.38 pp** | **11.2× 정확** |
| **현실 4-컨테이너 Core SQLite TPS** | 73.4 TPS *(22.7%)* | 40.0 TPS *(12.4%)* | 76.7 TPS *(23.7%)* | **153.2 TPS** | **+109% (2.09×)** |
| **현실 4-컨테이너 Core SQLite P99** | 25.13 ms | 36.01 ms | 21.74 ms | **14.11 ms** | **-43.9% 단축** |
| **시끄러운 애드온 2종 플래시 마모** | 4.82 MB/s | 2.15 MB/s | 4.15 MB/s | **1.22 MB/s** | **-74.7% 절감** |
| **정상 배경 로거 오탐(False Pacing)** | 0회 *(228 ops)* | **224회 오탐** | **143회 오탐** | **0회 *(254 ops, +11.4%)*** | **오탐 0건** |
| **고부하 메타데이터 마모 절감 (7종)** | 4.03~8.01 MB/s | — | — | **0.84~2.23 MB/s** | **-72.2% ~ -84.0%** |
| **단독 정상 SQLite 처리량 오버헤드** | 257.17 TPS *(Bare)* | — | — | **256.70 TPS** *(1.83 µs 훅)* | **0.18% (무시 가능)** |

---

## 🏗️ WearWall 3-Layer 아키텍처 (커널 무수정 · 교착 0)

메인라인 리눅스 eBPF 트레이스포인트/LSM은 커널 내부에서 임의로 `msleep()`을 호출할 수 없고, `jbd2`를 직접 막으면 전역 저널 락 때문에 **우선순위 역전(Priority Inversion)**이 발생합니다. `WearWall`은 **귀속(Layer 1)** · **진입 전 페이싱(Layer 2)** · **인과 제어기(Layer 3)**를 명확히 분리합니다.

<div align="center">
<img src="docs/assets/fig3_arch.png" width="92%" alt="WearWall 3-Layer Architecture"/>
</div>

```mermaid
sequenceDiagram
    autonumber
    participant Addon as 🟠 시끄러운 애드온 (AtomicJSON)
    participant Gate as 🧱 Layer 2: seccomp_unotify Gate
    participant Kernel as ⚙️ Linux 6.18 (ext4 / jbd2)
    participant Ctrl as 🧠 Layer 1+3: eBPF/Telemetry & Controller

    Note over Gate: read/write/stat/mmap은 커널 BPF에서 즉시 ALLOW (0% 오버헤드)
    Addon->>Gate: fsync() / renameat2() / unlinkat() 호출
    Gate->>Ctrl: 인과 비용 조회 (C_i = αH_i + βM_i + γS_i)
    alt 정상 컨테이너 (예산/버스트 이내)
        Ctrl-->>Gate: delay = 0 ms
        Gate-->>Kernel: SECCOMP_USER_NOTIF_FLAG_CONTINUE (평균 1.83 µs!)
    else 예산 초과 애드온 (지속적 메타데이터 폭주)
        Ctrl-->>Gate: delay = τ (최대 200 ms, 기아 방지)
        Note over Gate: ✅ 커널 진입 전(jbd2 락 0개!)에 해당 테넌트 스레드만 sleep
        Gate-->>Kernel: τ 대기 후 CONTINUE (옆 Core SQLite 영향 0!)
    end
    Kernel-->>Ctrl: 50 ms 주기 mmcblk0/stat + jbd2/info + /proc/pid/io 피드백
```

---

## 🔬 인터랙티브 실험 결과 탐색기 (클릭해서 펼쳐 보기)

<details open>
<summary><b>📊 Experiment E — 현실 비악의적 4-컨테이너 엣지 스택 (Home Assistant / k3s / MQTT 스풀)</b></summary>

<br/>

악성 코드 없이 **100% 실제 엣지 앱 패턴**만으로 검증했습니다 ([원본 JSON](Warewall-code/results/exp_e_results.json)).

<div align="center">
<img src="docs/assets/fig5_edge_stack.png" width="94%" alt="Experiment E: Realistic 4-Container Edge Stack"/>
</div>

- **핵심 SQLite (`ha_core_sqlite`):** 단독 `323.3 TPS (p99 7.31 ms)` → 기본 Linux `73.4 TPS (p99 25.13 ms)` → **`WearWall` `153.2 TPS (+109%, p99 14.11 ms)`**
- **정상 배경 로거 (`sensor_logger`):** `naive_fsync`(224회 오탐), `global_stall`(143회 오탐)과 달리 **`WearWall`은 0회 페이싱**, 오히려 `jbd2` 경합이 줄어 처리량이 **`228 → 254 ops (+11.4%)` 상승**
- **시끄러운 애드온 (`atomic_state_addon` + `mqtt_spool_addon`):** 합산 마모 **`4.82 → 1.22 MB/s (-74.7%)`**

</details>

<details>
<summary><b>🎯 Experiment A — 인과관계 귀속 모델 캘리브레이션 & 복합 트랜잭션 정확도 (MAE 2.38 pp)</b></summary>

<br/>

단독 Ground-Truth 7종 워크로드로 NNLS 캘리브레이션한 인과 모델 ([원본 JSON](Warewall-code/results/exp_a_results.json)):
$$C_i = 535.9\,H_i + 6734.5\,M_i + 7405.3\,S_i$$

<div align="center">
<img src="docs/assets/fig4_attribution.png" width="92%" alt="Experiment A: Attribution Accuracy"/>
</div>

| 귀속 방식 | 복합 트랜잭션 MAE (점유율 pp) | 최대 오차 (pp) | Linux 기본 대비 |
| :--- | ---: | ---: | ---: |
| Linux 기본 (`task_write_bytes`) | 26.74 pp | 67.21 pp | 1.0× |
| 단순 핸들 수 비례 배분 ($H_i$ 단독) | 7.07 pp | 17.80 pp | 3.8× |
| **WearWall 3요소 인과 모델 (Exact + Prop + Shared)** | **2.38 pp** | **7.99 pp** | **11.2×** |

</details>

<details>
<summary><b>🔋 Experiment B — 7종 워크로드 일반성 & 50 TBW microSD 추정 수명 연장 (3.6×~6.3×)</b></summary>

<br/>

동일한 단일 정책(`1.0 MB/s` 메타데이터 예산 + `512 KB` 버스트)으로 정상 앱과 고부하 메타데이터 앱을 동시 검증했습니다 ([원본 JSON](Warewall-code/results/exp_b_results.json)).

<div align="center">
<img src="docs/assets/fig6_workloads.png" width="92%" alt="Experiment B: 7-Workload Generality"/>
</div>

| 워크로드 | 성격 | 미보호 호스트 쓰기 (누수율) | WearWall 호스트 쓰기 | 마모 변화 | 처리량 변화 | 50 TBW 추정 수명 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `sqlite_wal` (80 Hz) | 정상 DB | 2.55 MB/s (36.5%) | 2.62 MB/s | -2.5% | **+0.6%** | 217d → 211d |
| `append_log` | 정상 로거 | 1.10 MB/s (27.9%) | 1.13 MB/s | -2.3% | **0.0%** | 501d → 488d |
| `ota_update` (1 MB×3) | 정상 버스트 | 1.56 MB/s (7.2%) | 1.51 MB/s | +0.6% | **-2.8%** | 354d → 365d |
| `lsm_compaction` | 컴팩션 | 6.67 MB/s (45.6%) | 4.14 MB/s | **-36.4%** | -36.9% | 83d → 133d |
| `small_files` | 고부하 스풀 | 8.01 MB/s (66.7%) | 2.23 MB/s | **-72.2%** | -72.2% | **69d → 247d (3.6×)** |
| `rename_heavy` | 디렉터리 폭주 | 5.32 MB/s (99.9%) | 0.84 MB/s | **-84.0%** | -85.0% | **104d → 655d (6.3×)** |
| `xattr_zero` | `0 B` 폭주 | 4.03 MB/s (99.9%) | 0.89 MB/s | **-77.8%** | -77.8% | **137d → 619d (4.5×)** |

</details>

<details>
<summary><b>🛡️ Experiment C & D — 극한 경합 · 4-프로세스 fork · 3중 동시 부하 · 0.18% 오버헤드 · 16 KB 병합</b></summary>

<br/>

<div align="center">
<img src="docs/assets/fig7_stress_coalesce.png" width="92%" alt="Experiment C & D: Stress Isolation and 16KB Coalescing"/>
</div>

- **극한 단일/다중 경합 ([exp_c_results.json](Warewall-code/results/exp_c_results.json)):**
  - `S1 (xattr_zero)`: SQLite `98.5 → 266.1 TPS` (`81.9%`, P99 `7.50 ms`), 폭주 테넌트 마모 `-86.6%`
  - `S3 (4-프로세스 fork)`: `seccomp` 자동 상속으로 자식 4개 합산 제어 → SQLite **`264.6 TPS` (`81.4%`, P99 `7.34 ms`)**, 마모 `-86.7%`
  - `D4 (3중 동시 경합)`: SQLite **`72.5 → 216.6 TPS` (+199%, 3.0×)**, P99 `22.59 → 12.25 ms`, 3개 테넌트 모두 기아 없음 (`zero_starvation=True`)
- **오버헤드 & 우회 차단 ([exp_d_results.json](Warewall-code/results/exp_d_results.json)):**
  - 3회 교차 반복 단독 SQLite WAL: Bare `257.17 TPS` vs WearWall `256.70 TPS` (**`0.18%` 오버헤드**, 훅 지연 평균 **`1.83 µs`**, P99 `2 µs`, CPU `1.14%`)
  - `io_uring_setup()` 우회 시도: 커널 BPF에서 즉시 **`-EPERM`** 차단
  - **16 KB 페이지 증폭 vs 병합 검증 (400 × 1-byte 쓰기):** 매 쓰기마다 `fsync` 시 `6.63 MB` (`16,015 B/fsync`), 400회 모아서 `fsync 1회` 시 **`73.7 KB` (-98.9%, 90× 절감)**

</details>

<details>
<summary><b>💬 핵심 Q&A (리뷰어가 가장 먼저 묻는 4가지)</b></summary>

<br/>

1. **Q. `log2ram`이나 Read-Only RootFS 쓰면 해결되지 않나요?**
   - 텍스트 로그는 RAM으로 뺄 수 있지만, `k3s`/Home Assistant의 **SQLite DB, POSIX atomic JSON 상태 저장(`.storage`), IoT MQTT store-and-forward 스풀**은 전원 차단 시 데이터 유실을 막기 위해 반드시 플래시에 `fsync()`해야 합니다. `WearWall`은 바로 이 **지속성이 필수인 상태 저장 컨테이너**의 공유 저널 비용을 격리합니다.
2. **Q. `jbd2` 자체에 `io.max`를 걸면 되지 않나요?**
   - `jbd2`는 파일시스템 전체에 하나뿐이며 커밋 시 전역 트랜잭션 락을 잡습니다. `jbd2`를 직접 지연시키면 옆의 정상 SQLite까지 함께 멈추는 **우선순위 역전**이 발생합니다 (`global_stall` 실험에서 SQLite가 `23.7%` TPS에 묶이고 정상 로거까지 143회 오탐 지연됨을 실증).
3. **Q. 메인라인 eBPF는 sleep을 못 하는데 어떻게 커널 수정 없이 페이싱하나요?**
   - `WearWall`은 역할을 명확히 분리했습니다. **Layer 1(eBPF CO-RE / 텔레메트리)**은 커널 안에서 관측·귀속만 수행하고, **Layer 2(`SECCOMP_RET_USER_NOTIF`)**가 커널 저널 락에 들어가기 *직전*에 테넌트별 독립 스레드에서 대기합니다. 일반 `read`/`write`는 커널 BPF에서 통과해 오버헤드가 `0.18%`에 불과합니다.
4. **Q. `/sys/block/mmcblk0/stat`이 실제 NAND P/E 마모와 완전히 같나요?**
   - 아닙니다. 호스트에서 디바이스로 내려간 **Host-Visible Block Writes**이며, microSD 내부 FTL의 GC/Wear-Leveling 때문에 실제 NAND 물리 마모는 이보다 더 큽니다($\text{WAF}_{\text{FTL}} \ge 1$). 따라서 본 논문의 50 TBW 수명 연장은 **보수적 하한선(lower bound)**입니다.

</details>

<details>
<summary><b>🚀 5분 만에 재현하기 (코드 빌드 · 실험 A~E · 논문 PDF & 스타일 검사)</b></summary>

<br/>

```bash
# 1) WearWall C 슈퍼바이저 & 워크로드 빌드
cd Warewall-code
make

# 2) 전체 실측 실험 실행 (Exp A -> B -> C -> D -> E -> REPORT.md 생성)
python3 experiments/exp_a_attribution.py
python3 experiments/exp_b_workloads.py
python3 experiments/exp_c_isolation.py
python3 experiments/exp_d_overhead_stability.py
python3 experiments/exp_e_realistic_edge.py
python3 experiments/generate_report.py

# 3) (선택) Root + BTF 환경에서 커널 eBPF CO-RE 오브젝트 빌드
make bpf

# 4) 논문 PDF 빌드 & 연구실 문체/문단 검사 (0 findings 확인)
cd ../Warewall-Paper
make figs && make
make check
```

</details>

---

## 📂 저장소 구조

```text
Warewell/
├── README.md                          # 인터랙티브 한글 프로젝트 메인 페이지
├── docs/assets/                       # 논문 벡터 PDF에서 렌더링한 고해상도 PNG 그래프 (8종)
├── Warewall-code/                     # 실구동 C 슈퍼바이저 + eBPF CO-RE + 실험 A~E
│   ├── Makefile
│   ├── README.md                      # 코드 상세 가이드 (한글)
│   ├── docs/ARCHITECTURE.md           # 3-Layer 아키텍처 & 인과 모델 설계서
│   ├── bpf/
│   │   ├── wearwall_common.h          # BPF 맵 & Ringbuf 이벤트 구조체
│   │   └── wearwall_attrib.bpf.c      # Linux 6.18 eBPF CO-RE (jbd2/ext4/block)
│   ├── src/
│   │   ├── wearwall_gate.c            # SECCOMP_RET_USER_NOTIF 다중 테넌트 슈퍼바이저 (596 LOC)
│   │   └── workloads.c                # 현실 엣지/고부하 14종 워크로드 드라이버 (487 LOC)
│   ├── bench/sqlite_victim.py         # Stock SQLite 3.46 WAL/DELETE 벤치마크
│   ├── experiments/                   # Exp A~E 자동화 및 리포트 생성 스크립트
│   └── results/                       # exp_{a..e}_results.json & REPORT.md
└── Warewall-Paper/                    # USENIX 포맷 LaTeX 논문 (STATOR/HITO 구조·스타일 준수)
    ├── Makefile                       # make / make figs / make check
    ├── usenix.sty                     # USENIX 2-column 스타일
    ├── main.tex & main.pdf            # 10페이지 컴파일 완료 PDF
    ├── 1.Introduction.tex ~ 7.Discussion.tex & paper.bib
    ├── Figures/                       # 8종 벡터 TikZ/PGFPlots PDF + src/*.tex
    └── scripts/                       # check_style.py (0 findings) & paragraph_stats.py
```
