<div align="center">

# 🧱 WearWall

### **분리되지만 안 분리된 파일 쓰기: 엣지 컨테이너 환경의 공유 파일시스템 메타데이터 비용 격리**
*Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage*

[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%205%20%7C%20Linux%206.18-C51A4A?logo=raspberrypi&logoColor=white)](Warewall-code/)
[![Kernel Mod](https://img.shields.io/badge/Kernel%20Mod-Zero%20(MAP--RLS%20%2B%20OCI%20seccomp__unotify)-2563EB)](Warewall-code/src/wearwall_gate.c)
[![Paper](https://img.shields.io/badge/Paper-USENIX%20FAST%20Format%20(12.0p%20Body)-EA580C?logo=latex&logoColor=white)](Warewall-Paper/main.pdf)
[![Style Check](https://img.shields.io/badge/Style%20Checker-0%20Findings-059669)](Warewall-Paper/scripts/check_style.py)
[![Experiments](https://img.shields.io/badge/v3%20Hardware%20Suites-300s%20%2B%20Real%20Docker%20overlay2-7C3AED)](Warewall-code/results/REPORT.md)

[📄 논문 PDF 보기 (12.0p 본문 + 참고문헌)](Warewall-Paper/main.pdf) · [📐 v3 아키텍처 문서](Warewall-code/docs/ARCHITECTURE.md) · [💻 구현 코드](Warewall-code/) · [📊 전체 v3 실측 리포트](Warewall-code/results/REPORT.md)

</div>

---

## 🎯 핵심 문제: "논리적으로는 분리됐지만, 물리적으로는 안 분리된 파일 쓰기"

**Home Assistant Add-ons · `k3s` · Docker Compose · balenaOS** 같은 관리형 엣지 리눅스 노드에서는 핵심 DB(`SQLite`), 상태 저장 애드온, MQTT 메시지 스풀, 센서 로거가 **서로 다른 컨테이너 · 디렉터리 · 마운트 네임스페이스 · `cgroup v2` 제한** 아래 실행됩니다.

하지만 이 컨테이너들이 **단일 `ext4` 파티션과 단일 microSD/eMMC(본 테스트베드: Samsung `EE4S5` 256 GB)**를 공유하는 순간, 크래시 일관성(`openat(O_CREAT)` / `fsync` / `renameat2` / `unlinkat`)을 보장하는 모든 파일 업데이트가 **루트 cgroup에서 실행되는 전역 공유 저널 스레드(`jbd2`) 하나로 합쳐집니다.**

```mermaid
flowchart LR
    subgraph VFS["✅ 논리적 분리 (별도 Docker 컨테이너 · overlay2 · Mount NS)"]
        C1["🟢 Home Assistant SQLite DB<br/>WAL + fdatasync"]
        C2["🟠 Atomic JSON Add-on<br/>20.4 KiB/s (O_CREAT→fsync→rename→dir fsync)"]
        C3["🟠 MQTT Spool Add-on<br/>55.0 KiB/s (O_CREAT→fsync→unlink→dir fsync)"]
    end

    CG["🟦 cgroup v2 io.max (--device-write-bps)<br/>1단계: RPi OS 기본 cgroup_disable=memory → io.stat 172 KiB 누수<br/>2단계: memcg 활성화 시에도 데이터(20.5%)만 제한 → 4.8× 누수"]
    JBD["🔴 공유 ext4 / jbd2 스레드<br/>root cgroup 실행 (무제한!)<br/>전역 저널 락 · 79.5% 회계 누수"]
    SD["💾 단일 microSD / eMMC (Samsung EE4S5)<br/>~700 IOPS · 유한 P/E 수명<br/>687 GiB/일 마모 + Core P99 2.1×~3.3× 폭증"]

    C1 -->|"data"| CG
    C2 -->|"data (20.5%)"| CG
    CG -->|"accounted"| SD

    C1 -->|"fsync commit"| JBD
    C2 -->|"metadata/dir fsync (79.5%)"| JBD
    C3 -->|"metadata/unlink (77.9%)"| JBD
    JBD ==>|"unaccounted (657~687 GiB/일!)"| SD
```

> **악성 해커의 공격이 아닙니다.** 2021년 **Tesla MCU1 134,951대 리콜(NHTSA 21V-035)** 이나 Home Assistant microSD 조기 마모처럼, **교과서적인 POSIX 크래시-세이프 코드**만으로도 하루 **657~687 GiB**가 microSD에 쏟아지며 그중 **77.9~79.5%가 `cgroup v2` 회계에서 증발**합니다. 더욱이 Raspberry Pi OS Linux 6.18 기본 부팅(`cgroup_disable=memory`)에서는 실제 Docker `--device-write-bps`가 `io.stat`에 고작 `172 KiB`만 기록하고 `7.95 MiB/s`를 흘려보내며, `memcg`가 켜져도 **`4.79×~4.82×`가 `jbd2`로 누수**됩니다(**2단계 `io.max` 역설**).

<div align="center">
<table>
<tr>
<td align="center" width="50%">
<img src="docs/assets/fig1_intro_a.png" width="96%" alt="Real-App Accounting Leak"/><br/>
<sub><b>(a) 비악의적 실제 엣지 앱의 <code>jbd2</code> 회계 누수 (최대 79.5%)</b></sub>
</td>
<td align="center" width="50%">
<img src="docs/assets/fig1_intro_b.png" width="96%" alt="4-Container Edge Stack TPS (5-Trial CI)"/><br/>
<sub><b>(b) 통일 Warm-WAL 5회 교차 Core SQLite 회복 (2.27× / 5분 2.42×)</b></sub>
</td>
</tr>
</table>
</div>

---

## ⚡ 한눈에 보는 v3 실측 성과 (Raspberry Pi 5 · Linux 6.18 · Samsung `EE4S5`)

> 모든 속도는 엄격한 **IEC 이진 단위**(`KiB/s`, `MiB/s`, `GiB/day`), 50 TBW 수명은 제조사 십진 기준($50\times 10^{12}$ B)으로 통일했습니다. 모든 실험은 `root`/`CAP_BPF` 없이 순정 Raspberry Pi OS에서 실측되었습니다.

| 핵심 지표 | Linux 기본 (`none`) | 데이터 `io.max` (`real` / `data_only`) | 오픈루프 (`WW-Open`) | **🧱 WearWall v3 (MAP-RLS + OCI)** | 개선 효과 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **비순환 OOS 귀속 / 양방향 Shapley** | 51.70 pp / 45.85 pp | — | 4.36 pp | **4.53 pp OOS · 1.83 pp vs. Shapley** | **11.4× / 25.1× 정확** |
| **대칭 타이트 쿼터 오염 방지 (`1.2 MiB/s` 양측)** | Atomic 7.03 MiB/s / P99 12.08 ms | — | Scalar EWMA P99 12.99 ms | **Atomic 1.31 MiB/s (-81.4%) · SQLite 99.6% TPS / P99 7.16 ms** | **상호 오염 0 · P99 -40.7%** |
| **60초 정상상태 애드온 마모 (목표 `700 KiB/s`)** | 4,328.7 KiB/s *(6.18×)* | 3,373.8 KiB/s *(4.82×)* | 763.7 KiB/s *(+9.1%, 초기 4,647)* | **699.4 KiB/s** *(99.9% 정확!)* | **쿼터 오차 0.1%** |
| **300초(5분, 2.2 GiB) 연속 내구성** | 4,576.8 KiB/s · 185.3 TPS | — | — | **702.4 KiB/s (1.003×) · 448.6 TPS · RSS 13.1 MiB 고정** | **2.42× TPS · 99.7% 정확** |
| **5회 교차 10초 CI (60초와 `0.97×–1.01×` 일치)** | 194.4 ± 1.5 TPS / 9.96 ms | 257.6 ± 7.1 TPS / 4.79× 누수 | 828.9 KiB/s *(+18.4% 누수)* | **442.2 ± 12.5 TPS / 7.74 ms** | **2.27× TPS · 부호 역전 0** |
| **실구동 Docker 26.1.5 `overlay2` 4컨테이너** | HA 97.7 TPS / P99 20.07 ms | `--device-write-bps`: **99.5 TPS / `io.stat` 172 KiB!** | — | **HA 196.8 TPS / P99 11.21 ms (0 Logger 오탐)** | **2.01× TPS · P99 -44.1% (-52.2% vs `io.max`)** |
| **실제 Docker `overlay2` `copy_up`+whiteout** | 6,948.5 KiB/s *(1,787 tx)* | — | — | **726.0 KiB/s *(113 tx)*** | **-89.6% 마모 (-93.7% tx)** |
| **고부하 5종 마모 절감 (50 TBW 수명)** | 4.23~7.85 MiB/s *(70~131일)* | 4.11~7.73 MiB/s *(실패)* | — | **1.60~1.66 MiB/s** *(332~345일)* | **-60.6%~-79.0% (최대 4.8×)** |
| **30초 탄력적 여유 차용 (유휴 시 SQLite)** | — | — | 56.6 TPS *(고정 캡)* | **117.7 TPS** *(P50 9.31 → 1.68 ms)* | **+108.1% 처리량** |
| **8종 우회 벡터 + `SIGURG` + 멀티스레드 HoL** | 3.0~8.2 MiB/s 무방비 | 100% 뚫림 | — | **-88.4%~-99.84% / `0 EINTR` / `0 HoL`** | **전 경로 봉쇄** |
| **정직한 Tracee RTT (`/dev/shm` tmpfs)** | 0.67~1.19 µs *(Bare)* | — | — | **Fast-path 0.00 µs · Trapped 7.28 µs P50 (10.42 µs avg)** | **microSD 대비 0.34% · E2E 동등** |

---

## 🏗️ WearWall v3 3-Layer 폐루프 아키텍처 (커널 무수정 · OCI 스택 호환 · 교착 0)

메인라인 eBPF 트레이스포인트는 커널 내부에서 안전하게 sleep할 수 없고, `jbd2`를 직접 막으면 **우선순위 역전(Priority Inversion)**이 발생합니다. `WearWall`은 **관측 + ARM64 16 KiB Folio De-inflation (Layer 1)** · **비동기 진입 전 게이트 + OCI `--daemon-sock` (Layer 2)** · **Prior-Anchored Bounded MAP-RLS 제어기 (Layer 3)**를 분리합니다.

<div align="center">
<img src="docs/assets/fig3_arch.png" width="92%" alt="WearWall v3 3-Layer Closed-Loop Architecture"/>
</div>

```mermaid
sequenceDiagram
    autonumber
    participant Addon as 🟠 Docker overlay2 애드온 (wearwall_shim + OCI seccomp)
    participant Gate as 🧱 Layer 2: Host --daemon-sock (epoll+timerfd)
    participant Kernel as ⚙️ Stock Linux 6.18 (ext4 / jbd2 / 16 KiB pages)
    participant Ctrl as 🧠 Layer 1+3: Folio De-inflation + MAP-RLS

    Note over Gate: read/write/openat(O_RDONLY)은 커널 BPF에서 즉시 ALLOW (0.00 µs)
    Note over Gate: AUDIT_ARCH_AARCH64 + openat/openat2(CREAT|SYNC), pwritev2, msync, sync_file_range 차단
    Addon->>Gate: 메타데이터/동기 syscall 진입 (WAIT_KILLABLE_RECV → 0 EINTR)
    Gate->>Ctrl: MAP-RLS 보정 비용 λ_i · C_hat_op 차감
    alt 쿼터/버스트 이내
        Ctrl-->>Gate: 즉시 허용
        Gate-->>Kernel: CONTINUE (Tracee P50 7.28 µs, 내부 1.64 µs)
    else 쿼터 초과 (지속 폭주)
        Ctrl-->>Gate: wake_ns = now + min(τ_max, debt / Q_eff)
        Note over Gate: ✅ 커널 락 0개 상태에서 min-heap에 비동기 등록 (타 스레드 HoL 0!)
        Gate-->>Kernel: timerfd 만료 후 CONTINUE (옆 Home Assistant SQLite 영향 0)
    end
    Kernel-->>Ctrl: 50 ms 주기 mmcblk0 + jbd2 + /proc/io + 16 KiB Folio 보정 (권한 모드: CO-RE + lsm/uring_allowed)
    Ctrl-->>Gate: Prior-Anchored MAP-RLS λ_i 갱신 + 정확 잔차 부채(-Δ_err) 정산 + 탄력적 여유 배분
```

---

## 🔬 인터랙티브 v3 실험 결과 탐색기 (클릭해서 펼쳐 보기)

<details open>
<summary><b>📈 Exp v3-B & v3-E — 통일 Warm-WAL 60초 정상상태 · 5회 CI(`0.97×–1.01×` 일치) · 300초(5분, 2.2 GiB) 연속 내구성</b></summary>

<br/>

1,050-frame SQLite WAL 사전 워밍업과 **ARM64 16 KiB folio `/proc/io` 보정**(`2.51×` 과다계상 교정)을 적용해, **10초 5회 CI · 60초 정상상태(`dirty_expire=30s` 초과) · 300초(5분, 2.20 GiB)** 세 시간 축 전체에서 완벽한 정합성(`0.97×–1.01×`)을 달성했습니다 ([v3-B JSON](Warewall-code/results/exp_v3_b_unified_steadystate.json), [v3-E JSON](Warewall-code/results/exp_v3_e_300s_endurance.json)).

<div align="center">
<img src="docs/assets/fig5_steadystate_60s.png" width="94%" alt="Exp v3-B/E: 60s Steady-State and 300s 5-Minute Endurance"/>
</div>

- **60초 정상상태 (`700 KiB/s` 목표):** `none` `4,328.7 KiB/s` (`6.18×`), `data_only_iomax` `3,373.8 KiB/s` (`4.82×`), `wearwall_open` `763.7 KiB/s` (`+9.1%` 누수, 초기 `t=1s` `4,647 KiB/s` 스파이크) → **`WearWall` `699.4 KiB/s` (99.9% 정확!, $\lambda=1.10/1.05$ 균형 수렴)**, Core SQLite **`186.2 → 446.5 TPS` (2.40×)**, `SensorLogger` **`+19.3%` 향상** (`2`회 초기 페이싱).
- **300초(5분, 2.20 GiB, 10× `dirty_expire` 사이클):** `none`은 `4,576.8 KiB/s` (`6.54×`, 총 `2.195 GiB`)를 태우며 Core SQLite를 `185.3 TPS`로 묶는 반면, **`WearWall`은 5분 내내 `702.4 KiB/s` (`1.003×`, 99.7% 정확, 총 `1.642 GiB`)로 일직선 고정**, Core SQLite **`448.6 TPS` (2.42×)**, P99 **`7.59 ms` (-22.7%)**, `SensorLogger` **`+26.3%`** (`13,379 ops`, 2회 초기 페이싱 `0.015%`), 슈퍼바이저 RSS **`13.1 MiB` 무누수 고정** · CPU **`3.02%`**.

</details>

<details open>
<summary><b>🐳 Exp v3-C — 실구동 Docker 26.1.5 <code>overlay2</code> 4컨테이너 (Home Assistant + Mosquitto) & 실제 <code>--device-write-bps</code> · <code>copy_up</code></b></summary>

<br/>

단순 `fork()` 하니스를 넘어 실제 프로덕션 Docker 26.1.5 (`overlay2`, `runc` 1.1.15) 컨테이너 4대(`ghcr.io/home-assistant/home-assistant:stable` SQLite 3.53.2 + `eclipse-mosquitto:latest` 3대)를 호스트 `wearwall_gate --daemon-sock`과 중첩 OCI seccomp(`config/oci_stackable_seccomp.json`)로 직접 격리했습니다 ([원본 JSON](Warewall-code/results/exp_v3_c_docker_overlay2.json)).

| Docker `overlay2` 구성 (15초) | HA SQLite 3.53 TPS | Core P99 (ms) | 전체 microSD (MiB/s) | 핵심 관측 |
| :--- | ---: | ---: | ---: | :--- |
| `docker_alone` (HA 단독) | 258.9 TPS | 7.11 ms | 4.93 MiB/s | 단독 기준선 |
| `docker_default` (4컨테이너 무방비) | 97.7 TPS | 20.07 ms | 8.38 MiB/s | 처리량 -62.3%, P99 2.82× 폭증 |
| `docker_real_iomax` (`--device-write-bps 358400`) | 99.5 TPS | 23.44 ms | 7.95 MiB/s | **`io.stat`에 고작 `172 KiB` 기록 (`cgroup_disable=memory`) — 완전 실패!** |
| **`docker_wearwall` (OCI 중첩 데몬)** | **196.8 TPS** | **11.21 ms** | **5.62 MiB/s** | **2.01× TPS, P99 -44.1% (-52.2% vs `io.max`), SensorLogger 0회 오탐** |

- **실제 Docker `overlay2` 하부 레이어 `copy_up` + whiteout 삭제 (`350 KiB/s` 캡):** `6,948.5 → 726.0 KiB/s` (**`-89.6%`**), `jbd2` 트랜잭션 `1,787 → 113` (**`-93.7%`**).

</details>

<details>
<summary><b>🎯 Exp v2-A & v3-A — 비순환 OOS 귀속 · 양방향 Shapley 경계 (`1.83 pp`) · 대칭 타이트 쿼터 오염 방지</b></summary>

<br/>

5종 합성 프리미티브로만 사전 모델($\alpha=2{,}094.9$, $\beta=4{,}234.7$, $\gamma=5{,}955.4$ B)을 학습하고, 학습에 미포함된 실제 앱을 검증했습니다 ([v2-A JSON](Warewall-code/results/exp_v2_a_attribution.json), [v3-A JSON](Warewall-code/results/exp_v3_a_rls_subadd.json)).

<div align="center">
<img src="docs/assets/fig4_attribution.png" width="92%" alt="Exp v2-A: Non-Circular OOS Attribution"/>
</div>

- **비순환 OOS MAE:** Linux 기본 `51.70 ± 16.24 pp` → 핸들 비례 `7.58 pp` → **`WearWall` `4.53 ± 3.16 pp` (`11.4×` 정확)** (미학습 `AtomicJSON` `1.86 pp`, `MQTTSpool` `2.01 pp`, `RenameHeavy` `0.51 pp`).
- **양방향 앵커 스왑 하위 가법성 & 정확 Shapley (`AtomicJSON 25 Hz` + Warm `SQLite 60 Hz`, 3×8초):** 하위 가법성 비율 **`0.975`** (2.5% 복합 배칭 할인), Forward GT `63.1%` / Reverse GT `65.7%` → **정확 Shapley `64.4% ± 1.3 pp`**. 16 KiB folio 보정 적용 `WearWall`은 **`62.6%` (`1.83 pp` 오차)**인 반면 Linux 기본은 `18.6%` (`45.85 pp` 오차, **`25.1×` 열위**).
- **대칭 타이트 쿼터 오염 방지 (`AtomicJSON` · Warm `SQLite` 양쪽 모두 `1.2 MiB/s` 동일 상한, `t=0` 동시 시작, 3×15초):**
  - 무보호 `none`: `AtomicJSON` `7.03 MiB/s`, `SQLite` `49.4 TPS` (P99 `12.08 ms`)
  - 단순 스칼라 EWMA(`v2_scalar_ewma`): `SQLite` P99 `12.99 ms` (오염/지연)
  - **Prior-Anchored MAP-RLS (`v3_bounded_rls`):** `AtomicJSON` **`1.31 MiB/s` (`-81.4%`, $\lambda=1.42$)**, 정상 `SQLite` **`49.2 TPS` (`99.6%` 유지)** 및 P99 **`7.16 ms` (`-40.7%` 단축)**.

</details>

<details>
<summary><b>🔋 Exp v2-C — 8종 워크로드 일반성 (`io.max` 비교) & 30초 탄력적 여유 차용 (+108% TPS)</b></summary>

<br/>

3회 반복 평균(`1.50 MiB/s` 캡 + `1.0 MiB` 버스트 → 6초 상한 `1.67 MiB/s`)으로 8종 워크로드를 비교하고, 30초 내구성 기반 **탄력적 여유 차용(Elastic Slack Borrowing)**을 검증했습니다 ([원본 JSON](Warewall-code/results/exp_v2_c_workloads_wc.json)).

<div align="center">
<img src="docs/assets/fig6_workloads_wc.png" width="94%" alt="Exp v2-C: 8 Workloads and Elastic Slack Borrowing"/>
</div>

| 워크로드 | 구분 | `None` (MiB/s) | `Data-Only io.max` (MiB/s) | **WearWall (MiB/s)** | 마모 변화 | 처리량 변화 | 50 TBW 추정 수명 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SQLite 50 Hz` | 정상 DB | 1.67 | 1.67 | **1.71** | +2.0% | -2.5% | 330 → 324일 |
| `AppendLog` | 정상 로거 | 1.13 | 1.12 | **1.12** | -0.7% | +0.1% | 489 → 492일 |
| `OTA Update` | 정상 버스트 | 1.54 | 1.55 | **1.53** | -0.5% | **0.0%** | 359 → 361일 |
| `LSM Compact.` | 고부하 | 6.73 | 4.11 | **1.60** | **-76.2%** | -75.7% | **82 → 345일 (4.2×)** |
| `AtomicJSON` | 고부하 | 7.81 | **7.73 (실패)** | **1.65** | **-78.8%** | -78.8% | **71 → 334일 (4.7×)** |
| `SmallFiles` | 고부하 | 7.85 | 5.98 | **1.65** | **-79.0%** | -78.2% | **70 → 334일 (4.8×)** |
| `RenameHeavy` | 메타데이터 | 5.38 | **5.35 (실패)** | **1.66** | **-69.1%** | -71.2% | **103 → 332일 (3.2×)** |
| `ZeroXattr` | 메타데이터 | 4.23 | **4.32 (실패)** | **1.66** | **-60.6%** | -60.9% | **131 → 332일 (2.5×)** |

- **30초 탄력적 여유 차용 (`R_dev = 3.0 MiB/s`):** 애드온 유휴 구간에서 SQLite가 여유 쿼터를 자동 차용해 **`56.6 → 117.7 TPS (+108.1%)`**, P50 **`9.31 → 1.68 ms`**(5.6× 단축)를 달성합니다.

</details>

<details>
<summary><b>🛡️ Exp v2-D & v3-D — 8종 우회 전면 차단 · `SIGURG` 0 `EINTR` · HoL 0 · 정직한 Tracee RTT · 16 KiB 병합</b></summary>

<br/>

<div align="center">
<img src="docs/assets/fig7_bypass_coalesce.png" width="92%" alt="Exp v3-D: Bypass Hardening and 16 KiB Coalescing"/><br/><br/>
<img src="docs/assets/fig8_sensitivity.png" width="92%" alt="Exp v2-D: Parameter Sensitivity Sweeps"/>
</div>

- **8종 우회 벡터 전면 차단 (`350 KiB/s` 캡, [v2-D JSON](Warewall-code/results/exp_v2_d_hardening_overhead_sens.json), [v3-D JSON](Warewall-code/results/exp_v3_d_extra_bypasses.json)):**
  - 단일 오픈 `openat(O_SYNC)` (`o_sync_opens=1`) + 무한 `pwrite()`: `3,771.8 → 145.2 KiB/s` (**`-96.2%`**, 유저스페이스 경계 안전망 30펄스)
  - `pwritev2(RWF_SYNC)`: `3,821.8 → 340.5 KiB/s` (**`-91.1%`**)
  - `msync(MS_SYNC)`: `8,218.1 → 353.9 KiB/s` (**`-95.7%`**)
  - `sync_file_range()` 루프: `3,001.6 → 347.2 KiB/s` (**`-88.4%`**, 356회 페이싱)
  - 단명(`15 ms` 미만) `fork()` 스톰 (50 ms `/proc` 폴링 회피 시도): `6,583.4 → 347.9 KiB/s` (**`-94.7%`**, 목표의 `99.4%`)
  - `4× fork()` xattr 팬아웃: `4,209.4 → 366.4 KiB/s` (**`-91.3%`**)
  - `openat(O_CREAT)` inode 폭풍: `199,323 → 326 ops` (**`-99.84%`**)
  - `io_uring_setup()`: 커널 BPF에서 **`-1 (EPERM)`** 차단 (권한 모드 Linux 6.18은 메인라인 `SEC("lsm/uring_allowed")`)
- **프로덕션 안전성 & 정직한 Tracee-Side RTT (`/dev/shm` tmpfs):**
  - 100 Hz `SIGURG` (`48`회 전달): **`0 EINTR`** (`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`) · 2-스레드 HoL: Light 스레드 Max **`27.0 ms`** (`0`건 HoL).
  - Fast-path `openat(O_RDONLY)`: **`0.00 µs` 패널티** · Trapped `ftruncate`: **`7.28 µs` P50** (`10.42 µs` avg, 슈퍼바이저 내부 `1.64 µs`) · 5회 E2E SQLite: `316.6 ± 9.4` vs `327.6 ± 12.2 TPS` (통계적 동등, CPU `1.14%`).
  - 16 KiB 병합: 400×16 B 덮어쓰기 시 `6,468 → 76 KiB` (**`-98.8%`, `85.1×` 절감**).

</details>

<details>
<summary><b>💬 핵심 Q&A (USENIX FAST 리뷰어가 묻는 6가지)</b></summary>

<br/>

1. **Q. `AtomicJSON`도 데이터 쓰기가 20.5% 있는데, 그냥 Docker `--device-write-bps`(`cgroup v2 io.max`)를 걸면 막히지 않나요?**
   - **2단계 역설로 실패합니다.** (1) 순정 Raspberry Pi OS Linux 6.18은 `cgroup_disable=memory`로 부팅해 실제 Docker `--device-write-bps 358400`이 `io.stat`에 고작 `172 KiB`만 기록하고 `7.95 MiB/s`를 흘려보냅니다. (2) `memcg`를 켜더라도(`data_only_iomax`) `jbd2` 메타데이터가 우회해 **`4.79×~4.82×`**가 누수되며, 메타데이터 전용 워크로드(`RenameHeavy`/`ZeroXattr`)는 `100%` 뚫립니다.
2. **Q. 비특권 모드에서 단일 잔차 $\Delta B_{\text{unacc}}$만으로 여러 동시 테넌트의 $\lambda_i$를 어떻게 식별하나요?**
   - 단순 스칼라 EWMA는 모든 활성 테넌트에 동일 배율 $S$가 곱해져 수학적으로 비식별(unidentifiable)하고 상호 오염을 일으킵니다. `WearWall` v3는 50 ms 시계열 버스트 변동을 활용하는 **Prior-Anchored Bounded MAP-RLS**를 적용해 대칭 타이트 쿼터(`1.2 MiB/s` 양측)에서도 `AtomicJSON`만 `-81.4%` 억제하고 정상 SQLite는 `99.6%` 유지(P99 `-40.7%`)합니다.
3. **Q. eBPF 트레이서(`wearwall_attrib.bpf.c`)는 Linux 6.18 메인라인에 실제로 유효한가요?**
   - **네, 100% 메인라인 API만 사용합니다.** Linux 6.18에는 개별 SQE LSM 훅이 없고 `uring_override_creds`, `uring_sqpoll`, `uring_cmd`, `uring_allowed` 4종만 존재합니다. `wearwall_attrib.bpf.c`는 `jbd2_handle_stats` 등 표준 트레이스포인트와 메인라인 `SEC("lsm/uring_allowed")`만 사용하며, 순정 RPi OS(`CONFIG_BPF_LSM`/BTF 비활성)에서는 비특권 50 ms 백엔드 + BPF `io_uring_setup -EPERM`으로 전 실험을 실측했습니다. 향후 Linux 7.0의 `io_uring_register_bpf_filter_task`로 SQE 단위 선별 차단이 가능합니다.
4. **Q. 10.42 µs Tracee RTT 오버헤드가 고속 데이터센터 NVMe SSD에서도 괜찮나요?**
   - **명확히 범위를 한정합니다.** microSD/eMMC 동기 커밋(`1,500~7,200 µs`, 평균 `3.05 ms`) 대비 `10.42 µs`는 **`0.34%`**에 불과해 E2E 오버헤드가 통계적으로 0입니다. 반면 `50 µs`급 데이터센터 NVMe에서는 `20.8%` 지연이 되므로, `WearWall`은 **엣지 microSD/eMMC 스토리지 전용**으로 설계되었으며 NVMe 환경은 향후 sleepable 커널 BPF 훅 이전을 논의합니다.
5. **Q. 왜 v2에서 10초 CI와 60초 정상상태 수치가 달랐고, v3에서 어떻게 일치시켰나요?**
   - 콜드 `-wal` 확장 구간(초반 1,000-frame)과 ARM64 16 KiB 페이지 `/proc/io` `2.51×` 과다계상이 원인이었습니다. v3에서는 1,050-frame 사전 워밍업과 16 KiB folio de-inflation을 도입해 **10초 CI · 60초 · 300초(5분) 전 구간에서 `0.97×–1.01×` 완전 정합성**을 달성했습니다.
6. **Q. `ext4 fast_commit`, 컨테이너별 loopback `ext4`, `F2FS`는 대안이 되나요?**
   - `fast_commit`은 xattr(`EXT4_FC_REASON_XATTR`)·복잡한 rename 시 전체 `jbd2` 커밋으로 복귀하며 테넌트별 쿼터가 없습니다. 컨테이너별 loopback/`dm-thin`은 이중 저널링과 4~8 GiB 보드의 이중 페이지 캐시 압박을 부르며, 4 KiB `F2FS` 이미지는 RPi 5 기본 16 KiB 커널에서 마운트가 실패합니다.

</details>

<details>
<summary><b>🚀 재현 가이드 (코드 빌드 · FAST급 v3 실험 · 12.0쪽 논문 PDF & 스타일 검사)</b></summary>

<br/>

```bash
# 1) WearWall v3 바이너리 4종 빌드 (0 warnings)
cd Warewall-code
make

# 2) FAST급 v3 전체 실측 실행 + REPORT.md 재생성
python3 experiments/exp_v3_a_rls_and_subadd.py
python3 experiments/exp_v3_b_unified_steadystate.py
python3 experiments/exp_v3_e_300s_endurance.py
python3 experiments/exp_v3_c_real_docker_overlay2.py
python3 experiments/exp_v3_d_extra_bypasses.py
python3 experiments/generate_report.py

# 3) 12.0쪽 USENIX FAST 논문 PDF 빌드 & 문체 검사 (0 findings 확인)
cd ../Warewall-Paper
make figs && make
make check
```

</details>

---

## 📂 저장소 구조

```text
Warewell/
├── README.md                          # 인터랙티브 한글 프로젝트 메인 페이지 (v3 전면 반영)
├── docs/assets/                       # 논문 벡터 PDF에서 렌더링한 200-DPI PNG 그래프 (9종)
├── Warewall-code/                     # 실구동 v3 C 슈퍼바이저 + OCI shim + eBPF CO-RE + v3 실험
│   ├── Makefile
│   ├── README.md                      # 코드 상세 가이드 (한글)
│   ├── config/
│   │   └── oci_stackable_seccomp.json # Docker/runc 중첩 가능 OCI seccomp 프로파일
│   ├── docs/ARCHITECTURE.md           # 3-Layer MAP-RLS 폐루프 & OCI 통합 설계서
│   ├── bpf/
│   │   ├── wearwall_common.h          # BPF 맵 & Ringbuf 이벤트 구조체
│   │   └── wearwall_attrib.bpf.c      # Linux 6.18 eBPF CO-RE (jbd2/ext4/block) + lsm/uring_allowed (296 LOC)
│   ├── src/
│   │   ├── wearwall_gate.c            # Async epoll+timerfd + MAP-RLS + OCI --daemon-sock (1,460 LOC)
│   │   ├── wearwall_shim.c            # 정적 OCI 컨테이너 진입점 심 (145 LOC)
│   │   └── workloads.c                # 엣지 앱 · 8종 우회 · Docker copy_up · RTT 드라이버 (1,040 LOC)
│   ├── bench/sqlite_victim.py         # Stock SQLite WAL/DELETE 드라이버 (1,050-frame pre-warm)
│   ├── experiments/                   # exp_v2_{a,c,d}, exp_v3_{a,b,c,d,e} & generate_report.py
│   └── results/                       # exp_v3_*.json, ts_v3_{60s,300s}_*.csv, REPORT.md
└── Warewall-Paper/                    # 12.0쪽 본문 USENIX FAST Long Paper (이중맹검 100% 준수)
    ├── Makefile                       # make / make figs / make check
    ├── usenix.sty                     # USENIX 2-column 스타일
    ├── main.tex & main.pdf            # 12.0쪽 본문 + 참고문헌 13~14p (0 warnings, 0 overfull)
    ├── 1.Introduction.tex ~ 7.Discussion.tex & paper.bib (DBLP 23편 전수 검증)
    ├── Figures/                       # 9종 벡터 TikZ/PGFPlots PDF + src/*.tex + *.dat
    └── scripts/                       # check_style.py (0 findings) & paragraph_stats.py
```
