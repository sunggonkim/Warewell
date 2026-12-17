<div align="center">

# 🧱 WearWall

### **분리되지만 안 분리된 파일 쓰기: 엣지 컨테이너 환경의 공유 파일시스템 메타데이터 비용 격리**
*Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage*

[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%205%20%7C%20Linux%206.18-C51A4A?logo=raspberrypi&logoColor=white)](Warewall-code/)
[![Kernel Mod](https://img.shields.io/badge/Kernel%20Mod-Zero%20(Closed--Loop%20%2B%20seccomp__unotify)-2563EB)](Warewall-code/src/wearwall_gate.c)
[![Paper](https://img.shields.io/badge/Paper-USENIX%20FAST%20Format%20(12p%20Body)-EA580C?logo=latex&logoColor=white)](Warewall-Paper/main.pdf)
[![Style Check](https://img.shields.io/badge/Style%20Checker-0%20Findings-059669)](Warewall-Paper/scripts/check_style.py)
[![Experiments](https://img.shields.io/badge/Empirical%20Suites-v2%2060s%20%2B%205--Trial%20CI-7C3AED)](Warewall-code/results/REPORT.md)

[📄 논문 PDF 보기 (12p 본문 + 참고문헌)](Warewall-Paper/main.pdf) · [📐 아키텍처 문서](Warewall-code/docs/ARCHITECTURE.md) · [💻 구현 코드](Warewall-code/) · [📊 전체 v2 실측 리포트](Warewall-code/results/REPORT.md)

</div>

---

## 🎯 핵심 문제: "논리적으로는 분리됐지만, 물리적으로는 안 분리된 파일 쓰기"

**Home Assistant Add-ons · `k3s` · Docker Compose · balenaOS** 같은 관리형 엣지 리눅스 노드에서는 핵심 DB(`SQLite`), 상태 저장 애드온, MQTT 메시지 스풀, 센서 로거가 **서로 다른 컨테이너 · 디렉터리 · 마운트 네임스페이스 · `cgroup v2` 제한** 아래 실행됩니다.

하지만 이 컨테이너들이 **단일 `ext4` 파티션과 단일 microSD/eMMC(본 테스트베드: Samsung `EE4S5` 256 GB)**를 공유하는 순간, 크래시 일관성(`openat(O_CREAT)` / `fsync` / `renameat2` / `unlinkat`)을 보장하는 모든 파일 업데이트가 **루트 cgroup에서 실행되는 전역 공유 저널 스레드(`jbd2`) 하나로 합쳐집니다.**

```mermaid
flowchart LR
    subgraph VFS["✅ 논리적 분리 (별도 컨테이너 · 디렉터리 · Mount NS)"]
        C1["🟢 Core SQLite DB<br/>WAL + fdatasync"]
        C2["🟠 Atomic JSON Add-on<br/>20.4 KiB/s (O_CREAT→fsync→rename→dir fsync)"]
        C3["🟠 MQTT Spool Add-on<br/>55.0 KiB/s (O_CREAT→fsync→unlink→dir fsync)"]
    end

    CG["🟦 cgroup v2 io.max<br/>데이터 페이지만 제한 (20.5%)<br/>→ 3.03×~5.45× 쿼터 누수 (io.max 역설)"]
    JBD["🔴 공유 ext4 / jbd2 스레드<br/>root cgroup 실행 (무제한!)<br/>전역 저널 락 · 79.5% 회계 누수"]
    SD["💾 단일 microSD / eMMC (Samsung EE4S5)<br/>~700 IOPS · 유한 P/E 수명<br/>687 GiB/일 마모 + Core P99 3.4× 폭증"]

    C1 -->|"data"| CG
    C2 -->|"data (20.5%)"| CG
    CG -->|"accounted"| SD

    C1 -->|"fsync commit"| JBD
    C2 -->|"metadata/dir fsync (79.5%)"| JBD
    C3 -->|"metadata/unlink (77.9%)"| JBD
    JBD ==>|"unaccounted (657~687 GiB/일!)"| SD
```

> **악성 해커의 공격이 아닙니다.** 2021년 **Tesla MCU1 134,951대 리콜(NHTSA 21V-035)** 이나 Home Assistant microSD 조기 마모처럼, **교과서적인 POSIX 크래시-세이프 코드**만으로도 하루 **657~687 GiB**가 microSD에 쏟아지며 그중 **77.9~79.5%가 `cgroup v2` 회계에서 증발**합니다. 심지어 데이터 페이지에 `io.max`를 걸어도 **`3.03×~5.45×`가 여전히 `jbd2`로 누수**됩니다(**`io.max` 역설**).

<div align="center">
<table>
<tr>
<td align="center" width="50%">
<img src="docs/assets/fig1_intro_a.png" width="96%" alt="Real-App Accounting Leak"/><br/>
<sub><b>(a) 비악의적 실제 엣지 앱의 <code>jbd2</code> 회계 누수 (최대 79.5%)</b></sub>
</td>
<td align="center" width="50%">
<img src="docs/assets/fig1_intro_b.png" width="96%" alt="4-Container Edge Stack TPS (5-Trial CI)"/><br/>
<sub><b>(b) 5회 교차 4-컨테이너 Core SQLite 처리량 회복 (3.11×, 95% CI)</b></sub>
</td>
</tr>
</table>
</div>

---

## ⚡ 한눈에 보는 v2 실측 성과 (Raspberry Pi 5 · Linux 6.18 · Samsung `EE4S5`)

> 모든 속도는 엄격한 **IEC 이진 단위**(`KiB/s`, `MiB/s`, `GiB/day`), 50 TBW 수명은 제조사 십진 기준($50\times 10^{12}$ B)으로 통일했습니다.

| 핵심 지표 | Linux 기본 (`none`) | 데이터 `io.max` (`data_only`) | 오픈루프 (`WW-Open`) | **🧱 WearWall (Closed-Loop)** | 개선 효과 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **비순환 OOS 귀속 오차 (물리 차분 GT)** | 51.70 ± 16.24 pp | — | 4.36 ± 3.17 pp | **4.53 ± 3.16 pp** *(미학습 AtomicJSON 1.86 pp)* | **11.4× 정확** |
| **60초 정상상태 애드온 마모 (목표 700 KiB/s)** | 3,013.7 KiB/s *(4.31×)* | 2,120.5 KiB/s *(3.03×)* | 409.2 KiB/s *(0.58×, 초기 1,347)* | **699.1 KiB/s** *(99.9% 정확!)* | **쿼터 오차 0.1%** |
| **60초 정상상태 Core SQLite TPS / P99** | 164.0 TPS / 16.94 ms | 227.5 TPS / 15.31 ms | 421.9 TPS / 8.91 ms | **323.6 TPS / 9.96 ms** | **+97.3% / -41.2%** |
| **5회 교차 Core SQLite TPS / P99 (95% CI)** | 75.5 ± 4.1 / 24.06 ms | 108.2 ± 7.8 / 20.29 ms | 272.6 ± 11.9 / 13.96 ms | **235.1 ± 8.7 / 12.75 ms** | **3.11× / -47.0%** |
| **5회 교차 애드온 마모 (목표 700 KiB/s)** | 5,269.7 ± 144.8 KiB/s | 3,814.3 ± 77.9 KiB/s | 902.0 ± 18.0 KiB/s *(+28.9% 누수)* | **695.8 ± 5.3 KiB/s** *(99.4%)* | **오픈루프 누수 0** |
| **고부하 5종 마모 절감 (3회 평균, 50 TBW)** | 4.23~7.85 MiB/s *(70~131일)* | 4.11~7.73 MiB/s *(실패)* | — | **1.60~1.66 MiB/s** *(332~345일)* | **-60.6%~-79.0% (최대 4.8×)** |
| **30초 탄력적 여유 차용 (유휴 시 SQLite)** | — | — | 56.6 TPS *(고정 캡)* | **117.7 TPS** *(P50 9.31 → 1.68 ms)* | **+108.1% 처리량** |
| **6종 우회 벡터 + `SIGURG` + 멀티스레드 HoL** | 3.8~8.2 MiB/s 무방비 | 100% 뚫림 | — | **-91.1%~-99.8% / `0 EINTR` / `0 HoL`** | **전 경로 봉쇄** |
| **정직한 Tracee RTT (`/dev/shm` tmpfs)** | 0.67~1.19 µs *(Bare)* | — | — | **Fast-path 0.00 µs · Trapped 7.28 µs P50** | **E2E SQLite 통계적 동등** |

---

## 🏗️ WearWall 3-Layer 폐루프 아키텍처 (커널 무수정 · 비동기 교착 0)

메인라인 eBPF 트레이스포인트는 커널 내부에서 안전하게 sleep할 수 없고, `jbd2`를 직접 막으면 **우선순위 역전(Priority Inversion)**이 발생합니다. `WearWall`은 **관측(Layer 1)** · **비동기 진입 전 게이트(Layer 2)** · **폐루프 인과 제어기(Layer 3)**를 분리합니다.

<div align="center">
<img src="docs/assets/fig3_arch.png" width="92%" alt="WearWall 3-Layer Closed-Loop Architecture"/>
</div>

```mermaid
sequenceDiagram
    autonumber
    participant Addon as 🟠 시끄러운 애드온 (AtomicJSON / 다중 스레드)
    participant Gate as 🧱 Layer 2: Async epoll+timerfd Gate
    participant Kernel as ⚙️ Stock Linux 6.18 (ext4 / jbd2)
    participant Ctrl as 🧠 Layer 1+3: Closed-Loop EWMA Controller

    Note over Gate: read/write/openat(O_RDONLY)은 커널 BPF에서 즉시 ALLOW (0.00 µs)
    Note over Gate: AUDIT_ARCH_AARCH64 검증 + openat(O_CREAT/O_SYNC), pwritev2(RWF_SYNC), msync(MS_SYNC) 비트마스크 차단
    Addon->>Gate: 메타데이터/동기 syscall 진입 (WAIT_KILLABLE_RECV → 0 EINTR)
    Gate->>Ctrl: 온라인 보정 비용 λ_i · C_hat_op 차감
    alt 쿼터/버스트 이내
        Ctrl-->>Gate: 즉시 허용
        Gate-->>Kernel: CONTINUE (Tracee P50 7.28 µs, 내부 1.64 µs)
    else 쿼터 초과 (지속 폭주)
        Ctrl-->>Gate: wake_ns = now + min(τ_max, debt / Q_eff)
        Note over Gate: ✅ 커널 락 0개 상태에서 min-heap에 비동기 등록 (타 스레드 HoL 0!)
        Gate-->>Kernel: timerfd 만료 후 CONTINUE (옆 Core SQLite 영향 0)
    end
    Kernel-->>Ctrl: 50 ms 주기 mmcblk0 + jbd2 + /proc/io (권한 모드: eBPF CO-RE + lsm/uring_sqe)
    Ctrl-->>Gate: 메타데이터 전용 EWMA λ_i 갱신 + 정확 잔차 부채(-Δ_err) 정산 + 탄력적 여유 배분
```

---

## 🔬 인터랙티브 v2 실험 결과 탐색기 (클릭해서 펼쳐 보기)

<details open>
<summary><b>📈 Exp v2-B — 60초 정상상태(`dirty_expire=30s` 초과) & 5회 교차 95% CI + 오픈루프 vs 폐루프</b></summary>

<br/>

5~6초 단기 테스트의 한계를 넘어 리눅스 기본 `vm.dirty_expire_centisecs=30s`와 `ext4` 저널 체크포인팅 이후까지 **60초 연속 시계열**과 **5회 교차 95% CI**를 실측했습니다 ([원본 JSON](Warewall-code/results/exp_v2_b_steadystate.json)).

<div align="center">
<img src="docs/assets/fig5_steadystate_60s.png" width="94%" alt="Exp v2-B: 60s Steady-State and 5-Trial CI"/>
</div>

- **`data_only_iomax` 역설 입증:** 데이터 페이지(20.5%)만 막아도 60초 평균 `2,120.5 KiB/s`(**`3.03×` 초과**), 5회 교차 `3,814.3 ± 77.9 KiB/s`(**`5.45×` 초과**)가 `jbd2`로 누수됩니다.
- **오픈루프(`WW-Open`)의 불안정성:** 초반 `t=1~5s`에 `1,346.6 KiB/s`까지 치솟고 10초 평균 `+28.9%` (`902 KiB/s`)를 누수하면서도, 60초 장기 구간에선 FTL 지연 변화에 적응하지 못해 `409.2 KiB/s` (`0.58×`)로 과잉 억제합니다.
- **폐루프 `WearWall`의 정확성:** 1초~60초 전 구간에서 `700 KiB/s` 점선에 완벽 밀착(**`699.1 KiB/s`, 99.9%**; 5회 교차 **`695.8 ± 5.3 KiB/s`, 99.4%**)하며 Core SQLite를 **3.11×** (`+97.3%` in 60s), P99를 **-47.0%** (`-41.2%` in 60s) 개선하고 정상 `SensorLogger` 오탐은 **0회**입니다.

</details>

<details>
<summary><b>🎯 Exp v2-A — 비순환 물리 차분 Ground Truth OOS 귀속 정확도 (11.4× 개선, 4.53 vs 51.70 pp)</b></summary>

<br/>

기존 선형 GT의 순환 논증을 완전히 제거했습니다. **5종 합성 프리미티브**로만 NNLS 사전 모델($\alpha=2{,}094.9$, $\beta=4{,}234.7$, $\gamma=5{,}955.4$ B)을 학습하고, 학습에 **단 한 번도 쓰지 않은 실제 엣지 앱(`AtomicJSON`, `MQTTSpool`, `CrashloopLog`)**을 고정 속도 앵커(`SQLite 60 Hz`, `AppendLog 50 Hz`)와 동시 실행해 **모델-프리 물리 차분 GT**로 검증했습니다 ([원본 JSON](Warewall-code/results/exp_v2_a_attribution.json)).

<div align="center">
<img src="docs/assets/fig4_attribution.png" width="92%" alt="Exp v2-A: Non-Circular OOS Attribution"/>
</div>

| OOS 조합 (3×8s) | 모델-프리 물리 차분 GT (%) | Linux 기본 (%) | 핸들 비례 (%) | **WearWall 폐루프 (%)** | WW 오차 (pp) | 최종 $\lambda_A$ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `OOS1` (미학습 `AtomicJSON` + SQLite 60 Hz) | 75.3 ± 0.6% | 15.9% *(59.4 pp)* | 83.7% *(8.4 pp)* | **77.1%** | **1.86 pp** | 1.72 |
| `OOS2` (미학습 `MQTTSpool` + SQLite 60 Hz) | 75.0 ± 0.6% | 16.1% *(58.8 pp)* | 83.4% *(8.5 pp)* | **77.0%** | **2.01 pp** | 1.65 |
| `OOS3` (미학습 `CrashloopLog` + SQLite 60 Hz) | 59.3 ± 0.3% | 66.2% *(6.9 pp)* | 67.7% *(8.4 pp)* | **73.0%** | 13.73 pp | 0.44 |
| `OOS4` (`RenameHeavy` + AppendLog 50 Hz) | 81.8 ± 0.1% | 0.1% *(81.7 pp)* | 86.8% *(5.0 pp)* | **82.3%** | **0.51 pp** | 0.97 |
| **전체 평균 MAE (95% CI)** | — | **51.70 ± 16.24 pp** | 7.58 ± 0.89 pp | **4.53 ± 3.16 pp** | **11.4× 정확** | — |

</details>

<details>
<summary><b>🔋 Exp v2-C — 8종 워크로드 일반성 (`io.max` 비교) & 30초 탄력적 여유 차용 (+108% TPS)</b></summary>

<br/>

3회 반복 평균(`1.50 MiB/s` 캡 + `1.0 MiB` 버스트 → 6초 상한 `1.67 MiB/s`)으로 8종 워크로드를 `None` · `Data-Only io.max` · `WearWall` 3모드로 비교하고, 30초 내구성 기반 **탄력적 여유 차용(Elastic Slack Borrowing)**을 검증했습니다 ([원본 JSON](Warewall-code/results/exp_v2_c_workloads_wc.json)).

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

- **30초 탄력적 여유 차용 (`R_dev = 3.0 MiB/s`):** 애드온이 조용한 `t=0~10s`, `t=20~30s` 구간에서 SQLite가 유휴 쿼터를 자동 차용해 **`56.6 → 117.7 TPS (+108.1%)`**, P50 **`9.31 → 1.68 ms`**로 도약하면서도 애드온 활성 시(`t=10~20s`) 50 ms 이내 즉시 반납합니다.

</details>

<details>
<summary><b>🛡️ Exp v2-D — 6종 우회 차단 · `SIGURG` 0 `EINTR` · HoL 0 · 정직한 Tracee RTT · 민감도 · 16 KiB 병합</b></summary>

<br/>

<div align="center">
<img src="docs/assets/fig7_bypass_coalesce.png" width="92%" alt="Exp v2-D: Bypass Hardening and 16 KiB Coalescing"/><br/><br/>
<img src="docs/assets/fig8_sensitivity.png" width="92%" alt="Exp v2-D: Parameter Sensitivity Sweeps"/>
</div>

- **6종 우회 벡터 전면 차단 (`350 KiB/s` 캡, [원본 JSON](Warewall-code/results/exp_v2_d_hardening_overhead_sens.json)):**
  - `openat(O_SYNC)`: `3,838.2 → 185.8 KiB/s` (**`-95.2%`**, 유저스페이스 경계 안전망 25펄스)
  - `pwritev2(RWF_SYNC)`: `3,821.8 → 340.5 KiB/s` (**`-91.1%`**)
  - `msync(MS_SYNC)`: `8,218.1 → 353.9 KiB/s` (**`-95.7%`**)
  - `openat(O_CREAT)` 폭풍: `199,323 → 326 ops` (**`-99.84%`**)
  - `4× fork()` xattr 팬아웃: `4,209.4 → 366.4 KiB/s` (**`-91.3%`**)
  - `io_uring_setup()`: 커널 BPF에서 **`-1 (EPERM)`** 차단 (권한 모드 Linux 6.15+는 `SEC("lsm/uring_sqe")` 선별 차단)
- **프로덕션 안전성:**
  - **100 Hz `SIGURG` 스트레스 (Go 런타임 모사):** `48`회 시그널 전달 중 **`0 EINTR`** (`SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`)
  - **멀티스레드 비동기 HoL 테스트:** Heavy 스레드 A가 200 ms 지연되는 동안 동일 컨테이너 Light 스레드 B는 P50 `21.0 ms`, P99 **`27.0 ms`**, Max `27.0 ms` (**200 ms HoL 블로킹 0건**)
- **정직한 Tracee-Side RTT (`/dev/shm` tmpfs, 3×2,000회) & 5회 E2E SQLite:**
  - Fast-path `openat(O_RDONLY)`: Bare `1.19 µs` vs WearWall `0.99 µs` (**`0.00 µs` 패널티**)
  - Trapped `ftruncate` (전체 커널-슈퍼바이저 왕복): **`7.28 µs` P50** (`10.42 µs` 평균, `29.99 µs` P95, `60.39 µs` P99; 슈퍼바이저 내부 `1.64 µs`)
  - 5회 교차 E2E SQLite WAL: Bare `316.6 ± 9.4 TPS` (P99 `7.24 ms`) vs WearWall `327.6 ± 12.2 TPS` (P99 `7.18 ms`, 95% CI 중첩으로 통계적 동등, 슈퍼바이저 CPU `1.14%`)
- **민감도 & 16 KiB 병합:** `B_i = 64 KiB`가 OTA 오탐(1회)과 마모 상한(`308 KiB/s`)의 최적 균형, `τ_max = 50~400 ms` 8× 구간에서 Core SQLite `286~294 TPS`로 안정적이며, 400×16 B 덮어쓰기 병합 시 `6,468 → 76 KiB` (**`-98.8%`, `85.1×` 절감**).

</details>

<details>
<summary><b>💬 핵심 Q&A (USENIX FAST 리뷰어가 묻는 5가지)</b></summary>

<br/>

1. **Q. `AtomicJSON`도 데이터 쓰기가 20.5% 있는데, 그냥 `cgroup v2 io.max` 걸면 같이 느려지지 않나요?**
   - **아니오 (`io.max` 역설).** Exp v2-B·C에서 실측한 결과, `data_only_iomax`는 `AtomicJSON`의 20.5% 데이터 페이지만 막기 때문에 60초 정상상태에서 **`3.03×`**, 5회 교차에서 **`5.45×`**, 단독 `1.5 MiB/s` 캡에서 **`4.6×`**(`7.73 MiB/s`)가 여전히 `jbd2`로 누수되며 `RenameHeavy`/`ZeroXattr`에는 `100%` 무력화됩니다.
2. **Q. eBPF 트레이서(`wearwall_attrib.bpf.c`)는 실험에서 실제 실행됐나요?**
   - **투명하게 구분합니다.** 본 저장소의 모든 벤치마크는 root/`CAP_BPF` 없이 재현 가능한 **비특권 50 ms 폐루프 텔레메트리 백엔드**로 실측되었으며, `bpf/wearwall_attrib.bpf.c`(CO-RE `jbd2_handle_stats` + Linux 6.15+ `SEC("lsm/uring_sqe")`)는 `CAP_BPF` 권한이 부여된 프로덕션 호스트용 백엔드로 함께 제공됩니다.
3. **Q. 오픈루프 정적 모델만 쓰면 왜 안 되나요?**
   - `openat(O_CREAT)` 비트맵·디렉터리 갱신과 10~30초 이후 발생하는 `ext4` 체크포인팅·FTL GC 변화 때문에 `WW-Open`은 초기 5초에 `1,347 KiB/s`, 10초 평균 `+28.9%` 쿼터를 누수하다가 60초에는 `0.58×`로 과잉 억제합니다. 메타데이터 전용 EWMA $\lambda_i$ + 정확 잔차 부채 차감으로 폐루프를 닫아야 **`699.1 KiB/s` (99.9%)**로 수렴합니다.
4. **Q. `SECCOMP_RET_USER_NOTIF` 훅 오버헤드는 정말 2 µs 미만인가요?**
   - 슈퍼바이저 내부 처리(`RECV→SEND`)만 재면 `1.64 µs`이지만, 커널 컨텍스트 스위치까지 포함한 **정직한 Tracee-Side 왕복 RTT**는 `/dev/shm` tmpfs 기준 **`7.28 µs` P50 (`10.42 µs` avg)**입니다. 단, 읽기 전용 `openat(O_RDONLY)` 및 일반 `read`/`write`는 커널 BPF에서 통과(`0.00 µs`)하며 microSD `fsync`(1,500~7,200 µs) 대비 `< 0.5%`이므로 E2E SQLite 처리량 저하는 통계적으로 0입니다.
5. **Q. `ext4 fast_commit`이나 컨테이너별 loopback `ext4`, `F2FS`는 대안이 되나요?**
   - `fast_commit`은 xattr(`EXT4_FC_REASON_XATTR`)·복잡한 rename 시 전체 `jbd2` 커밋으로 복귀하며 컨테이너별 쿼터가 없습니다. 컨테이너별 loopback/`dm-thin` `ext4`는 이중 저널링과 4~8 GiB 엣지 보드의 이중 페이지 캐시 낭비를 초래하며, `F2FS`는 RPi 5 기본 16 KiB 페이지 커널에서 4 KiB 블록 이미지 마운트 제약이 존재합니다. `WearWall`은 커널·포맷 수정 없이 어떤 공유 저널 FS 위에서도 즉각 동작합니다.

</details>

<details>
<summary><b>🚀 재현 가이드 (코드 빌드 · FAST급 v2 실험 · 12쪽 논문 PDF & 스타일 검사)</b></summary>

<br/>

```bash
# 1) WearWall v2 C 슈퍼바이저 & 워크로드 빌드 (0 warnings)
cd Warewall-code
make

# 2) FAST급 v2 전체 실측 실행 (Exp v2-A ~ D + REPORT.md 재생성)
python3 experiments/exp_v2_a_attribution.py
python3 experiments/exp_v2_b_steadystate_edge.py
python3 experiments/exp_v2_c_workloads_wc.py
python3 experiments/exp_v2_d_hardening_overhead_sens.py
python3 experiments/generate_report.py

# 3) (선택) Root + BTF 환경에서 커널 eBPF CO-RE + lsm/uring_sqe 빌드
make bpf

# 4) 12쪽 USENIX FAST 논문 PDF 빌드 & 문체 검사 (0 findings 확인)
cd ../Warewall-Paper
make figs && make
make check
```

</details>

---

## 📂 저장소 구조

```text
Warewell/
├── README.md                          # 인터랙티브 한글 프로젝트 메인 페이지 (v2 전면 반영)
├── docs/assets/                       # 논문 벡터 PDF에서 렌더링한 200-DPI PNG 그래프 (9종)
├── Warewall-code/                     # 실구동 v2 C 슈퍼바이저 + eBPF CO-RE + FAST급 v2 실험
│   ├── Makefile
│   ├── README.md                      # 코드 상세 가이드 (한글)
│   ├── docs/ARCHITECTURE.md           # 3-Layer 폐루프 아키텍처 & 하드닝 설계서
│   ├── bpf/
│   │   ├── wearwall_common.h          # BPF 맵 & Ringbuf 이벤트 구조체
│   │   └── wearwall_attrib.bpf.c      # Linux 6.18 eBPF CO-RE (jbd2/ext4/block) + lsm/uring_sqe (242 LOC)
│   ├── src/
│   │   ├── wearwall_gate.c            # Async epoll+timerfd SECCOMP_RET_USER_NOTIF 슈퍼바이저 (1,180 LOC)
│   │   └── workloads.c                # 엣지 앱 · 6종 우회 · SIGURG · HoL · RTT 드라이버 (940 LOC)
│   ├── bench/sqlite_victim.py         # Stock SQLite 3.46 WAL/DELETE 벤치마크
│   ├── experiments/                   # exp_v2_{a,b,c,d} 자동화 및 generate_report.py
│   └── results/                       # exp_v2_*.json, ts_60s_*.csv, ts_wc_30s_*.csv, REPORT.md
└── Warewall-Paper/                    # 12쪽 본문 USENIX FAST Long Paper (이중맹검 100% 준수)
    ├── Makefile                       # make / make figs / make check
    ├── usenix.sty                     # USENIX 2-column 스타일
    ├── main.tex & main.pdf            # 12쪽 본문 + 참고문헌 (0 warnings, 0 overfull)
    ├── 1.Introduction.tex ~ 7.Discussion.tex & paper.bib (DBLP 23편 전수 검증)
    ├── Figures/                       # 9종 벡터 TikZ/PGFPlots PDF + src/*.tex + *.dat
    └── scripts/                       # check_style.py (0 findings) & paragraph_stats.py
```
