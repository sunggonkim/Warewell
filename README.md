<div align="center">

# 🧱 WearWall

### **분리되지만 안 분리된 파일 쓰기: 엣지 컨테이너 환경의 공유 파일시스템 메타데이터 비용 격리**
*Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage*

[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%205%20%7C%20Linux%206.18-C51A4A?logo=raspberrypi&logoColor=white)](Warewall-code/)
[![Kernel Mod](https://img.shields.io/badge/Kernel%20Mod-Zero%20(v7%20Root%20Baselines%20%2B%20ftrace%20GT%20%2B%20OCI)-2563EB)](Warewall-code/src/wearwall_gate.c)
[![Paper](https://img.shields.io/badge/Paper-USENIX%20FAST%20Format%20(12.00p%20Body%20%2B%2036%20Refs)-EA580C?logo=latex&logoColor=white)](Warewall-Paper/main.pdf)
[![Style Check](https://img.shields.io/badge/Style%20Checker-0%20Findings-059669)](Warewall-Paper/scripts/check_style.py)
[![Experiments](https://img.shields.io/badge/v7%20Hardware-fast__commit%20%2B%204x%20ext4%20%2B%20ftrace%20GT%20%2B%20300s%20%2B%20Docker-7C3AED)](Warewall-code/results/REPORT.md)

[📄 논문 PDF 보기 (12.00p 본문 + 36편 참고문헌)](Warewall-Paper/main.pdf) · [📐 아키텍처 문서](Warewall-code/docs/ARCHITECTURE.md) · [💻 구현 코드](Warewall-code/) · [📊 전체 v7 실측 리포트](Warewall-code/results/REPORT.md)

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

    CG["🟦 cgroup v2 io.max 3단계 실패<br/>1) Debian 13 docker/cli #5321: --device-write-bps 침묵 드롭<br/>2) RPi OS cgroup_disable=memory: O_DIRECT 361 KiB/s vs buf 61.9 MiB/s<br/>3) memcg 활성 시에도 데이터(20.5%)만 제한 → jbd2 4.8× 누수"]
    JBD["🔴 공유 ext4 / jbd2 스레드<br/>root cgroup 실행 (무제한!)<br/>전역 저널 락 · 79.5% 회계 누수"]
    SD["💾 단일 microSD / eMMC (Samsung EE4S5)<br/>~700 IOPS · 유한 P/E 수명<br/>687 GiB/일 마모 + Core P99 2.1×~3.7× 폭증"]

    C1 -->|"data"| CG
    C2 -->|"data (20.5%)"| CG
    CG -->|"accounted"| SD

    C1 -->|"fsync commit"| JBD
    C2 -->|"metadata/dir fsync (79.5%)"| JBD
    C3 -->|"metadata/unlink (77.9%)"| JBD
    JBD ==>|"unaccounted (657~687 GiB/일!)"| SD
```

> **악성 해커의 공격이 아닙니다.** 2021년 **Tesla MCU1 134,951대 리콜(NHTSA 21V-035)** 이나 Home Assistant microSD 조기 마모처럼, **교과서적인 POSIX 크래시-세이프 코드**만으로도 하루 **657~687 GiB**가 microSD에 쏟아지며 그중 **77.9~79.5%가 `cgroup v2` 회계에서 증발**합니다. 더욱이 순정 Raspberry Pi OS (Debian 13)에서는 **(1) `docker/cli #5321`**로 `--device-write-bps`가 침묵 드롭되고, **(2) Docker Engine API로 진짜 `179:0 wbps=358400`을 주입해도** `O_DIRECT`는 `360.9 KiB/s`로 정상 제한되는 반면 버퍼드 `fsync`는 `cgroup_disable=memory` 때문에 **`61.9 MiB/s` (`io.stat 0 B`)**로 빠져나가며, **(3) `memcg`가 켜져도 `jbd2`를 통해 `4.79×~4.82×`가 누수**됩니다(**3단계 `io.max` 실패**).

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

## ⚡ 한눈에 보는 v7 통합 최종 실측 성과 (Raspberry Pi 5 · Linux 6.18 · Samsung `EE4S5`)

> 모든 속도는 엄격한 **IEC 이진 단위**(`KiB/s`, `MiB/s`, `GiB/day`)를 사용하며, **실측 호스트 가시 블록 쓰기** · **원장 차감($\hat{D}_i$)** · **명목 리필률 보존($\sum Q_i^{\text{eff}} \equiv R_{\text{dev}}$)** · **무손실 커널 트레이스포인트 Ground Truth(`/sys/kernel/tracing`)**를 엄격히 구분해 보고합니다. 50 TBW 일수는 제조사 호스트 쓰기 정격 및 $\text{WAF}_{\text{FTL}}=1$ 조건부 예시 추정치입니다.

| 핵심 지표 | Linux 기본 (`none`) | 비교군 (`io.max` / `fast_commit` / `4× ext4`) | 절제/기준 | **🧱 WearWall v7 (통합 최종 바이너리)** | 개선 효과 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **무손실 커널 `ftrace` Ground Truth (`15s`, `ratio=1.0000`)** | `jbd2` `38.2%` + 체크포인트 `34.9%` (`73.1%`), MAE `20.46 pp` | — | `host_bg 0.10%` · `0 overrun` | **체크포인트 `-94.7%` (`2.38%`) · `jbd2` 로그 `-70.7%` · 4-테넌트 MAE `4.22–4.30 pp` · 실제 애드온 `~333 / ~239 KiB/s`** | **Linux 대비 `4.76×` 정확 · 유효 데이터 `2.12×`** |
| **루트 스토리지 비교 (`fast_commit` · 4× 독립 `ext4` · `F2FS`)** | 공유 `ext4`: `80.0 TPS` (`37.60 ms`) | `fast_commit`: `104.6 TPS` (`6.42 MiB/s`) · 4× `ext4`: `93.1 TPS` (`61.49 ms`, `6.83 MiB/s`) | `F2FS` 16 KiB 마운트 실패 (`rc=32`) | **공유+WW `160.5 TPS` (`14.23 ms`) · `fast_commit`+WW `158.1 TPS` (`2.49 MiB/s` guest)** | **`fast_commit` 단독 대비 `1.51×` · 4× `ext4` 대비 `1.72×` (`P99 -76.9%`)** |
| **하드웨어 추정기 대칭성 & 공유 `netns` TCP (`10 MiB/s`)** | — | Plain RLS `|Δλ|=0.1878` · EWMA `0.6920` | 공유 `netns` 동시 디스크+TCP | **Cov-Gated RLS `|Δλ|=0.0170` (`592.0 TPS`) · 공유 `netns` `net_sub=0 B` (`580.2 TPS`, MAE `2.02 pp`)** | **Plain RLS 대비 `11.0×` 대칭 · 이중 차감 0** |
| **통합 v6 300초(5분) 연속 내구성** | SQL `190.2 TPS` (`15.82 ms`) · `2.14 GiB` | — | 단독 추산 애드온 `5,233 KiB/s` | **SQL `474.6 TPS` (`2.50×`, `7.38 ms` P99) · 원장 `699.8 KiB/s` (`0.012%` 점화식) · 추산 `-84.1%` · `1.68 GiB` · RSS `12.25 MiB`** | **`3.19×` tx/GiB (`85.0k`) · `0.025%` 드레인** |
| **통합 v6 실구동 Docker 26.1.5 `overlay2`** | HA `87.3 TPS` / P99 `62.87 ms` | API `io.max`: `89.4 TPS` (`25.32 ms`, `memcg` off) | — | **HA `182.3 TPS` (`2.09×` 기본 / `2.04×` API) · P99 `11.36 ms` (`-81.9%` / `-55.1%`) · 애드온 ops `-85.6%`** | **Logger `+31.0%` (0 paced) · `copy_up` `-89.6%`** |
| **5×20초 쌍대차 Oracle & 페이싱 앱 비용** | — | — | 앱내 Oracle `453.4 ± 24.8 TPS` | **WearWall `441.6 ± 21.5 TPS` (쌍대차 `-11.8 ± 33.1 TPS`, `ΔP99 -0.14 ± 0.29 ms`) · 페이싱 앱 `P50 183 ms / P99 433 ms`** | **95% CI 0 포함 · 앱 비용 투명 보고** |
| **매칭 윈도우 3쌍 비대칭 Shapley (Open vs Closed)** | 평균 오차 `34.12 pp` | — | **Open-Loop `1.53 pp`** | **Closed-Loop `2.12 pp`** (`2.60 / 0.41 / 3.34 pp`) | **Linux 대비 `16.1×–22.3×` 정확 · 귀속/집행 역할 분리** |
| **부분 공여자 + 동시 기상 탄력 보존 (`30s`)** | 정적 캡 `126.3 TPS` (`P99 166.4 ms`) | — | 미할당 예비분 `0.4 MiB/s` | **`192.9 TPS` (`+52.7%`, `P99 105.7 ms`) · 600/600 에포크(`122` 부분공여) `sum Q = 3,072.0` · 동시기상 피크 `3.05 MiB/s`** | **전 에포크 항등 보존 · `+1.7%` 기상 피크** |
| **비동기 버퍼드(`1 MiB/s`, NO `fsync`) 공존** | 무가드(즉시 차감): `0.78 MiB/s` (`2.25×` 누수) | — | — | **동기 전용 차감: 실제 `mmcblk0` `0.34 MiB/s` (`348 KiB/s`, 원장 `347.0 KiB/s`)** | **`delalloc` `jbd2` 오흡수 0** |
| **1→32 실부하 Tracee RTT & 스케일링** | — | — | 슈퍼바이저 내부 `1–2 µs` | **`N=32`: 실제 Tracee RTT `P50 23.0 µs / P99 94.0 µs` (`<0.8%` SD) · 힙 `16` · CPU `12.68%` (1코어 / `3.17%` 4코어) · RSS `12.8 MiB`** | **큐 적체 0 · 선형 CPU 스케일링** |
| **8종 우회 벡터 + `O_SYNC` + `SIGURG`/HoL** | `3.0~8.2 MiB/s` 무방비 | 100% 뚫림 | 명목 `350` / 8s 버스트 상한 `358 KiB/s` | **실측 `340.5–374.7 KiB/s` (`95–105%` 상한, `-88.4~-99.84%`) · `0 EINTR / 0 HoL` · `openat(O_RDONLY)` 0 notif RTT** | **무부하 Tracee RTT `7.28 µs` P50** |

---

## 🏗️ WearWall v6 3-Layer 폐루프 아키텍처 (커널 무수정 · 정확한 리필률/원장 항등식 · OCI 호환)

<div align="center">
<img src="docs/assets/fig3_arch.png" width="92%" alt="WearWall v5 3-Layer Closed-Loop Architecture"/>
</div>

---

## 🔬 인터랙티브 v5 실험 결과 탐색기 (클릭해서 펼쳐 보기)

<details open>
<summary><b>✅ Exp v5-A/B — 독립 개별 쿼터 검증 (`1.04×`/`1.08×`) · Matched-Rate Oracle 동등 · 5종 요인 분해 Ablation</b></summary>

<br/>

1. **독립 물리 비용 기반 60초 검증 ([exp_v5_a_independent_quota_and_matched.json](Warewall-code/results/exp_v5_a_independent_quota_and_matched.json)):** WearWall 자체 원장이 아닌 단독 실측 물리 비용(`AtomicJSON 80.27 ± 0.30 KiB/op`, `MQTTSpool 81.25 ± 3.12 KiB/op`, 사후 `sync()` 드레인 포함)으로 개별 애드온(`350 KiB/s` 각)을 교차 검증했습니다:
   - `none`: Atom **`2,445.1 KiB/s` (`6.99×`)**, MQTT **`2,481.5 KiB/s` (`7.09×`)**, SQLite `184.9 TPS` (`22.56 ms` P99), 드레인 `0.05%`.
   - `data_only_iomax` (4 KiB 폴리오 보정): Atom **`2,637.5 KiB/s` (`7.54×`)**, MQTT **`2,668.1 KiB/s` (`7.62×`)**, SQLite `197.7 TPS`.
   - **`WearWall v5`** (`S_meta`/`S_data` `ext4 fdatasync` 비둘기집 보존 + 2단계 기상 재검증 `840`회): **독립 실측 Atom `365.7 KiB/s` (`1.04×`), MQTT `379.6 KiB/s` (`1.08×`)** (원장 `726.3 KiB/s`와 `2.6%` 이내 일치, 사후 `sync()` 드레인 `328 KiB = 0.09%`, 누적 부채 클립 `1,667 KiB = 27.6 KiB/s`가 초과분과 정확 일치), Core SQLite **`487.0 TPS` (`2.63×`, P99 `7.15 ms`)**, SensorLogger **`+30.6%` (`2,225 ops`)**.
2. **Matched-Rate Oracle (`3×15s`):** 앱 내부에서 동일 속도(`4.56 / 4.67 Hz`)로 직접 제한한 Oracle(`461.2 ± 26.7 TPS`, `P99 7.58 ms`)과 무수정 WearWall v5(`472.8 ± 67.6 TPS`, `P99 7.16 ms`)가 통계적으로 일치합니다.
3. **5종 요인 분해 Ablation ([exp_v5_b_factorial_ablation.json](Warewall-code/results/exp_v5_b_factorial_ablation.json), `2×15s`, 캡 `700 KiB/s`):** `Open Raw (+119.5%)` → `Open + Folio (+119.6%, 원장 979→1,833 가시화)` → `+ MAP-RLS (+40.2%)` → `Closed w/o Folio (+20.7%)` → **`Full WearWall (-8.2%, 642.6 KiB/s, SQLite 499.9 TPS)`**.

</details>

<details open>
<summary><b>⚖️ Exp v5-C/D — 3쌍 완전 미학습 15초 Shapley (`2.36 pp`) · 엄격 보존 탄력 할당 · 1→32 멀티테넌트 스케일링</b></summary>

<br/>

<div align="center">
<img src="docs/assets/fig6_workloads_wc.png" width="94%" alt="8-Workload Generality and Strict-Conservation Elastic Borrowing"/>
</div>

1. **확장 3쌍 완전 미학습 15초 양방향 Shapley ([exp_v5_c_expanded_shapley.json](Warewall-code/results/exp_v5_c_expanded_shapley.json)):** 교정 프리미티브(`RenameHeavy`)를 완전 배제하고 교차 에포크 지연 라이트백 정산(`pending_dirty_bytes`)을 적용해 3쌍(`3×15s`, 양측 95% CI)을 실측했습니다:
   - `AtomicJSON 20Hz + SQLite 60Hz`: Shapley `65.1 ± 0.2%` vs WearWall **`69.4 ± 0.4%` (`4.29 pp`)** vs Linux `17.8%` (`47.32 pp`).
   - `MQTTSpool 25Hz + SQLite 60Hz`: Shapley `70.4 ± 0.1%` vs WearWall **`72.3 ± 0.2%` (`1.88 pp`)** vs Linux `21.2%` (`49.22 pp`).
   - `AtomicJSON 20Hz + MQTTSpool 20Hz`: Shapley `50.1 ± 0.0%` vs WearWall **`50.6 ± 1.8%` (`0.92 pp`)**.
   - **3쌍 평균 오차:** WearWall **`2.36 pp`** vs Linux `32.21 pp` (**`13.6×` 정확**).
2. **엄격 보존 탄력 할당 & 1→32 스케일링 ([exp_v5_d_elastic_and_scale.json](Warewall-code/results/exp_v5_d_elastic_and_scale.json)):**
   - 배타적 공여-차용($\mathcal{D} \cap \mathcal{A} = \emptyset$, 공여자 $Q_i^{\text{eff}} = Q_i^{\text{base}} - s_i$ 차감)으로 전 에포크 **`sum Q_eff <= 3,072.0 KiB/s`** 엄격 보존, SQLite **`+45.7%` (`204.5 → 297.9 TPS`, P99 `101.4 → 51.1 ms`)**, 평균 호스트 `2.97 MiB/s <= 3.00`, 기상 1초 피크 `3.28 MiB/s` (`+9.3%`, 1에포크 회수).
   - **`N = 1 → 32` 컨테이너 스케일링:** `N=32`에서 정상 P50 **`2 µs`** / P99 **`57 µs`** (0 paced), 최대 힙 깊이 **`16`** (페이싱 컨테이너당 1건, 큐 적체 0, `534`회 2단계 재연기), RSS **`12.8 MiB` 고정**, CPU `0.77% → 12.65%`.

</details>

<details>
<summary><b>🧮 Exp v4-A — Covariance-Gated MAP-RLS 수리 검증 (`<1.8%` 편향) & `20 MiB/s` TCP+Pipe `wchar` 오염 스트레스</b></summary>

<br/>

1. **MAP-RLS 수리 시뮬레이션 ([exp_v4_rls_sim_proof.json](Warewall-code/results/exp_v4_rls_sim_proof.json)):** v3의 무조건 `0.03` 수축이 유발하던 **22~29% 추정 편향**을 사후 공분산 기반 조건부 수축($\eta_i = 0.0005 + 0.006\,[\max(0, P_{ii}-0.02)/0.48]^2$, 통일 클램프 `[0.05, 3.5]`)으로 해결했습니다:
   - 직교 여기 `[2.00, 0.00]`: v3 `[1.773, 0.250]` → **v4 `[1.993, 0.050]` (`0.34%` 편향)**
   - 비대칭 변동 `[2.89, 0.60]`: v3 `[2.042, 1.108]` → **v4 `[2.841, 0.637]` (`1.70%` 편향)**
   - 순수 정적 공선 (`C_A = C_B = const`): $P_{ii} = 0.50$ 자동 감지 → **`[1.565, 1.565]` 대칭 안전 수렴** (드리프트 0).
2. **`20 MiB/s` TCP + Pipe `/proc/io wchar` 오염 스트레스 ([exp_v4_a_rls_and_socket_stress.json](Warewall-code/results/exp_v4_a_rls_and_socket_stress.json)):** Warm SQLite (`50 Hz`) 프로세스 내부에서 `10 MiB/s` TCP 루프백 + `10 MiB/s` 파이프 트래픽을 동시 송출해 `wchar`를 오염시킨 상태에서 `AtomicJSON` (`350 KiB/s` 캡)을 실행:
   - `naive_wchar_no_guard` (v3 방식): `wchar` 오염으로 16 KiB 보정이 무력화되어 `AtomicJSON` `130 ops`·총 호스트 쓰기 **`1.54 MiB/s`**로 누수.
   - **`v4_socket_guarded`:** `240`개 중 **`234`개 에폭(`97.6%`)**에서 오염 자동 감지 → `AtomicJSON` `-46.2%` (`70 ops`), 총 호스트 쓰기 **`1.15 MiB/s`** (이론치 `1.14 MiB/s` 대비 **`99.1%` 정확**), SQLite P99 **`5.40 ms`**.

</details>

<details open>
<summary><b>🐳 Exp v4-C — 3단계 `io.max` 포렌식 (`docker/cli #5321` + API `O_DIRECT` vs `fsync`) & 실구동 Docker 26.1.5 `overlay2`</b></summary>

<br/>

실제 Home Assistant (`SQLite 3.53.2`) + Mosquitto Alpine 3컨테이너 ([exp_v4_c_docker_api_iomax.json](Warewall-code/results/exp_v4_c_docker_api_iomax.json)):
- **Tier 1 (`docker/cli #5321`):** 순정 Debian 13 `docker 26.1.5+dfsg1` CLI는 `--device-write-bps`를 `BlkioDeviceWriteBps=[]`로 침묵 드롭.
- **Tier 2 (Docker Engine API 진짜 `179:0 wbps=358400` 검증):** `/sys/fs/cgroup/io.max`에 진짜 `wbps=358400`을 기록하면 **`O_DIRECT`는 `360.9 KiB/s`(`io.stat 1 MiB`)로 정확 제한**되는 반면, **버퍼드 `fsync`는 `cgroup_disable=memory` 때문에 `61.9 MiB/s`(`io.stat 0 B`)로 무제한 통과** (`Home Assistant 89.4 TPS`, P99 `25.32 ms`).
- **`docker_wearwall_v4` (호스트 `--daemon-sock` + 중첩 OCI seccomp):** Home Assistant **`191.2 TPS` (`2.06×` vs default, `2.14×` vs API `io.max`)**, P99 **`11.44 ms` (`-56.1%`)**, `overlay2 copy_up+whiteout` 마모 **`-89.6%` (`-93.7%` `jbd2` tx)**.

</details>

<details>
<summary><b>📈 Exp v3-B/E & v4-B/D — 60초 · 300초(2.2 GiB) 내구성(생산적 쓰기 `40→88%`) & 엄격 $R_{\text{dev}}$ (`3.60×` 수명)</b></summary>

<br/>

<div align="center">
<img src="docs/assets/fig5_steadystate_60s.png" width="94%" alt="60s Steady-State and 300s 5-Minute Endurance"/>
</div>

- **300초(5분, `2.20 GiB` = 카드 용량의 `0.92%`, `10× dirty_expire` 체크포인트 안정성 검증):** 애드온 마모 **`-84.7%`** (`4,576.8 → 702.4 KiB/s`, `1.003×`), 전체 호스트 쓰기 **`-25.2%`** (`2.195 → 1.642 GiB`, 50 TBW 총 수명 `73.7 → 98.6일`, `+33.8%`), **생산적 DB/로거 쓰기 비중 `40.3% → 87.8%` (`3.24×` 더 많은 tx/GiB)**, RSS `13.1 MiB` 고정.
- **v4 60초 검증 (`exp_v4_d`):** `730.3 KiB/s` (`1.043×`), Core SQLite `430.9 TPS` (`7.59 ms` P99), **`SensorLogger` 오탐 `0회` (2,487 ops)**.
- **엄격 총량 캡 ($R_{\text{dev}}=1.50$ MiB/s, `exp_v4_b`):** 전체 호스트 쓰기 **`7.74 → 2.15 MiB/s` (`-72.2%`)**, 50 TBW 카드 총 수명 **`71.3 → 256.9일` (`3.60×`)**, DB 효율 **`2.69×`** (`25.7k → 69.2k tx/GiB`).

</details>

<details>
<summary><b>🛡️ Exp v2-D/v3-D/v4-B — 8종 우회 전면 차단 · `O_SYNC` `105%` 천장 튜닝 · `SIGURG` 0 `EINTR` · HoL 0 · RTT</b></summary>

<br/>

<div align="center">
<img src="docs/assets/fig7_bypass_coalesce.png" width="92%" alt="Bypass Hardening and 16 KiB Coalescing"/><br/><br/>
<img src="docs/assets/fig8_sensitivity.png" width="92%" alt="Parameter Sensitivity Sweeps"/>
</div>

- **단일 오픈 `openat(O_SYNC)` (`o_sync_opens=1`) + 무한 `pwrite()` 튜닝 (`exp_v4_b`):** 50 ms 에폭 토큰 리필 + `-8*burst` 부채 하한 적용으로 v3의 `-58.5%` 과잉억제(`145.2 KiB/s`)를 해소하고 **`3,921.1 → 374.7 KiB/s` (`-90.4%`, 버스트 보정 8초 상한 `358 KiB/s`의 `104.7%`)**로 정밀 수렴 (`kernel/signal.c:get_signal()` 유저스페이스 복귀 경계 `SIGSTOP` 25펄스로 커널 락 0개 불변식 유지).
- **나머지 7종 우회:** `pwritev2(RWF_SYNC)` `-91.1%`, `msync(MS_SYNC)` `-95.7%`, `sync_file_range()` `-88.4%`, 단명 `<15 ms fork()` `-94.7%`, `4× fork()` `-91.3%`, `openat(O_CREAT)` `-99.84%`, `io_uring_setup()` `-EPERM`.
- **정직한 Tracee RTT:** Fast-path `openat(O_RDONLY)` **유저스페이스 알림 왕복 0회** (`0.99 vs 1.19 µs` bare, 실행 분산 내), Trapped `ftruncate` **`7.28 µs` P50 (`10.42 µs` avg)** — microSD 동기 커밋(`3.05 ms`) 대비 **`0.34%`** (반면 `50 µs` NVMe 대비 `20.8%`이므로 엣지 microSD/eMMC로 적용 범위 명확 한정).

</details>

<details>
<summary><b>🚀 재현 가이드 (v5 핵심 스위트 · v4 스위트 · 턴키 Root 스위트 · 12.0쪽 논문 PDF)</b></summary>

<br/>

```bash
# 1) WearWall v5 바이너리 4종 빌드 (0 warnings)
cd Warewall-code && make

# 2) v5 핵심 실측 스위트 (독립 쿼터 · Oracle · 5종 Ablation · 3쌍 Shapley · 엄격 탄력 할당 · 1->32 스케일링)
python3 experiments/exp_v5_a_independent_quota_and_matched.py
python3 experiments/exp_v5_b_factorial_ablation.py
python3 experiments/exp_v5_c_expanded_shapley.py
python3 experiments/exp_v5_d_elastic_and_scale.py
python3 experiments/generate_report.py

# 3) (선택) 호스트 sudo/재부팅 가능 환경용 턴키 루트 스위트
sudo bash experiments/run_v4_root_suite.sh fs      # ext4 fast_commit + 루프백 ext4 + F2FS (재부팅 불필요)
bash experiments/run_v4_root_suite.sh memcg        # cmdline.txt cgroup_enable=memory 재부팅 후 실커널 memcg io.max

# 4) 12.0쪽 USENIX FAST 논문 PDF 빌드 & 문체 검사 (0 findings)
cd ../Warewall-Paper && make figs && make && make check
```

</details>
