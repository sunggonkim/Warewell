<div align="center">

# 🧱 WearWall

### **분리되지만 안 분리된 파일 쓰기: 엣지 컨테이너 환경의 공유 파일시스템 메타데이터 비용 격리**
*Isolating Shared Filesystem Metadata Costs across Containers on Edge Flash Storage*

[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%205%20%7C%20Linux%206.18-C51A4A?logo=raspberrypi&logoColor=white)](Warewall-code/)
[![Kernel Mod](https://img.shields.io/badge/Kernel%20Mod-Zero%20(Cov--Gated%20MAP--RLS%20%2B%20OCI)-2563EB)](Warewall-code/src/wearwall_gate.c)
[![Paper](https://img.shields.io/badge/Paper-USENIX%20FAST%20Format%20(12.0p%20Body)-EA580C?logo=latex&logoColor=white)](Warewall-Paper/main.pdf)
[![Style Check](https://img.shields.io/badge/Style%20Checker-0%20Findings-059669)](Warewall-Paper/scripts/check_style.py)
[![Experiments](https://img.shields.io/badge/v4%20Hardware%20Suites-300s%20%2B%20Docker%20API%20io.max%20%2B%20Socket%20Guard-7C3AED)](Warewall-code/results/REPORT.md)

[📄 논문 PDF 보기 (12.0p 본문 + 참고문헌)](Warewall-Paper/main.pdf) · [📐 v4 아키텍처 문서](Warewall-code/docs/ARCHITECTURE.md) · [💻 구현 코드](Warewall-code/) · [📊 전체 v4 실측 리포트](Warewall-code/results/REPORT.md)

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

## ⚡ 한눈에 보는 v4 실측 성과 (Raspberry Pi 5 · Linux 6.18 · Samsung `EE4S5`)

> 모든 속도는 엄격한 **IEC 이진 단위**(`KiB/s`, `MiB/s`, `GiB/day`), 50 TBW 수명은 제조사 십진 기준($50\times 10^{12}$ B)으로 통일했습니다. 모든 실험은 `root`/`CAP_BPF` 없이 순정 Raspberry Pi OS에서 실측되었습니다.

| 핵심 지표 | Linux 기본 (`none`) | 데이터 `io.max` (`API` / `data_only`) | 이전/절제 (`WW-Open` / `v3`) | **🧱 WearWall v4 (Cov-Gated MAP-RLS)** | 개선 효과 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **비순환 OOS 귀속 / 양방향 Shapley** | 51.70 pp / 45.85 pp | — | 4.36 pp | **4.53 pp OOS · 1.83 pp vs. Shapley** | **11.4× / 25.1× 정확** |
| **MAP-RLS 수리 편향 (200 에폭 검증)** | — | — | v3 고정 0.03: **22~29% 편향** | **Cov-Gated `[0.05, 3.5]`: 0.3~1.8% 편향** | **편향 15× 축소 · 공선 안전** |
| **대칭 타이트 쿼터 (`1.2 MiB/s` 양측)** | Atomic 6.94 MiB/s · P99 23.66 ms | — | Scalar EWMA P99 6.47 ms | **Atomic 1.33 MiB/s ($\lambda=2.01$) · SQLite 48.9 TPS / P99 6.75 ms** | **P99 -71.5% · 오염 0** |
| **`20 MiB/s` TCP+Pipe `wchar` 스트레스** | Host 7.95 MiB/s (`1,217 ops`) | — | 무가드 `wchar`: **1.54 MiB/s (`130 ops`)** | **소켓 가드(234/240 에폭): `1.15 MiB/s` (`70 ops`, P99 5.40 ms)** | **이론치 1.14 대비 99.1% 일치** |
| **60초 & 300초(5분, 2.2 GiB) 정상상태** | 4,329~4,577 KiB/s · 185 TPS | 3,374 KiB/s *(4.82× 누수)* | `WW-Open`: +9~18% 누수 | **699~730 KiB/s · 431~449 TPS · 0 Logger 오탐 · RSS 13.1 MiB** | **2.42× TPS · 생산 쓰기 40→88% (3.24× tx/GiB)** |
| **엄격 총량 내구성 캡 ($R_{\text{dev}}=1.5$ MiB/s)** | 총 7.74 MiB/s *(50 TBW 71.3일)* | — | Core 우선: 6.25 MiB/s *(88.2일)* | **총 2.15 MiB/s (-72.2%) → 50 TBW 256.9일 (`3.60×`)** | **카드 실수명 3.60× · tx/GiB 2.69×** |
| **실구동 Docker 26.1.5 `overlay2` 4컨테이너** | HA 92.8 TPS / P99 26.05 ms | API `io.max`: **89.4 TPS / P99 25.32 ms (`memcg` off)** | — | **HA 191.2 TPS / P99 11.44 ms (Host 5.91 MiB/s)** | **2.14× TPS · P99 -56.1%** |
| **실제 Docker `overlay2` `copy_up`+whiteout** | 6,948.5 KiB/s *(1,787 tx)* | — | — | **726.0 KiB/s *(113 tx)*** | **-89.6% 마모 (-93.7% tx)** |
| **8종 우회 벡터 + 단일오픈 `O_SYNC` 튜닝** | 3.0~8.2 MiB/s 무방비 | 100% 뚫림 | v3 `O_SYNC`: 145 KiB/s (-58% 과잉억제) | **`O_SYNC` 374.7 KiB/s (105% 천장) · 전 8종 -88~-99.8% · 0 `EINTR`/HoL** | **과잉억제 0 · 무락 불변식** |
| **정직한 Tracee RTT (`/dev/shm` tmpfs)** | 0.67~1.19 µs *(Bare)* | — | — | **Fast-path 0.00 µs · Trapped 7.28 µs P50 (10.42 µs avg)** | **microSD 대비 0.34% · E2E 동등** |

---

## 🏗️ WearWall v4 3-Layer 폐루프 아키텍처 (커널 무수정 · 소켓 면역 · OCI 호환)

<div align="center">
<img src="docs/assets/fig3_arch.png" width="92%" alt="WearWall v4 3-Layer Closed-Loop Architecture"/>
</div>

---

## 🔬 인터랙티브 v4 실험 결과 탐색기 (클릭해서 펼쳐 보기)

<details open>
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
- **정직한 Tracee RTT:** Fast-path `openat(O_RDONLY)` **`0.00 µs`**, Trapped `ftruncate` **`7.28 µs` P50 (`10.42 µs` avg)** — microSD 동기 커밋(`3.05 ms`) 대비 **`0.34%`** (반면 `50 µs` NVMe 대비 `20.8%`이므로 엣지 microSD/eMMC로 적용 범위 명확 한정).

</details>

<details>
<summary><b>🚀 재현 가이드 (비특권 v4 스위트 · 턴키 Root 스위트 · 12.0쪽 논문 PDF)</b></summary>

<br/>

```bash
# 1) WearWall v4 바이너리 4종 빌드 (0 warnings)
cd Warewall-code && make

# 2) 비특권 v4 실측 스위트 실행
python3 experiments/sim_rls_proof.py
python3 experiments/exp_v4_a_rls_and_socket_stress.py
python3 experiments/exp_v4_b_osync_and_rdev.py
python3 experiments/exp_v4_c_docker_api_iomax.py
python3 experiments/exp_v4_d_60s_ci_verify.py
python3 experiments/generate_report.py

# 3) (선택) 호스트 sudo/재부팅 가능 환경용 턴키 루트 스위트
sudo bash experiments/run_v4_root_suite.sh fs      # ext4 fast_commit + 루프백 ext4 + F2FS (재부팅 불필요)
bash experiments/run_v4_root_suite.sh memcg        # cmdline.txt cgroup_enable=memory 재부팅 후 실커널 memcg io.max

# 4) 12.0쪽 USENIX FAST 논문 PDF 빌드 & 문체 검사 (0 findings)
cd ../Warewall-Paper && make figs && make && make check
```

</details>
