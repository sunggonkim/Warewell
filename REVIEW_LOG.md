# WearWall Master Review & Engineering Audit Log (`v1` → `v13`)

This document consolidates **all** external and internal reviews (USENIX FAST 5-PC forensic audits + Stanford ML Group `paperreview.ai` OSDI & SOSP reviews) so every revision addresses **root causes** rather than patchwork prose edits.

---

## 1. Review Trajectory Summary

| Version | Venue / Reviewer | Verdict / Score | Key Wins | Remaining Blockers at That Version |
| :--- | :--- | :--- | :--- | :--- |
| **v1** | FAST Forensic | Desk Reject / Reject | Strong problem (`jbd2` 79.5% leak), Zero-Lock Wait Invariant | Double-blind leak, 7 bib errors, open-loop +69% quota leak, 5s runs, no baselines |
| **v2** | FAST Forensic | Short: Borderline / Long: Reject | Closed-loop EWMA, 60s runs, 0 EINTR, DBLP bib fixes | Non-existent `SEC("lsm/uring_sqe")`, EWMA concurrency unidentifiability, 2.17× 60s/10s drift |
| **v3** | FAST Forensic + OSDI (`paperreview.ai`) | FAST Borderline / OSDI Weak Reject | Real Docker 26.1.5 `overlay2`, 300s run, Shapley GT, warm-WAL consistency | `cgroup_disable=memory` Docker `io.max`, MAP-RLS shrinkage bias, `wchar` socket contamination, no `fast_commit`/separate `ext4` |
| **v5–v6** | SOSP (`paperreview.ai`) | Weak Reject | Unified 300s (`2.50×`), Docker `2.09×`, 5×20s oracle, partial-donor conservation, `N=32` tracee RTT | Refill-rate algebra vs physical write bound conflation, no native `memcg` `io.max`, no `fast_commit`/separate `ext4`, no kernel tracepoint validation |
| **v7–v8** | SOSP (`paperreview.ai`) + FAST 5-PC | SOSP Weak Reject / FAST 2.4/6.0 | Native rebooted `memcg` `io.max` (`12.5–17.9×` leak, `2.32×` SQLite), lossless `ftrace` GT (`4.22–4.30 pp`), `fast_commit` `fc_info` (`99.9%` fallback) | Multithread `K=32` `2τ_max` bypass, non-PSD pairwise clipping ($N \ge 3$), missing ARM64 syscalls, no `PADLL` baseline, 397w abstract, 4 bib errors, arithmetic inconsistencies |
| **v9** | FAST 5-PC + OSDI (`paperreview.ai`) | FAST 3.4/6.0 (Borderline) / OSDI Weak Reject | `K=32` multithread blocked (`-95.0%`), exact Jacobi PSD + normalized RLS, `4 KiB kernel8.img` (`11.7–19.9×` leak, `2.22×` zero retuning), 60s all-tenant cap (`+3.8%`), 205w abstract, bib fixed | **6 Root Issues targeted in `v10` below** |
| **v10** | FAST 5-PC + SOSP (`paperreview.ai`) | **FAST 4.0/6.0 (Weak Accept / Champion 5!)** / SOSP Weak Reject | `R1`–`R6` all resolved (`0.60 ms` FD-holder hot-restart, Hybrid `-86%`, `PADLL` 3-point sweep, `4 KiB` `3×60s` `2.34×`, 60s 3-rule `ftrace` `2.38–6.23 pp`); **0 Reject votes in FAST PC!** | `v6` vs `v10` 300s binary reconciliation, explicit host-write contract + unprivileged syscall-to-feature mapping, `3×20s` vs `3×60s` trial-length labeling, `PADLL` durable ops comparison, `F2FS` QoS-only framing, `NOTIF_RECV`-to-`/dev/shm` micro-window, **per-panel plot legends & semantic colors (`Fig 1, 4, 6, 7, 8`)** |

---

## 2. Open Root Issues Targeted in `v10` (No Patchwork!)

| ID | Source Reviewer | Root Issue | `v10` Engineering / Experimental Fix | Status |
| :--- | :--- | :--- | :--- | :---: |
| **R1** | FAST Rev D (P0) | Supervisor `SIGKILL` causes permanent `-ENOSYS` on trapped syscalls because listener FDs close | Implemented `src/wearwall_fdholder.c` (`SCM_RIGHTS` FD-store) + `/dev/shm` inflight `notif_id` sweep + `--fdholder-sock` hot-restart; live `kill -9` verified **`0.60 ms` respawn, `0 -ENOSYS`, `552.2 TPS` / `8,843 ops`** | **DONE (v10)** |
| **R2** | FAST Rev D (P0) | Pure async buffered writes (`openat(O_WRONLY)+write`, NO `fsync`) leaked `3,234 KiB/s` (`pulses=0`) in `v9-A` | Benchmarked Hybrid `memcg io.max + WearWall` (**`329.7 KiB/s`, `-86.0%`**) vs. standalone guard (`2,013.3 KiB/s`, `-14.6%`), documented honestly in Table 6 & §4.4 | **DONE (v10)** |
| **R3** | OSDI #1 + FAST Rev A/C | Same-gate `padll_fixed` tested only one arbitrary price (`16 KiB/op`) | 60s 3-point sweep (`16 / 24 / 80 KiB/op`) vs. `wearwall_open` vs. `wearwall_closed`: `16k` leaks `+25.7%`, `24k` paces `SQLite` `10,497×` (`339.5 TPS`), `80k` crushes `SQLite` to `102.0 TPS` & logger `-52%`, `wearwall_open` leaks `+121.4%`, **`WearWall` = `468.3 TPS`, `2` paces, `496.6 KiB/s` (`693.3` ledger)** | **DONE (v10)** |
| **R4** | FAST Rev A + OSDI | Loopback `F2FS` called "native" and loopback `Separate 4× ext4` (`1.72×`) in Abstract/Conclusion | Removed `1.72×` loopback claim from Abstract/Conclusion; strictly labeled all loopback `ext4`/`F2FS` rows as loopback with `lo_req_flush()` caveat | **DONE (v10)** |
| **R5** | OSDI #1 + FAST Rev B | `4 KiB` transfer was `20s`; no 60s kernel trace or allocation sensitivity | Upgraded `4 KiB` to **`3×60s`** (`196.1` real `io.max` vs. **`459.0 ± 7.4 TPS = 2.34×`**, P99 `7.43 ± 0.11 ms`, host `-22.8%`); added **60s lossless `ftrace`** (`437.5–492.4 KiB/s` across all six 10s windows; 3-rule sensitivity: **`2.38 pp` Dirtied-Block**, **`3.45 pp` Equal-Overhead**, `6.23 pp` Handle-Count) | **DONE (v10)** |
| **R6** | OSDI Clarity + FAST Rev B | Micro-inconsistencies (`300.6 s`, `94 µs = 3.1%`, Fig 8 co-located, QoS vs endurance-cap framing) | Fixed every denominator, percentage, and label across `main.tex`, `3.Design.tex`, `4.Evaluation.tex`, `7.Discussion.tex`, `6.Conclusion.tex` | **DONE (v10)** |

| **v11–v12** | Prof. Kim Lab 10-Point Audit + 3rd Review (GO, FAST #1) | **FAST Ready** | Unified-binary 300s (`2.47×`, `-22.7%`, `511.4 KiB/s`), `HITO`/`STATOR` 1:1 figures + per-panel legends, **named SOTA competitors on Fig 1b, 5a, 6a, 7a (`Native io.max`, `PADLL-16K/24K/80K`)**, **8-tenant (`3.44 pp`) & 4-tenant identical collinear (`0.77 pp`, `spread 0.077`) lossless `ftrace` generality**, sharpened `PADLL`/`Split-Level`/`Enlightening`/`DC-Store` positioning | Multi-device NVMe/eMMC hardware (explicitly scoped in §5) |

---

## 3. `v11` Final Polish & Reproducibility Sync (FAST 4.0 → Shepherded Accept + SOSP Revision)

| ID | Source Reviewer | Issue | `v11` Fix | Status |
| :--- | :--- | :--- | :--- | :---: |
| **V11-1** | FAST Rev B/C (Top Priority) | §4.2 300s run (`832.4 KiB/s`) was from `v6` binary while `R3/R5` (`496.6 / 437–492 KiB/s`) are from `v10` | Re-ran full 300s (`none` + `WearWall`) on final unified binary (`exp_v11_300s_unified.json`): **`470.1 TPS` (`2.47×`), `7.44 ms` P99 (`-55.1%`), `1.652 GiB` (`-22.7%`), `511.4 KiB/s` solo-inferred (`249.7`/`261.7`, `-89.9%`), `696.5 KiB/s` ledger (`99.5%`), `3` forced releases, `3.20×` tx/GiB** — 100% consistent with `R3`/`R5`! | **DONE (v11)** |
| **V11-2** | SOSP (`paperreview.ai`) + FAST Rev C/D | Explicit host-write control contract + unprivileged syscall-to-feature mapping (`ΔH, ΔM, S_meta, S_data`) + `8 KiB` floor + Eq. (4) vs damped update | Added explicit control contract in §3.1, syscall-to-feature mapping & Eq. (4) qualification in §3.2, Hybrid vs standalone scope in Abstract/§3.1 | **DONE (v11)** |
| **V11-3** | SOSP (`paperreview.ai`) | Abstract/Conclusion lumped `3×20s` (16 KiB) and `3×60s` (4 KiB) as "60s CIs"; `F2FS` backing traffic `4.1→4.4 MiB/s` | Distinguished `3×20s` (16 KiB) vs `3×60s` (4 KiB) CIs; framed loopback `F2FS` explicitly as QoS gain (not write savings); added durable add-on ops (`183/191` vs `220/220` at `+37.9%` SQLite TPS) to `PADLL` comparison | **DONE (v11)** |
| **V11-4** | FAST Rev D | Microsecond `NOTIF_RECV`-to-`/dev/shm` non-atomic window + R1 2-container warm-reset state | Documented 2-container R1 setup + warm-reset in §4.4 and `NOTIF_RECV`-to-`/dev/shm` window in §5 | **DONE (v11)** |
| **V11-5** | User Visual Audit | Mismatched shared legends (`Fig 4, 7, 8`) & unexplained 6-color rainbow bars (`Fig 1b`, `Fig 7b`) | Rebuilt `Fig 1b, 4, 6, 7, 8` with per-panel top legends matching exact panel series, single swatches, grayscale-safe hatching, and semantic colors (`Solo Ref / Baselines / WearWall`, `Partial Batch / Full Coalescing`); rebuilt `Fig 2, 3` in `HITO` 1:1 TikZ style | **DONE (v11)** |

---

## 4. `v13` USENIX FAST 5-Reviewer Simulation + Stanford SOSP Full Resolution (`exp_v13_fast_sosp_suite.json`)

| ID | Source Reviewer | Root Issue | `v13` Engineering / Hardware Experimental Resolution | Status |
| :--- | :--- | :--- | :--- | :---: |
| **V13-1** | FAST Rev B/E + SOSP | QoS mode (`-22.7%` host writes) vs `R_dev=1.5 MiB/s` (`129 TPS`) narrative tension | Measured 5-point `R_dev` Pareto frontier (`Fig 5c`, `Table 4`): at **`R_dev=2.5 MiB/s`**, host writes drop **`-67.7%` (`7.29 → 2.36 MiB/s`)** while exceeding unprotected SQLite (`196.8` vs `190.3 TPS`); at **`R_dev=4.0 MiB/s`**, host writes drop **`-49.3%` (`3.70 MiB/s`)** at **`314.2 TPS` (`1.65×`)**; `81k–88.8k tx/GiB` across entire curve | **DONE (v13)** |
| **V13-2** | FAST Rev A/E | Missing native Linux baselines (`BFQ`, `Kyber`, `ext4 commit=60`, HA `synchronous=NORMAL`) | Benchmarked on native `/dev/mmcblk0p2`: `Kyber` (`195.9 TPS, 7.23 MiB/s`), `commit=60,noatime` (`195.0 TPS, 7.21 MiB/s` — `fsync` forces immediate `jbd2` commits), `BFQ 1000:1` (`457.3 TPS` sat, but leaks **`7,912 KiB/s` / `6.62 MiB/s`** and `56.83 ms` P99 at `20 Hz` SQLite!), HA `WAL+NORMAL` (`-42.9%` P99 & `-78.0%` add-ons uncapped, or `-58.9%` host writes at `8 MiB/s` core limit) | **DONE (v13)** |
| **V13-3** | FAST Rev B | Fresh-card-only evaluation (no high occupancy or random-write preconditioning) | Filled `mmcblk0p2` to **`79.0%` user occupancy (`~82%` incl. reserved)** + **`2.0 GiB` (`524,288 × 4 KiB`) random `O_DIRECT` overwrites** (`732.4 IOPS`, `715.9 s`); 60s `WearWall` lifts SQLite **`2.31×` (`200.5 → 462.1 TPS`)**, host `-20.0%` (`7.12 → 5.70 MiB/s`) | **DONE (v13)** |
| **V13-4** | FAST Rev A/D | `O_DIRECT` (`openat` & `fcntl(F_SETFL)`), `io_uring_setup -EPERM`, RLS poisoning, `5× SIGKILL`, `$N=32$` `12.7%` CPU | Added cBPF `openat(O_DIRECT)` + conditional `fcntl(F_SETFL, O_DIRECT)` trap (`2,966.8 → 382.7 / 382.3 KiB/s`, **`-87.1%`**), `-ENOSYS` on `io_uring_setup`, Huber-clipped RLS + data-sync $\lambda \le 1.35$ (`2.5 MiB/s` external noise: **`552.6 TPS`, `2` DB paces**), **`5×` consecutive `SIGKILL`** (`0.59 ms` mean respawn, `0 -ENOSYS`, `504.0 TPS`), and $O(N)$ `cgroup.procs` + 1-pass `/proc` cutting `$N=32$` CPU **`5.8×` (`12.68% → 2.19%`)** | **DONE (v13)** |
| **V13-5** | SOSP (`paperreview.ai`) + FAST Rev C/E | Missing `wearwall_fixed_res` ($\lambda \equiv 1$) & `padll_diff` controls, collinear unequal-cost check, live Mosquitto QoS-1, prior/RLS sensitivity | Added `Table 3` ladder (`wearwall_fixed_res` `713.9 KiB/s`, `padll_diff` `702.4 KiB/s`; MAP-RLS cuts unequal-cost share error `9.62 → 2.42 pp` collinear and **`3.19 → 0.50 pp`** phased), live Docker `eclipse-mosquitto` QoS-1 (**`120/120 PUBACK`s, `0` drops, `0.22 ms` P99**), and `Table 9` `±50%` prior & $\beta_{\text{rls}}$ sweep (`688.6–696.6 KiB/s` ledger) | **DONE (v13)** |
| **V13-6** | FAST §2.2 Audit | 9 data-integrity, kernel-fact, & layout bugs (`§3.4` recurrence, `Fig 5b` denominator mix, `Table 6` mixed schema, Linux 7.0 `io_uring` fact, ghost eBPF CO-RE, `0.45` WAL constant, canonical refs) | All 9 fixed: `§3.4` = `0.031–0.048%`, `Fig 5b` = physical `mmcblk0 MiB/s`, `Table 6` split into `Table 6` (Docker) & `Table 7` (Hardening), Linux 7.0 cBPF opcode allow/deny fact corrected, un-evaluated eBPF CO-RE removed from contributions & `Fig 3`, `Algorithm 1` + $\phi_2=0.50$ straddle geometry added, `F2FS`/`Jeong`/`WALDIO`/`BFQ`/`Cake` cited | **DONE (v13)** |

---

## 5. Known Hardware Scope Boundaries (Explicitly Scoped in §5 Discussion)
- Single physical board (Raspberry Pi 5) and single microSD model (`Samsung EE4S5` 256 GB, validated up to 79% occupancy + 2.0 GiB 4 KiB random `O_DIRECT` preconditioning); multi-vendor soldered eMMC, raw-partition per-container `ext4` (without resizing live `/`), and multi-TBW destructive NAND aging remain explicitly scoped in §5.
- `SECCOMP_RET_USER_NOTIF` provides QoS admission rather than a TOCTOU-free security sandbox, and `SIGSTOP` duty-cycling on un-gated `O_SYNC`/`O_DIRECT` loops pauses the container process group cleanly at userspace return while temporarily suspending sibling non-I/O threads inside that container.


---

## v14 — Equation-Free STATOR-Style Systems Rewrite & Complete Replicated Hardware Suite (2026-12-25)

### Root Code & Mechanism Upgrades
1. **Direct VFS `I_DIRTY_DATASYNC` Inspection (`wearwall_gate.c`)**: Replaced the heuristic transaction-conservation `s_data_cand` formula with direct in-RAM `stat("/proc/<pid>/fd/<fd>")` (`st_size` / `st_blocks`) inspection against an 8-entry per-container inode cache on `fdatasync`/`sync_file_range`. Pre-allocated warm `SQLite WAL` stays at 0 metadata cost while extending `SensorLogger` appends attribute their own 1,180 KiB/s `jbd2` commits directly to the logger—curing the v13 `+41%–59%` add-on over-charging down to **`-3.0%` over 60 s** and **`+2.0%` over 300 s × 3**.
2. **Tier-1 Auto Leaf-Cgroup `io.stat` + Zero-Constant Block Geometry**: Fixed `used_iostat = 1` unconditional guard, added dynamic `/sys/block/<dev>/dev` major:minor detection and automatic leaf cgroups for standalone spawns, and simplified Tier-2 folio de-inflation to pure block geometry (`n_folios`, `aligned_total`, `sync_blks`).
3. **Cross-Epoch `trailing_score` + Writable `openat` + Process-Targeted `SIGSTOP`**: Added 500 ms decaying `trailing_score` for zero-active epochs, trapped writable `openat(O_WRONLY|O_RDWR)` in cBPF (sealing 30 s Docker `overlay2 copy_up` by **`-97.3%`**, `14,222.1 -> 380.3 KiB/s`), and targeted `SIGSTOP` to `ungated_writer_pid` (keeping co-located `eclipse-mosquitto` QoS-1 at **`249/249 PUBACK`s, 0 disconnects, 0.26 ms P99** during 82.7% `SIGSTOP` duty cycle while honestly disclosing 501.5 ms same-`tgid` thread pause).

### Replicated Hardware Suite (`Warewall-code/results/exp_v14_stator_grade_suite.json`, All 60–300 s)
- **60 s × 3–5 Steady-State Mix A**: `Unprotected` 173.9 TPS / 7.098 MiB/s vs. `Native memcg io.max` 197.5 TPS / 6.830 MiB/s vs. `ext4 commit=60` 174.4 TPS vs. `BFQ 1000:1 + io.max` 451.4 TPS (leaking 2.28× add-ons) vs. **`WearWall QoS` 453.5±14.1 TPS (2.61×, P99 7.51 ms, 5.768 MiB/s, -3.0% ledger alignment, $p = 1\times 10^{-6}$)**.
- **300 s × 3 Endurance**: `Unprotected` 174.7 TPS / 7.319 MiB/s vs. **`WearWall QoS` 454.7±18.2 TPS (2.60×, P99 7.44 ms, 5.766 MiB/s, -21.2%, 3.30× tx/GiB, +2.0% ledger alignment)**.
- **Realistic Intermittent DB (60 s × 3)**: At 20 Hz and 5 Hz `SQLite`, `BFQ 1000:1 + io.max` leaks 7.630 and 7.843 MiB/s (0% reduction), whereas **`WearWall` lowers host writes 68.7% (2.390 MiB/s) and 71.0% (2.275 MiB/s)** ($p < 0.001$).
- **Unseen Mix B (`fio-32K + ZeroXattr`, 60 s × 3) & 90 s 3-Phase Regime Shift (90 s × 3)**: Fixed `PADLL-Diff` fails with 84.2% held-out error (`fio +101%`) and 38.2% regime-shift MAE (`Phase 3 +81%`), whereas **50 ms residual feedback (`WearWall-FixedRes`) cuts error 4.2× (19.8%) and 9.8× (3.9% MAE)** ($p < 0.001$).
- **Aggregate Caps (`R_dev = 2.5, 4.0 MiB/s`, 60 s × 3)**: Locks host writes to `2.503` (+0.13%) and `3.965` (-0.88%) MiB/s (-64.7% and -44.1% host traffic) while lifting `SQLite` 1.40×–2.17× (242.7–378.0 TPS) at the explicitly disclosed P99 latency trade-off (24.5–68.7 ms).
- **Real Open-Source 4-Container Docker `overlay2` (`memcg ON`, 60 s × 3)**: `Docker Alone` 259.6 TPS, `Docker Default` 93.4 TPS, `Docker API io.max` 93.9 TPS (7.412 MiB/s), **`Docker + WearWall` 199.1±7.9 TPS (2.12×, P99 12.38 ms, 4.818 MiB/s, -35.0%)**.
- **Performance-Governor RTT (`5 × 5,000`) & Unified 60 s × 3 Sensitivity**: Fast-path `openat(O_RDONLY)` 0.786 vs. 0.846 µs (+60 ns monotonic), trapped `ftruncate` 5.71 µs P50; unified sensitivity confirms `440.5–454.4 TPS` across $\tau_{\max}$, $\pm 50\%$ prior, and $\beta_{\text{rls}}$.

### Equation-Free Paper Verification
- **0 `\begin{equation}` blocks**, consolidated to **7 tables + Algorithm 1**, **0 `Overfull \hbox`**, **0 warnings**, **`0 finding(s)`** in `scripts/check_style.py`, **`DOUBLE_BLIND_CLEAN`**, 13 pages total (11.15 body pages + 1.85 References), visually inspected across all 13 pages.


---

## 6. `v14` Stanford `paperreview.ai` (SOSP, Dec 24, 2026) 리뷰 기록 및 "왜 계속 Weak Reject인가?" 근본 원인 정리

### 6.1 `v14` SOSP 리뷰 원문 요약 (`Verdict: Weak Reject`)
- **인정받은 강점 (v14에서 확실히 통함):**
  1. **Intermittent DB (5–20 Hz) 결과:** `BFQ + io.max`가 saturated SQLite는 거의 따라잡지만 5–20 Hz에서는 호스트 쓰기 절감 `0%`인 반면 `WearWall`이 `-69~71%` 줄인 점이 *"particularly compelling"*으로 극찬.
  2. **Same-gate Transfer Ablation:** 정상(stationary) 믹스에서는 정적 페이싱도 충분하지만, 워크로드가 바뀌면 50 ms 잔차 피드백이 결정적이며 **단순한 `WearWall-FixedRes`가 선택적 RLS를 두 전이 실험 모두에서 이긴 점**이 매우 유익한 시스템 인사이트로 평가됨.
  3. **Control Contract Table (Table 2) & Worked Example & 정직한 트레이드오프 공개:** Supervisor 불변식 vs. 경험적 디바이스 한계 분리, 50 ms 에폭 바이트 예시, P99 상승·애드온 지연·NAND wear 한계 명시 모두 호평.
  4. **Native `memcg` `io.max` 검증 및 3-규칙 Tracepoint 비교:** Docker 설정/memcg 비활성화 문제와 본질적 공유 저널 문제를 깔끔히 분리.

- **남아 있는 핵심 약점 4축 (Weak Reject를 유발한 직접 원인):**
  1. **동시 실행 시 테넌트별 귀속 정확성 증명 한계 (Attribution & Byte Balance):**
     - `Ledger` vs. `ops × solo B/op` 일치는 동시 실행 시 `jbd2` 배칭·체크포인트로 인해 변하는 실제 테넌트별 한계 비용(marginal impact)을 독립적으로 증명하지 못함.
     - 대표 실험에 대한 **완전한 바이트 수지표(Byte Balance Table)** 누락: `Host bytes = Directly accounted (io.stat) + Allocated residual + Unapportioned background + Clipped debt`, 그리고 에폭별 overshoot/deficit 분포 및 레짐 전환 후 settling time 미제시.
     - `fdatasync` `st_size`/`st_blocks` 체크는 `ext4` dirty 상태의 직접 관측이 아닌 **분류 휴리스틱**으로 표현해야 정확함.
  2. **Matched Useful Work(동일 애드온 처리량) 비교 및 동일 게이트 내 분해 실험 부재:**
     - Table 4에서 `WearWall`은 애드온을 `4,267 -> 614 ops` (`-85.6%`, P99 `325 ms`)로 대폭 감속시킨 결과이므로, **고정된 현실적 애드온 요청률(fixed offered rate)**에서 queue backlog·end-to-end latency·SQLite tail·host bytes를 비교하는 *matched-service* 평가가 없음.
     - Aggregate Cap(`R_dev`)에서 **탄력적 공유(elastic sharing) vs. 고정 예약(fixed reservation) vs. 단순 기기 전체 피드백(device-wide feedback)**의 기여를 동일 총 쓰기율에서 분해하지 않음.
  3. **하드웨어 단일성 (1 보드 × 1 microSD 모델) & SOSP 눈높이:**
     - RPi 5 1대 + Samsung `EE4S5` microSD 1종 + 5분 실행은 *"edge flash 전반"*을 주장하기에 외부 타당성이 약함 (2번째 플래시 매체/eMMC 또는 동일 물리 장치 내 raw-partition 분리 `ext4` 비교 부재 — `Sync+Sync`에서 보듯 장치 큐/flush 간섭 vs. 공유 저널 간섭 분리에 필요).
  4. **v14에서 놓친 구체적 불일치 3건 & Related Work 포지셔닝:**
     - **Fig 4 불일치:** `fig4_attribution.pdf`를 v14에서 재생성하지 않아 그래프 막대 수치와 캡션/본문 수치가 서로 다름.
     - **75 KiB vs. 64 KiB 모순:** `AtomicJSON` 1 op 총비용(75 KiB)과 단일 시스콜 gate 비용(10–18 KiB)을 구분하지 않아 `B_i >= C_op` 규칙과 `64 KiB` 기본값이 모순처럼 보임.
     - **`200 ms` (`tau_max`) 정의 모호:** 1회 timerfd 슬라이스 상한인지, 누적 대기 상한인지 불명확.
     - **선행 연구 대비 차별점 과장:** `PADLL-Diff`는 정적 ablation이지 실제 동적 `PADLL`이 아니며, `PAIO`(다운스트림 피드백), `AdapTBF`(토큰 보존 대여), `IORM`(버스트 vs. 수렴)이 이미 존재하므로 차별점을 *"공유 로컬 파일시스템(`ext4/jbd2`)의 부분 관측 가능한 저널 비용을 커널 무수정으로 조정"*에 정확히 좁혀야 함.

---

### 6.2 종합 진단: 왜 `v3` → `v14`까지 고쳤는데 `paperreview.ai`가 계속 `Weak Reject`인가?

| 원인 분류 | 설명 | 해결 난이도 / 성격 |
| :--- | :--- | :--- |
| **① 학회 트랙(SOSP) vs. 논문 체급 미스매치** | `paperreview.ai`에서 **SOSP**로 제출 중. SOSP(채택률 ~15%)는 새로운 OS 추상화나 다중 장비/대규모 검증을 요구하므로, **"RPi 5 1대 + microSD 1종 + 근사적 유저스페이스 귀속"** 조합은 구현이 아무리 깔끔해도 SOSP 기준 `Weak Reject` 천장에 걸리기 쉬움. (FAST / EuroSys / MobiSys / SYSTOR가 훨씬 자연스러운 타깃.) | **전략/타깃 선택 문제** |
| **② "Per-tenant write budgeting"이라는 과한 중심 주장** | 리뷰어가 매 라운드 반복해서 찌르는 한 줄: *"근사적인 잔차 분배 + solo B/op 비교로는 동시 실행 시 정확한 테넌트별 쓰기 예산 보장을 증명할 수 없다."* 반대로 리뷰어가 매번 극찬하는 것은 **(a) 5–20 Hz 간헐 DB에서의 호스트 쓰기 `-70%` 절감**, **(b) 레짐 전환 시 `WearWall-FixedRes`의 압도적 안정성**, **(c) 커널 무수정 `pre-entry` QoS 격리**. | **프레이밍 전환 문제** (`WearWall-FixedRes`를 메인으로, RLS는 부록/ablation으로 축소 + "accurate per-tenant budgeting" 주장을 "best-effort shared-journal QoS & rate control"로 정렬) |
| **③ 실제 남아있는 3가지 실험·분석 공백** | (1) **Byte-Balance 표** (`io.stat` + `allocated residual` + `unapportioned` + `clipped debt` 합 = 100% host bytes) + 1초 윈도우 분포/settling time, (2) **고정 애드온 요청률(fixed offered rate) 기반 matched-service 실험** + `R_dev`에서 fixed-res vs. elastic vs. global-feedback 분해, (3) **두 번째 스토리지 매체**(USB SSD / 다른 microSD / eMMC) 또는 **동일 기기 raw-partition 분리 `ext4`** 비교. | **추가 실험 가능 항목** (①②는 현재 RPi 5에서 바로 가능, ③은 USB/SD 1개만 꽂으면 가능) |
| **④ v14의 작은 문서 미스 3건** | `Fig 4` 구버전 그래프 미갱신, `75 KiB` op vs. `64 KiB` burst 설명 미분리, `200 ms` 1회 슬라이스 정의 불명확. | **즉시 수정 가능 (10분)** |


---

## 7. `v15` SOSP/FAST Blocker Closure (`exp_v15_sosp_closing_suite.json`, 2026-12-25)

All actionable software, experimental, framing, and visual gaps from the `v14` `paperreview.ai` SOSP review were closed cleanly:
1. **Primary Architecture Simplification (`WearWall-FixedRes` Primary):** Promoted parameter-free 50 ms residual feedback ($\lambda = 1$, zero RLS parameters) to the primary controller in Abstract, §1, §3 (`Fig 3`), §4, and §7, moving optional bounded Jacobi-PSD RLS to an ablation; aligned all claims strictly to *best-effort shared-journal QoS isolation and aggregate host-write rate control on a Raspberry Pi 5 microSD platform*.
2. **Complete 100% Host Byte Balance & Settling Time (`Fig 4(b)` + §4.1):** Mix A QoS (`71.0%` direct `io.stat` + `29.8%` allocated residual + `0.0%` unapportioned + `0.90%` clipped debt), `+2.5 MiB/s` unrelated external writer (`61.5%` direct / `39.4%` residual, SQLite `512.4 TPS` with 1 pace), `R_dev = 2.5/4.0 MiB/s` (`83.9%/82.6%` direct, `19.6%/19.0%` residual, 1 s signed error P10/P50/P95 `-7.9%/+0.2%/+10.8%` and `-6.5%/-0.7%/+6.0%`), and 90 s regime shift (`0.2 s` and `0.3 s` settling times).
3. **Matched Useful Progress at Fixed Offered Add-on Rates (§4.2):** At `4+4 Hz` (`480` offered ops, within 700 KiB/s cap), `WearWall (FixedRes)` completes **`99.8%` (`479/480`)** with **`2.3×` lower add-on P99** than `BFQ+io.max` (`218` vs `503 ms`); at `8+8 Hz` (`960` offered ops, over-cap burst), `WearWall` delivers `64.6%` (`620/960`) with **`3.0×` lower add-on P99** (`327` vs `969 ms`) and higher SQLite (`443.6` vs `432.4 TPS`).
4. **Same-Rate `R_dev = 4.0 MiB/s` Elastic Decomposition (§4.2):** Under phased-idle add-ons resuming simultaneously at `t = 20 s`, `Global Device Pacing` leaks `6.02 MiB/s` (`8.07 MiB/s` resume peak), `Fixed Reservation` wastes idle capacity (`310.7 TPS`, `42.6 ms` P99), whereas **`Elastic Refill Sharing` lifts SQLite `+7.5%` to `334.1 TPS` ($p < 0.001$) and lowers P99 `-23.2%` to `32.7 ms`** with simultaneous-resume 1 s peak bounded at `4.12 MiB/s` (`+3.0%`).
5. **All 3 v14 Clarity & Related-Work Fixes:** Rebuilt `fig4_attribution.pdf` to match exact `v14/v15` 3-convention tracepoint MAE (`2.38, 5.19, 6.23 pp`) and 100% Byte Balance; separated per-syscall gate cost (`6–18 KiB`) from complete 4-syscall `AtomicJSON` op cost (`36 KiB` gate / `75 KiB` flash) explaining `B_i = 64 KiB`; explicitly defined `tau_max = 200 ms` as a single `timerfd` sleep-slice cap; renamed `PADLL-Diff` → `Static-Diff` (`PADLL`-inspired static ablation) and added `PARDA` (FAST '09) and `Pisces` (OSDI '12) in `paper.bib` & §5.
6. **Build Verification:** `0` `\begin{equation}`, `0 finding(s)` (`check_style.py`), `0` `Overfull \hbox`, `0` warnings, `DOUBLE_BLIND_CLEAN`, 14 pages (`References` on Page 12).


---

## 8. SOSP / USENIX FAST Best-Paper 도약을 위한 심층 아키텍처·실험 청사진 (`v15` → `v16`)

`v1` → `v15`까지의 모든 리뷰(`paperreview.ai` OSDI/SOSP 5회 + FAST 5인 PC 모의심사 4회)를 교차 분석하면, 현재 `v15`가 "단단한 Accept 경쟁권"을 넘어 **SOSP 채택 / FAST Best-Paper 급**으로 올라서기 위해 깨야 할 **본질적 천장(Ceiling) 4가지**와 이 RPi 5 커널(`Linux 6.18.50+rpt-rpi-2712`)에서 즉시 가능한 **돌파구**는 다음과 같다.

### 8.1 왜 `v15`가 아직 Best-Paper가 아닌가? (4대 본질적 천장)

| 천장 (Ceiling) | 현재 `v15`의 한계 | SOSP / Best-Paper 리뷰어의 시선 |
| :--- | :--- | :--- |
| **C1. 근사(Approximate) 잔차 귀속의 한계** | `/sys/block/mmcblk0/stat - io.stat` 집계 잔차를 유저스페이스 프라이어로 비례 분배함. 외부 비추적 호스트 쓰기(`+2.5 MiB/s`) 유입 시 잔차 비중이 `29.8% → 39.4%`로 오염됨. | *"실용적 우회책(workaround)이지 근본 해결이 아니다. 왜 동시 트랜잭션 내부에서 누가 몇 블록을 더럽혔는지 인과적(causal)으로 잡지 못하나?"* |
| **C2. 공유 저널 간섭 vs. 플래시 장치 간섭 미분리** | 루프백 이중 저널링(`lo_req_flush`) 때문에 `Separate 4× ext4`와 네이티브 `F2FS`를 본문에서 제거함. | *"`Sync+Sync`(USENIX Sec '24)처럼 파티션을 쪼개 `ext4`를 따로 쓰면 해결되는 문제 아닌가? 공유 `jbd2` 락 병목과 microSD FTL/큐 병목이 각각 몇 %인가?"* |
| **C3. 동적(Dynamic) 선행 연구 및 분산 엣지 스택 부재** | `Static-Diff`는 정적 가중치 ablation일 뿐 동적 `PADLL`/`PAIO`가 아님. 메인 피해 워크로드가 `SQLite` 1종에 집중됨. | *"동적 op-rate 재분배(`PADLL` 원래 정책)와 붙어도 이기는가? `k3s`/`etcd` Raft WAL 같은 실제 클라우드-엣지 인프라에서도 유효한가?"* |
| **C4. 단일 플래시 컨트롤러 (`Samsung EE4S5` 1장)** | RPi 5에 물리 스토리지가 `mmcblk0` 1장뿐이고 최장 실행이 `300 s`(5분). | *"특정 삼성 microSD FTL 펌웨어 특이현상일 수 있으며, 5분은 장기 드리프트를 보여주지 못한다."* |

---

### 8.2 커널 포렌식에서 발견한 결정적 기술 돌파구 (이 RPi 5에서 즉시 구현 가능!)

방금 실제 RPi 5 커널 설정과 트레이스포인트 바이너리 포맷을 전수 확인한 결과, 기존에 "BTF(`/sys/kernel/btf/vmlinux`)가 없어서 불가능하다"고 여겼던 제약을 완전히 뒤집는 **두 가지 커널 메커니즘**이 모두 활성화되어 있음을 확인했다:
- `CONFIG_BPF_SYSCALL=y`, `CONFIG_TRACEPOINTS=y`, `CONFIG_KPROBES=y` 활성
- `/sys/kernel/tracing/events/jbd2/jbd2_handle_stats/format` (ID `1071`: `tid` offset 12, `sync` offset 28, `dirtied_blocks` offset 36)
- `/sys/kernel/tracing/events/jbd2/jbd2_run_stats/format` (ID `1070`: `tid` offset 12, `handle_count` offset 64, `blocks_logged` offset 72)
- `CONFIG_DM_BUFIO=m`, `CONFIG_DM_DELAY=m`, 기본 `dm-linear` + `FS_IOC_FIEMAP` 지원

이를 결합하면 다음 **4단계 업그레이드(`v16`)**로 논문의 체급 자체가 바뀐다.

---

### 8.3 SOSP / FAST Best-Paper 급 4대 핵심 개선 방향

#### 방향 1. [아키텍처 혁명] **BTF-Free 인커널 트랜잭션 인과 귀속 (In-Kernel Transaction-Causal eBPF without BTF)**
- **핵심 통찰:** 엣지 리눅스(RPi OS, Yocto, OpenWrt)는 이미지 크기를 줄이려 `/sys/kernel/btf/vmlinux`를 제거해 현대 CO-RE eBPF 도구(`libbpf` CO-RE, `bpftrace`)가 깨진다. 하지만 `BPF_PROG_TYPE_TRACEPOINT`는 BTF 없이도 커널이 노출하는 `/sys/kernel/tracing/events/jbd2/*/format` 오프셋만으로 순수 C `struct bpf_insn[]` 바이트코드(약 60 명령어, 외부 컴파일러 의존성 0)를 즉시 로드할 수 있다!
- **동작 원리:**
  1. 컨테이너 스레드가 `jbd2_journal_stop()`을 호출할 때마다 인커널 eBPF가 `jbd2_handle_stats`에서 **`(tid, bpf_get_current_cgroup_id()) -> dirtied_blocks`**를 해시맵에 원자적으로 누적하고, 트랜잭션 `tid`의 전체 더티 블록 합 $D_{\text{tid}}$(비추적 호스트 데몬·외부 프로세스 포함!)를 기록한다.
  2. `jbd2` 커널 스레드가 커밋을 마칠 때 `jbd2_run_stats`에서 실제 플래시에 기록된 물리 저널 블록 수 **`blocks_logged`**를 읽어, 각 컨테이너 $c$에 **정확한 사유 더티 블록($4\text{ KiB} \times d_{c,\text{tid}}$) + 참여 지분만큼의 커밋 헤더 블록**만 인커널 맵에 직접 부과한다.
- **무엇이 해결되는가?**
  - **외부 `+2.5 MiB/s` 호스트 쓰기 오염 `39.4% → 0.0%` 완전 차단:** 외부 프로세스는 다른 `cgroup_id`를 가지므로 컨테이너 원장에 단 1바이트도 섞이지 않는다.
  - **`fdatasync` 파일 크기 휴리스틱 불필요:** in-place `SQLite WAL`은 `jbd2` 핸들을 아예 열지 않으므로 커널 진실 그대로 `0 B`, 파일 확장형 `SensorLogger`는 정확한 `dirtied_blocks`만큼만 부과된다.
  - **오버헤드 `< 0.05%` CPU:** 유저스페이스 `trace_pipe` 문자열 파싱(`0.99%` CPU)이나 `/proc` 스캔 없이 50 ms마다 BPF 맵 엔트리 $N$개만 읽는다(루트리스 환경에서는 기존 Tier-2 `io.stat + FixedRes`로 우아하게 폴백!).
  - **논문 기여 격상:** *"CO-RE BTF조차 없는 순정 엣지 커널에서 커널 패치 없이 공유 저널 트랜잭션의 인과적 바이트 귀속을 달성한 최초의 BTF-free eBPF + `seccomp_unotify` 하이브리드 아키텍처"*.

#### 방향 2. [시스템 과학적 규명] **`FIEMAP` + `dm-linear` 기반 무이중저널링 Raw-Partition `4× ext4` 및 Native Raw-Block `F2FS` 분해 실험**
- **핵심 통찰:** 라이브 `/` 파티션을 축소하지 않고도 `fallocate`로 연속 물리 익스텐트 4개(각 1 GiB)를 고정(`chattr +i`)한 뒤 `FS_IOC_FIEMAP`으로 물리 LBA 섹터를 읽어 **`dm-linear` 블록 디바이스(`/dev/mapper/ww_raw_1..4`)**로 직접 매핑하면, `loop` 드라이버(`lo_req_flush` `vfs_fsync` 이중 저널링)를 **100% 우회하여 실제 `/dev/mmcblk0` 섹터로 직접 `bio`가 내려가는 진짜 Raw Partition**이 만들어진다!
- **여기서 나오는 Best-Paper 급 발견 2가지:**
  1. **공유 저널 병목 vs. 장치 큐(`REQ_PREFLUSH`) 병목의 정량 분해 (`Sync+Sync` 질문 완전 해결):**
     - `Shared ext4` (174 TPS) → `Raw-Partition 4× ext4` (공유 `jbd2` 락은 제거되지만, **4개의 독립 `jbd2` 스레드가 단일 microSD 컨트롤러에 `REQ_PREFLUSH|REQ_FUA`를 난사**해 여전히 장치 IOPS/플러시 간섭이 남고, **각 파티션의 `jbd2`가 여전히 root cgroup이라 `io.max`가 4개 파티션 모두에서 뚫려 총 호스트 쓰기 ~7 MiB/s가 전혀 줄지 않음!**) → **`Shared ext4 + WearWall`** (단일 공유 파일시스템과 Docker `overlay2` 호환성을 유지하면서도 총 플래시 쓰기와 `SQLite` tail을 동시에 잡음!).
  2. **오염 없는 진짜 Raw-Block `F2FS` 실측:** 기존 루프백 `F2FS`(`150 TPS` 아티팩트) 대신 물리 LBA 직결 `F2FS` 위에서 `F2FS + io.max`(체크포인트/NAT 메타데이터 누수 확인) vs. `F2FS + WearWall`을 공정하게 비교!

#### 방향 3. [베이스라인 & 프로덕션 워크로드 격상] **동적 `PADLL-Dynamic` 경쟁자 + 실제 클라우드-엣지 `etcd` (Raft WAL) / `RocksDB` + 장기(30~60분) 드리프트 검증**
- **동적 `PADLL-Dynamic` 구현:** 정적 `Static-Diff`뿐 아니라, 유휴 슬랙을 동적으로 재분배하는 **진정한 동적 op-rate 컨트롤러(`PADLL-Dynamic`)**를 동일 게이트 위에 구현해 비교한다. → *"동적으로 IOPS 쿼터를 재분배하더라도 바이트 증폭률(12 KiB `ZeroXattr` vs. 75 KiB `AtomicJSON` vs. 136 KiB `64K SST`)을 모르면 쿼터가 최대 2~4배 깨진다"*는 사실을 반박 불가능하게 증명.
- **실제 분산 엣지 컨트롤 플레인 (`etcd` Raft WAL 또는 `RocksDB`):** `SQLite` 외에 `k3s` 엣지 클러스터의 핵심 병목인 **`etcd` Raft WAL (`fdatasync` 지연이 임계치를 넘으면 리더 하트비트 타임아웃·클러스터 불안정 발생!)** 또는 **`RocksDB` WAL + 백그라운드 컴팩션**을 추가해, *"단일 DB 튜닝 논문"*이 아니라 *"컨테이너화 엣지 인프라 전반의 스토리지 격리 논문"*으로 외연을 확장.
- **30~60분 연속 실행(Long-Horizon Drift Test):** 5분(`300 s`)을 넘어 최소 **30~60분 연속 실행**에서 부채 클리핑 누적, 토큰 드리프트, WAL 체크포인트 주기적 스파이크가 발산하지 않음을 실증.

#### 방향 4. [물리적 외부 타당성 완성] **RPi 5 빈 USB 3.0 포트(`Bus 002 / 004`)에 2번째 플래시 매체 1개만 추가**
- 유일하게 소프트웨어만으로 대체할 수 없는 항목. 현재 `lsusb` 기준 RPi 5의 USB 3.0 루트 허브가 비어 있으므로:
  - **USB 3.0 플래시 드라이브 / 외장 SSD / 다른 브랜드 microSD 리더기(또는 eMMC 어댑터) 딱 1개**만 꽂으면 30분 내로 **2종 이상의 독립 FTL 컨트롤러 재현성**이 확보되어 하드웨어 단일성 비판이 100% 소멸한다. (장비를 꽂기 전이라도 `dm-delay`로 `0.2 ms` eMMC급 ~ `10 ms` 저가 SD급 플래시 지연 스윕은 즉시 가능.)

---

## 9. v16 Execution Summary — SOSP / USENIX FAST Best-Paper Upgrade (2026-12-25)

All four pillars of the Section 8 Best-Paper blueprint were implemented on live Raspberry Pi 5 hardware (`Linux 6.18.50+rpt-rpi-2712`), verified with replicated hardware benchmarks (`Warewall-code/results/exp_v16_bestpaper_suite.json`, `ts_v16_soak30m.csv`), integrated into refreshed TikZ figures (`fig3_arch`, `fig4_attribution`, `fig9_etcd_raw4x`), and audited into a strict 12.0-page body (`14` total pages, `0` `\begin{equation}`, `0` style findings, `0` Overfull `\hbox`, `DOUBLE_BLIND_CLEAN`):

1. **Tier-0 BTF-Free In-Kernel Transaction-Causal eBPF (`src/wearwall_ebpf_jbd2.h`, 318 LOC, 0 `clang`/0 `libbpf`/0 BTF):**
   - Dynamically parses `jbd2_handle_stats` & `jbd2_run_stats` tracepoint field offsets from `/sys/kernel/tracing/events/jbd2/*/format` and loads two loop-free `BPF_PROG_TYPE_TRACEPOINT` programs across all 4 CPUs via raw `syscall(__NR_bpf)` + `perf_event_open()`.
   - **Under `+2.5 MiB/s` untracked external host `AtomicJSON` noise (`60 s × 3`):** Userspace `FixedRes` suffers **`+23.1 pp`** container residual pollution (`22.3% → 45.4%`, inflating add-ons to `793.9–796.6 KiB/s` = `2.27×` quota), whereas **Tier-0 BTF-free eBPF** isolates **`2.02 ± 0.08 MiB/s` (`35.2%`)** of external host `jbd2` writes into dedicated external `slot 40`, holding supervised container journal share at `23.8%` (**`0%` external ledger pollution**) and locking both add-ons at **`349.0 ± 1.2 KiB/s` (`99.7%` accuracy)** at `1.53%` supervisor CPU.
2. **Genuine Dynamic Work-Conserving `PADLL-Dynamic` Competitor (`--mode padll_dynamic`):**
   - **Unseen `Seq32K + ZeroXattr` (`60 s × 3`, target `700 KiB/s`):** `PADLL-Dynamic` overshoots by **`+102.9%`** (`1,420.2 ± 37.4 KiB/s`), while `WearWall (BTF-Free eBPF)` cuts error `6.6×` to `15.6%` (`809.4 ± 0.6 KiB/s`, `ZeroXattr` `345.9 KiB/s`).
   - **90-Second 3-Phase Regime Shift (`90 s × 3`, target `350 KiB/s`):** `PADLL-Dynamic` drifts with **`91.4 ± 18.7%` MAE** (`584.8 / 468.4 / 956.7 KiB/s`), while `WearWall (BTF-Free eBPF)` locks all three phases at **`349.8 / 350.4 / 348.0 KiB/s` (`0.3 ± 0.5%` MAE)** with `527.6 TPS` SQLite.
3. **Zero-Double-Journaling Separate `4× ext4` Decomposition (`60 s × 3`):**
   - Four separate `64 MiB` `O_DIRECT` loop `ext4` volumes backed on unjournaled VFAT (`/dev/mmcblk0p1`, `root_jbd2_delta = 11–12` over 60 s = zero double-journaling).
   - Removing shared `jbd2` locks STILL crushes SQLite (`126.9 TPS` unprotected, `128.0 TPS` with native `memcg io.max` vs. `174.6 TPS` shared unprotected) because 4 independent root-cgroup `jbd2` daemons eliminate group-commit coalescing and serialize 4× `REQ_PREFLUSH` barriers on the microSD controller; `Shared ext4 + WearWall (BTF-Free eBPF)` achieves **`427.2 TPS` (`3.34×`)** and `9.88 ms` P99.
4. **Real Cloud-Edge `etcd 3.5.16` Raft WAL Case Study (`25 Hz`, `60 s × 3`):**
   - `etcd Alone`: `P50=2.31 ms`, `P99=13.1 ms`, `host=0.75 MiB/s`.
   - `Unprotected`: `P50=4.93 ms`, `P99=62.7 ms`, `host=7.40 MiB/s`.
   - `BFQ 1000:1 + memcg io.max`: degrades to `P50=5.16 ms`, `P99=68.3 ms`, `Max=149.3 ms` (**`0.4%` > `100 ms` Raft heartbeat warnings**), `host=6.97 MiB/s`.
   - **`WearWall (BTF-Free eBPF)`:** restores **`P50=2.63 ms`** (within `0.32 ms` of solo), cuts P99 **`50.1%`** to `34.1 ms` (`0.0%` > `100 ms`), and cuts total host writes **`76.2%`** (`7.40 → 1.76 MiB/s`).
5. **30-Minute (`1,800 s`) Continuous Steady-State Soak Test (`WearWall BTF-Free eBPF`):**
   - `8.74 GiB` total host writes, **`110,466` eBPF `jbd2` transactions (`567,563` logged blocks)**, `427.5 TPS` SQLite (`9.78 ms` P99), combined add-ons **`699.9–700.6 KiB/s` across all six 5-minute windows (`349.9` and `349.9 KiB/s` = `99.97%` accuracy!)**, **`0` forced releases**, **`0.040%` clipped debt**, `1.55%` CPU, and flat `20.4 MiB` RSS.

---

## 10. v17 Forensic Audit, Design Fixes, and Multi-Hour SOSP Best-Paper Suite (2026-12-25)

A strict SOSP Best-Paper forensic audit of `v16` caught and resolved three genuine engineering/scientific flaws before executing a **5.5-hour (`120 s × 5`, `180 s × 3`, multi-rate `etcd`, and `7,200 s` 2-hour soak)** unconfounded native `/dev/mmcblk0p2` hardware suite (`Warewall-code/results/exp_v17_sosp_bestpaper.json`, `ts_v17_soak2h.csv`):

1. **Confounded VFAT-Loop Baseline Eliminated (Zero Confounders):**
   - Forensic check revealed `Solo AtomicJSON` on 1 VFAT `O_DIRECT` loop drops to `1.77 MiB/s` (vs. `7.06 MiB/s` native) due to `fat_file_fsync()` serialization. Removed the confounded VFAT-loop `Separate 4× ext4` claim completely and replaced `Fig 6(b)` with the **2-hour (`7,200 s`) continuous steady-state soak trajectory**.
2. **Hidden `SQLite` `jbd2` Discovery + Direct Per-Tenant Causal Cost Calibration + Debt-Aware Liveness (`wearwall_gate.c`):**
   - Tier-0 eBPF uncovered **`538.4 KiB/s`** of genuine `SQLite` WAL autocheckpoint `jbd2` metadata writes that userspace `FixedRes` had been misattributing onto `SensorLogger`, falsely throttling a compliant logger **`2.1×`** (`515.0` vs. `241.5 KiB/s` true causal rate); raising Core DB burst to `2 MiB` eliminated false checkpoint paces (`928 → 0.8` over 120 s, `1` pace across 2 full hours!).
   - Added **direct per-tenant causal cost calibration** (`Y_i / raw_i` EWMA directly from Tier-0 eBPF + Tier-1 `io.stat`, zero matrix inversion, zero collinearity) and a **debt-aware serialized liveness gap** (`-ts->tokens / Q_eff`, capped at `2.0 s`), driving clipped debt to **`0.000%`** over 2 full hours.
3. **Unseen Transfer (`fio 3.39` 32K + `ZeroXattr`, `120 s × 3`) & `180 s × 3` 3-Phase Shift:**
   - `fio-32K + ZeroXattr` (`350 + 350 = 700 KiB/s`): `PADLL-Dynamic` hits **`139.1%` per-tenant MAE** (`976.0 / 2.6 KiB/s`, `972.3 KiB/s` host), whereas **`WearWall (Tier-0 eBPF)`** lowers per-tenant error **`139×`** to **`1.0%` MAE** (`347.0 / 345.9 KiB/s`, `694.7 KiB/s` host = `0.8%` error!).
   - `180 s × 3` 3-Phase Shift (`60 s/phase`): `PADLL-Dynamic` hits **`84.4%` MAE**, whereas **`WearWall (Tier-0 eBPF)`** achieves **`1.7%` MAE** (`349.9 / 349.8 / 332.5 KiB/s`) at `599.5 TPS` SQLite.
4. **Live Docker 26.1.5 `overlay2` under Tier-0 BTF-Free eBPF (`60 s × 3`):**
   - Verified `ebpf_jbd2_active = True` (`12,132–12,858` tx/min across live Docker `/system.slice/docker-*.scope` cgroups), lifting `SQLite` **`2.17×`** (`93.4 → 202.5 TPS`), `P99 = 13.5 ms`, host writes **`-36.2%`** (`4.72 MiB/s`), `1.27%` CPU.
5. **Real Cloud-Edge `etcd 3.5.16` Raft WAL Multi-Rate Sweep (`5 / 25 / 50 Hz`, `120 s × 3` each):**
   - Across all three rates, `BFQ 1000:1 + memcg io.max` leaves host writes at `6.45–7.23 MiB/s` and triggers `107.7–169.8 ms` max spikes (`0.17%–0.67%` > `100 ms` Raft warnings), whereas **`WearWall (Tier-0 eBPF)`** cuts host writes **`73.6%–84.5%`** (`1.16–1.94 MiB/s`), cuts P99 **`69.5%–75.8%`** (`14.6–24.7 ms`), restores P50 within `0.31 ms` of solo, and eliminates **`100%`** of `>100 ms` spikes (`0.00%` across `14,400` commits).
6. **2-Hour (`7,200 s`) Continuous Steady-State Soak Test (`WearWall Tier-0 eBPF`):**
   - **`36.18 GiB`** host writes, **`395,592`** eBPF `jbd2` transactions (`1,782,695` logged blocks), **`484.6 TPS`** `SQLite` (`P99 = 7.15 ms`, `1` pace in 2 hours), all 24 five-minute windows within **`±0.6%`** (`4.99–5.05 MiB/s` host, `415.2–418.7 KiB/s` add-ons), **`0.000%` clipped debt**, **`0` forced releases**, `1.53%` CPU, and flat `22.5 MiB` RSS.
