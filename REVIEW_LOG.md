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
