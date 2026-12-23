# WearWall Master Review & Engineering Audit Log (`v1` → `v10`)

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

## 4. Known Hardware Scope Boundaries (Explicitly Scoped in §5 Discussion)
- Single physical board (Raspberry Pi 5) and single microSD card (`Samsung EE4S5` 256 GB); raw-partition separate `ext4` (without resizing live `/`), industrial eMMC hardware, and multi-terabyte FTL GC aging remain explicitly scoped in §5.
- Adversarial RLS poisoning under unmediated hidden writes correlated with Core DB is explicitly scoped in §5 (mitigated in practice by closing buffered writes via hybrid `memcg io.max` + syscall coverage).
