# v13.0 (`#39`, commit `af7558e`) 독립 시니어 커널/eBPF·논문 포렌식 감사 보고서

- **감사 대상:** `Linux 7.4.0-meta_ext+ #39 SMP PREEMPT_DYNAMIC aarch64` (`af7558e`), `linux-meta-ext/` (49 files, `+2,525 / -27`), `Warewall-code/meta_ext_bpf/`, `Warewall-Paper/`
- **감사 방식:** 전 항목 디스크 소스 라인 단위 직접 확인 + `#39` 실기기 커널/eBPF 실행 테스트 + 논문·참고문헌·PDF 독립 대조
- **총평:** v13.0 (`#39`)의 핵심 수정 사항과 실기기 테스트(`chmod/fchmod`, `chown/fchown`, 6/6 BPF 로드/언로드, `bpf_wearbudget` RPO `prov_outstanding = 0 B`, SLUB 0% bloat, `dmesg` 경고 0건, 12.00쪽 본문 / 0 Overfull / 0 익명성 누출)는 **전반적으로 매우 탄탄하게 통과**했습니다. 다만 독립 감사 결과 **즉시 교정 권장 1건(논문 Table 4 산술 오타 `720 → 729`)**과 **커널 `io_uring` 엣지 케이스 3건(P1/P2)**이 추가로 식별되었습니다.

---

## 1. 커널 v13 패치(`linux-meta-ext`) 라인 단위 검증 + `#39` 실기기 테스트

| 항목 | 파일 및 라인 | 코드 검증 | `#39` 실기기 검증 | 판정 |
|---|---|---|---|---|
| `chmod_common()` 0-lock 훅 & `chown_common()` 정리 | `fs/open.c:684-720`, `807-927` | `chmod_common()`(L691)이 `mnt_want_write()`(L696) **이전**에서 0-lock 호출. `chown_common()`(L807–853) 잔존 훅 **완전 삭제** 확인(`do_fchownat` L872, `vfs_fchown` L915에서 `mnt_want_write` 이전 호출 + `admit_enter/exit` 감쌈). | `rate=10 KiB/s` 100 ops: `chmod/fchmod` `0.20 → 1,800.83 ms` (**9,004×**), `chown/fchown` `0.21 → 4,966.93 ms` (**23,652×**), `admit_calls=200`, `delayed_calls=136`, **`dmesg` 경고 0건**. | **PASS** |
| `end_creating_path()` 초기화 | `fs/namei.c:5187-5193` | L5189 `current->meta_ext_locality_hint = 0;` 정상 반환 경로 초기화 확인. | — | **PASS** |
| `io_uring` `saved_mv` 보존·복원, 비-`ext4` RPO 가드, `io_uring_create()` 가드, SLUB 크기 | `io_uring/io_uring.c:1540-1590`, `1815-1834`, `3620` | `struct meta_uring_timer`에 `saved_mv` 저장(L1546, L1833), `meta_ext_uring_resume_tw()` 복원(L1562–1589), 비-`ext4` `META_FL_RPO_UNSUPPORTED` 설정(L1817), `io_uring_create()` `meta_ext_enabled()` 가드(L3620) 확인. *(단, §4의 엣지 케이스 3건 발견!)* | `/proc/slabinfo`: **`io_kiocb` objsize = `256 B`** (0% bloat). | **PASS (엣지 케이스 §4 참조)** |
| `jbd2` 공동 더티 포착 & 64-bit 단일 `xchg` & SLUB 크기 | `include/linux/journal-head.h:39-42`, `fs/jbd2/transaction.c:1600-1635`, `fs/jbd2/checkpoint.c:604-625` | `if (meta_ext_enabled())`(L1612)가 `b_modified == 0` 분기 **밖**에서 `cmpxchg(&jh->b_meta_slots[si], 0, slot)`으로 동일 트랜잭션 공동 더티 포착 + `added_slot`으로 `meta_dirty = true` 설정. `checkpoint.c:605`에서 64비트 단일 `xchg(&jh->b_meta_slots_raw, 0ULL)` 확인. | `/proc/slabinfo`: **`jbd2_journal_head` objsize = `128 B`** (0% bloat). | **PASS** |
| `ext4_meta_rpo_work_fn()` 클린 저널 폴백 | `fs/ext4/super.c:803-821` | L818–819: `jbd2_journal_force_commit(sbi->s_journal) == 0 && sbi->s_sb->s_bdev` 시 `blkdev_issue_flush(sbi->s_sb->s_bdev)` 호출 확인. | — | **PASS** |

---

## 2. eBPF 6종 & CLI(`Warewall-code/meta_ext_bpf`) 독립 감사 + `#39` 로드 테스트

| 항목 | 파일 및 라인 | 코드 감사 결과 | `#39` 실기기 결과 | 판정 |
|---|---|---|---|---|
| `bpf_wearbudget.bpf.c` | `L29-35`, `L64-71` | `cfg->priority == 0`과 `cfg->rate_bps == 0` 완전 분리. `rpo_sup == 1` 시 `debit_provisional()` 대신 `debit_tokens_bounded(&st->tokens, 4096ULL, burst)` + `total_tokens_debited += 4096` 직접 차감으로 `prov_outstanding` 포화 원천 차단. | 200 ops RPO 실행: `admit_calls=201`, `rpo_suppressed=196`, **`prov_outstanding = 0 B` (`0.0000 MiB < 4 MiB`)**. | **PASS** |
| `bpf_elasticfair.bpf.c` | `L29-35` | `cfg->priority == 0`과 `cfg->rate_bps == 0` 완전 분리 확인. | 로드/언로드 `rc=0`. | **PASS** |
| `meta_ext_slot_helpers.h` | `L69-73`, `L435-436` | `get_dev_state()`에서 핫패스 atomic RMW 제거 및 1초(`1000000000ULL`) 샘플링 비원자 갱신 확인. `common_charge_dirty()` L435에서 `tx_add_cb` 루프 이후 `*(volatile __u64 *)&ts->tx_seq != tx_seq` 재검증 확인. | 6종 정책 전수 verifier 통과. | **PASS** |
| `Makefile` `ARCH` 자동 감지 | `Makefile:4-5` | `UNAME_M := $(shell uname -m)` / `ARCH ?= $(if $(filter x86_64,$(UNAME_M)),x86,arm64)` 확인. | ARM64 자동 인식 정상. | **PASS** |
| 6종 `.bpf.o` 전수 로드/언로드 | `meta_ext_ctl` | `tailguard`, `autotailguard`, `wearbudget`, `elasticfair`, `appaware`, `syncshield` 6/6. | **6/6 PASS (`rc=0`), `dmesg` 경고 델타 `0`**. | **PASS** |

---

## 3. 논문(`Warewall-Paper/`) vs. 코드·JSON·PDF 전수 대조

- **Kernel LOC (`git diff --numstat HEAD`):** **49개 파일(2 new + 47 modified), `+2,525 / -27`** — `Table 4` 합계 **`2,525`** 정확 일치!
  - *(소분류 9줄 차이 참고: `Table 4`는 `Core 1,240` / `Pre-Admission 772` [합 `2,012`], `git diff` 디렉터리 기준은 `Core 1,231` / `Pre-Admission 781` [합 `2,012` — `io_uring/openclose.c` `+9`의 분류 차이]. `ext4 & jbd2 = 327`, `XFS/F2FS/Btrfs = 186`은 100% 일치.)*
- **BPF & CLI LOC:**
  - `Table 2` 개별 정책: `TailGuard 113`, `AutoTail 154`, `WearBudget 144`, `ElasticFair 106`, `AppAware 111`, `SyncShield 101`, Shared ABI/helpers `721`, `meta_ext_ctl.c` `352`, 총합 `1,802` — **모두 실제 `wc -l`과 100% 일치**.
  - **[발견된 오타] `Warewall-Paper/3.Design.tex:300` (Table 4 설명열):**
    `Shared ABI/helpers (721), 6 policies (720), \texttt{libbpf} CLI (352) & 1,802`
    → **`721 + 720 + 352 = 1,793 ≠ 1,802`**! 실제 6개 정책 합은 **`729`** (`113+154+144+106+111+101 = 729`, `721+729+352 = 1,802`). **`(720)`을 `(729)`로 즉시 교정 필요!**
- **`Table 8`, `§4.1` 9/9 Lockdep, `§4.5` `n=10 M=4`:**
  - `4.Evaluation.tex:99`: ARM64 `14/14` + `x86_64` `9/9` (`3,100-cg slot_bind RCU rehash in 3.52 s`, `36 chown + 36 chmod`) + `6/6` 동시성 회귀 스위트 명기 확인.
  - `4.Evaluation.tex:197-204`: `PostgreSQL 17` (`3.23×`, `-76.5% P99`, `p=6.4e-4`, `p=0.030`), `x86_64` `M=4 (n=10)` (`31.30 → 23.81 KiB/op`, `-24.0%`, Mann-Whitney `p=1.8e-4`, `RPO 8.38 KiB/op`, `3.73×`) 본문·Abstract·Intro 전수 일치 확인.
- **`paper.bib` / `main.bbl` Ref `[58]`:** `Shawn~Wanxiang Zhong, Jing Liu, Andrea~C. Arpaci-Dusseau, and Remzi~H. Arpaci-Dusseau` (`main.bbl` 정상 반영 확인).
- **`main.pdf` 최종 검증:**
  - **총 15쪽** (본문 정확히 **12.00쪽**, Page 13 최상단 `References` 시작)
  - **`Overfull \hbox`:** **`0`** (`main.log` 전수 스캔)
  - **이중맹검 익명성 누출:** **`0건`** (`pdftotext` + `pdfinfo`에서 `Author`/`Title` 공백, 저자명·`/home/`·`bigdatalab`·`skim`·`Warewall`·`github.com`·기관명 0건)

---

## 4. 독립 감사에서 발견한 고칠 점 & 추가 개선점 (우선순위순)

1. **[P1 / 논문 즉시 수정] `Warewall-Paper/3.Design.tex:300` (Table 4):**
   - `6 policies (720)` → **`6 policies (729)`** (1글자 수정, 페이지 변동 0).
   - 선택: `Core struct_ops` (`1,240 → 1,231`) / `Pre-Admission` (`772 → 781`)도 디렉터리 기준 `git diff --numstat`과 100% 정렬하면 아티팩트 심사자가 스크립트로 검산할 때 완벽히 일치함.
2. **[P1 / 커널 `io_uring` 엣지 케이스] `linux-meta-ext/io_uring/io_uring.c:1563-1590` (`meta_ext_uring_resume_tw`):**
   - **(a) `REQ_F_FORCE_ASYNC` 핸드오프 시 `saved_mv` 유실:** `IOSQE_ASYNC` 또는 `O_CREAT|O_TRUNC` `openat` 지연 후 재개될 때 `io_queue_iowq(req)`는 다른 `io-wq` 워커 스레드에 큐잉만 하고 즉시 반환하므로, 직후 L1586–1588에서 `current->meta_ext_locality_hint`와 `meta_ext_rpo_suppress`를 원복해 버려 실제 `io-wq` 실행 스레드는 `saved_mv`를 보지 못함. (해결: `REQ_F_FORCE_ASYNC` 경로에서는 `io_wq_work` 실행 직전 `io_issue_sqe()`에서 복원하거나, `io_kiocb`에 1바이트 플래그/힌트 전달).
   - **(b) 지연된 `io_uring` RPO 통계 누락:** `meta_ext_uring_resume_tw()` L1577–1580에서 `current->meta_ext_rpo_suppress = 1;` 설정 시 `__meta_ext_count_rpo_suppress();` 호출이 빠져 있음(`io_issue_sqe()` L1885에는 존재) → 지연된 `io_uring` RPO 억제가 `sysfs` 통계에서 과소계상됨.
3. **[P2 / 커널 `io_uring` 엣지 케이스] `linux-meta-ext/io_uring/io_uring.c:3620` (`io_uring_create`):**
   - `ctx->meta_cgid = meta_ext_enabled() ? meta_ext_current_cgid() : 0;`로 인해, 정책 로드 **이전**에 생성된 장수 컨테이너의 `SQPOLL`/`ATTACH_WQ` 링은 이후 정책이 어태치되어도 `ctx->meta_cgid == 0`으로 고정되어 cgroup 전파가 비활성화됨. `__cold io_uring_create()`에서 무조건 `meta_ext_current_cgid()`를 캡처(~10 ns, 링 생성 시 1회)하면 동적 정책 로드 시에도 100% 동작함.
4. **[P2 / eBPF 미세 레이스 참고] `Warewall-code/meta_ext_bpf/meta_ext_slot_helpers.h:69-73` (`get_dev_state`):**
   - 핫패스 atomic RMW 제거 및 1초 샘플링은 성능상 훌륭하지만, 정확히 60.0초 경계에서 장치가 재활성화되는 순간 다른 CPU의 stale-slot 회수(`0xFFFFFFFFU` CAS)와 겹치는 극미세 이론적 창이 존재함(실전 영향 극히 미미).
