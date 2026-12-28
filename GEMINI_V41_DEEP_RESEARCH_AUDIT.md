SOSP '27 독립 심사 및 Artifact Evaluation 감사 보고서: meta_ext

PC Decision: Weak Accept (3.4 / 5.0 — 4건의 P0 Blocker 해결을 조건으로 한 Shepherded Accept 권고)
ACM Artifact Evaluation 판정 (현재 동결 스냅샷 기준): Available 조건부 충족 / Functional 미달 (FAIL) / Reproduced 미달 (FAIL)

meta_ext는 컨테이너화된 공유 Linux 파일시스템에서 발생하는 Shared-Metadata Isolation Trilemma를 정면으로 포착하고, Linux 7.4.0 커널 확장(원고 표기 2,167 LOC)과 6개의 verifier 검증 BPF_MAP_TYPE_STRUCT_OPS 정책을 통해 lock-free pre-admission과 4-FS(ext4/jbd2, XFS, F2FS, Btrfs) 교차 컨텍스트 인과 과금을 분리한 높은 시스템적 완성도의 논문이다. ARM64 microSD와 베어메탈 24-thread x86_64 PCIe Gen4 NVMe + SATA SSD 양대 아키텍처 실측, 0% SLUB 팽창(io_kiocb 256 B, jbd2_journal_head 128 B), post-entry 대비 23.02× 우선순위 역전 제거, 171.4–238.4× 컨테이너 내부 AppAware 격리, 공정한 4-way dm-thin 비교는 SOSP 본회의 채택 기준을 충족하는 핵심 공헌이다.

그러나 원고·커널 소스·eBPF 정책·원시 JSON 로그·벤치마크 하네스를 줄 단위로 교차 감사한 결과, 현재 상태에서는 무조건적 Accept를 부여할 수 없는 4건의 명확한 P0 Blocker가 확인되었다. 첫째(P0-1), Table 10의 Btrfs NVMe 수치가 원시 JSON과 +30.4% 괴리(155/157 vs. 실측 118.89/120.36, P99 누락)되며 Table 9 F2FS 열 스왑 정황, 미제출 M=4 Tier B 8.14× 로그, Docker overlay2 정책 오기가 존재한다. 둘째(P0-2), 원고가 두 차례 강조하는 RCU double-buffered slot rehashing은 실제 meta_ext.c에 구현되어 있지 않으며, 대신 raw_spin_lock_irqsave 하의 in-place 0 초기화 재해싱을 사용해 lockless reader 경합 시 영구 슬롯 누수(slot leak)와 조상 상속 일시 무력화 위험을 초래하고, tx_ring_map의 비원자적 초기화 경합 및 x86_64 Lockdep 검증 누락이 남아 있다. 셋째(P0-3), Tier B의 1,000회 크래시 일관성 증명 스크립트(run_dmlogwrites_1000.py)와 Docker overlay2 스크립트가 구형 v2 CLI ABI(cg:350:1:500:0)를 전달해 현재 v3/v4 meta_ext_ctl에서 Tier B rpo_ms를 조용히 비활성화(rpo_ms=0)하며 README.md의 플래그(--slo-ms)와 패치 경로도 실제 코드와 불일치한다. 넷째(P0-4), Gen4 NVMe에서 AutoTailGuard가 --target-slo-ms 1의 물리적 도달 불가 임계값 때문에 배경 처리량을 5.39 ops/s로 고사(io.max wiops=20 대비 3.8× 저하)시켰음에도 본문과 Table 10에서 이를 누락했고, 2-SSD Sharding A/B 실험도 비인터리브 순차 실행으로 전경 기준선이 42.8% 급락하는 순서 교란을 겪었다. 4건 모두 핵심 아키텍처를 훼손하지 않고 수정·재검증이 가능하므로, 엄격한 수정 확인(shepherding)을 전제한 Weak Accept로 판정한다.

1. 논문 논리 전개 및 수치·표·그림 행 단위 교차 감사

1.1 서사 구조 및 기술적 논리 일관성 평가

원고의 전반적 전개(Abstract → §1 Introduction → §2 Background → §3 Design → §4 Evaluation → §5 Discussion → §6 Related Work → §7 Conclusion)는 SOSP 시스템 논문의 정석을 충실히 따른다. 특히 Linux 7.4(2026년 12월 20일 릴리스)에 병합된 업스트림 blk-iocost의 flushiops 파라미터까지 직접 캘리브레이션하여 블록 계층 식별자 소실(root blkcg 경유 jbd2 커밋)이 단순 설정 미비가 아닌 구조적 한계임을 보인 동기 부여는 설득력이 높다. 인용 문헌 역시 Locked In, Leaked Out(arXiv:2507.21248), SchedBlame(arXiv:2609.02052), blk-iocost flushiops 등 최신 선행 연구를 정확히 반영했고(단, paper.bib의 미인용 항목 leung2024gwrls는 키 연도 2024와 year={2026}이 불일치함), 제출 PDF 자체에는 저자명·소속·호스트명·GitHub URL이 일절 노출되지 않아 이중맹검 형식 요건을 충족한다.

다만 서사 논리에는 세 가지 과장이 확인된다. 첫째, Btrfs "일반화(generalization)" 주장은 1.00×(ARM64) 및 1.01×(NVMe) TPS 정체와 ARM64 P99 +14.1% 악화(74.55 → 85.05 ms)를 동반하므로, "4개 파일시스템 전반에 일반화"보다는 "3개 로그·체크포인트 파일시스템(ext4, XFS, F2FS)에서 격리 이득을 달성하고 전역 CoW 직렬화가 지배하는 Btrfs에서는 과금 정산과 처리량 패리티를 유지"로 정밀하게 한정해야 한다. 둘째, Table 1의 선행 연구 비교에서 OptFS [4]와 FastCommit [39]의 PWR(Physical Open-Loop TBW Reduction) 열을 공백 처리했으나 두 기법 모두 전역 차원의 물리 커밋·배리어 쓰기 증폭을 절감하므로 최소 Δ(부분 지원) 표기가 공정하며, 본문 §1에서 meta_ext-user가 CCA와 ZLP 모두 Δ라 서술한 반면 Table 1은 CCA를 공백으로 두어 원고 내부 불일치가 발생했다. 셋째, §3.2의 "AST lock-scope checking" 주장과 §4의 audit_numbers.py 전수 검증 주장은 실제 도구 기능 대비 과장되어 있다(verify_prelock_ast.py는 120행 범위의 정규식 문자열 스캐너로 fs/utimes.c와 io_uring 락을 누락하며, audit_numbers.py는 host_mib/host_gib 키만 검사해 total_nvme_mib/total_nvme_gib를 쓰는 Phase 2 NVMe 로그를 조용히 건너뛴다).

1.2 원고 vs. 원시 JSON·코드 행 단위 수치 대조 감사

원고의 핵심 수치 40여 개를 산술 검증 및 원시 JSON·코드와 교차 대조한 결과, Table 6의 4열 합계(192,512, 61,440, 49,152, 274,430), Table 7의 SQLite 지표 및 admit_calls 기반 배경 ops/s(TailGuard 405/4/45 = 2.25, 350/3/45 = 2.59), Table 8의 20 Hz 지표, Figure 3(b) ext4 마운트 튜닝, AppAware/SyncShield/4-way dm-thin 배수, tx_ring_map 크기(256 × 416 B = 104.00 KiB), Table 2·4의 eBPF/ctl LOC 합계(614 + 679 + 311 = 1,604, 정책별 107+139+131+100+107+95 = 679) 및 Table 4 커널 소계 합(1,143+607+252+165 = 2,167)은 정확히 일치했다. 반면 아래 표에 정리된 중대한 불일치, 누락 및 통계적 과장이 적발되었다.

감사 항목 (원고 위치)	원고 기재 내용	원시 JSON / 코드 실측치	심각도 및 판정
Table 10 Row 8: 4-FS NVMe Btrfs	Baseline 155, meta_ext 157, P99 열에 3개 값만 표기(5.1/6.6/11.7, Btrfs 누락)	exp_meta_ext_phase2_x86_nvme.json: Unprot 118.89, meta_ext 120.36 (1.01×), P99 12.23 ms (Unprot 11.99 ms)	P0 Blocker: +30.4% 오류 수치 잔존 및 P99 악화치 누락
Table 9 Row 3: ARM64 F2FS	추출 표에서 Unprotected TPS 110.32, P99 33.60 ms로 역배치	exp_meta_ext_v3_3_unified.json: Unprot TPS 33.60, P99 110.32 ms (본문 §4.3은 정상)	P0 Blocker: 4.Evaluation.tex 내 F2FS 열 스왑 여부 확인 및 수정 필수
Table 10 Row 1 부호 및 조판	Key Metric 26 ns (음수 부호 누락); 좁은 2단 표에서 열 배치 가독성 혼선 정황	p2_1_tmpfs_5x100k.overhead_ns = -26.0 (본문 §4.5는 -26 ns)	P0/P1: 음수 부호 복원 및 LaTeX 표 정렬 재검증
§4.4 M=4 Open-Loop Tier B	Tier B (rpo_ms=500)가 8.14× 절감 (6.47 KiB/op)	첨부 원시 JSON 부재; 저장소 exp_meta_ext_v2_2_forensic.json (j6_gcoal_1000)은 tierB_rpo500 = 34.22 KiB/op (1.54×), tierA_gcoal에 rpo_suppressed=4 오염	P0 Blocker: 근거 로그 미제출 및 j6_gcoal_1000 오염
§4.5 / Table 10 AutoTailGuard NVMe	2.03× (433.7 TPS, 4.77 ms P99) 강조; bg_ops_s 미기재	exp_meta_ext_phase2_x86_nvme.json: bg_ops_s = 5.39 (wiops=20의 20.4 대비 3.8×, Unprot 203.5 대비 37.8× 붕괴)	P0 Blocker: 배경 기아(starvation) 은폐 및 AIMD 하한 고정 미고지
§4.5 / §5 RCU Double-Buffer Rehash	"RCU double-buffer rehash (1,904 → 435)" 두 차례 명시	Warewall-code/kernel/meta_ext.c: 단일 정적 배열 meta_ext_ht_slot[8192]의 in-place 0 초기화 후 재삽입	P0 Blocker: 코드와 서술의 직접 모순 및 동시성 결함
§4.5 Docker overlay2 정책·위치	"meta_ext-TailGuard가 Docker overlay2 SQLite 3.85× 향상 (479.69 TPS)"	run_docker_overlay2_v2.py: 실제 실행 정책은 bpf_wearbudget.bpf.o이며 SQLite는 overlay2가 아닌 호스트 /var/tmp(ext4)에서 실행	P0 Blocker: 정책 오기 및 측정 대상 파일시스템 혼동
Figure 9(a) / §4.4 1T Open-Loop Tier A	64.582 MiB (+5.86%)만 보고, 소요 시간 및 지연 미기재	exp_meta_ext_g3_tbw.json: 완료 시간 29.97 s → 500.16 s (16.7× 팽창), P50 668.5 ms (Tier B 1s RPO는 39.18 s, 32.0 ms P50)	P1 Minor: 1T strict-POSIX 지연 대가 명시 필요
§4.5 30-Min NVMe Soak 비율·오버라이트	"1.96× steady-state TPS (270 vs. 137.7)", "36 rwrites = 0.007%"	Win 2–6 평균 267.93 / 137.66 = 1.946× (1.95×); 36을 total_commits가 아닌 SQLite tx(501,686)로 나눈 분모 오류; bg_ops_s 미기록	P1 Minor: 1.95× 정정, total_commits 분모 및 bg_ops_s 로깅
Abstract / §4.2 ARM64 Pareto 지배 주장	ElasticFair가 wiops=10을 3지표 모두 지배; WearBudget A가 wiops=4와 대등	ElasticFair vs wiops=10: TPS p=0.778, P99 p=0.271 (비유의); WearBudget A는 bg 2.75 vs 4.11 (-33.1%, p=0.00001)	P1 Minor: 통계적 비유의성 및 bg -33% 트레이드오프 명시
§4.1 <10 ns tmpfs 우회 주장	-32.3 ns (ARM64), -26 ns (x86_64)를 근거로 <10 ns 제시	ARM64 base 95% CI ±53 ns/op, x86_64 base CI ±94 ns/op(1회차 냉각치 1.26M 포함); extra.json +13.7 ns, forensic.json +28.2 ns	P1 Minor: 잡음 한계 인정 및 <30 ns 또는 사이클 카운터 실측으로 보정
Table 5 etcd 3.5.16 및 §4.5 copy_up	Table 5에 (meta_ext-user suite) 오기; 500-file copy_up -96.9% 병기	etcd 5/25/50 Hz는 7.4.0-meta_ext+ 커널 실측; -96.9%는 100-file 페이싱(32.17 s), 500/500은 별도 버스트 측정	P1 Minor: Table 5 라벨 및 100-file/500-file 조건 명확화

위 시각화가 드러내듯, meta_ext의 실질적 우위는 strict-POSIX 포화 AtomicJSON에서의 단순 Pareto 지배라기보다 블록 계층이 구조적으로 무력한 영역—ZeroXattr(3.03× ARM64, 1.42× NVMe), 컨테이너 내부 AppAware(238.4× ARM64, 171.4× NVMe), sync/syncfs DoS 방어(3.00–4.16×), OverlayFS copy_up(-95.5% 쓰기), 그리고 RPO 완화가 허용되는 워크로드에서의 WearBudget Tier B(6.4–7.9× 배경 처리량, NVMe에서 wiops=100 대비 4개 지표 전부 p < 0.004 유의 우위)—에서 나온다. 원고의 주장을 이 구조적 차별성 중심으로 정교하게 재조정하면 오히려 반박하기 어려운 논지가 완성된다.

2. Linux 7.4 커널 패치 및 동시성·안전성 감사

2.1 감사 범위 및 검증 한계 고지

이번 커널 감사에서는 전문을 확보한 include/linux/meta_ext.h, kernel/bpf/meta_ext.c, fs/btrfs/* 6개 파일, fs/ext4/* 5개 파일(ext4.h, fsync.c, ialloc.c, inode.c, mballoc.c), 그리고 VFS 진입점 6개 파일(fs/namei.c, fs/open.c, fs/read_write.c, fs/sync.c, fs/utimes.c, fs/xattr.c)을 줄 단위로 정적 감사했다. 반면 68,349 B 통합 패치(meta_ext_linux74.patch) 중 io_uring/*, mm/memory.c, fs/jbd2/*, fs/xfs/*, fs/f2fs/*, fs/overlayfs/* 본문, fs/ext4/namei.c rename 본문, kernel/cgroup/cgroup.c, include/linux/{sched,journal-head}.h 헝크는 원문 추출이 절단되어 직접 줄 단위 정적 감사가 불가했다. 해당 영역은 ARM64 Lockdep 12-path 결과, /proc/slabinfo 덤프, test_uring_async_cancel_v31.c 및 run_v3_3_lockdep_12path.py를 통해 간접 검증했으며, 미열람 헝크의 정적 UAF 안전성은 독립 보증하지 않는다.

2.2 meta_ext.c 슬롯 할당기: 허위 RCU Double-Buffer Rehash 및 Lockless 슬롯 누수 결함

가장 중대한 커널 결함은 Warewall-code/kernel/meta_ext.c의 cgroup 슬롯 해시 테이블 재해싱(meta_ext_ht_rehash_locked())에 있다. 원고 §4.5와 §5는 RCU double-buffered slot rehashing을 구현했다고 두 차례 명시하지만, 실제 커널 소스에는 단일 정적 배열 static atomic_t meta_ext_ht_slot[8192]만 존재하며 툼스톤이 25%(2,048)에 도달하면 raw_spin_lock_irqsave(&meta_ext_slot_lock, flags) 내부에서 모든 버킷을 0으로 초기화한 뒤 4,095개 슬롯을 순회 재삽입하는 in-place 방식을 사용한다.

이 in-place 재해싱은 네 가지 연쇄적 동시성·성능 결함을 유발한다. 첫째, meta_ext_slot_free_cgid()가 스핀락 획득 전에 빠른 경로 검사 if (!meta_ext_ht_lookup_lockless(cgid)) return;을 수행하기 때문에, 다른 CPU가 재해싱 도중 해시 버킷을 0으로 지우는 찰나에 css_release가 실행되면 lockless 조회가 0을 읽고 슬롯을 반환하지 않은 채 조기 종료해 영구 슬롯 누수(slot leak)가 발생한다. 둘째, 같은 재해싱 구간에서 meta_ext_current_slot_and_cgid()와 meta_ext_resolve_ancestor_cgid()가 부모 cgroup의 설정 여부를 lockless 조회할 때 0을 오인하여, 자식 cgroup이 부모 쿼터를 일시 우회하는 탈출 창이 열린다. 셋째, meta_ext_ht_rehash_locked()는 재삽입 시 META_HT_SIZE(8,192)까지 선형 탐색하는 반면 meta_ext_ht_lookup_lockless()와 meta_ext_slot_free_cgid()는 probe < 32까지만 탐색하므로, 해시 클러스터링으로 거리 32 이상에 배치된 슬롯은 영구 조회·해제 불가 상태에 빠진다. 넷째, raw_spin_lock_irqsave 하에서 8,192회 atomic_set과 4,095회 atomic64_read를 수행해 인터럽트를 장시간 차단하며, 실제로 30분 Gen4 NVMe Soak에서 툼스톤이 1,904 → 435로 재해싱된 Window 4에서 P99가 7.61–8.04 ms에서 9.956 ms로 급등하고 TPS가 최저치(256.90)로 떨어진 시점과 정확히 일치한다. 여기에 /sys/kernel/meta_ext/slot_bind가 단일 전역 정적 변수 last_bound_cgid/last_bound_slot을 매개로 write-then-read를 수행하는 TOCTOU 취약점까지 존재하므로, struct meta_ht __rcu *active_ht 기반의 진정한 RCU double-buffering(rcu_assign_pointer + kfree_rcu)과 잠금 전 조기 반환 제거가 필수적이다.

2.3 VFS, OverlayFS, io_uring, MAP_SHARED 안전성 및 Lockdep 감사

직접 감사한 VFS 진입점 6개 파일(fs/sync.c, fs/namei.c, fs/open.c, fs/read_write.c, fs/utimes.c, fs/xattr.c)에서는 Zero-Lock Sleep Invariant가 일관되게 지켜지고 있다. ksys_sync(), syncfs()(down_read(&sb->s_umount) 이전), filename_renameat2()·vfs_truncate()·chmod_common()·chown_common()·vfs_utimes()(mnt_want_write() 이전), file_setxattr()·file_removexattr()(mnt_want_write_file() 이전), vfs_writev()(file_start_write() 이전 및 meta_ext_admitted_depth 재진입 가드) 모두 파일시스템 락 획득 전 0-lock 구간에서 호출되며, __meta_ext_pre_admit_sleep() 역시 `in_atomic() |

| rcu_preempt_depth() > 0 |
| current->lockdep_depth > 0검사, 200 ms 하드 클램프,TASK_KILLABLE` 시그널 중단을 갖추고 있다.

다만 네 가지 세부 설계 취약점이 발견된다. 첫째, fs/sync.c의 vfs_fsync_range()는 inode->i_sb->s_magic != EXT4_SUPER_MAGIC이면 META_FL_RPO_UNSUPPORTED를 설정하므로 OverlayFS(OVERLAYFS_SUPER_MAGIC) 위에서 실행되는 Docker 컨테이너 내부에서는 Tier B가 무음으로 항상 비활성화되며, vfs_fsync_range()가 ext4_sync_file()의 마운트 옵션 검증(data=ordered && BARRIER && !fast_commit)보다 먼저 __meta_ext_count_rpo_suppress()를 증가시켜 비지원 마운트에서 카운터가 과대 계상된다(또한 META_FL_DIR_SYNC 플래그가 헤더에 정의만 되어 있고 vfs_fsync_range()에서 미설정됨). 둘째, filename_renameat2()는 다른 VFS 훅들과 달리 meta_ext_dentry_needs_copyup()을 호출하지 않고 flags=0을 전달해 OverlayFS rename copy-up이 ovl_copyup_admitted 카운터에서 누락된다(admission 페이싱 자체는 ovl_meta_backing_bdev()로 작동). 셋째, __ext4_new_inode()에서 소비되는 current->meta_ext_locality_hint는 open(O_CREAT)가 기존 파일 오픈이나 오류로 조기 종료될 경우 초기화되지 않고 동일 태스크의 후속 생성에 잔류할 여지가 있다. 넷째, Lockdep 검증(exp_meta_ext_v3_3_lockdep_12path.json)은 ARM64(4코어)에서 12/12 PASS, 0 dmesg splats, 0 lockdep_violations를 달성했으나, run_v3_3_lockdep_12path.py 코드 감사 결과 Path 8(20회 BPF_LINK_UPDATE)은 동시 I/O 부하 없이 직렬로 수행되었고 Path 7(6개 정책)은 단일 4 KiB 쓰기만 점검했으며, 24-thread x86_64에서는 Lockdep 빌드를 단 한 번도 실행하지 않았다(lockdep_present: false). 한편 ARM64 Lockdep Path 3(100/100 IOSQE_ASYNC -ECANCELED, 4/4 선택 취소, 200 ring-exit 경합, io_uring_canceled_delta=896), Path 9(16-thread 30 s MAP_SHARED FOLL_NOWAIT), 그리고 양 아키텍처 /proc/slabinfo의 0% SLUB 팽창(io_kiocb == 256 B, jbd2_journal_head == 128 B)은 로그상 정상 확인되었다.

2.4 ext4/XFS/F2FS/Btrfs 교차 과금 및 Tier B 크래시 일관성 감사

ext4의 지연 할당 전파(ext4_do_writepages 및 Linux 7.4 ext4_iomap_writepages의 meta_ext_wbc_cgid 저장·복원)와 Tier B 마운트 가드(EXT4_MOUNT_ORDERED_DATA && BARRIER && !JOURNAL_FAST_COMMIT, 그리고 s_meta_rpo_frozen 기반 freeze/RO 가드)는 합리적으로 설계되었다(EXT4_I(inode)->i_meta_rpo_pending = 1의 비원자적 쓰기는 경미한 KCSAN 정리 대상). file_write_and_wait_range() 이후 ext4_rename()이 jbd2_journal_inode_ranged_write(handle, jinode, 0, LLONG_MAX)로 교체 대상 inode의 데이터를 저널 커밋에 결속시키는 구조 자체는 휘발성 쓰기 캐시 재정렬 하에서 크래시 원자성을 뒷받침한다. 그러나 실제 검증 스크립트(run_dmlogwrites_1000.py)를 감사한 결과 세 가지 결정적 AE 결함이 드러났다: (1) 구형 v2 CLI ABI(cgid:350:1:500:0)를 전달해 현재 v3/v4 meta_ext_ctl에서는 flags=500(bit 1인 META_CFG_F_RPO_OPTIN이 0), rpo_ms=0으로 파싱되어 Tier B가 조용히 비활성화된다, (2) e2fsck -p -f의 종료 코드를 check=False로 무시해 preen 복구 개입 여부를 감춘다, (3) 유휴 RPO 워치독(s_meta_rpo_work)이 추가된 v3.3/v4.1 커널에서 1,000회 크래시 검증을 재실행하지 않고 v2 결과(exp_meta_ext_v2_dmlogwrites_1000.json)를 그대로 사용했다.

Btrfs 어댑터(fs/btrfs/*)에서도 직접 코드 감사로 두 가지 구조적 결함이 확인되었다. 첫째, btrfs_commit_transaction()이 커밋 바이트를 cur_trans->delayed_refs.num_heads * nodesize로 산출하는데, num_heads는 메타데이터뿐 아니라 데이터 익스텐트 ref head까지 합산하는 반면 btrfs_add_delayed_tree_ref()는 메타데이터(BTRFS_REF_METADATA)만 과금하므로 settle_ratio가 1.628(ARM64) 및 2.103(NVMe)로 체계적 과대 산정된다. 둘째, 모든 Btrfs 훅이 fs_info->fs_devices->latest_dev->bdev를 락·RCU 보호 없이 역참조하므로 다중 디바이스 Btrfs의 디바이스 제거·교체 시 UAF 위험이 존재한다.

3. eBPF struct_ops 정책, 256-슬롯 Sharding 및 meta_ext_ctl 감사

v41_all_bpf_policies.txt의 9개 파일 전문을 감사한 결과, hot-path에서 BPF_MAP_TYPE_HASH를 전면 제거하고 u16 slot 기반 BPF_MAP_TYPE_ARRAY, bpf_loop(), asm volatile 경계 고정을 결합해 6개 정책 모두 Linux 7.4 BPF verifier를 통과시킨 엔지니어링은 탄탄하다. 그러나 멀티코어 정확도와 정책 일반성을 저해하는 핵심 구현 결함들이 확인되었다.

3.1 tx_ring_map 비원자적 초기화 경합 및 256-슬롯 디바이스 Sharding 한계

meta_ext_slot_helpers.h의 common_charge_dirty()는 새 tx_seq 진입 시 CAS(&ts->tx_seq, cur_seq, tx_seq) 직후 ts->dev_id = dev_id; ts->total_dirty = 0; ts->nr_entries = 0;을 순차 초기화한다. 24-thread x86_64에서 Thread A가 CAS 직후 초기화 문장을 실행하기 전 동일 tx_seq의 Thread B가 cur_seq == tx_seq를 보고 먼저 __sync_fetch_and_add(&ts->total_dirty, bytes)와 tx_add_cb()를 수행하면 Thread A가 이를 0으로 덮어써 dirty 바이트가 유실된다. 또한 tx_add_cb()가 CAS(&ts->nr_entries, idx64, idx64 + 1) 이후 ts->slots[idx] = c->slot을 기록하기 직전에 다른 CPU가 idx < nr_entries 조건을 통과하면 이전 트랜잭션의 잔류 슬롯 ID를 읽어 타 테넌트에 오과금할 수 있으며, 서로 다른 두 디바이스가 우연히 같은 tx_seq로 동일 링 슬롯에 충돌하면 cur_seq == tx_seq이므로 매 호출마다 CAS가 참이 되어 슬롯을 반복 초기화하는 버그도 존재한다.

256-슬롯 디바이스 샤딩(get_dev_state())의 경우, Knuth 곱셈 해시 ((dev_id * 2654435761U) >> 24) & 255와 8-step CAS 선형 프로빙이 실험 디바이스 loop20(슬롯 153), sda(216), sdb2(248), nvme0n1(225)을 충돌 없이 분리한다(구형 mod 16에서 loop20과 nvme0n1이 모두 슬롯 3에 충돌하던 문제를 해소). 그러나 디바이스 슬롯 회수(reclamation) 로직이 전혀 없어 CSI 볼륨·dm-thin·loop 디바이스가 256회 이상 생성·삭제되는 장기 호스트에서는 256개 슬롯이 영구 고갈되어 이후 모든 신규 디바이스가 global_state_map[base]에 충돌·오염된다. 게다가 ksys_sync()(dev_id == 0)는 프로브 루프를 건너뛰고 slot 0을 반환하므로 실디바이스가 slot 0을 점유했을 때 상태가 섞인다.

3.2 AutoTailGuard AIMD 결함, 정책 일반성 및 meta_ext_ctl.c 감사

bpf_autotailguard.bpf.c는 charge_commit()에서 전경 활성 여부(fg_active)를 확인하지 않은 채 원시 commit_ns > 0.8 * target_slo_ns일 때마다 매 커밋 ×0.75 승수 감소를 적용한다. 베어메탈 Gen4 NVMe의 --direct-io=on loop ext4(loop20)에서는 비경합 SQLite 커밋 P50 자체가 ~2.0 ms, ema_commit_ns가 6.36–7.76 ms인데, 벤치마크가 --target-slo-ms 1(0.8 ms 임계값)을 부여해 단 13회 커밋 만에 aimd_rate_bps가 하드 하한 AIMD_MIN_BPS = 128 KiB/s로 추락하며 배경 처리량이 5.39 ops/s로 고사했다. 한편 exp_meta_ext_phase2_x86_nvme.json의 autotailguard_aimd_samples는 aimd_rate_kibs = 3072.0(정확히 4096 × 0.75¹)과 2304.0(4096 × 0.75²)을 보고하고 있는데, 이는 2,000 KiB/s 고정 TailGuard가 31.0 bg ops/s를 달성한 사실과 정면으로 모순되며, 다중 디바이스 환경에서 1–2회만 커밋한 보조 디스크(예: dev_id = 8388626)의 값이 텔레메트리에 포착되었거나 admit()/charge_commit() 간 디바이스 매핑 불일치가 있었을 가능성을 강하게 시사한다.

나머지 정책과 meta_ext_ctl.c에서도 운영상 제약이 확인된다. ElasticFair는 파일 주석에 *"HierFair-DRF"*라 표기했으나 실제 구현은 gst->dev_tokens > dev_burst / 2일 때 eff_rate = dev_cap_bps로 점프하는 단일 임계값 휴리스틱이다. AppAware는 정적 wal_ino/db_ino만 지원해 RocksDB WAL/SST 회전이나 SQLite WAL 재생성 시 외부 추적 데몬이 필요하며, SyncShield는 배열 맵 구조상 미등록 호스트 데몬(systemd-journald, root cgroup 등)의 fsync까지 일괄 20–28.3 ms 지연시키므로 화이트리스트 운영이 강제된다. meta_ext_ctl.c는 (1) 알 수 없는 CLI 플래그(--slo-ms, --dev-rate-kibs)를 오류 없이 무시하는 silent-ignore 버그, (2) --hotswap 시 기존 BPF 맵을 pin·공유하지 않고 새 0-초기화 맵을 붙여 토큰 버킷과 ema_commit_ns가 리셋되는 상태 단절(Ablation D t=11의 P99 5.26 → 10.51 ms 튐의 직접 원인), (3) bind_kernel_slot()이 반환된 out_cg == cgid를 검증하지 않는 결함을 안고 있다.

4. 실험 엄밀성, 기준선 공정성 및 장기 안정성 감사

4.1 기준선 캘리브레이션 공정성 및 다중 아키텍처 실험 설계

기준선 설정의 전반적 성실도는 높다. calibrate_iocost_flushiops.py로 microSD의 6개 계수와 flushiops=218을 직접 실측해 ctrl=user 및 500:50:50 가중치로 n=3 인터리브드 비교를 수행한 점은 매우 공정하며, v4.1에서 무제한 4× dm-thin뿐 아니라 배경 볼륨별 io.max wiops=10으로 배경 처리량을 맞춘 dmthin_4x_iomax_iso_bg(30.1 bg/s, 412.07 TPS, 6.64 ms P99)까지 추가해 TailGuard(433.09 TPS, 4.48 ms -32.4%, 48.3 bg/s 1.60×) 및 WearBudget B(455.23 TPS 2.13×, 4.36 ms -73.7%, 263.6 bg/s, 4.00× 낮은 DRAM)의 실질 우위를 공정하게 대조했다. 반면 BFQ + io.max(289.25 TPS)는 §4.2 본문에 단일 수치로만 등장하고 원시 JSON 및 run_v2_2_j7_j10_rigorous.py에서 확인되지 않으며, blk-iocost + flushiops는 x86_64 NVMe에서 아예 평가되지 않았다.

또한 두 가지 실험 방법론적 한계가 존재한다. 첫째, x86_64 PM9A1 NVMe 실험이 호스트 데이터 보존을 위해 --direct-io=on loop 이미지(loop20) 위에서 수행되어 loop kthread 경유 오버헤드로 인해 Gen4 NVMe(~430–455 TPS, P50 2.0 ms)가 네이티브 ext4 마운트된 SATA SSD 870 EVO(1,139 TPS, P50 0.79 ms)보다 오히려 느리게 측정된다. 원고가 O_DIRECT loop 사용을 밝힌 점은 투명하지만, 순수 베어메탈 raw 파티션 NVMe의 sub-ms 커밋 영역을 완전히 대변하지는 못한다. 둘째, 원고가 v1/v2(g7, extra, g3, v2_dmlogwrites, v2_docker), v3.1(ablation_b), v3.3(unified, lockdep), v4.0(x86_nvme, soak_1800s), v4.1(v41_fixes) 등 5개 커널·정책 세대의 결과를 단일 논문에 혼재 인용하면서 Table 7과 §4.2 Unified v3.3 간 동일 정책의 배경 처리량이 크게 달라졌고(WearBudget B 41.37 vs. 26.30 bg/s, TailGuard 4.84 vs. 2.75 bg/s), dm-thin·2-SSD A/B·ZeroXattr·AppAware·SyncShield·Docker overlay2 등 주요 실험이 n=1 단일 시행에 머물러 있다.

4.2 2-SSD Sharding A/B 인과성 및 30분 Gen4 NVMe Soak 감사

2-SSD Sharding A/B 실험(p0_2_sharded_vs_unsharded_2ssd)은 WearBudget(dev_cap=2.5 MiB/s, 테넌트 상한 20 MiB/s) 하에서 active_devices를 1 → 4로 분리하여 Device A(NVMe) 포화 시 Device B(870 EVO) 배경 처리량 간섭을 -53.26%(145.33 → 67.93 ops/s)에서 +3.48%(138.00 → 142.80 ops/s)로 차단한 핵심 인과 메커니즘 자체는 성공적으로 보여주었다. 그러나 아래 시각화에서 확인되듯 실험 순서 교란이라는 중대한 결함이 동반되었다.

run_phase2_v41_fixes.py가 동일한 SQLite DB(devb_v41.sqlite)를 초기화하지 않은 채 Unsharded 2회 직후 Sharded 2회를 순차 실행했기 때문에, SATA SSD의 SLC 캐시 포화 또는 WAL 체크포인트 누적이 Sharded 구간의 유휴 전경 성능을 1,139 → 652 TPS(P99 1.83 → 5.26 ms)로 왜곡시켰다. 매 시행 전 DB 초기화와 A/B 인터리브(n ≥ 3) 재측정이 필요하다.

30분(1,800 s) Gen4 NVMe Soak(exp_meta_ext_phase2_soak_1800s.json)은 총 501,686 tx, 9.7322 GiB 기록, 0 슬랩 누수(jbd2_journal_head 1,620→1,620, io_kiocb 0→0), 3,630 슬롯 회수, 0 slot_alloc_fail, 0 lockdep_violations, 0 participant_drops를 달성해 장기 메모리·자원 건전성을 입증했다. 그러나 아래 3단 시계열 감사에서 드러나듯 Window 4의 이상 변곡점과 계측 공백이 확인된다.

위 시계열에서 Window 4의 P99 급등(9.956 ms)과 TPS 저하(256.90)가 인플레이스 재해싱 시점과 겹치는 점 외에도, run_phase2_soak_1800s.py가 윈도우별 배경 처리량(bg_ops_s)과 total_commits를 JSON에 기록하지 않아 장기 배경 진행률과 정확한 ring_overwrites / total_commits 비율을 검증할 수 없으며, 미보호 비교군은 30분 연속이 아닌 300초(60 s × 5회 프로세스 재시작)로 실행 길이가 비대칭적이라는 한계가 남는다.

5. 최종 SOSP '27 판정, 리뷰어 패널 시뮬레이션 및 실행 트리아지

5.1 SOSP '27 PC 최종 판정 및 4인 패널 점수 분포

⚬ 최종 SOSP '27 PC Decision: Weak Accept (3.4 / 5.0 — P0 Blocker 4건 해결 및 셰퍼딩 확인을 조건으로 Accept 승격 권고)

⚬ 시뮬레이션된 4인 SOSP PC 패널 점수 분포:

PC 리뷰어 역할	판정 및 점수	핵심 평가 근거
R1 (Storage & Filesystems 전문가)	Accept (4.0 / 5.0)	Shared-Metadata Isolation Trilemma 정립, Linux 7.4 flushiops 캘리브레이션, 4-FS 어댑터, 0% SLUB 팽창, 4-way dm-thin 및 ZeroXattr/AppAware 공헌에 높은 점수 부여.
R2 (Kernel Concurrency & Safety 감사 — 본 심사)	Weak Accept (3.0 / 5.0)	0-lock 규율과 12-path ARM64 Lockdep은 긍정적이나, meta_ext.c의 허위 RCU double-buffer 재해싱(lockless 슬롯 누수 경합), tx_ring_map 비원자적 초기화 경합, x86_64 Lockdep 부재를 P0로 제동.
R3 (Performance Methodology & eBPF 전문가)	Weak Reject (3.0 / 5.0)	Table 10 Btrfs 155/157 불일치(+30.4% 오차), Table 9 F2FS 열 스왑 정황, AutoTailGuard NVMe 5.39 bg/s 기아 누락 및 AIMD 결함, ARM64 ElasticFair p=0.78/0.27 과장, 2-SSD n=1 순서 교란 지적.
R4 (Containers & Artifact Evaluation Chair)	Weak Accept (3.5 / 5.0)	공개 저장소와 원시 JSON 투명성은 높이 평가하나, run_dmlogwrites_1000.py·run_docker_overlay2_v2.py의 v2/v3 ABI 파손(Tier B 무음 비활성화), README.md 오류, 하드코딩 경로 노출을 해결 필수 과제로 지적.
PC 패널 평균	Weak Accept (3.4 / 5.0)	핵심 아이디어와 시스템 구현은 SOSP 수준이나, P0 4건 미해결 시 Reject로 하락, 해결 시 확고한 Accept (4.0+ / 5.0) 도달 가능.

5.2 Actionable Triage: P0 Blockers vs. P1 Minor / Camera-Ready 권고

P0 Blockers (총 4건 — Accept 도달을 위해 반드시 수정 필요)

1. P0-1 (원고 수치·표 무결성 복구): Table 10 Row 8 Btrfs NVMe 수치를 원시 JSON 기준 119 / 120(118.89 / 120.36, P99 12.2 ms)으로 정정하고 -26 ns 음수 부호 및 열 정렬을 재검증할 것. Table 9 F2FS의 Unprotected TPS(33.60)·P99(110.32 ms) 열 스왑을 확인·수정할 것. §4.4의 M=4 Tier B 8.14× (6.47 KiB/op) 주장에 대응하는 깨끗한 v3/v4 ABI 원시 JSON을 첨부하고(j6_gcoal_1000의 rpo_suppressed=4 오염 제거), §4.5 Docker overlay2는 실제 정책명(WearBudget 또는 TailGuard 재실행)과 일치시키며 SQLite를 실제 overlay2 컨테이너 내부 파일시스템에서 측정할 것.

2. P0-2 (커널 RCU Double-Buffer Rehash 실구현, tx_ring_map 경합 수정 및 x86_64 Lockdep 검증): meta_ext.c의 단일 배열 in-place 재해싱을 실제 struct meta_ht __rcu * RCU double-buffering(rcu_assign_pointer + kfree_rcu)으로 교체하고, meta_ext_slot_free_cgid()의 잠금 전 조기 반환을 제거해 lockless 슬롯 누수를 차단하며, 조회·재해시 프로브 한도를 통일할 것. meta_ext_slot_helpers.h의 common_charge_dirty()/tx_add_cb() 링 슬롯 초기화를 세대 비트 또는 2-단계 CAS로 동기화하고, global_state_map의 디바이스 슬롯 회수 및 dev_id == 0 전용 슬롯 분리를 추가할 것. 수정 커널로 24-thread x86_64에서도 CONFIG_PROVE_LOCKING=y + CONFIG_PROVE_RCU=y 검증을 통과시키고, 누락 없는 완전한 단일 패치 파일을 제공할 것.

3. P0-3 (Tier B 1,000회 크래시 증명 및 아티팩트 CLI ABI 복구): run_dmlogwrites_1000.py, run_docker_overlay2_v2.py, run_meta_ext_baselines_and_soak.py의 테넌트 인자를 v3/v4 ABI(cgid:rate:prio:flags:rpo_ms:loc, --dev-cap-kibs)로 갱신하고, meta_ext_ctl.c가 미지정 CLI 플래그나 잘못된 인자를 수신하면 즉시 오류 종료하도록 수정할 것. 수정된 run_dmlogwrites_1000.py로 최신 v4.1 커널(유휴 RPO 워치독 포함)에서 1,000회 dm-log-writes 재현을 재실행해 rpo_suppressed > 0 및 e2fsck -p 반환 코드를 명시 검증할 것. 또한 README.md의 --slo-ms → --target-slo-ms, kernel_patch/ → kernel/ 오류, Warewall-code/README.md의 구버전 WearWall v6 설명, 하드코딩 경로(/home/bigdatalab/skim/...)를 일괄 정리할 것.

4. P0-4 (AutoTailGuard 배경 기아 공개·수정 및 2-SSD A/B 인터리브 재측정): Table 10과 §4.5에 NVMe AutoTailGuard의 bg_ops_s를 투명하게 보고하고, bpf_autotailguard.bpf.c가 fg_active 조건 하에서 ema_commit_ns(또는 디바이스 기저 커밋 지연 대비 상대 임계치)를 사용하도록 수정해 128 KiB/s 바닥 고정을 해소할 것. 2-SSD Sharding A/B 테스트는 매 시행 전 DB 초기화 및 인터리브(n ≥ 3)로 재실행해 1,139 → 652 TPS 순서 교란을 제거할 것.

P1 Minor / Camera-Ready 개선 권고

⚬ 통계·주장 보정: ARM64 ElasticFair vs. wiops=10의 TPS(p=0.78)/P99(p=0.27) 비유의성 및 TailGuard/WearBudget A의 -33% bg 손실을 Abstract·§4.2에 투명하게 반영하고, Btrfs 1.00–1.01× 및 num_heads 과금 부풀림(settle_ratio 1.63–2.10)과 다중 디바이스 latest_dev RCU 보호 필요성을 §5 한계에 명시할 것. 1T Open-Loop Tier A의 500.2 s 완료 시간 팽창도 함께 고지할 것.

⚬ 30분 Soak 계측 보강: run_phase2_soak_1800s.py에 윈도우별 bg_ops_s와 total_commits를 로깅하고, 정확한 정상상태 배수 1.95× 및 ring_overwrites / total_commits 비율을 보고할 것.

⚬ 도구 서술 정직화 및 소규모 커널 정리: verify_prelock_ast.py를 정규식 기반 사전 락 스캐너로 정정하고 fs/utimes.c를 추가하며, audit_numbers.py가 total_nvme_mib/total_nvme_gib까지 검사하도록 확장할 것. meta_ext_ctl.c --hotswap 시 BPF 맵 pin 공유로 핫스왑 순간 버킷 리셋(t=11 10.51 ms 튐)을 없애고, rpo_suppressed 카운터를 ext4_sync_file() 실제 억제 직후로 이동하며, Table 1(OptFS/FastCommit PWR, meta_ext-user CCA), Table 5(etcd 라벨), paper.bib(leung2024gwrls 연도)을 정리할 것.

⚬ 장기 아카이브 및 익명화 정리: 공개 저장소에서 내부 감사 로그(GEMINI_*.md, REVIEW_LOG.md, SOSP_BEST_PAPER_PLAN.md)를 분리하고 불변 Zenodo DOI를 발급할 것.

5.3 ACM Artifact Evaluation 배지 판정

ACM AE Badge	현재 동결본 판정	판정 근거 및 통과 요건
Artifacts Available	Conditional PASS	커널 패치, eBPF 정책 6종, 벤치마크 스크립트 32종, 원시 JSON 58종이 공개 저장소에 존재하나, 공식 배지 부여를 위해 불변 영구 아카이브(Zenodo/Figshare DOI) 등록 및 구버전 WearWall v6 문서 정리가 필요함.
Artifacts Evaluated — Functional	FAIL (현재 기준)	README.md의 잘못된 패치 경로(kernel_patch/) 및 무음 무시 플래그(--slo-ms), run_dmlogwrites_1000.py·run_docker_overlay2_v2.py·run_meta_ext_baselines_and_soak.py의 구형 v2 CLI ABI(현 meta_ext_ctl에서 Tier B 무음 비활성화), 하드코딩 절대 경로 해결 후 PASS 전환 가능.
Artifacts Evaluated — Reproduced	FAIL (현재 기준)	Table 10 Btrfs(155/157 vs. 119/120), Table 9 F2FS 스왑 정황, 미제출 M=4 Tier B 8.14× 로그, v2 ABI로 깨진 1,000회 크래시 재현, audit_numbers.py의 Phase 2 NVMe 로그 미검사 등 P0-1 및 P0-3 해소 후 재검증 시 PASS 전환 가능.




Gemini가 보고서에 사용한 소스
  

  blk-iocost: charge flushes and zone appends - LWN.net

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  Who Ran While You Waited? Culprit-Attributed CPU Contention for

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Linux 7.4 Released With Greater Performance, AMD HDMI 2.1 By




Gemini가 읽었지만 사용하지 않은 소스
  linux/block/blk-iocost.c at master · torvalds/linux - GitHub

  drm-tip - DRM current development and nightly trees

  红山开源极速下载/linux：Linux 内核源码树。 Linux kernel source tree

  mirrors/linux - git.alexrp.com

  SchedBlame: Who Ran While You Waited? - arXiv

  SchedBlame: Who Ran While You Waited? Culprit-Attributed CPU

  Performance Sep 2026 - arXiv

  Operating Systems Sep 2026 - arXiv

  Connected Papers | Find and explore academic papers

  Computer Science - arXiv

  [PDF] SchedBlame: Who Ran While You Waited? Culprit-Attributed

  Sample noisy neighbor effect on CPU load. Anomalies are

  Cilium | Head First eBPF

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Operating Systems Jul 2025 - arXiv

  Michael Swift - Computer Sciences - University of Wisconsin–Madison

  Advancing Cloud Infrastructure Supportability - HTTPS Not Available

  How System Limits Slow Down AI Coding Agents - arXiv

  ParaCell: Paravirtualized Secure Containers with Lightweight Intra

  Computer Science Jul 2025 - arXiv

  shows examples (code snippets) of private, shared, and incidentally

  Linux 7.4 released: AMD HDMI 2.1 default, plus 3 more kernel stories

  Linux 7.4 Released: What Server Admins Should Know

  Linux 7.4 final: Rust Binder, new ext4 path | Percio Castelo

  Linux 7.4 Released: AMD HDMI 2.1 Default & Performance Boost

  GitHub - sunggonkim/Warewell · GitHub

  https://raw.githubusercontent.com/sunggonkim/Warewell/main/Warewall-code/kernel_patch/meta_ext_linux74.patch

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-Paper

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-code/scripts

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-code/results

  https://github.com/sunggonkim/Warewell/blob/main/Warewall-code/kernel_patch/meta_ext_linux74.patch

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-code

  api.github.com

  https://api.github.com/repos/sunggonkim/Warewell/contents/Warewall-code/kernel_patch

  api.github.com

  api.github.com

  api.github.com

  api.github.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  api.github.com

  api.github.com

  raw.githubusercontent.com

  api.github.com

  api.github.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  https://raw.githubusercontent.com/sunggonkim/Warewell/main/Warewall-Paper/4.Evaluation.tex

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  api.github.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  api.github.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  api.github.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  api.github.com

  api.github.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  https://raw.githubusercontent.com/sunggonkim/Warewell/main/Warewall-Paper/7.Discussion.tex

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com

  raw.githubusercontent.com




생각
