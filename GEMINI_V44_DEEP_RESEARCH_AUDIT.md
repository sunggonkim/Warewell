SOSP '27 Cold Peer Review 및 Artifact Evaluation 감사 보고서: meta_ext

PC Decision: Weak Reject (Score: 2.9 / 5.0 — 4-Reviewer Panel: 2.5, 3.5, 2.5, 3.0) | P0 Blockers: 7건 | ACM Artifact Badges: Available (조건부 보류), Functional (PASS), Reproduced (FAIL)

본 감사 보고서는 SOSP '27 제출 원고 "meta_ext: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing"(meta_ext_v44_main.pdf)과 동반 아티팩트인 Linux 7.4.0 커널 패치(meta_ext_linux74_v44_patch.txt, 45개 파일, +2,236 / -26 LOC), eBPF struct_ops 정책 및 컨트롤러(v44_all_bpf_policies.txt), 21개 원시 실험 JSON 로그(v44_all_raw_results.txt), 그리고 공개 미러 저장소(sunggonkim/Warewell)를 제1원리(first principles)에 입각해 전수 교차 검증한 결과를 정리한다.

meta_ext가 정식화한 Shared-Metadata Isolation Trilemma는 매우 선명하고 시의적절하며, 특히 Linux 7.4에 신규 도입된 blk-iocost flushiops가 루트 cgroup jbd2/체크포인트 스레드 때문에 무력화되는 구조적 한계를 실증한 점은 높이 평가할 만하다. 사전 잠금 진입 제어(pre-lock admission)와 교차 컨텍스트 인과 과금(cross-context causal charging)을 BPF_MAP_TYPE_STRUCT_OPS로 분리한 아키텍처, 4개 파일시스템(ext4/jbd2, XFS, F2FS, Btrfs) 구현, 0% SLUB 비대화(jbd2_journal_head = 128 B, io_kiocb = 256 B), ARM64 CONFIG_PROVE_LOCKING=y 12/12 PASS, 1,000/1,000 dm-log-writes full-mount 복구, 그리고 ARM64 + x86_64 이중 아키텍처 실장비 평가는 SOSP 급 시스템 연구의 잠재력을 충분히 보여준다.

그러나 냉정한 전수 감사 결과, 현 상태에서의 Accept를 가로막는 7건의 P0 Blocker가 확인되었다. 핵심 결함은 (1) 공유 struct file 대상 vfs_write/vfs_writev에서 file->f_pos_lock을 점유한 채 sleep하여 논문의 제1 불변식(Zero-Lock Sleep Invariant)을 깨뜨리는 커널 버그, (2) btrfs_meta_backing_bdev()의 RCU 구간 밖 원시 struct block_device * 반환에 따른 UAF 위험, (3) io_uring의 tmpfs 루트/교차 마운트 uring_lock 내부 sleep 경로 및 IS_SYNC 누락에 따른 sb_writers 재진입 sleep 위험, (4) 해시 테이블 재해싱 프로브 상한 불일치(8,192 vs 64) 및 tx_ring_map의 무잠금 경합 결함, (5) "Zero-tuning"으로 제시된 AutoTailGuard가 microSD와 NVMe 전 시행(8/8 trials)에서 512.0 ± 0.0 KiB/s 정적 하한에 고착된 문제, (6) Table 9 ext4 열 뒤바뀜, Figure 8(c) 구버전 Btrfs 막대 모순, Figure 1(b) 미실행 베이스라인 포함, Table 4 및 BPF LOC 합산 불일치, 20 Hz +40% vs +24.7% 과장 등 다수의 원고-데이터 불일치, 그리고 (7) meta_ext-user 전체 및 5개 핵심 마이크로벤치마크의 원시 로그 부재와 불리한 결과(v4.2 NVMe M=4 TBW +2.56%, 2-SSD fg_drift = -42.2%) 누락이다. 이들 7건은 모두 명확히 수정 가능한 결함이므로, 철저한 수정과 재검증 후에는 강력한 Accept 후보로 격상될 수 있다.

1. 논문 서사 및 행 단위 주장·수치 교차 검증

1.1 종단간 기술 논리 일관성 평가

Abstract에서 Conclusion까지의 거시적 논리 구조는 시스템 논문으로서 높은 완성도를 갖춘다. §1–§2는 블록 계층의 신원 소거(Block-Layer Identity Erasure), 파일시스템 진입 후 잠금 우선순위 역전(Post-Entry Lock Priority Inversion), seccomp_unotify 기반 유저스페이스 제어의 IPC 절벽과 io_uring/kworker 사각지대를 하나의 트릴레마로 응집력 있게 엮어냈다. §5(Discussion)는 단일 스레드 strict-POSIX의 물리적 한계(+5.86% TBW)와 CONFIG_PROVE_LOCKING=y가 드러낸 4건의 동시성 버그를 솔직히 서술하며, §6(Related Work) 역시 cache_ext, sched_ext, blk-iocost flushiops, Split-Level I/O, OptFS, FastCommit, DJFS, Sync+Sync, SchedBlame, Locked in, leaked out, bypass4netns 등 최신 문헌을 정확히 포지셔닝했고 외부 대조 결과 허위·환각 인용은 0건이다.

반면 §3(Design)에서 §4(Evaluation)와 §7(Conclusion)로 이어지는 구간에서는 원고와 실제 아티팩트 사이의 심각한 괴리가 누적되어 있다. 특히 §4 도입부에서 "audit_numbers.py verifies exact binary IEC conversions (1 GiB = 1,024 MiB) across all result logs with 0.00% discrepancy"라고 단언했음에도, 실제 전수 대조에서는 표 열 스왑, 구버전 그래프 잔존, 산술 불일치, 수치 과장, 원시 로그 미제출이 동시에 노출되었다. Abstract에서 26개 사전 승인 진입점을 언급하며 ovl_setattr을 직접 진입 지점으로 나열한 부분도 실제로는 VFS chmod_common/chown_common/vfs_utimes에서 meta_ext_dentry_needs_copyup()으로 우회 선제어하는 구현(§3.2)과 미세하게 어긋난다(다만 26개 진입 지점 총수 자체는 fs/namei.c 6, fs/open.c 5, fs/read_write.c 2, fs/sync.c 4, fs/utimes.c 1, fs/xattr.c 4, overlayfs/file.c 1, io_uring.c 1, mm/memory.c 2로 정확히 26개이다).

1.2 전수 교차 검증 매트릭스 (원고 vs. 실제 아티팩트)

아래 매트릭스는 원고의 모든 핵심 표·그림·본문 주장을 21개 원시 JSON, 커널 패치, BPF 소스코드와 대조하여 확인된 불일치 항목과 정확히 일치한 항목을 요약한 것이다.

검증 항목 (위치)	원고 기재 내용	아티팩트 실측값 (근거)	판정 및 심각도
Table 9 ext4 행 (§4.3)	Unprotected TPS = 42.05, P99 = 71.85	unprotected_tps = 71.85, unprotected_p99_ms = 42.05 (exp_meta_ext_v3_3_unified.json)	FAIL (P0): TPS와 P99 열이 완전히 뒤바뀜
Figure 8(c) Btrfs 막대 (§4.3)	막대 30.7 vs 30.7 (1.00×), 캡션은 "1.52× on Btrfs via .meta_backing_bdev"	v3_3_unified.json 구버전(30.69 vs 30.72) 그래프가 잔존하여 v43 결과(28.33 vs 43.00, 1.52×)와 직접 모순	FAIL (P0): 그림과 캡션·Table 9 자가 모순
Table 9 Btrfs 행 혼용 (§4.3)	Host MiB = 4.1 MiB bg, Settle Ratio = 1.628	4.1 MiB는 전체 Host MiB가 아닌 v43 bg_committed_mib 평균(4.10 MiB), 1.628은 1.00× 구버전 v3_3에서 복사	FAIL (P0): 상이한 버전·지표의 부적절한 접합
Table 4 커널 LOC 및 파일 수 (§3.5)	소계 1,143 + 607 + 252 + 165, Kernel Total = 2,236, btrfs/* (6 files), 총 45 files	실제 패치 총합은 정확히 +2,236 / -26 (45개 파일, Btrfs 7개 파일)이나, Table 4 소계 합산은 2,167 (-69 LOC) 및 44개 파일로 산술 불일치(각주 없음)	FAIL (P0): 세부 항목 합계·파일 수 오기
Table 2·4 BPF LOC (§3.4, §3.5)	헤더 671, 6개 정책 687, ctl.c 330, 총합 1,688 LOC	v44_all_bpf_policies.txt 실측: 헤더 541 (166+375), 6개 정책 678 (91+146+136+95+110+100), ctl.c 322, 총합 1,541 LOC (-147 LOC)	FAIL (P0): 제출 소스코드와 147 LOC 괴리
20 Hz WearBudget B 배경 처리량 (§4.3)	"completing 40% more background operations via 199 coalesced barriers"	per_tenant_telemetry.json: TailGuard 134.17 ops (262/4 + 206/3) vs WearB 167.33 ops (340/4 + 247/3) = +24.7% (admit_calls +25.4%)	FAIL (P0): 1.6배 과장 (+40% 근거 부재)
Figure 1(b) io.lat 20 Hz 막대 (§1)	20 Hz 그래프에서 Unprot., io.lat, iocost+ 3개 막대에 7.71-8.17 표기	exp_meta_ext_extra.json (intermittent_20hz) 및 Table 8에는 io.lat 20 Hz 실험 자체가 미존재(Unprot. 7.714, iocost+ 8.171만 존재)	FAIL (P1): 미측정 베이스라인을 그래프 범주에 포함
NVMe 4-FS settle_ratio (§4.5)	"TailGuard lifts ext4/XFS/F2FS 1.70/1.62/2.98× (1.000 settle)"	phase2_x86_nvme.json: ext4 = 1.126, XFS = 1.007, F2FS = 1.000 (Btrfs 2.103)	FAIL (P1): F2FS만 1.000, ext4·XFS 오기
원시 JSON 부재 주장 6건 (§1, §2.3, §4.1, §4.3, §4.5)	214.2 µs io_uring READ P99, mmap 45->11,029 ms, pwritev2 54->3,189 ms, 306/631 delalloc, child_escape 530->16 (-97.0%), meta_ext-user 전체 (7,280/10,420 ns, 2.17×, 35.33 GiB, 3,420 LOC)	21개 원시 JSON 전수 검색 결과 전량 부재; meta_ext-user 코드도 GitHub 저장소 루트·BPF 디렉터리에 부재	FAIL (P0): 핵심 수치·베이스라인 재현 불가
Table 1 기호 및 선행연구 분류 (§1)	Park et al.에 A(Δ 오타), meta_ext-user 본문(Δ in CCA/ZLP)과 표 기호 불일치, FastCommit/OptFS의 PWR 공란	FastCommit은 저널 쓰기량 대폭 절감, OptFS는 배리어/쓰기 증폭 절감	WARN (P1): 표 렌더링 결함 및 선행연구 과소표기
정확 일치 검증 항목 (Table 6·7·8, 300s Soak, 30m Soak, Docker, ZeroXattr, Ablation A–D, tx_ring_map)	Table 6 합계(192,512 / 61,440 / 49,152 / 274,430 B, 2 B 반올림), Table 7 전 셀(4.84/5.44/41.37/23.94 bg/s, 10.75/10.60/5.67/49.97 MiB), 300s Soak(3.12×, 14,056 ops, 46.86 ops/s, -29.5%), 30m Soak(501,686 tx, 9.7322 GiB, 1.95× ss), Docker(3.85×), delalloc_4000 (1.273×), tx_ring_map = 136.0 KiB	원시 JSON 및 구조체 크기(256 × 544 B)와 소수점 둘째 자리까지 일치	PASS: 핵심 메인 로그들은 정직하게 반영됨

위 대조 결과는 데이터 조작이 아니라 반복 패치(v3.1 → v4.4) 과정에서의 버전 접합(version splicing) 및 동기화 실패를 시사한다. 예를 들어 ovl_setattr은 120/120 카운트를 v3.3 Lockdep 로그(p02_ovl_setattr_120)에서 취하면서 -97.0% 속도 감소율은 ovl_copyup_admitted가 240으로 이중 집계되었던 v3.1_task1 로그에서 결합했다. 유사하게 j2_copyup_500 역시 unprotected는 500개 파일을 돌리고(100.52 ops/s, 7.176 MiB/s) meta_ext_paced_200k는 100개 파일만 돌린 뒤(3.11 ops/s, 0.324 MiB/s), 별도 burst_500 실행의 500/500 카운트와 한 문장으로 합쳐 서술했으며, AutoTailGuard NVMe 2.02× 역시 자체 unprotected 대조군이 없는 v4.2 실행값(433.05 TPS)을 구버전 v4.0 unprotected(214.07 TPS)로 나눈 교차 버전 비율이다.

2. Linux 7.4 커널 패치 및 동시성·안전성 감사

meta_ext_linux74_v44_patch.txt(45개 파일, +2,236 / -26 LOC)를 잠금 순서, RCU/atomic 수명, 비동기 취소, 크래시 일관성 관점에서 전수 감사한 결과, 실제 커널 불변식·안전성 결함 3건(P0)과 구조적 보완 사항(P1)을 식별했다.

2.1 Zero-Lock Sleep 불변식 위반: vfs_write/vfs_writev의 file->f_pos_lock 점유 (P0)

Table 3의 최상위 커널 불변식은 모든 __meta_ext_pre_admit_sleep()이 VFS·파일시스템 잠금을 일절 보유하지 않은 0-Lock Safe Sleep Zone에서 수행된다는 것이다. 그러나 fs/read_write.c 패치는 meta_ext_pre_admit_sb()를 vfs_write()와 vfs_writev() 내부(file_start_write() 직전)에 삽입했다.

Linux VFS에서 일반 파일(FMODE_ATOMIC_POS)의 write(2)/writev(2)는 ksys_write()/do_writev() 진입 단계에서 먼저 fdget_pos(fd)(CLASS(fd_pos, f)(fd))를 실행한다. 단일 스레드 단독 FD는 FILE_REF_ONEREF 최적화로 잠금을 생략하지만, 다중 스레드가 dup() 또는 공유 FD 테이블로 동일한 struct file을 공유(file_count(file) > 1)하는 경우 fdget_pos()가 mutex_lock(&file->f_pos_lock)을 획득한 상태로 vfs_write()/vfs_writev()에 진입한다. 따라서 공유 FD에 O_SYNC | O_DSYNC | O_DIRECT 또는 IS_SYNC 쓰기가 발생하면 CONFIG_LOCKDEP=y에서는 current->lockdep_depth > 0 가드가 WARN_ON_ONCE(1)과 lockdep_violations를 트리거하며, 프로덕션(CONFIG_LOCKDEP=n) 커널에서는 최대 200 ms 동안 file->f_pos_lock 뮤텍스를 쥔 채 sleep하여 동일 오픈 파일 디스크립션의 타 스레드 read/write/lseek를 전부 정지시킨다. 12-path Lockdep 테스트가 이를 탐지하지 못한 이유는 pwritev2()가 비잠금 fdget()을 호출하고 스레드별 독립 FD 테스트에서는 FILE_REF_ONEREF 경로를 탔기 때문이다. 사전 승인 지점을 ksys_write()/do_writev()의 fdget_pos() 이전으로 옮겨야 한다.

2.2 Btrfs .meta_backing_bdev RCU 수명 위반(UAF) 및 4-FS 어댑터 감사 (P0)

fs/btrfs/super.c의 btrfs_meta_backing_bdev()는 rcu_read_lock() 내부에서 dev = READ_ONCE(fs_info->fs_devices->latest_dev)와 bdev = READ_ONCE(dev->bdev)를 읽은 뒤 rcu_read_unlock() 이후 원시 struct block_device *bdev 포인터를 호출자에게 반환한다. 업스트림 Linux Btrfs(fs/btrfs/volumes.c)에서 fs_devices->latest_dev는 RCU가 아니라 fs_devices->device_list_mutex로 보호되며, 설령 RCU 보호를 가정하더라도 rcu_read_unlock() 이후 __meta_ext_pre_admit_query()가 bdev->bd_dev를 역참조하기 직전에 동시 btrfs device remove/replace가 해당 디바이스를 해제할 수 있어 Use-After-Free(UAF) 경합이 성립한다. 나아가 fs/btrfs/{delayed-ref,transaction,tree-log}.c의 과금 훅 3곳 역시 잠금이나 READ_ONCE 없이 fs_info->fs_devices->latest_dev->bdev를 연쇄 역참조해 TOCTOU NULL 역참조 위험을 노출한다. super_operations 콜백 시그니처를 원시 포인터가 아닌 스칼라 dev_t 반환(.meta_backing_dev(sb))으로 변경하고 보호 구간 내에서 bdev->bd_dev를 즉시 추출해야 한다(fs/overlayfs/super.c의 재귀 ovl_meta_backing_bdev() 설계 자체는 OverlayFS-on-Btrfs를 깔끔히 지원하므로 동일 dev_t 규약으로 전환하면 된다).

타 파일시스템 어댑터를 점검하면, ext4/jbd2의 b_meta_slots[4](기존 128 B jbd2_journal_head 슬랩 내부 배치, 0% SLUB 비대화)와 ext4_do_writepages/ext4_iomap_writepages/ext4_end_io_rsv_work의 meta_ext_wbc_cgid 전파, 그리고 F2FS의 meta_rf_seq 롤포워드 분리 및 f2fs_gc cgid=0 + META_FL_FS_GC 태깅은 구조적으로 잘 설계되었다. 반면 fs/xfs/xfs_log_cil.c는 log->l_targ->bt_bdev로 과금하여, 내부 로그에서는 정상이나 외부 로그(mkfs.xfs -l logdev=...) 환경에서는 admit()의 dev_id(데이터 디바이스)와 charge_*()의 dev_id(로그 디바이스)가 서로 다른 샤드 슬롯으로 분리되어 피드백 루프가 끊어진다(log->l_mp->m_ddev_targp->bt_bdev로 통일 필요, P1).

2.3 io_uring, PF_KTHREAD, ovl_fallocate, MAP_SHARED 및 RCU 재해싱 감사 (P0/P1)

긍정적으로 검증된 커널 메커니즘부터 짚으면, io_uring의 meta_ext_uring_timer_cb()는 HRTIMER_MODE_REL_SOFT + atomic_cmpxchg(ARMED -> FIRED)로 io_req_task_work_add()만 수행하고, hrtimer_cancel()과 kmem_cache_free()는 ctx->meta_timer_lock을 해제한 뒤 resume_tw/cancel_all/cancel_one에서 실행해 콜백 내 취소 데드락과 UAF를 방지한다. io_kiocb에서 meta_timer를 dmabuf_map과 union으로 겹치고 REQ_F_DMABUF를 배제해 objsize = 256 B(0% SLUB 비대화)를 달성했고, IORING_OP_SETXATTR에 대해 dfd 캐스팅을 명시적으로 건너뛰며 LINKAT/SYMLINKAT까지 포괄한 세심함도 확인된다. 또한 Linux 7.4에서 io-wq/SQPOLL 워커는 PF_KTHREAD가 아닌 PF_USER_WORKER/PF_IO_WORKER를 가지므로 __meta_ext_pre_admit_query()의 PF_KTHREAD 빠른 우회는 io_uring 워커를 오배제하지 않는다(단 nfsd 등 순수 커널 스레드 스토리지 서버가 우회되는 점은 한계로 명시 필요). vfs_fallocate()의 meta_ext_admit_enter()/exit() 래핑은 ovl_fallocate() 내부 inode_lock 하 재귀 vfs_fallocate() sleep을 정확히 차단하며, mm/memory.c의 wp_page_shared()/do_shared_fault() 역시 folio_put(folio)와 release_fault_lock(vmf)(per-VMA VMA_LOCK 및 mmap_lock 양쪽 해제) 이후 0-lock 상태에서 sleep하고 VM_FAULT_RETRY를 반환하여 깔끔하다.

그럼에도 io_uring과 슬롯 할당기에서 중대한 커널 결함 2건(P0)과 보완 사항(P1)이 드러났다. 첫째, meta_ext_uring_admit()는 req->file == NULL인 경로 오퍼코드(OPENAT*, UNLINKAT, MKDIRAT, RENAMEAT, LINKAT, SYMLINKAT, SETXATTR)에서 AT_FDCWD 또는 SETXATTR인 경우 current->fs의 pwd/root 슈퍼블록을 조회한다. 만약 컨테이너의 cwd와 root가 tmpfs이고 절대 경로 /mnt/ext4/file을 열면 meta_ext_backing_bdev(sb)가 NULL을 반환해 REQ_F_META_ADMITTED 없이 0으로 빠져나오므로, io_issue_sqe()가 meta_guarded = false인 채 ctx->uring_lock을 점유한 상태에서 VFS 내부로 진입하여 meta_ext_pre_admit_sb()에서 sleep(Zero-Lock 위반)을 일으킬 수 있다(cwd가 SSD A이고 대상이 SSD B인 경우 잘못된 dev_id 샤딩 오염도 발생). 더욱이 IORING_OP_WRITE/WRITEV/WRITE_FIXED 분기가 fs/read_write.c와 달리 IS_SYNC(file_inode(req->file)) 검사를 누락했기 때문에, chattr +S 또는 -o sync 파일에 O_SYNC/RWF_SYNC 플래그 없이 io_uring 쓰기를 제출하면 REQ_F_META_ADMITTED와 meta_ext_admitted_depth가 설정되지 않은 채 ext4 내부 generic_write_sync() -> vfs_fsync_range()로 진입하여 sb_writers를 점유한 상태로 sleep하는 재진입 결함이 발생한다.

둘째, kernel/bpf/meta_ext.c의 sleepable workqueue 재해싱(meta_ext_rehash_workfn())은 raw_spinlock_t 외부에서 kvzalloc(GFP_KERNEL)로 32 KiB(32,792 B) 테이블을 할당한 뒤 rcu_assign_pointer() + call_rcu()로 교체해 GFP_ATOMIC order-4 실패와 PROVE_RAW_LOCK_NESTING을 잘 회피했다. 그러나 재해싱 루프의 프로브 상한이 META_HT_SIZE(8,192)인 반면, meta_ext_ht_lookup_lockless()·meta_ext_slot_for_cgid()·meta_ext_slot_free_cgid()의 프로브 상한은 64로 하드코딩되어 있다. 고부하(예: 2,048+ 활성 cgroup)나 해시 클러스터링 시 프로브 거리 ≥ 64 위치에 배치된 엔트리는 조회·해제가 영원히 불가능한 영구 슬롯 누수로 이어진다. 그 외 P1 사항으로는 meta_ext_uring_cancel_one()의 (void)cancel_all; break; 단일 취소 및 META_TMR_FIRED 시 -EALREADY 대신 -ENOENT 반환, BUILD_BUG_ON 없는 meta_uring_rw_cmd/meta_uring_dfd_cmd 비공개 섀도우 캐스팅, SQPOLL + ATTACH_WQ 실행 시 __io_issue_sqe() 호출 전 meta_ext_wbc_cgid 조기 복원, lookup_open() out_dput: 경로의 meta_ext_locality_hint = 0 초기화 누락, ovl_open(O_WRONLY|O_TRUNC) 이중 승인, 그리고 meta_ext_slot_free_cgid()의 kmalloc(GFP_ATOMIC) OOM 시 비-RCU 즉시 반환 폴백(정적 meta_ext_slot_rcu_nodes[4096] 배열로 대체 권장)이 있다.

2.4 Tier B 크래시 일관성 (ext4 RPO 억제 및 dm-log-writes) 감사

fs/ext4/fsync.c의 마운트 안전 가드(EXT4_MOUNT_ORDERED_DATA && BARRIER && !JOURNAL_FAST_COMMIT && s_journal)와 fs/ext4/namei.c(ext4_rename, ext4_cross_rename)의 smp_load_acquire(&EXT4_I(...)->jinode) + jbd2_journal_inode_ranged_write(handle, jinode, 0, LLONG_MAX) 결합은 CVE-2026-31450 jinode 발행 경합까지 고려한 탄탄한 설계이다. ext4_freeze() 역시 s_meta_rpo_frozen = true 설정 후 cancel_delayed_work_sync()를 호출해 데드락이 없다. 다만 ext4_reconfigure()는 sb_rdonly(sb) 전환 이후에 s_meta_rpo_frozen = true를 설정하므로 RO 리마운트 도중 지연 워크와의 짧은 TOCTOU 창을 닫기 위해 전환 이전으로 옮겨야 한다(P1).

3. eBPF struct_ops 정책 및 샤딩 아키텍처 감사

3.1 Verifier 안전성 및 tx_ring_map 2-Phase CAS 경합 감사 (P0)

v44_all_bpf_policies.txt는 핫패스에서 BPF_MAP_TYPE_HASH를 배제하고 커널 부여 u16 slot 기반 O(1) 배열(tenant_cfg_slots[4096], tenant_state_slots[4096])을 사용하며, tx_ring_map(256 × 544 B = 136.0 KiB)의 slots[]를 32비트 __u32로 확장해 유효한 32비트 BPF atomic CAS를 적용했다. tx_zero_cb, tx_add_cb, tx_settle_cb 모두 bpf_loop() + asm volatile("" : "+r"(idx)) + 경계 마스킹으로 verifier 안전성을 만족하며, common_charge_commit()이 정산 직전 CLEARING 센티넬(tx_seq | BIT63)을 CAS로 선점하는 설계 역시 정산 중 신규 charge_dirty() 유입을 막는 유효한 개선이다.

그러나 tx_ring_map에는 두 가지 무잠금 동시성 경합(P0)이 남아 있다. 첫째, 새 트랜잭션 tx_seq의 첫 두 블록을 두 CPU가 동시에 dirty할 때, 선점 CPU가 tx_seq | BIT63(INITING)을 걸고 64회 tx_zero_cb 루프를 도는 동안 후속 CPU는 if (cur_seq & (1ULL << 63)) return; 또는 CAS 실패 분기에서 참여자 등록과 participant_drops 카운터 갱신 없이 조용히 반환하여 해당 테넌트의 커밋 정산 지분이 누락된다. 둘째, common_charge_dirty()가 ts->total_dirty를 tx_add_cb 이전에 먼저 가산하고, tx_add_cb()가 slots[idx] CAS → dirty[idx] 가산 → nr_entries 증가 순으로 실행하므로, CPU 0이 idx=0을 점유하고 nr_entries를 올리기 전 정지한 사이 CPU 1이 idx=1을 점유해 nr_entries = 1로 만들고 직후 charge_commit()이 CLEARING을 잡으면, tx_settle_cb()의 if (idx >= c->ts->nr_entries) return 1; 조기 탈출로 idx=1 참여자가 정산에서 완전히 누락된다. nr_entries 조기 종료를 제거하고 64개 슬롯의 slots[idx] != 0을 순회하도록 수정해야 한다.

3.2 256-Slot Linear-Probed global_state_map 샤딩, F2FS GC, meta_ext_ctl.c 감사 (P1)

get_dev_state(dev_id)는 슬롯 0을 dev_id == 0(ksys_sync) 전용으로 예약하고 비영 디바이스를 슬롯 1..255에 8-step 선형 탐사 + CAS로 매핑하며 last_activity_ns 기준 60초 유휴 슬롯을 회수한다. 다만 60초 유휴 슬롯 회수 시 __sync_bool_compare_and_swap(&gst->dev_id, old_dev, dev_id)로 새 dev_id를 먼저 공개한 뒤 9개 필드를 순차 0으로 초기화하므로, 동시 진입 스레드가 구 디바이스의 잔여 dev_tokens/ema_commit_ns를 읽거나 신규 기록을 덮어쓸 수 있다(임시 센티넬 0xFFFFFFFFU 사용 필요). 또한 8-step 포화 시 base 슬롯을 그대로 반환해 타 디바이스와 조용히 앨리어싱되며, 매 호출마다 gst->last_activity_ns = now;를 무조건 기록해 24코어 서버에서 캐시라인 핑퐁을 유발한다(1초 간격 쓰로틀링 권장).

F2FS GC 과금은 cgid=0 + META_FL_FS_GC를 debit_tokens_bounded(&gst->dev_tokens, bytes, dburst)에 연결해 루트 cgroup 오귀속과 무한 부채를 잘 차단했으나, 폴백 dburst가 262144 vs 524288로 불일치하며 21개 실험 로그 중 GC 발동 검증 로그가 존재하지 않는다. meta_ext_ctl.c는 --dev-cap-kibs, --coalesce-ms, --target-slo-ms에 parse_u64_strict()를 도입했으나 --ablation-mode에는 비엄격 strtoul()을, --tenant에는 후행 문자를 허용하는 sscanf()를 그대로 남겨 두었다. 아울러 bind_kernel_slot()이 단일 전역 last_bound_cgid sysfs 파일에 write→read 비원자적 시퀀스를 수행해 동시 컨트롤러 호출 시 경합이 발생하며, --hotswap 시 신규 BPF 오브젝트의 빈 맵으로 교체되어 진행 중 tx_ring_map·토큰 버킷·EWMA가 초기화되는 동작도 논의에 명시해야 한다. bpf_appaware.bpf.c는 dev_id 없이 mctx->ino만 비교해 타 마운트 inode 충돌 및 WAL 재생성 시 추적 단절 위험이 있고, bpf_syncshield.bpf.c는 !cfg인 경우 META_FL_SYNCFS_GLOBAL 방어를 건너뛰므로 fail-closed 보강이 바람직하다.

3.3 50 ms Epoch-Damped AutoTailGuard의 정적 하한 고착 문제 (P0)

본 감사에서 가장 뼈아픈 정책 수준 결함은 "zero-tuning closed-loop AIMD controller"로 강조된 bpf_autotailguard.bpf.c의 실측 거동이다. v4.2(x86_64 NVMe, target_slo_ms = 5, n=5)와 v4.3(ARM64 microSD, n=3)의 원시 JSON을 확인한 결과, 두 아키텍처 전 시행(8/8 trials)에서 aimd_rate_kibs가 예외 없이 [512.0, 512.0, ...](SD = 0.0, CI95 = 0.0)로 하드코딩된 하한 AIMD_MIN_BPS = 512 KiB/s에 100% 고착되었다.

메커니즘은 단순하다. NVMe(O_DIRECT loop)와 microSD 모두 포화 시 하드웨어 jbd2 ema_commit_ns가 6–8 ms 수준인데, target_slo_ms = 5 ms에서는 감쇠 임계치 0.8 × SLO = 4.0 ms가 물리 커밋 지연보다 낮다. 따라서 매 50 ms 에폭마다 × 0.75 감쇠가 연속 발동해 초기 4,096 KiB/s에서 정확히 8 에폭(400 ms) 만에 512 KiB/s 바닥에 부딪힌다(반면 +64 KiB/s / 50 ms 가산 증가로 4,096 KiB/s 회복에는 56 에폭 = 2.8초, 상한 200 MiB/s 회복에는 3,192 에폭 = 159.6초가 소요된다). 즉 현재 보고된 AutoTailGuard의 3.53×(ARM64) 및 2.02×(NVMe) 성과는 폐루프 동적 수렴이 아니라 사실상 정적 512 KiB/s 제한기의 결과이다.

4. 실험 엄밀성 및 베이스라인 공정성 감사

4.1 진정한 강점: 공정한 베이스라인 보정과 다각적 검증

실험 스펙트럼과 엔지니어링 노력은 시스템 학회 최상위권 기준에 부합하는 강점을 여럿 갖추고 있다. 첫째, Linux 7.4 blk-iocost + flushiops를 단순 ctrl=auto에 그치지 않고 /dev/mmcblk0에 실측 파라미터(rbps=83.4M, wbps=17.6M, wrandiops=735, flushiops=218)로 직접 보정해 n=3 교차 실험을 수행하고도 120.56 TPS로 무력화됨을 실증했다. 둘째, io.max를 wiops=20/10/4(ARM64)와 wiops=20/100(NVMe)로 스윕해 데이터 쓰기가 동반된 AtomicJSON에서의 근접성을 인정한 뒤, 0-byte ZeroXattr(3.03× ARM64, 1.42× NVMe)와 컨테이너 내부 AppAware(238.4× ARM64, 171.5× NVMe)로 블록 제어기의 구조적 맹점을 결정적으로 입증했다. 셋째, 4× LVM dm-thin을 무제한(WearBudget B가 유사 배경 처리량 263.6 vs 270.1 bg/s에서 2.13× TPS, -73.7% P99, -55.6% 쓰기, 4.00× DRAM 절감)과 io.max 제한(TailGuard가 -32.4% P99, 1.60× bg/s) 양쪽으로 공정 비교했다. 넷째, 4종 인과 Ablation(A: 6.88×, B: 23.02×, C: -41.5%, D: 라이브 핫스왑), 1,000/1,000 full-mount dm-log-writes 크래시 재현(nr_log_entries = 203, nr_flush_epochs = 30에서 에폭당 평균 ~33회 휘발성 캐시 부분집합 재현, e2fsck -p rc=0 112회·rc=1 저널 복구 888회, 0-byte/손상 JSON 0건), 그리고 30분 NVMe soak(501,686 tx, 9.7322 GiB, 라이브 RCU 재해싱 1,904 -> 435, 3,630 cgroup 회수, 슬랩 누수 0건)은 매우 설득력 있는 증거이다.

4.2 통계적 엄밀성, 누락된 불리한 결과, 그리고 하드웨어 평가 한계

원시 시행 데이터로 Welch t-test와 Levene 분산 검정을 재계산하고 각 JSON의 세부 필드를 추적한 결과, 다섯 가지 방법론적 결함이 드러났다.

첫째, 통계 유의성 과잉 서술이다. ARM64 v3.3 Pareto(n=5)에서 ElasticFair가 wiops=10을 "세 지표 모두 지배(dominates)"한다는 주장은 TPS(p = 0.778)와 P99(p = 0.271) 모두 alpha = 0.05에서 통계적으로 비유의하며(wiops=10의 단일 이상치 20.63 ms에 크게 좌우), TailGuard/WearA vs wiops=4의 P99 차이도 비유의(p = 0.348 / 0.210)하다. NVMe(n=5)에서는 WearBudget B vs wiops=20 P99(p = 0.0163), WearBudget B vs wiops=100 TPS(p = 0.0029)·P99(p = 0.0038), ElasticFair vs wiops=100 분산 축소(Levene p = 0.0191, F-test 539×, p = 2.06e-5), ARM64 v4.3 Btrfs TPS(p = 0.00015), 2-SSD bg_drift(p = 0.00075)가 강하게 유의하지만, WearB vs wiops=20 TPS(p = 0.245)와 ElasticFair vs wiops=100 평균 TPS(p = 0.212)·P99(p = 0.0553)는 유의수준을 넘지 못한다.

둘째, tmpfs <10 ns 주장의 통계적 해상도 부족이다. ARM64 v3.3 기준 base = 2,219.6 ± 53.9 ns vs meta_ext = 2,187.4 ± 9.4 ns(p = 0.173), x86_64 기준 base 95% CI 폭이 ±114.0 ns(p = 0.459, 1회차 냉간 CPU 클럭 1.26M ops/s가 평균을 -26 ns로 왜곡하며 2–5회차 온간 평균 차이는 -3.43 ns)이다. 신뢰구간 폭이 ±54–114 ns인 측정에서 "<10 ns" 상한을 주장하는 것은 통계적으로 성립하지 않으며, 동일 저장소의 exp_meta_ext_extra.json(+13.7 ns/VFS call) 및 v2_2_forensic.json(+28.2 ns/VFS call)과도 어긋난다. "측정 잡음 한계 내(p > 0.17)"로 정확히 교정해야 한다.

셋째, M=4 Open-Loop TBW의 G_coal 미발동 및 불리한 결과 누락이다. v4.2 NVMe(p0_1_m4_openloop_tbw_v42)와 v4.3 ARM64(p0_5_m4_openloop_tbw_v43) 모두 tierA_gcoal의 locality_steered_delta가 0이었다. 더욱이 v4.2 NVMe에서는 Tier A가 TBW를 +2.56% 악화시켰음에도(22.68 -> 23.26 KiB/op) 원고에서 누락되었고, v2.2 j6_gcoal_1000에서는 tierA_gcoal에 rpo_suppressed: 4가 오작동해 있었다.

넷째, 2-SSD 샤딩의 SLC 캐시 절벽 및 fg_drift_pct 누락이다. v4.2 n=3 교차 2-SSD A/B에서 bg_drift_pct 개선(-50.90% -> -2.48%, p = 0.00075)은 명확하지만, 870 EVO SATA SSD가 1회차 도중 SLC 캐시 절벽(1,068.66 -> 617.68 TPS)을 통과하면서 sharded fg_drift_pct가 -42.2%(평균 -16.43%) 급락한 사실이 원고에서 완전히 생략되었다. 사전 SSD 컨디셔닝 후 재측정이 필요하다.

다섯째, NVMe loopback 병목 및 x86_64 검증 공백이다. dev_id 디코딩(7340052 = 7:20 /dev/loop20, 8388608 = 8:0 /dev/sda, 271581184 = 259:0 /dev/nvme0n1)에서 드러나듯 PM9A1 NVMe 벤치마크는 /dev/loop20(O_DIRECT) 위에서 수행되어 네이티브 870 EVO(~1,155 TPS)보다 낮은 ~455 TPS로 병목이 걸렸다. 또한 NVMe Btrfs는 .meta_backing_bdev 패치 이후 재실행되지 않아 1.01×로 방치되었으며, 24-thread x86_64 서버에서는 CONFIG_PROVE_LOCKING=y가 단 한 차례도 실행되지 않았고, 30분 NVMe soak의 1.95× 역시 별도 시점의 300초 unprotected soak 후반부(137.7 TPS)와 비교한 값(전체 평균 기준 1.56×)이다.

5. 최종 SOSP '27 판정, 리뷰어 패널 분포 및 P0/P1 액션 플랜

5.1 최종 판정 및 4인 PC 패널 시뮬레이션

본 제출물의 최종 SOSP '27 PC 판정은 Weak Reject (Overall Score: 2.9 / 5.0)이다. 핵심 문제 정의와 아키텍처의 학술적 잠재력은 4.2+ 수준이나, 현재 확인된 7건의 P0 Blocker(특히 Zero-Lock 불변식 위반, Btrfs UAF, AutoTailGuard 바닥 고착, 원고-아티팩트 불일치 및 로그 누락)를 해소하지 않은 상태에서는 SOSP 채택 기준을 통과할 수 없다.

시뮬레이션 PC 리뷰어	점수 (/ 5.0)	판정	핵심 근거 요약
Reviewer A (Linux 커널·동시성 전문가)	2.5	Weak Reject	struct_ops 0% SLUB·ARM64 Lockdep은 인상적이나, vfs_write f_pos_lock sleep(Zero-Lock 위반), Btrfs 원시 bdev UAF, io_uring tmpfs/IS_SYNC 잠금 내 sleep, 해시 프로브 8,192 vs 64 누수가 치명적
Reviewer B (스토리지·파일시스템 전문가)	3.5	Weak Accept	Trilemma 정식화, Linux 7.4 flushiops 보정, 4-FS, 4-way dm-thin, 1,000/1,000 dm-log-writes 강력. 단 NVMe loop 병목, NVMe Btrfs 미재실행, XFS external log, M=4 G_coal=0 보완 필요
Reviewer C (eBPF·성능통계 전문가)	2.5	Weak Reject	AutoTailGuard의 512 KiB/s 바닥 고착(SD=0), tx_ring_map INITING/nr_entries 경합, 비유의 Welch p-value 과잉 서술, <10 ns 해상도 과장, 불리한 결과(v4.2 TBW, fg_drift) 누락
Reviewer D (Artifact Evaluation Chair)	3.0	Weak Reject	실제 작동하는 Linux 7.4 코드베이스와 21개 로그는 우수하나, Table 9 swap·Fig 8(c) 모순·LOC 불일치·+40% vs +24.7%·6개 원시 로그 및 meta_ext-user 부재로 현 상태 Reproduced 불가
PC Panel Mean	2.9	Weak Reject	핵심 아이디어·구현 잠재력은 4.2+ 급이나, 7건의 P0 Blocker 해소 전에는 SOSP Accept 불가

5.2 Actionable Triage: P0 Blockers vs. P1 Minor / Camera-Ready Suggestions

P0 Blockers (Accept 도달을 위해 반드시 수정해야 할 필수 7건)

1. [P0-1 | Kernel] vfs_write/vfs_writev의 file->f_pos_lock 점유 중 sleep 수정: 공유 struct file에 대한 O_SYNC/O_DIRECT/IS_SYNC 쓰기 사전 승인을 fdget_pos() 이전(ksys_write/do_writev)으로 이동하고, 다중 스레드 공유 FD O_SYNC 시나리오를 Lockdep 스위트에 추가하라.

2. [P0-2 | Kernel] Btrfs .meta_backing_bdev UAF 제거 및 x86_64 Btrfs 재실행: super_operations 콜백을 원시 struct block_device * 반환 대신 스칼라 dev_t 반환으로 변경하고 fs/btrfs/{delayed-ref,transaction,tree-log}.c의 비보호 latest_dev->bdev 역참조를 보호하라. 패치 후 x86_64 NVMe Btrfs 4-FS 벤치마크를 재실행하여 Table 10의 구버전 1.01× 수치를 교체하라.

3. [P0-3 | Kernel] io_uring 잠금 내 sleep 경로 차단, 해시 프로브 상한 통일, x86_64 Lockdep 증빙: meta_ext_uring_admit()가 tmpfs 루트/교차 마운트 경로에서 REQ_F_META_ADMITTED 없이 VFS로 빠져 uring_lock 하에 sleep하는 경로를 막고 IS_SYNC(file_inode(req->file)) 검사를 추가해 sb_writers 재진입 sleep을 차단하라. 또한 meta_ext_rehash_workfn()의 프로브 상한(8,192)과 조회·해제 프로브 상한(64)을 일치시켜 영구 슬롯 누수를 없애고, 24-thread x86_64 서버에서도 12-path CONFIG_PROVE_LOCKING=y 결과를 증빙하라.

4. [P0-4 | eBPF] tx_ring_map 동시성 드롭·nr_entries 경합 수정: common_charge_dirty()의 INITING 구간 조용한 드롭(제한적 재시도 또는 별도 드롭 계수)과 tx_settle_cb()의 nr_entries 조기 종료 경합(slots[idx] != 0 64슬롯 순회로 변경)을 수정하라.

5. [P0-5 | eBPF] AutoTailGuard 정적 하한(512 KiB/s) 고착 해소 및 실제 동적 수렴 증명: 전 시행이 512.0 ± 0.0 KiB/s 바닥에 고정된 문제를 해결하고, 다중 target_slo_ns 스윕(예: 5 / 10 / 20 ms) 및 FG 버스트→유휴→버스트 시계열에서 서로 다른 내부 평형 속도로 동적 수렴·회복하는 증거를 제시하라.

6. [P0-6 | Manuscript] 원고-아티팩트 정합성 전수 수정: Table 9 ext4 TPS/P99 열 스왑 복구, Figure 8(c) Btrfs 막대를 v4.3(28.33 vs 43.00)로 재생성, Table 9 Btrfs 행의 지표·버전 혼용 제거, Table 4 커널 LOC(2,167 vs 2,236, Btrfs 6 vs 7 파일) 및 BPF LOC(1,541 vs 1,688) 동기화, 20 Hz 배경 처리량 +40% → +24.7% 정정, NVMe 4-FS settle_ratio 정정(1.126 / 1.007 / 1.000), Figure 1(b) 미실행 io.lat 20 Hz 막대 정리, v4.2 NVMe M=4 TBW(+2.56%) 및 2-SSD fg_drift의 투명한 공개와 G_coal 활성(locality_steered_delta > 0) 재실행을 완료하라.

7. [P0-7 | Artifact] 누락된 6개 실험 원시 로그 및 meta_ext-user 아티팩트 완전 공개: 214.2 µs io_uring READ, mmap, pwritev2, 306/631 delalloc, child_escape(530 -> 16), 그리고 meta_ext-user 전체 소스 및 원시 JSON 로그를 저장소와 제출 번들에 포함하고, audit_numbers.py가 실제 LaTeX 테이블·그림·LOC까지 자동 검증하도록 보강하라.

P1 Minor / Camera-Ready Suggestions (완성도 제고를 위한 권고 8건)

1. io_uring 구조체 안전성 및 취소 의미론 보강: meta_uring_rw_cmd/meta_uring_dfd_cmd에 BUILD_BUG_ON 오프셋 검증(또는 공식 내부 헤더 포함)을 추가하고, IORING_ASYNC_CANCEL_ALL 다중 취소 루프, META_TMR_FIRED 시 -EALREADY 반환, SQPOLL + ATTACH_WQ 실행 중 meta_ext_wbc_cgid 유지를 반영하라.

2. XFS External Log 및 OverlayFS·ext4 소결함 정리: xlog_cil_* 과금 시 log->l_mp->m_ddev_targp->bt_bdev를 사용하고, lookup_open() out_dput:에서 meta_ext_locality_hint = 0 초기화, ovl_open(O_WRONLY|O_TRUNC) 이중 승인 방지, ext4_reconfigure()의 RO 전환 이전 s_meta_rpo_frozen = true 이동을 적용하라.

3. meta_ext_slot_free_cgid() 무할당 RCU 및 meta_ext_ctl.c 경합 제거: kmalloc(GFP_ATOMIC) 폴백을 정적 meta_ext_slot_rcu_nodes[4096] 배열로 교체하고, /sys/kernel/meta_ext/slot_bind write→read 경합을 제거하며 --ablation-mode/--tenant에 엄격한 파싱을 적용하라.

4. get_dev_state() 256-slot 샤딩 경합·성능 최적화: 60초 유휴 슬롯 회수 시 임시 센티넬(0xFFFFFFFFU)로 초기화 경합을 막고, last_activity_ns 갱신을 1초 단위 쓰로틀링하여 24코어 캐시라인 핑퐁을 줄여라.

5. AppAware 실용성 및 SyncShield Fail-Closed 강화: bpf_appaware.bpf.c에서 (dev_id, ino) 쌍 매칭과 WAL 파일 재생성 시 갱신 전략을 보강하고, bpf_syncshield.bpf.c에서 !cfg여도 META_FL_SYNCFS_GLOBAL을 방어하도록 수정하라.

6. 통계적 서술 정밀화: 비유의 평균 차이(p ≥ 0.05)에 대한 "dominates" 표현을 "matches TPS/P99 with 23× tighter CI" 등으로 정확히 교정하고, tmpfs 오버헤드를 "<10 ns" 대신 "within measurement noise floor (p > 0.17)"로 기술하라.

7. 네이티브 NVMe 파티션 및 SSD 사전 컨디셔닝 평가: 가능하면 /dev/loop20 대신 네이티브 NVMe 파티션 1개 이상과, SLC 캐시 사전 포화를 거친 2-SSD 교차 A/B 및 30분 unprotected 대조 soak을 추가하라.

8. Table 1·Table 10 조판 및 선행연구 공정 표기: Table 1의 깨진 Δ/✓ 글리프를 수정하고 FastCommit/OptFS의 물리 쓰기 절감 특성을 공정하게 각주로 설명하며, Table 10의 좁은 열 간격을 개선하라.

5.3 ACM Artifact Evaluation 배지 판정

Artifacts Available — 조건부 보류 (Conditional Hold): 공개 GitHub 저장소(https://github.com/sunggonkim/Warewell)에 커널 패치, BPF 정책, 스크립트 및 핵심 JSON이 게시되어 있으나, 영구 아카이브 DOI(Zenodo 등)와 v44 릴리스 태그가 없고 README가 구버전(v3_3/v41) 파일 목록에 머물러 있으며, 논문에 평가된 meta_ext-user 소스와 6개 실험 로그가 빠져 있다. P0-7 해소 및 영구 아카이브 발급 시 즉시 PASS 가능하다.

Artifacts Evaluated — Functional — PASS: Linux 7.4.0 커널 패치(45개 파일), 6개 BPF struct_ops 정책, meta_ext_ctl.c, 빌드 안내 및 21개 실장비 JSON 번들은 자체 완결적이며 ARM64와 x86_64에서 실제로 빌드·부팅·BPF 검증·12/12 Lockdep을 통과하는 작동 가능한(functional) 아티팩트이다.

Artifacts Evaluated — Reproduced — FAIL: Table 9 ext4 열 스왑, Figure 8(c) 구버전 Btrfs 막대, Table 4 및 BPF LOC 괴리(-69 / -147 LOC), 20 Hz +40% vs +24.7% 불일치, NVMe 4-FS settle_ratio 오기, Figure 1(b) 미실행 베이스라인 포함, 그리고 6개 원고 수치의 원시 로그 부재로 인해 현 상태에서는 독립적 재현(Reproduced) 기준을 충족할 수 없다. P0-6과 P0-7이 완료되면 즉시 PASS로 전환 가능하다.




Gemini가 보고서에 사용한 소스
  

  blk-iocost: charge flushes and zone appends - LWN.net

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  Who Ran While You Waited? Culprit-Attributed CPU Contention for

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  cache_ext: Customizing the Page Cache with eBPF - Asaf Cidon

  SOSP 2025: The 31st Symposium on Operating Systems Principles

  linux/fs/btrfs/volumes.c at master · torvalds/linux - GitHub

  Inside the Linux Kernel: Understanding the write System Call - Medium

  CVE-2026-31450: kernel: ext4 - OX.Radar - OX Security

  CVE-2026-31450: NULL Pointer Dereference - Rapid7

  linux/kernel/fork.c at master · torvalds/linux - GitHub

  kernel/fork.c - kernel/common - Git at Google - Android GoogleSource

  resource-efficient, performant and cost-effective file system journaling

  resource-efficient, performant and cost-effective file system journaling

  Accelerating TCP/IP Communications in Rootless Containers. - DBLP

  [PATCH openEuler-5.10-LTS 01/50] Revert "[Huawei] io_uring:drop

  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  cancel.c source code [linux/io_uring/cancel.c] - Codebrowser

  fs/file.c - kernel/common - Git at Google

  Linux内核(6.1源码阅读)-文件系统读写open-万字解析 - kidwjb的小站

  fs/btrfs/volumes.h - kernel/common.git - Android GoogleSource

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  fs.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes and

  io_uring/rw.c · v6.1 · BayLibre / Linux - GitLab

  DJFS : Directory-Granularity Filesystem Journaling for CMM-H SSDs

  23rd FAST 2025: Santa Clara, CA, USA - DBLP

  linux/fs/file.c at master · torvalds/linux - GitHub

  KCSAN: data-race in do_sendfile / ksys_write (18) - syzbot

  [PATCH openEuler-5.10 01/28] xfs: fix an ABBA deadlock in

  Sync+Sync: A Covert Channel Built on fsync with Storage - USENIX




Gemini가 읽었지만 사용하지 않은 소스
  linux/block/blk-iocost.c at master · torvalds/linux - GitHub

  drm-tip - DRM current development and nightly trees

  红山开源极速下载/linux：Linux 内核源码树。 Linux kernel source tree

  mirrors/linux - git.alexrp.com

  SchedBlame: Who Ran While You Waited? - arXiv

  Who Ran While You Waited? Culprit-Attributed CPU Contention for

  Honglei Wang (disambiguation) - dblp

  SchedBlame: Who Ran While You Waited? Culprit-Attributed CPU

  Connected Papers | Find and explore academic papers

  [PDF] SchedBlame: Who Ran While You Waited? Culprit-Attributed

  Apple Podcast：《Condor Currents》〈SchedBlame: Who Ran

  Sascha Winkelhofer's research works | Vrana GmbH (Germany

  [論文レビュー] Sharpe-Driven Stock Selection and Liquidiy

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Michael Swift - Computer Sciences - University of Wisconsin–Madison

  Advancing Cloud Infrastructure Supportability - HTTPS Not Available

  Operating Systems Jul 2025 - arXiv

  Computer Science Jul 2025 - arXiv

  ParaCell: Paravirtualized Secure Containers with Lightweight Intra

  How System Limits Slow Down AI Coding Agents - arXiv

  Computer Science Jul 2025 - arXiv

  Cache_ext: Customizing the Page Cache with eBPF for SOSP 2025

  김도현 SOSP`25 참석후기 - KAIST OS Lab

  cache_ext: Customizing the Page Cache with eBPF | Request PDF

  GitHub - sunggonkim/Warewell · GitHub

  Dusa: A Residency-Driven File System for CXL-SSDs - arXiv

  23rd USENIX Conference on File and Storage Technologies (FAST

  AgentOS Papers Hub

  2025年云计算研究白皮书 | PDF - Scribd

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-Paper

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-code

  io_uring/rw.c - kernel/common - Git at Google - Android GoogleSource

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/driver-core

  Re: [PATCH v8 03/10] fs: Initial atomic write support

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  io_uring/cancel.c - Linux v7.4-rc7 - /

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  [PATCHSET v2 0/8] Add io_uring futex/futexv support

  Diff - kernel/common - Git at Google - Android GoogleSource

  시스템 콜 (System Call) - 리눅스 커널 정리 /with MINZKN

  How to call system call in kernel space? - Stack Overflow

  How a System Call Actually Works in Linux - freeCodeCamp

  fs/read_write.c - kernel/common - Git at Google

  SYSCALL_DEFINE and Dispatch - Linux Kernel Internals

  CVE-2026-90189 - linux.oracle.com

  Linux Page Cache Performance versus memcpy

  Technical Analysis of an io_uring exploit: CVE-2022-2602 - Betrusted

  Syscall_irl - Sjet's Blog

  fs/ext4/inode.c - kernel/common - Git at Google

  CVE-2026-31450 Common Vulnerabilities and Exposures | SUSE

  CVE-2026-31450 Detail - NVD

  Linux Distros Unpatched Vulnerability : CVE-2026-31450 | Tenable®

  SSA-457936 - Siemens ProductCERT

  [PATCH openEuler-1.0-LTS] ext4: publish jinode after initialization

  linux/fs/ext4/inode.c at master - torvalds - GitHub

  CVE-2026-31450 ext4 Fast Commit Race: Memory Ordering Bug

  linux/fs/namei.c at master - torvalds - GitHub

  fs/namei.c - kernel/common - Git at Google

  [PATCH 04/12] fs/namei.c: lookup_open ... - Linux-Kernel Archive

  fs/namei.c - kernel/common - Git at Google - Android GoogleSource

  [PATCH v3 2/2] Protected O_CREAT open in sticky directories

  [v3,06/38] vfs: break parent dir delegations in open ... - Patchwork

  走马观花： Linux 系统调用open 七日游（七）

  sysbios ndk开发sys_open - 51CTO博客

  [RFC 1/2] fanotify: new event FAN_MODIFY_DIR

  Linux File System - 郑瀚- 博客园

  linux/mm/memory.c at master · torvalds/linux - GitHub

  mm/memory.c - kernel/common - Git at Google

  CVE-2025-39885 - Red Hat Customer Portal

  linux-yocto-4.9 - Linux 4.9 Embedded Kernel - Yocto git

  memory.c source code [linux/mm/memory.c] - Codebrowser

  [syzbot] [mm?] kernel BUG in do_page_mkwrite - Google Groups

  mm/memory.c - kernel/common - Git at Google

  linux/include/linux/sched.h at master · torvalds/linux - GitHub

  【Linux内核设计与实现】第三章——进程管理02 原创 - CSDN博客

  Diff - kernel/common - Git at Google - Android GoogleSource

  linux/kernel/sched/core.c at master - GitHub

  of 1288363

  Progress Report: Linux 7.4

  Linux 7.4 Released With Greater Performance, AMD HDMI 2.1 By

  Linux Kernel 7.4 Makes It Through a Huge Merge Window - It's FOSS

  Linux Kernel 7.4 Officially Released, This Is What's New - 9to5Linux

  Linux 7.4 Released on December 20: What's New - DevOpen

  Linux 7.4 Released: AMD HDMI 2.1 Default & Performance Boost

  Linux 7.4 Released: What Server Admins Should Know

  Linux kernel 7.4: Release Date, Latest Update & Support - TecAdmin

  Linux 7.4 Released With Greater Performance, AMD HDMI 2.1 By

  Linux 7.0 Arrives: The Kernel That Changes Everything for Every

  Theodore Y. Ts'o - dblp

  USENIX Best Papers | Page 2

  USENIX ATC '24 - FastCommit: resource-efficient, performant and

  Saurabh Kadekodi - dblp

  USENIX ATC '24 Technical Sessions

  DJFS : Directory-Granularity Filesystem Journaling for CMM-H SSDs

  Pome: Parallelizing I/Os and Computations for Efficient LSM-tree

  [2406.07429] Making 'syscall' a Privilege not a Right - arXiv

  (PDF) Making 'syscall' a Privilege not a Right - ResearchGate

  ‪FangFei Yang - ‪Google 학술 검색

  Nathan Dautenhahn - dblp

  ‪Kelly Kaoudis - ‪Google Scholar

  Fangfei Yang - DBLP

  sysfilter: System Call Filtering Beyond the Lab - Brown CS

  I'll Be There for You! Perpetual Availability in the A8 MVX System

  Hi-Res: Precise Exploit Detection Using Object-Granular Memory

  Making 'syscall' a Privilege not a Right | alphaXiv

  rootless-containers/bypass4netns: [Experimental] Accelerates

  Accelerating TCP/IP Communications in Rootless Containers

  AINTEC 2024: Program - intERLab

  Highlights of AINTEC 2024 - APNIC Blog

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  https://git.yoctoproject.org/linux-yocto-dev/plain/io_uring/openclose.c?h=v3.14.72&id=2ccdd1b13c591d306f0401d98dedc4bdcd02b421

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  Merge tag 'io_uring-7.2-20260724' of git://git.kernel.org/pub/scm

  [PATCH] io_uring/rw: preserve partial result for iopoll

  Put an io_uring on it - Exploiting the Linux Kernel - chompie at the bits

  【kernel exploit】CVE-2021-41073 内核类型混淆漏洞利用分析

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  iopoll - Martins3 - GitHub

  [RFC 00/12] io_uring dmabuf read/write support

  [PATCHSET 0/8] Add support for IORING_ASYNC_CANCEL_OP

  linux/fs/overlayfs/file.c at master - torvalds - GitHub

  fs/overlayfs/file.c - kernel/common - Git at Google

  file.c « overlayfs « fs - drm-misc - Kernel DRM miscellaneous fixes

  fs/overlayfs/file.c - linux/kernel/git/dhowells/linux-fs - Git at Google

  Re: [RFC v2 3/4] overlayfs: Optimize credentials usage

  5bad5c4b8af1f150035bab92295... - Google Git

  file.c source code [linux/fs/overlayfs/file.c] - Codebrowser

  [v13,5/5] overlayfs: override_creds=off option bypass creator_cred

  [v6.1] INFO: task hung in __fdget_pos (4) - Google Groups

  Linux 文件io 的原子性与O_APPEND 参数- 重返科韵路- 博客园

  dirty cred(CVE-2021-4145)漏洞复现 - xia0ji233's blog

  glibc-read/write源码阅读 - ImCBC

  openEuler 安全公告详情

  CVE-2021-4154 漏洞分析及利用

  file.c

  https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.3.8

  ChangeLog-6.6.165 - The Linux Kernel Archives

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  Memory Management | What is the Utopian World! - Kernel

  of 1429772

  [PATCH V5 02/10] fork/vm: Move common ... - Linux-Kernel Archive

  Merge tag 'v6.4/kernel.user_worker' of git://git.kernel.org/pub/scm

  [PATCH v11 8/8] vhost: use vhost_tasks ... - Linux-Kernel Archive: Re

  [RFC PATCH 00/15] io_uring: thread identity handoff for blocking

  [PATCH v3 09/17] ptrace: refuse to change the signal mask of a user

  of 1409975

  of 1429552

  NACK/Cmnt: [PATCH 3/3] Enable config option CONFIG_PCIE_EDR

  [3/3] Enable config option CONFIG_PCIE_EDR - Patchwork - OzLabs

  [ubuntu/focal-proposed] linux-oracle-5.15 5.15.0-1006.8~20.04.1

  linux/fs/ext4/fsync.c at master · torvalds/linux - GitHub

  Linux write 系统调用源码分析（Linux-6.6.46） - jklincn

  02-filesystem-io-scheduling.md - GitHub

  [Drbd-dev] [PATCH 05/17] block: use an on-stack bio in

  BUG: unable to handle kernel paging request in ... - syzbot

  [PATCH] ext4: publish jinode after initialization - Linux-Kernel Archive

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  fs/f2fs/f2fs.h - Linux v7.4-rc7 - /

  Direct I/O & Buffered I/O - 리눅스 커널 정리 /with MINZKN

  linux/fs/sync.c at master · torvalds/linux - GitHub

  fs/sync.c - kernel/common - Git at Google - Android GoogleSource

  Linux Kernel: fs/sync.c File Reference - Huihoo

  fsync, fdatasync, and O_SYNC - Linux Kernel Internals

  sync.c « fs - linux-yocto-3.0 - Unnamed repository; edit this file

  tzpuFusionX/software/linux/kernel/fs/sync.c at v1.1rc1 - Git

  Changelog in Linux kernel 6.6.37 - OpenNET

  fsync() on a different thread: apparently a useless trick - antirez

  Linux内核文件一致性之主动一致性 - CSDN博客

  io_uring/fs.c - kernel/common - Git at Google - Android GoogleSource

  io_uring/fs.c - kernel/common.git - Git at Google

  io_uring/fs.c · sm8150/7.0-wip - Linux - GitLab

  Life of an io_uring Request - Linux Kernel Internals

  io_uring: introduce attributes for read/write and PI support - drm-misc

  cancel.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes

  DJFS: Directory-Granularity Filesystem Journaling for CMM-H SSDs

  USENIX-Fast.2025 | Cool Papers - Immersive Paper Discovery

  USENIX FAST 최우수 OS - CS World Rank

  FAST '25 Technical Sessions - USENIX

  Joontaek Oh

  Crash Consistent Non-Volatile Memory Express | Lune Research

  Merge tag 'io_uring-7.2-20260625' of git://git ... - FreeDesktop.Org

  - Kernel - mailweb.openeuler.org

  fs/file.c - kernel/common - Git at Google - Android GoogleSource

  KCSAN: data-race in do_writev / do_writev (4) - syzbot

  [moderation] [fs?] KCSAN: data-race in do_writev / do_writev (4)

  Re: [PATCH] fs: drop assert in file_seek_cur_needs_f_lock

  Diff - kernel/common - Git at Google - Android GoogleSource

  6.5 - The Linux Kernel Archives

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  [El-errata] ELSA-2017-1842-1 Important: Oracle Linux 7 kernel

  Diff - kernel/common - Git at Google - Android GoogleSource

  Memorizer - Fierce Lab

  ChangeLog-6.1.4 - The Linux Kernel Archives

  ChangeLog-5.10.163 - The Linux Kernel Archives

  https://mirrors.edge.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.4.229

  Diff - linux/torvalds/linux - Git at Google - Git repositories on code

  [PATCH openEuler-22.03-LTS-SP2 00/35] xfs

  [PATCH openEuler-5.10 001/129] ipvlan: Introduce l2e mode - Kernel

  io_uring/openclose.c - Linux v7.4-rc4

  Sync+Sync: A Covert Channel Built on fsync with Storage - arXiv

  Qisheng Jiang

  Sync+Sync: A Covert Channel Built on fsync with Storage | Lune

  USENIX Security '24 Technical Sessions

  Sync-Sync - toast-lab - GitHub

  Sync+Sync: A Covert Channel Built on fsync with Storage - USENIX

  USENIX Security '24 Summer Accepted Papers

  Science Cast

  qisheng-jiang - GitHub

  One Paper Accepted by USENIX Security 2024 | Toast Lab

  fs.c « io_uring - drm/drm-misc - Kernel DRM miscellaneous fixes and

  io_uring/fs.c - pub/scm/linux/kernel/git/torvalds/linux - Git at Google

  [RFC 0/3] io_uring zerocopy receive

  [PATCH v5 0/2] io_uring: add support for IORING_OP_GETDENTS

  [PATCH v2 0/3] io_uring: add getdents64 support - public-inbox listing

  O_DONTCACHE実装に向けた調査

  android_kernel_5.10_oppo_mt6983/fs/btrfs/volumes.c at ... - GitHub




생각
