meta_ext (v4.6) SOSP '27 독립 PC 패널 전수 감사 최종 심사 리포트

본 독립 심사 패널(Systems/OS 커널 보안·락 전문가, 스토리지/파일시스템 전문가, eBPF/성능 격리 전문가, Artifact Evaluation 위원장 4인)은 투고 논문(meta_ext_v46_main.pdf, 본문 12쪽 + 참고문헌 3쪽), Linux 7.4.0 커널 패치 전문(45개 파일), 6개 eBPF struct_ops 정책 및 제어기 코드, ARM64 RPi 5 및 x86_64 PCIe Gen4 NVMe·SATA SSD 원시 실험 JSON 38건, 공개 GitHub 저장소(sunggonkim/Warewell, 태그 v4.6)를 백지 상태에서 line-by-line으로 전수 감사하였다. 최종 판정은 Weak Accept(4인 평균 3.40/5.0, Shepherded Revision 필수)이며, 조건 없는 Accept를 가로막는 P0 Blocker 4건이 커널 코드와 실험 아티팩트에서 확인되었다. Artifact Evaluation 3대 배지는 현재 v4.6 스냅샷 기준으로 Artifacts Available: 미충족(라이선스·영구 DOI 부재), Artifacts Evaluated – Functional: 조건부 통과, Results Validated – Reproduced: 보류(미달)로 판정한다.

meta_ext는 공유 파일시스템 메타데이터 격리의 근본적 구조 모순("Shared-Metadata Isolation Trilemma")을 Linux 7.4의 최신 blk-iocost flushiops까지 포함해 실증적으로 규명하고, Zero-Lock 사전 수락(Pre-Lock Admission)과 교차 컨텍스트 인과 과금(Cross-Context Causal Charging)을 BPF_MAP_TYPE_STRUCT_OPS 정책 계층으로 분리한 설득력 높은 OS 시스템 연구다. 특히 커널 패치 규모가 정확히 2,309 LOC(+2,309 / -26, 신규 2개 + 수정 43개 = 45개 파일)로 논문 Table 4와 1줄의 오차도 없이 일치하며, journal_head(128 B) 및 io_kiocb(256 B)의 SLUB 슬랩 비대화 0%, 4개 파일시스템(ext4/XFS/F2FS/Btrfs) 일반화, ARM64 microSD와 24스레드 x86_64 PCIe Gen4 NVMe·SATA SSD에 걸친 방대한 실측 데이터 및 1,000/1,000 dm-log-writes 전체 마운트 크래시 복구 검증은 SOSP 채택 기준에 부합하는 높은 엔지니어링 완성도를 보여준다.

그럼에도 백지 상태의 정밀 코드·데이터 대조 결과, 최종 v4.6 패치와 논문·아티팩트 사이에 4건의 명확한 P0 결함이 남아 있다. 구체적으로는 (1) io_uring io_issue_sqe()에서 사전 수락이 생략된 경로 opcode까지 무조건 meta_ext_admit_enter()를 실행하여 VFS 사전 수락이 영구 우회되거나 타 마운트에 오귀속되는 격리 버그, (2) fs/btrfs/{delayed-ref,transaction,tree-log}.c 3곳에서 latest_dev->bdev를 RCU 보호 없이 반복 역참조하는 NULL 포인터 역참조 레이스, (3) fs/ext4/super.c의 ext4_reconfigure() RO 전환 순서 레이스 및 v4.3–v4.6 커널 수정 이후 재실행되지 않은 구버전(v3.3) CONFIG_PROVE_LOCKING=y 로그, (4) 본문 §4.1 마이크로벤치마크 3건의 원시 JSON 누락, Table 9의 v3.3/v4.3 버전 혼용 및 본문 오기, Table 2·Table 4 BPF LOC의 127줄 불일치이다. 네 건 모두 아키텍처의 근간을 훼손하지 않고 단기간 내 수정·재측정이 가능하므로, Shepherding 단계에서 P0 4건 전수 해소와 v4.6 단일 커널 통합 재검증을 조건으로 Accept 승격을 권고한다.

1. 커널 안전성, 동시성 및 락 불변식 코드 단위 검증

Linux 7.4.0 커널 패치 45개 파일(meta_ext_linux74_v46_patch.txt)을 대상으로 Zero-Lock Sleep 불변식, 메모리 수명주기(UAF/ABA), 락 순서(Lock Ordering), RCU 규칙 및 !CONFIG_BPF_SYSCALL 빌드 호환성을 함수 단위로 전수 감사하였다.

검증 대상 서브시스템	주요 파일 및 함수	핵심 불변식 검증 결과	심각도
VFS 쓰기 진입 (f_pos_lock 회피)	fs/read_write.c: ksys_write, do_writev, vfs_write, vfs_writev	CLASS(fd_pos, f) 이전 사전 수락 및 fdput 후 슬립으로 f_pos_lock 락-슬립 회피 정상. pwrite64/pwritev2도 file_start_write 이전 처리	통과
VFS 경로·동기화 진입	fs/namei.c: lookup_open 등, fs/sync.c, fs/open.c, fs/xattr.c, fs/utimes.c	전 훅이 mnt_want_write()/inode_lock 이전 0-Lock 구간 배치. lookup_open의 LOOKUP_RCU→try_to_unlazy() 정상. out_dput: 에러 경로에서 locality_hint 미초기화	통과 (P1 경미)
공유 메모리 페이지 폴트	mm/memory.c: wp_page_shared, do_shared_fault	FAULT_FLAG_USER로 커널 내 GUP/copy_to_user 폴트 배제, folio_put+release_fault_lock 후 슬립 및 VM_FAULT_RETRY 반환. FAULT_FLAG_VMA_LOCK 호환	통과
OverlayFS 스택형 FS	fs/overlayfs/{file,copy_up,super}.c	ovl_open에서 ovl_maybe_copy_up 전 0-Lock 수락, ovl_copy_up_file/ovl_sync_file 재진입 가드 및 ovl_meta_backing_dev NULL 방어 정상. super.c:1에 SPDX 전 #include 배치	통과 (P1 스타일)
io_uring 비동기 링	io_uring/io_uring.c, io_uring/cancel.c, io_uring_types.h	IS_SYNC 검사·CANCEL_ALL 다중 취소·256 B 공용체·hrtimer/resume_tw 소유권 이전 양호. 단, 미수락 경로 opcode에도 meta_ext_admit_enter()가 무조건 실행되어 VFS 수락 우회·타 마운트 오귀속 발생	P0 Blocker (P0-1)
Btrfs RCU 스칼라 dev_t 및 과금	fs/btrfs/super.c, delayed-ref.c, transaction.c, tree-log.c	btrfs_meta_backing_dev()는 rcu_read_lock+READ_ONCE 스칼라 dev_t 안전. 단, delayed-ref.c/transaction.c/tree-log.c 3곳은 비보호 다중 역참조로 장치 제거 시 NULL-deref 가능	P0 Blocker (P0-2)
!CONFIG_BPF_SYSCALL 스텁	include/linux/meta_ext.h (#else 구간)	패치 전역에서 호출되는 모든 함수·카운터 스텁 완비. CONFIG_META_EXT_ABLATION_HOOK도 depends on BPF_SYSCALL로 정상 격리	통과
ext4/jbd2 훅 및 128 B jh	fs/ext4/*, fs/jbd2/*, journal-head.h	128 B 슬랩 0% 비대화(pahole 120 B), data=ordered+BARRIER 가드 및 ext4_rename 핀닝 우수. 단, ext4_reconfigure() RO 전환 이후 워치독 취소로 레이스 존재, b_meta_slots[4] KCSAN 레이스	P0 Blocker (P0-3b) / P1
F2FS / XFS 훅	fs/f2fs/*, fs/xfs/xfs_log_cil.c	F2FS meta_rf_seq 분리 및 META_FL_FS_GC(cgid=0) 과금 정상, XFS CIL 삽입/커밋 락 안전. 동시 fsync 시 rf_node_block_count 차분 경미 교차 계상	통과 (P1 경미)
RCU 슬롯 해시테이블 및 제어면	kernel/bpf/meta_ext.c, kernel/cgroup/cgroup.c	FIFO+RCU 슬롯 반환 및 kvzalloc(GFP_KERNEL) 워크큐 이중 버퍼 리해시 우수. raw_spinlock 내 schedule_work(), 전역 slot_bind TOCTOU, v4.6 lockdep 미재검증	P0 Blocker (P0-3a) / P1

1.1 Zero-Lock Sleep 불변식: ksys_write/do_writev, VFS, mm/memory.c, OverlayFS

fs/read_write.c에서 ksys_write()(lines 723–745)와 do_writev()(lines 1125–1150)는 CLASS(fd_pos, f)(fd)가 f_pos_lock 뮤텍스를 획득하기 직전에 fdget(fd)로 O_SYNC | O_DSYNC | O_DIRECT 또는 IS_SYNC(file_inode(pfile)) 여부를 판별하고, __meta_ext_pre_admit_query() 직후 fdput(pf)로 파일 참조를 해제한 상태에서 __meta_ext_pre_admit_sleep()을 수행한 뒤 meta_ext_admit_enter()로 재진입을 차단한다. 반면 f_pos_lock을 획득하지 않는 pwrite64/pwritev2 경로는 vfs_write()(line 666)와 vfs_writev()(line 1076)에서 file_start_write() 직전에 사전 수락을 수행하며, ksys_write/do_writev에서 이미 진입한 경우에는 current->meta_ext_admitted_depth > 0 가드가 이중 슬립을 방지한다. admitted_depth 증감은 모든 에러 및 정상 반환 경로에서 대칭을 이룬다.

fs/namei.c의 lookup_open()(lines 4471–4487)은 Linux 7.4 리팩터링 구조상 got_write = !mnt_want_write(nd->path.mnt) 및 디렉터리 락 획득(shared_flag) 직전에 배치되어 있다. LOOKUP_RCU 상태에서는 비블로킹으로 ops->admit()을 조회한 뒤 mv.delay_ns > 0일 때만 try_to_unlazy(nd)로 RCU 읽기 락을 해제하고(실패 시 ERR_PTR(-ECHILD)로 REF_WALK 폴백) 슬립하므로 Zero-Lock Sleep 불변식을 준수한다. 다만 정상 반환 직전(line 4631)에 배치된 current->meta_ext_locality_hint = 0; 초기화가 out_dput: 에러 라벨(line 4635)에서는 건너뛰어지므로, lookup_open() 도중 에러로 이탈한 태스크의 locality_hint 잔여값이 직후 다른 생성 호출로 전파될 수 있는 경미한 위생 결함(P1)이 남아 있다. 그 외 filename_create, filename_rmdir, filename_unlinkat, filename_linkat, filename_renameat2, fs/open.c, fs/utimes.c, fs/xattr.c, fs/sync.c의 모든 훅은 mnt_want_write()/sb_writers/inode_lock/s_umount 획득 이전에 정확히 위치한다.

mm/memory.c의 wp_page_shared()(line 4318)와 do_shared_fault()(line 6245)는 모두 folio 언락 직후이자 do_page_mkwrite() 직전에 배치되었으며, (vmf->flags & FAULT_FLAG_USER) 조건을 강제해 파일시스템·디바이스 락을 쥔 채 발생할 수 있는 커널 모드 copy_to_user() 및 get_user_pages() 폴트를 원천 배제한다. 지연이 필요하면 current->meta_ext_fault_retried = 1을 설정하고 folio_put(folio)와 release_fault_lock(vmf)(per-VMA 락 FAULT_FLAG_VMA_LOCK과 mmap_read_lock 모두 해제)를 호출한 뒤 0-Lock 구간에서 슬립하고 VM_FAULT_RETRY를 반환해 단 1회만 슬립하도록 보장한다.

fs/overlayfs/에서도 ovl_open()(lines 216–226)이 ovl_maybe_copy_up()의 ovl_inode_lock 획득 전에 META_FL_OVL_COPYUP을 사전 수락하고 meta_ext_admit_enter()/exit()로 감싸며, ovl_copy_up.c(lines 253, 363)의 내부 vfs_fsync() 역시 재진입 가드로 보호한다. ovl_meta_backing_dev()(line 323)는 ovl_upper_mnt(ofs) NULL 검사를 통해 읽기 전용 오버레이 마운트에서의 크래시를 방지한다. 단, fs/overlayfs/super.c:1에 #include <linux/meta_ext.h>가 // SPDX-License-Identifier: GPL-2.0-only보다 앞에 삽입되어 커널 checkpatch 규칙을 위반한다.

1.2 io_uring 심층 감사: 수명주기·취소 안전성과 P0-1 우회 결함

include/linux/io_uring_types.h에서 meta_timer를 dmabuf_map과 공용체(union)로 중첩해 sizeof(struct io_kiocb) == 256 B를 유지하고, meta_ext_uring_admit() 선두(line 1696)에서 REQ_F_DMABUF를 즉시 제외해 공용체 충돌을 차단한 설계는 매우 정교하다. meta_ext_uring_timer_cb()(softirq)와 meta_ext_uring_cancel_one()/meta_ext_uring_cancel_all() 사이의 상태 전이 역시 atomic_cmpxchg(&mt->state, META_TMR_ARMED, ...)로 직렬화되어 있으며, meta_ext_uring_resume_tw()가 ctx->meta_timer_lock 하에서 리스트 제거와 req->meta_timer = NULL을 완료한 뒤 mt를 해제하므로 타이머 만료·취소·링 종료 경합에서의 UAF가 방지된다. io_uring/cancel.c의 io_try_cancel()에 연동된 meta_ext_uring_cancel_one()은 IORING_ASYNC_CANCEL_ALL 시 일치하는 모든 타이머를 로컬 canceled 리스트로 옮겨 일괄 취소하고 개수 nr을 반환해, Linux 7.4 __io_async_cancel()의 nr += max(ret, 1) 규약(io_futex_cancel/io_waitid_cancel과 동일)에 부합한다. 또한 IORING_OP_WRITE/WRITEV/WRITE_FIXED 경로의 IS_SYNC(file_inode(req->file)) 검사(line 1719)도 누락 없이 구현되었으며, 다중 스레드 중 단일 스레드 종료 시 대기 중인 타이머가 있더라도 최대 200 ms(META_EXT_MAX_DELAY_NS) 내 만료·종료되어 영구 행(hang)은 발생하지 않는다.

그러나 io_uring/io_uring.c의 meta_ext_uring_admit()(lines 1745–1776) 및 io_issue_sqe()(lines 1830–1843)에 실제 격리 우회 및 타 마운트 오귀속 결함(P0-1)이 남아 있다. io_issue_sqe()는 meta_ext_uring_admit()가 0을 반환하면 실제로 BPF 사전 수락을 수행해 REQ_F_META_ADMITTED가 설정되었는지 확인하지 않은 채 무조건 meta_ext_admit_enter()(current->meta_ext_admitted_depth++)를 호출한 상태에서 __io_issue_sqe()를 실행한다. 문제는 IORING_OP_OPENAT, OPENAT2, UNLINKAT, MKDIRAT, RENAMEAT, LINKAT, SYMLINKAT, SETXATTR 같은 경로 기반 opcode(req->file == NULL)가 dc->dfd < 0(AT_FDCWD)이거나 SETXATTR일 때 current->fs의 pwd와 root로 슈퍼블록(sb)을 추측한다는 점이다. 만약 컨테이너의 작업 디렉터리(pwd)와 루트(/)가 tmpfs/initramfs 등 비블록 파일시스템이면서 바인드 마운트된 플래시 볼륨(/data/file)을 절대 경로로 조작하면, meta_ext_uring_admit()는 !meta_ext_backing_dev(sb)로 판단해 BPF를 호출하지 않고 0을 반환하고, 직후 io_issue_sqe()가 admitted_depth를 1로 올려버림으로써 이어지는 VFS 사전 수락(lookup_open, filename_unlinkat, filename_renameat2 등)마저 admitted_depth == 0 조건에 막혀 100% 우회된다. 나아가 /가 디스크 A이고 대상 경로가 디스크 B이면 디스크 A의 dev_id로 잘못 수락·과금한 뒤 디스크 B의 VFS 수락을 차단하며, IORING_OP_OPENAT으로 OverlayFS 하위 파일을 쓰기 모드로 열 때도 META_FL_OVL_COPYUP 없이 ovl_open()의 copy-up 수락을 억제한다.

부수적 유지보수·성능 결함(P1)도 함께 확인되었다. meta_uring_dfd_cmd와 meta_uring_rw_cmd는 io_uring/{fs,openclose,rw}.c 내부 사설 구조체 레이아웃을 BUILD_BUG_ON 오프셋 검증 없이 중복 정의했으며, meta_uring_timer_cache 할당 실패 시 -EAGAIN 반환은 io_wq_submit_work() 루프에서 밀집 재시도와 반복 provisional 토큰 차감을 유발할 수 있다. 또한 SQPOLL 스레드에서 current->meta_ext_wbc_cgid가 __meta_ext_pre_admit_query() 직후 복원되므로, IORING_SETUP_ATTACH_WQ 환경에서는 __io_issue_sqe() 내부 charge_dirty()가 제출 컨텍스트 cgroup 정체성을 상실한다.

1.3 Btrfs RCU 스칼라 dev_t와 3개 과금 훅의 NULL 역참조 레이스 (P0-2)

fs/btrfs/super.c:2521의 btrfs_meta_backing_dev()는 rcu_read_lock() 구간에서 READ_ONCE(fs_info->fs_devices->latest_dev)와 READ_ONCE(dev->bdev)를 읽고 스칼라 dev_t(bdev->bd_dev)만 복사해 반환한다. Linux Btrfs는 장치 제거·교체 시 latest_dev를 먼저 갱신하고 synchronize_rcu() 이후 btrfs_device를 해제하며, bdev_inode 역시 RCU로 보호되므로 btrfs_meta_backing_dev() 자체는 RCU-안전하다.

그러나 정작 나머지 3개 Btrfs 과금 지점에는 이 보호가 전혀 적용되지 않았다(P0-2). fs/btrfs/delayed-ref.c:1149–1155(btrfs_add_delayed_tree_ref)와 fs/btrfs/transaction.c:2644–2654(btrfs_commit_transaction)는 rcu_read_lock()과 READ_ONCE() 없이 fs_devices->latest_dev->bdev를 if 조건에서 검사한 뒤 함수 인자 평가 시 재차 역참조하며, fs/btrfs/tree-log.c:3504–3514(btrfs_sync_log)는 if 조건, meta_ext_charge_dirty(), meta_ext_charge_commit()에서 총 3회 비보호 역참조한다. 동시적인 btrfs device remove 또는 btrfs replace(btrfs_close_one_device()가 device->bdev = NULL 대입)와 경합할 경우, if 검사를 통과한 직후 후속 역참조에서 커널 NULL 포인터 역참조 패닉(Oops)이 발생할 수 있다. 세 지점 모두 btrfs_meta_backing_dev()로 스칼라 dev_t를 한 번만 추출해 전달하는 구조로 통일해야 한다.

1.4 ext4/jbd2, F2FS/XFS, RCU 슬롯 해시테이블, !CONFIG_BPF_SYSCALL

fs/ext4/와 fs/jbd2/에서 struct journal_head에 u16 b_meta_slots[4](8 B)를 추가한 결과 pahole 크기는 120 B, SLUB jbd2_journal_head 객체 크기는 128 B(0% 슬랩 비대화)로 확인되었으며, journal_alloc_journal_head()가 kmem_cache_zalloc()을 사용해 0 초기화도 보장된다. ext4_sync_file()의 Tier B 억제는 EXT4_MOUNT_ORDERED_DATA, BARRIER, !JOURNAL_FAST_COMMIT, s_journal != NULL을 모두 강제하며 file_write_and_wait_range() 이후에 실행되고, ext4_rename()과 ext4_cross_rename()에서 jbd2_journal_inode_ranged_write(handle, jinode, 0, LLONG_MAX)로 데이터 블록을 rename 트랜잭션에 결속해 휘발성 디스크 캐시 재정렬 안전성을 확보했다.

그러나 fs/ext4/super.c:7071–7075의 ext4_reconfigure()에 RO 리마운트 순서 레이스(P0-3b)가 존재한다. ext4_freeze()(lines 6667–6668)는 jbd2_journal_lock_updates() 이전에 s_meta_rpo_frozen = true와 cancel_delayed_work_sync(&sbi->s_meta_rpo_work)를 호출해 안전하게 정지시키지만, ext4_reconfigure()는 __ext4_remount(fc, sb)가 이미 SB_RDONLY 전환과 저널 플러시를 완료한 이후에 s_meta_rpo_frozen = true와 cancel_delayed_work_sync()를 실행한다. 이 구간 동안 ext4_meta_rpo_work_fn()이 !sb_rdonly 검사를 통과해 __ext4_remount()의 RO 전환과 경합하며 jbd2_journal_force_commit()을 호출할 위험이 있다. 또한 fs/jbd2/transaction.c:1619(jh->b_state_lock 하에서 쓰기)와 fs/jbd2/checkpoint.c:602, 621(journal->j_list_lock 하에서 읽기 및 0 초기화) 간에 동일 버퍼의 구 체크포인트와 신 트랜잭션이 jh->b_meta_slots[4]에 동시 접근하는 경미한 데이터 레이스(KCSAN 경고 대상, 크래시 불가, P1)가 있다. F2FS의 f2fs_do_sync_file()(lines 435–448)는 meta_rf_seq 분리와 META_FL_FS_GC(cgid=0) 과금이 깔끔하나, 전역 percpu_counter_sum_positive(&sbi->rf_node_block_count) 전후 차분을 사용하므로 동시 fsync 스레드 간 소폭 교차 과다계상이 발생할 수 있다(P1).

kernel/bpf/meta_ext.c의 슬롯 할당기(1..4095)는 FIFO 링과 call_rcu() 지연 반환으로 LIFO ABA 문제를 제거했고, 25% 툼스톤 도달 시 워크큐(meta_ext_rehash_workfn)에서 kvzalloc(GFP_KERNEL)로 32 KiB 새 테이블을 할당해 RCU 포인터를 교체한다. 다만 meta_ext_ht_rehash_locked()가 meta_ext_slot_for_cgid()와 meta_ext_slot_free_cgid() 내부의 raw_spin_lock_irqsave(&meta_ext_slot_lock) 구간 안에서 schedule_work(&meta_ext_rehash_work)를 호출하는데, Linux worker_pool->lock이 raw_spinlock_t라 일반 커널에서는 정상 동작하지만 PREEMPT_RT 친화성과 락 보유 시간 최소화를 위해 raw_spin_unlock 이후로 옮기는 것이 정석이다(P1). 또한 /sys/kernel/meta_ext/slot_bind가 단일 전역 변수 last_bound_cgid/last_bound_slot에 의존해 다중 meta_ext_ctl 동시 호출 시 write-then-read TOCTOU 레이스가 발생한다(P1). 가장 중대한 검증 공백(P0-3a)은 12-경로 CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y 통과 로그(exp_meta_ext_v3_3_lockdep_12path.json)가 v3.3 커널(#25, Dec 27 15:21 KST)에서 수집된 구버전 결과이며, 이후 v4.3–v4.6에서 추가된 ksys_write/do_writev, FAULT_FLAG_USER, btrfs_meta_backing_dev, IORING_ASYNC_CANCEL_ALL 패치에 대해서는 lockdep 재검증 로그가 전혀 없다는 점이다.

한편 include/linux/meta_ext.h의 #else /* !CONFIG_BPF_SYSCALL */ 스텁 구간은 커널 패치 전역에서 참조되는 모든 함수와 카운터의 인라인 스텁을 빠짐없이 정의하며, CONFIG_META_EXT_ABLATION_HOOK도 depends on BPF_SYSCALL로 가드되어 비-BPF 커널 빌드 호환성은 양호하다.

2. eBPF 정책 정확성, 동적 수렴 및 검증기 안전성 감사

2.1 tx_ring_map 원자적 정산 로직 및 검증기 안전성

공통 헬퍼 meta_ext_bpf/meta_ext_slot_helpers.h(실측 411줄)는 핫패스(admit, charge_dirty, charge_commit) 전체에서 BPF_MAP_TYPE_HASH를 배제하고 BPF_MAP_TYPE_ARRAY(tenant_cfg_slots[4096], tenant_state_slots[4096], global_state_map[256], tx_ring_map[256])와 원자적 연산(__sync_fetch_and_add, __sync_val_compare_and_swap)만 사용하여 j_list_lock 하에서도 O(1) 락-프리 접근을 보장한다. sizeof(struct meta_tx_slot)는 정확히 544 B이고 256개 엔트리 합계 136.0 KiB로 논문 수치와 정확히 일치한다. 모든 bpf_loop(META_TX_MAX_PARTIC, ...) 콜백(tx_zero_cb, tx_add_cb, tx_settle_cb)은 asm volatile("" : "+r"(idx)); idx &= (META_TX_MAX_PARTIC - 1); 장벽으로 경계 범위를 고정해 Linux 7.4 BPF 검증기를 안정적으로 통과한다.

다만 정산·샤딩 헬퍼를 코드 단위로 추적하면 3건의 미세 동시성 결함(P1)이 드러난다.

1. tx_ring_map 동시 초기화 시 무음 유실(common_charge_dirty()): 새 트랜잭션 tx_seq의 첫 블록을 2개 CPU가 동시에 더럽힐 때, INITING 센티넬(tx_seq | (1ULL << 63)) CAS에서 패배한 CPU가 재시도나 participant_drops 증가 없이 즉시 return한다. 선행 dirty_bytes와 토큰 차감은 적용되지만 커밋 잔여분(share - d) 정산에서 누락되어 멀티코어 XFS 등의 settle_ratio가 1.0 미만(0.941)으로 소폭 하락하는 원인이 된다.

2. get_dev_state() 60초 유휴 슬롯 재회수 레이스: 8단계 선형 탐색이 가득 찼을 때 60초 이상 유휴인 old_dev를 CAS로 새 dev_id로 교체한 직후 9개 필드를 순차 0 초기화하는데, 초기화 완료 전에 다른 CPU가 동일 dev_id로 Pass 1에서 매칭해 구 dev_tokens/ema_commit_ns를 읽거나 새 갱신이 덮어써질 수 있다.

3. reconcile_and_debit() 2회 CAS 한계: 고동시성 스레드가 동시에 st->prov_outstanding을 상계할 때 2회 CAS가 모두 실패하면 실제 bytes를 이중 차감하고 prov_outstanding은 잔류하며, 연속 부하 중 last_prov_ns가 계속 갱신되어 100 ms 유휴 환불이 지연된다. 이는 v3.3 delalloc_4000의 debit_to_phys_meta_ratio가 1.273×인 현상과 부합한다.

2.2 6개 struct_ops 정책 로직 감사

정책 파일 (실측 LOC vs Table 2)	핵심 로직 및 검증 결과	확인된 코드·문서 불일치 및 주의사항
bpf_tailguard.bpf.c (118 vs 107)	Prio-0 0-지연 및 last_fg_ns 갱신, FG 유휴(250 ms 초과) 시 백그라운드 속도 2배 확장, FG 활성 시 SYNC_BARRIER(Btrfs는 RENAME_LINK 포함)에 coalesce_ns 최소 지연 적용	로직 정확. Table 2 LOC 11줄 오차
bpf_autotailguard.bpf.c (146 vs 148)	charge_commit() 실측 commit_ns 기반 50 ms 에폭 감쇠 AIMD 제어 (INIT=4 MiB/s, MIN=256 KiB/s, MAX=16 MiB/s, +128 KiB/s)	주석–코드 불일치: 상단 주석은 ×0.75 (commit_ns > 0.8*T_slo)라 명시하나, 실제 코드는 cur >>= 1 (×0.5) when max(commit_ns, ema) > 0.75*SLO로 구현. 단일 스파이크 과민 반응 유발(§2.3)
bpf_wearbudget.bpf.c (134 vs 131)	테넌트+디바이스 DWPD 이중 버킷(dev_tokens는 백그라운드 커밋만 차감해 Prio-0로 인한 기아 방지), Tier A locality_hint, Tier B rpo_ms 동적 패킹(meta_pack_v_rpo)	sync_file_range()(v_out==NULL) 및 syncfs()/ksys_sync()(META_FL_SYNCFS_GLOBAL) 호출 시에도 rpo_suppressed 카운터가 오증가 가능
bpf_elasticfair.bpf.c (105 vs 100)	gst->dev_tokens > dburst/2일 때 작업 보존(work-conserving)으로 eff_rate를 dev_cap_bps까지 확장. coalesce_ns 미적용	로직 정확. v3.2에서는 dev_cap=700 KiB/s로 슬랙 미발동(2.75 bg/s), v3.3에서 1,400 KiB/s로 조정해 10.62 bg/s 달성
bpf_appaware.bpf.c (100 vs 107)	동일 cgroup 내에서 mctx->ino == cfg->wal_ino || db_ino인 경우 0-지연 우회해 컴팩션/SST 쓰기와 격리	운영 한계(P1): dev_id 병행 검증 없이 정적 inode 번호만 비교하므로 SQLite VACUUM이나 -wal 재생성 시 inode 변경을 자동 추적하지 못함
bpf_syncshield.bpf.c (105 vs 101)	비-Prio-0 테넌트의 SYNC_BARRIER/SYNCFS_GLOBAL을 20 ms 에폭 + 0–8.3 ms 지터로 양자화하고 전역 sync/syncfs에 +80 ms 페널티 부과	미등록(!META_CFG_F_CONFIGURED) 호스트 시스템 데몬(journald 등)도 Prio-0로 등록하지 않으면 20 ms+지터 지연. 슬롯 할당 실패(!cfg) 시 +80 ms 페널티 누락

2.3 AutoTailGuard 8/15/30 ms SLO 스윕 및 3단계 동적 재수렴 검증

v4.6의 핵심 신규 실험인 exp_meta_ext_v46_autotailguard_dynamic.json의 원시 수치와 bpf_autotailguard.bpf.c의 AIMD 상태 전이식을 대조하였다. 초기값 4 MiB/s에서 +128 KiB/s와 >>= 1 연산(하한 256 KiB/s, 상한 16 MiB/s)이 생성하는 정수 상태 공간을 전수 탐색한 결과, JSON에 기록된 모든 최종 속도(256.0, 2232.5, 2265.3, 2560.0, 4653.0, 16384.0 KiB/s)는 정확히 도달 가능한 합법적 상태이며, 논문의 IEC MiB/s 환산(0.25 / 2.18 / 2.21 MiB/s 및 2.5 / 16 / 4.5 MiB/s)도 정확히 일치한다.

위 시각화에서 확인되듯 AutoTailGuard의 3단계 동적 재수렴은 실측에서 명확하게 입증된다. Phase 1(FG 버스트)에서 2.50 MiB/s(45.33 bg ops/s, P99 15.09 ms)로 억제하던 제어기가 Phase 2(FG 유휴)에 진입하자 !fg_active 분기를 통해 +128 KiB/s / 50 ms 가산 증가로 상한(16.00 MiB/s)까지 회복하며 백그라운드 처리량을 4.28배(194.17 ops/s) 끌어올렸고, Phase 3(FG 버스트 재개)에서는 4.54 MiB/s로 신속히 후퇴하며 P99를 12.98 ms로 억제했다.

반면 8/15/30 ms SLO 스윕은 제어기 민감도와 통계적 설계의 한계를 드러낸다. 8 ms SLO는 하한(256 KiB/s)에 고정되어 P99 8.12 ms와 479.78 TPS를 달성했으나, 목표 SLO를 15 ms에서 30 ms로 두 배 완화했을 때 최종 AIMD 속도는 2.18 → 2.21 MiB/s(+1.5%)로 거의 정체된 반면 백그라운드 처리량은 97.13 → 53.07 ops/s로 45.4% 역전 하락하고 SQLite TPS는 252.60 → 349.65로 38.4% 반등했다. 이는 코드상 eff_lat = max(commit_ns, ema)가 평활화되지 않은 단일 커밋의 순간 플래시 FTL GC 스파이크(commit_ns)에도 즉시 cur >>= 1(×0.5 반감)을 적용하는 과민 반응과, 해당 로그가 n=1 단일 실행이며 기기·커널·실행 시간·목표 SLO 메타데이터조차 누락한 불완전한 실험 설계에서 비롯된 결과다.

3. 논문 수치 대 원시 JSON 1:1 전수 교차 대조표

논문의 핵심 표·그림·본문 수치와 38개 원시 JSON 파일(v46_all_raw_results.txt) 및 커널·BPF 소스 코드를 1:1로 전수 대조하였다. Table 4의 커널 LOC는 45개 파일 전체의 unified diff hunk 헤더(@@ -o,ol +n,nl @@)에서 정확한 추가·삭제 줄 수를 산출했고, BPF·제어기·meta_ext-user 소스는 개별 파일 wc -l 합산으로 검증하였다.

3.1 핵심 표·그림·본문 1:1 대조표

논문 위치 및 항목	논문 주장 수치	원시 JSON / 코드 실측치 (출처 파일)	대조 판정
Table 4 커널 패치 LOC (45개 파일)	Core 1,200 + VFS/ovl/mm/uring 674 + ext4/jbd2 249 + XFS/F2FS/Btrfs 186 = 2,309 (-26 del)	hunk 헤더 정밀 합산: 1,200(-0) + 674(-6) + 249(-1) + 186(-19) = +2,309 / -26 (meta_ext_linux74_v46_patch.txt)	완전 일치
Table 2 & 4 BPF 및 제어기 LOC	헤더 674 + 6개 정책 694 (107/148/131/100/107/101) + ctl.c 330 = 1,698	실측 wc -l: 헤더 549 (138+411) + 6개 정책 708 (118/146/134/105/100/105) + ctl.c 314 = 1,571 (v46_all_bpf_policies.txt)	불일치 (-127 LOC)
§3.5 meta_ext-user LOC	3,420 LOC of C	7개 소스 합계 4,837 (workloads.c 제외 3,802; bpf/*도 제외 시 3,439)	불일치
Abstract / §3.2 사전 수락 지점 수	26 zero-lock pre-admission sites	v4.6 패치 실측 28개 호출 지점 (ksys_write, do_writev 추가 후 미갱신)	불일치 (+2 구버전 수치)
Fig. 3(a)/(b) seccomp RTT 및 ext4 마운트 튜닝	7,280 ns P50 / 10,420 ns mean; ext4 54.88/56.85/50.88/63.77 TPS, P99 32.32/30.91/71.15(2.20×)/69.40(2.15×) ms	exp_v2_d_hardening_overhead_sens.json (7.28/10.42 µs), exp_meta_ext_extra.json (54.88/56.85/50.88/63.77, 32.321/30.906/71.145/69.399 ms)	완전 일치
Table 6 32 MiB delalloc 원장	6개 cgroup 합계 Dirty 192,512, kworker 61,440(15), Home-WB 49,152(12), Settled 274,430 (2 B 오차)	exp_meta_ext_per_tenant_telemetry.json (g1) 및 g1_g2.json: 전 항목 바이트 단위 일치 (274,430 vs 274,432)	완전 일치
Fig. 1(a) & Table 7 & Fig. 7 45초 포화 비교	Unp 162.66, iolat 168.93, iocost 167.24, iomax 397.62, Tail 495.64(4.84 bg/s), WearA 573.62(5.44), WearB 577.79(41.37, 2,682 RPO), Elast 496.50(23.94)	exp_meta_ext_g7_baselines.json + per_tenant_telemetry.json (admit_calls ÷4/÷3 ÷45s): 전 8개 행 TPS/P50/P99/Host/Bg/Journal/RPO 일치 (참고: PDF 텍스트 추출상 열 정렬 이상이 관찰되므로 조판 재점검 권장)	완전 일치
Fig. 1(b) & Table 8 & Fig. 8(a)/(b) 20 Hz 간헐 부하 (30초)	Unp 7.714 MiB/s(65.96 ms), iocost 8.171, iomax 2.945(14.90 ms), TailG 0.957(-87.6%, 8.06×, P99 8.49 ms -87.1%, kw 2,146/home 4,256/666), WearB 0.979(+24.7% bg, 199 RPO)	exp_meta_ext_extra.json + per_tenant_telemetry.json: 167.33/134.17 = +24.7%, 전 수치 소수점 2–3자리까지 일치	완전 일치
§4.1 tmpfs 고속 우회	5-trial 89,952.9→89,799.6 (0.17%); v3.3 450,663→457,176 (-32.3 ns, -1.45%); <10 ns 주장	exp_meta_ext_extra.json (89,952.9→89,799.6, 단 13.7 ns/call); exp_meta_ext_v3_3_unified.json (-32.3 ns); x86_64 (-26.0 ns)	일치 (구 3-call 측정은 13.7 ns)
§4.1 혼합 io_uring READ P99 / MAP_SHARED / pwritev2	64 FSYNC(1,001 ms)+64 READ 214.2 µs P99; MAP_SHARED 45→11,029 ms; pwritev2 54→3,189 ms	38개 원시 JSON 전체 검색 결과 214.2, 11029, 3189, 커널 pwritev2 페이싱 로그 미존재 (g6_iouring.json은 35→111 ms만 존재)	심각 불일치 (원시 JSON 누락, P0-4a)
§4.1 v3.3 12-경로 lockdep 검증 & N=64 zram	12/12 PASS, 0 violations, 0 splats, 10,000/10,000 슬롯 회수(3.84 s); zram 12,455.5 fsync/s (48,238 commits)	exp_meta_ext_v3_3_lockdep_12path.json (v3.3 #25 기준 12/12 PASS) & v2_2_forensic.json (12,455.5) 일치. 단, v4.3–v4.6 커널 패치 이후 미재실행	구버전 일치 (v4.6 미검증, P0-3a)
§4.2 v3.3 통합 Pareto(n=5), ZeroXattr, AppAware, SyncShield	8개 Pareto 설정, delalloc_4000 1.273×, ZeroXattr 3.03×, AppAware 534.08 (2.84×/238.4×), SyncShield 3.00×/4.16×	exp_meta_ext_v3_3_unified.json, v2_2_j7_j10_ci.json, v2_zeroxattr_etcd.json: 모든 평균·95% CI·배수 일치	완전 일치
Table 9 & Fig. 8(c) 4-FS 일반화 (ARM64)	본문: "unified v3.3 production build에서" ext4 2.45×(82.5 MiB, 1.007), XFS 1.55×(72.6, 0.941), F2FS 4.86×(74.1, 1.000), Btrfs 1.52×(28.33→43.00, N/A)	v3.3_unified.json은 ext4/XFS/F2FS만 일치하며 v3.3 Btrfs는 30.69→30.72 TPS (1.00×). 1.52×는 후속 v4.3(exp_meta_ext_v43_rpi5_fixes.json)에서 별도 이식	버전 혼용 및 본문 오기 (P0-4b)
§4.3 4대 인과 Ablation (A/B/C/D)	A 6.88×(28.33→194.99); B 23.02×(20.11→462.99, -92.6% P99); C 69.88→54.64→40.90(-25.1%, -41.5%, 1000/1000); D 핫스왑 474.89 TPS(498/5.26, 480/7.75)	exp_meta_ext_v3_3_unified.json & exp_meta_ext_v3_1_task2.json: 전 항목 소수점까지 일치	완전 일치
§4.4 & Fig. 9(a) Open-Loop TBW (1T & M=4)	1T 750/750: 61.01→64.58(+5.86%)→5.07(12.02×); M=4 v4.3: Tier A -2.9%(43.30→42.05), Tier B 3.55×(12.21); NVMe v4.2: +2.56%/2.69×	g3_tbw.json, v43_rpi5_fixes.json, phase2_v42_fixes.json: 수치 일치. 단, v4.3 M=4의 locality_steered_delta=0으로 G_coal 미작동 미고지	수치 일치 (단, G_coal=0 미고지)
§4.4 dm-log-writes 1,000회 크래시 검증	v4.3: 55 RPO 억제, 30 에폭, 1,000/1,000 e2fsck 및 ro-마운트 JSON 통과(0 손상)	exp_meta_ext_v43_rpi5_fixes.json (p0_5_dmlogwrites_1000_full_mount): 55, 30, 1000/1000, 0/0 일치	완전 일치
§4.4 & Fig. 9(b)/(c) 300초 microSD Soak	56,483→176,212 tx, 188.28→587.37 TPS(3.12×), P99 19.08→5.81 ms(-69.5%), 2.126→1.498 GiB(-29.5%), 14,056 bg ops (46.86/s)	exp_meta_ext_g8_soak.json + per_tenant_telemetry.json: 6830.5+7226.3 = 14,056.8 (46.86/s), P99 감소 69.55% (반올림 69.6% vs 69.5%)	완전 일치
Table 10 x86_64 NVMe tmpfs/64-cg/WearBudget B/ElasticFair/ZeroXattr/AppAware	1.61M→1.68M(-26 ns), 7.0k/s(6 ovw); WearB -31.2% P99 (p=0.016), 7.91× bg, +5.4% wr; Elast 23× CI(539× var), +5.8% wr; ZX 1.42×, AppAware 171.5×	exp_meta_ext_phase2_x86_nvme.json & soak_1800s.json: Welch p=0.0163, SD비 23.22×, 분산비 539.0×, ZX 1.42×, AppAware 437.19/2.55 = 171.45× (끝자리 미세 반올림)	일치
Table 10 x86_64 NVMe TailGuard/AutoTailGuard	Baseline 214.1 → 370.9 / 433.1 (2.02×, P99 5.99/4.88 ms, 26.0 bg/s)	v4.0 Baseline(214.07)/TailGuard(370.92)과 v4.2 AutoTailGuard(433.05, 4.88 ms, 26.0 bg/s, slo=5ms) 교차 병합	수치 일치 (교차 버전 병합)
Table 10 2-SSD 샤딩(n=3 A/B) & 4× dm-thin	2-SSD: -50.9±0.9% → -2.5±6.3% (FG -16.4%, cold -42.2%, steady -4.3/-2.8%); dm-thin: WearB 2.13× TPS, -73.7% P99, -55.6% wr, 4.00× DRAM; TailG -32.4% P99, 1.60× bg	exp_meta_ext_phase2_v42_fixes.json & v41_fixes.json: 전 항목 소수점 1–2자리까지 일치	완전 일치
Table 10 4-FS NVMe & 30분 NVMe Soak	4-FS: 1.70/1.62/2.98/1.01× (settle 1.126/1.007/1.000); Soak: 501,686 tx, 9.7322 GiB, 267.9 vs 137.7 ss (1.95×), P99 7.6–10.0 ms, 36 ovw, rehash 1904→435, 3,630 회수	phase2_x86_nvme.json, soak_1800s.json(win 2–6 평균 267.93), v41_fixes.json 300초 unp soak(win 3–5 평균 137.66): 수치 일치 (단, 30분 vs 5분 교차 비교 & NVMe Btrfs 미재측정)	수치 일치 (기간·버전 주의)
§4.5 v4.6 동적 AutoTailGuard (SLO & 3단계)	8/15/30 ms P99 8.12/14.09/15.09 ms, AIMD 0.25/2.18/2.21 MiB/s; 3단계 15.09@2.5 → 4.28×@16 → 12.98@4.5	exp_meta_ext_v46_autotailguard_dynamic.json: 모든 수치 및 IEC 환산(4653/1024=4.54≈4.5) 일치	완전 일치 (단, n=1 & 30ms 역전)
§4.5 Docker overlay2 (copy_up, setattr), etcd 3.5.16, meta_ext-user	Docker L7.4 3.85×(479.69), copy_up 500/500 -96.9%/-95.5%, setattr 120/120 -97.0%; etcd 84.0/44.8/84.5% P99, 94.1/91.7/88.3% wr; meta_ext-user 2.17×/etcd 73.6–84.5%/2h 35.33 GiB(2.44×, 1.53%)	Docker L7.4·etcd·2h soak 일치. 단, copy_up 페이싱 실험은 100파일(v2_2_forensic.json), setattr -97.0%는 240회 이중계상 버그 버전(v3_1)과 120/120(v3_3) 혼용, meta_ext-user 2.17×는 v17 verified(202.55)÷v14 default(93.39)	주 수치 일치 / 세부 출처 혼용

3.2 교차 대조 종합 진단

고무적인 점은 논문의 모든 주력 수치(Tables 6, 7, 8, v3.3 Pareto, 4대 Ablation, 300초·30분 Soak, 1,000회 dm-log-writes, 2-SSD 샤딩, 4× dm-thin, Welch t-검정 p=0.016 및 분산비 539×, 45개 파일 커널 LOC 2,309)에 데이터 왜곡이나 과장이 없으며 원시 JSON과 반올림 범위 내에서 정합한다는 사실이다. 문제는 빠른 반복 개선(v2.0 → v3.3 → v4.0 → v4.3 → v4.6) 과정에서 발생한 버전 파편화와 audit_numbers.py의 감사 사각지대다. §4.1의 3개 마이크로벤치마크가 원시 JSON에 저장되지 않은 채 본문에 인용되었고, Table 9와 Table 10이 서로 다른 커널 빌드 결과를 단일 표로 결합했으며, BPF 정책 리팩터링 이후 Table 2·Table 4의 BPF/제어기 LOC(1,698 vs 1,571)와 사전 수락 지점 수(26 vs 28)가 동기화되지 않았다.

4. 4인 심사위원 개별 평점, SOSP '27 최종 판정 및 Artifact Evaluation 배지 판정

4.1 4인 수석 심사위원 개별 심사 의견 및 평점 (1.0–5.0 척도)

⚬ 심사위원 1 (Systems/OS 커널 보안·락 전문가) — 평점: 3.0 / 5.0 Zero-Lock Sleep 불변식 설계 철학은 매우 탄탄하다. 특히 ksys_write/do_writev를 f_pos_lock 이전으로 끌어올린 점, mm/memory.c의 FAULT_FLAG_USER 및 FAULT_FLAG_VMA_LOCK 처리, io_kiocb(256 B)와 journal_head(128 B)의 슬랩 무비대화, FIFO+RCU 슬롯 회수기는 현업 Linux 커널 메인테이너 수준의 엔지니어링 완성도를 보여준다. 그러나 코드 전수 감사 결과 실제 커널 격리 우회(io_uring/io_uring.c의 무조건 meta_ext_admit_enter()로 인한 경로 opcode VFS 우회, P0-1), Btrfs 3개 과금 훅의 비보호 다중 역참조 NULL-deref 레이스(P0-2), ext4_reconfigure()의 RO 전환 후 워치독 취소 레이스(P0-3b)가 남아 있으며, 정작 v4.3–v4.6 패치 이후 CONFIG_PROVE_LOCKING=y 스위트가 재실행되지 않았다(P0-3a). 세 버그 모두 수정 규모는 작지만, 코드 수정과 최종 커널 대상 lockdep 재증명 없이는 무조건 Accept에 동의할 수 없다.

⚬ 심사위원 2 (스토리지/파일시스템 전문가) — 평점: 3.8 / 5.0 스토리지 스택 관점에서 본 논문의 기여는 강력하고 시의적절하다. Linux 7.4의 신규 blk-iocost flushiops 보정 모델조차 공유 저널 스레드의 루트 cgroup 우회로 무력화됨을 실증했고, 디스크 포맷 변경 없이 4개 이기종 파일시스템(ext4/XFS/F2FS/Btrfs)을 단일 2-콜백 계약으로 포괄했다. 특히 F2FS의 roll-forward meta_rf_seq 분리(4.86×/2.98×), ext4 Tier B의 jbd2_journal_inode_ranged_write rename 핀닝 및 1,000/1,000 전체 마운트 dm-log-writes 복구 검증, 4× dm-thin 대비 2.13× TPS와 4.00× DRAM 절감, 그리고 단일 스레드 strict-POSIX의 물리적 한계(+5.86% TBW)를 정직하게 공개한 태도를 높이 평가한다. 감점 요인은 Table 9에서 v4.3 Btrfs 결과를 v3.3 통합 빌드 결과인 것처럼 서술한 점, NVMe Btrfs가 .meta_backing_dev 적용 후 재측정되지 않아 1.01×에 머문 점, v4.3 M=4 TBW에서 locality_steered_delta=0이었던 점이다.

⚬ 심사위원 3 (eBPF/성능 격리 전문가) — 평점: 3.6 / 5.0 sched_ext·cache_ext 계보를 잇는 meta_qos_ops struct_ops 인터페이스 설계(읽기 전용 mctx, 64비트 패킹 판정값, 해시맵 없는 BPF_MAP_TYPE_ARRAY + 경계 마스킹 bpf_loop)가 깔끔하다. 단일 커널 훅 위에 6종의 정책(TailGuard, AutoTailGuard, WearBudget, ElasticFair, AppAware, SyncShield)을 BPF_LINK_UPDATE 무중단 핫스왑으로 구현했고, 256-슬롯 장치 샤딩으로 2-SSD 간섭을 -50.9% → -2.5%로 억제한 결과와 ElasticFair의 분산 539배 축소, AppAware의 컨테이너 내부 격리(238.4×/171.5×)는 eBPF 프로그래밍 가능성의 가치를 설득력 있게 보여준다. 다만 bpf_autotailguard.bpf.c 상단 주석(×0.75/0.8×SLO)과 실제 코드(×0.5/0.75×SLO)가 불일치하고, v4.6 동적 SLO 스윕이 n=1에 그쳐 15 ms → 30 ms에서 배경 처리량이 45.4% 역전 하락한 현상에 대한 스파이크 필터링 보완 및 반복 측정(n≥3)이 필요하다.

⚬ 심사위원 4 (Artifact Evaluation 위원장) — 평점: 3.2 / 5.0 38개 원시 JSON 로그와 45개 파일 패치, 자동 감사 스크립트(audit_numbers.py)를 공개한 투명성은 우수하다. 특히 커널 패치 2,309 LOC와 Table 6·7·8, 300초·30분 Soak, dm-thin, 2-SSD 샤딩 등 핵심 표의 수치가 원시 JSON과 정합함을 확인했다. 그러나 AE 기준에서는 (1) §4.1의 3개 마이크로벤치마크(214.2 µs, 45→11,029 ms, 54→3,189 ms) 원시 JSON 부재, (2) Table 2·4 BPF LOC -127줄 불일치, (3) 다수 빌드 버전의 결과 혼용과 v3.3 구버전 lockdep 로그, (4) 저장소 루트 LICENSE 파일과 영구 DOI 부재, 간략한 README.md(커널 빌드·부팅·MWE 절차 누락 및 v45/v46 파일명 불일치), 개발 내부 로그(GEMINI_*_AUDIT.md, REVIEW_LOG.md, SOSP_BEST_PAPER_PLAN.md) 혼재가 감점 요인이다.

4.2 SOSP '27 최종 판정 및 Artifact Evaluation 3대 배지 판정

평가 항목	최종 판정	핵심 사유 및 승격 조건
SOSP '27 논문 최종 판정	Weak Accept (평균 3.40 / 5.0, Shepherded Revision)	공유 메타데이터 격리 문제 정의·커널 설계·양 아키텍처 실증은 SOSP 채택 수준이나, P0 커널 버그 3건 및 원시 데이터·버전 일관성 결함 1건 해소 전에는 무조건 Accept 불가. P0 4건 해소 및 단일 커널 통합 재검증 시 Accept 승격
ACM Artifacts Available	미충족 (조건부 통과 가능)	공개 GitHub 태그 v4.6과 전체 패치·정책·JSON 존재하나, ACM v1.1 필수 요건인 루트 LICENSE 파일 부재 및 영구 아카이브 DOI(Zenodo/Software Heritage 등) 미발급. (참고: 투고 PDF 자체는 완전 익명화 준수)
ACM Artifacts Evaluated – Functional	통과 (조건부)	Linux 7.4.0 패치, 6개 BPF 정책, meta_ext_ctl.c, meta_ext-user, 실험 드라이버가 완전하고 논리적으로 정합. 단, README.md에 커널 빌드·부팅·.config·MWE 안내 추가 및 v45/v46 파일명 정리 권고
ACM Results Validated – Reproduced	보류 (미달)	§4.1 3개 수치의 원시 JSON 누락, Table 9/10의 다중 커널 버전 봉합, v4.6 패치 대상 lockdep 미재실행, AutoTailGuard 동적 스윕 n=1 비단조성으로 단일 v4.6 빌드에서 전 주장 재현 불가. P0-3·P0-4 통합 재측정 후 재심사 필요

5. Accept를 가로막는 P0 Blocker 목록 및 P1 개선 권고

전수 감사 결과 P0 Blocker = 4건이 확인되었다. 아래 4건이 모두 해소되어야 Accept 최종 확정 및 AE 배지 수여가 가능하다.

5.1 P0 Blocker 요약표 및 상세 수정 지시 (4건 — Accept 필수)

ID	영역	대상 파일·함수·줄 번호	핵심 결함 요약
P0-1	커널 격리	io_uring/io_uring.c: meta_ext_uring_admit() (lines 1745–1776), io_issue_sqe() (lines 1830–1843)	미수락 경로 opcode에도 무조건 meta_ext_admit_enter() 실행 → VFS 사전 수락 100% 우회·타 마운트 오귀속·OverlayFS copy-up 누락
P0-2	커널 안전성	fs/btrfs/delayed-ref.c:1149–1155, transaction.c:2644–2654, tree-log.c:3504–3514	fs_devices->latest_dev->bdev를 RCU 보호 없이 2–3회 반복 역참조 → btrfs device remove/replace 경합 시 NULL-deref 패닉
P0-3	커널 락·검증	fs/ext4/super.c:7071–7075 (ext4_reconfigure), exp_meta_ext_v3_3_lockdep_12path.json	__ext4_remount() 완료 후 RO 워치독 취소 레이스 + v4.3–v4.6 패치 대상 CONFIG_PROVE_LOCKING=y 미재검증
P0-4	데이터·논문	meta_ext_v46_main.pdf (§1, §3.2, §4.1, Table 2·4·9·10, §4.4), [span_1](start_span)[span_1](end_span)[span_3](start_span)[span_3](end_span)[span_5](start_span)[span_5](end_span)v46_all_raw_results.txt	§4.1 3개 수치 JSON 누락, Table 9 v3.3/v4.3 혼용 및 본문 오기, Table 2·4 BPF LOC -127줄 및 수락 지점 수(26 vs 28) 불일치

P0-1 (io_uring/io_uring.c: meta_ext_uring_admit() lines 1745–1776, io_issue_sqe() lines 1830–1843): io_issue_sqe()는 meta_ext_uring_admit() 반환값이 0이기만 하면 REQ_F_META_ADMITTED 설정 여부를 확인하지 않고 무조건 meta_ext_admit_enter()를 실행한다. 이로 인해 pwd와 /가 tmpfs/initramfs인 컨테이너가 바인드 마운트된 플래시 경로로 IORING_OP_OPENAT/UNLINKAT/RENAMEAT/MKDIRAT/LINKAT/SETXATTR을 제출하면 meta_ext_uring_admit()가 비블록으로 오판해 건너뛰고, 직후 meta_ext_admitted_depth == 1이 되어 VFS 사전 수락까지 전면 우회된다. 또한 /와 대상 경로의 마운트가 다를 때 오귀속 및 ovl_open() copy-up 누락이 발생한다. 필수 수정: io_issue_sqe()는 req->flags & REQ_F_META_ADMITTED가 실제로 세팅된 경우에만 meta_ext_admit_enter()를 호출하도록 수정하고, req->file == NULL 경로 opcode 중 대상 마운트가 불확실하거나(AT_FDCWD 절대경로, SETXATTR, OverlayFS copy-up 가능 경로) meta_ext_backing_dev(sb) == 0인 경우에는 REQ_F_META_ADMITTED를 세팅하지 않아 VFS Zero-Lock 진입점(lookup_open, ovl_open, filename_unlinkat 등)이 정확한 마운트와 META_FL_OVL_COPYUP 플래그로 수락하도록 위임해야 한다.

P0-2 (fs/btrfs/delayed-ref.c:1149–1155, fs/btrfs/transaction.c:2644–2654, fs/btrfs/tree-log.c:3504–3514): fs/btrfs/super.c:2521의 btrfs_meta_backing_dev()에는 rcu_read_lock() + READ_ONCE() + 스칼라 dev_t 보호를 적용했으나, 위 3개 과금 함수(btrfs_add_delayed_tree_ref, btrfs_commit_transaction, btrfs_sync_log)는 fs_info->fs_devices->latest_dev->bdev를 RCU 보호 없이 2–3회 반복 역참조한다. 동시 btrfs device remove/replace(btrfs_close_one_device()가 device->bdev = NULL 대입)와 경합 시 커널 NULL 포인터 역참조 패닉이 발생할 수 있다. 필수 수정: include/linux/meta_ext.h에 스칼라 dev_t를 직접 받는 과금 헬퍼(meta_ext_charge_dirty_devid, meta_ext_charge_commit_devid)를 추가하고, 위 3개 파일 모두 btrfs_meta_backing_dev(fs_info->sb)(또는 rcu_read_lock() + READ_ONCE 단일 추출)로 얻은 dev_t를 전달하도록 통일해야 한다.

P0-3 (fs/ext4/super.c:7071–7075 ext4_reconfigure() 및 exp_meta_ext_v3_3_lockdep_12path.json): ext4_reconfigure()가 __ext4_remount(fc, sb) 완료 이후에 s_meta_rpo_frozen = true와 cancel_delayed_work_sync(&sbi->s_meta_rpo_work)를 호출해 RO 전환 도중 ext4_meta_rpo_work_fn()과 경합하며, 12-경로 CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y 통과 로그(#25)는 v3.3 커널 기준에 머물러 v4.3–v4.6 신규 패치(ksys_write, do_writev, FAULT_FLAG_USER, btrfs_meta_backing_dev, CANCEL_ALL)가 검증되지 않았다. 필수 수정: ext4_reconfigure()에서 (fc->sb_flags & SB_RDONLY) 전환 시 __ext4_remount() 호출 이전에 s_meta_rpo_frozen = true 및 cancel_delayed_work_sync()를 선행(실패 시 복구)하고, P0-1/P0-2 수정이 반영된 최종 커널에서 12-경로 + 신규 경로(ksys_write/do_writev, CANCEL_ALL, btrfs 장치 제거/과금) CONFIG_PROVE_LOCKING=y 스위트를 재실행해 JSON 로그를 갱신해야 한다.

P0-4 (meta_ext_v46_main.pdf §1, §3.2, §4.1, Table 2·4·9·10, §4.4 및 v46_all_raw_results.txt): §1/§4.1의 3개 마이크로벤치마크 수치(214.2 µs 혼합 io_uring READ P99, 45→11,029 ms MAP_SHARED 페이싱, 54→3,189 ms pwritev2 페이싱)가 38개 원시 JSON 어디에도 존재하지 않으며, §4.3 본문이 Table 9의 Btrfs 1.52×를 "unified v3.3 production build" 결과로 오기했으나 실제 v3.3 Btrfs는 1.00×이고 1.52×는 v4.3 결과다. 또한 Table 2·4의 BPF/제어기 LOC(1,698 vs 실측 1,571)와 사전 수락 지점 수(26 vs 실측 28)가 최신 코드와 불일치한다. 필수 수정: 최종 단일 커널 빌드에서 누락된 §4.1 3종 마이크로벤치마크 JSON 확보, ARM64 및 NVMe 4-FS(특히 .meta_backing_dev 적용 NVMe Btrfs 포함) 통합 재측정으로 Table 9·10 버전 혼용 및 N/A 해소, v4.3 M=4 TBW의 locality_steered_delta=0 원인 확인 또는 명시, audit_numbers.py에 BPF·meta_ext-user LOC 및 사전 수락 지점 수(28개) 자동 감사를 추가해 논문 표·본문을 완전 동기화해야 한다.

5.2 P1 개선 권고 (6건 — 비차단 품질·유지보수·재현성 고도화)

⚬ P1-1 (kernel/bpf/meta_ext.c, fs/jbd2/): meta_ext_slot_for_cgid()와 meta_ext_slot_free_cgid()의 schedule_work(&meta_ext_rehash_work) 호출을 raw_spin_unlock_irqrestore() 바깥으로 이동해 PREEMPT_RT 친화성을 높이고, jh->b_meta_slots[4](fs/jbd2/transaction.c:1619, checkpoint.c:602, 621)에 READ_ONCE/WRITE_ONCE를 적용해 KCSAN을 정화하라. 또한 /sys/kernel/meta_ext/slot_bind의 전역 last_bound_cgid/last_bound_slot TOCTOU 레이스를 per-fd 상태나 ioctl/BPF kfunc으로 교체하는 것을 권장한다.

⚬ P1-2 (io_uring/io_uring.c, fs/overlayfs/super.c, fs/namei.c): meta_uring_dfd_cmd/meta_uring_rw_cmd에 BUILD_BUG_ON(offsetof(...)) 정적 검증을 추가하거나 내부 헤더를 공유하고, SQPOLL+ATTACH_WQ에서 req->ctx->meta_cgid를 __io_issue_sqe() 구간까지 유지해 charge_dirty 귀속을 일관화하며, meta_uring_timer_cache OOM 시 io-wq의 -EAGAIN 밀집 스핀을 방지하라. fs/overlayfs/super.c:1의 #include <linux/meta_ext.h>를 SPDX 태그 아래로 이동하고, fs/namei.c:4635 out_dput: 에러 경로에서도 meta_ext_locality_hint = 0을 초기화하라.

⚬ P1-3 (meta_ext_bpf/bpf_autotailguard.bpf.c 및 동적 검증): 파일 상단 주석(×0.75/0.8×SLO)을 실제 구현(×0.5/0.75×SLO)과 일치시키고, 단일 커밋 스파이크(max(commit_ns, ema))에 따른 15 ms vs 30 ms 비단조성 완화를 위해 EWMA 또는 다중 연속 초과 조건을 검토하라. 동적 SLO 스윕 및 3단계 수렴 실험은 n≥3(권장 n=5) 반복 측정과 95% CI, 커널·장치·목표 SLO 메타데이터를 JSON에 기록하라.

⚬ P1-4 (meta_ext_bpf/meta_ext_slot_helpers.h, bpf_wearbudget.bpf.c, bpf_appaware.bpf.c, bpf_syncshield.bpf.c): common_charge_dirty()의 tx_ring_map 동시 초기화 CAS 패배 시 participant_drops 계상 또는 1회 재시도를 추가하고, get_dev_state()의 60초 유휴 슬롯 재회수 시 0 초기화 완료 전 타 CPU 노출을 방지하라. WearBudget에서 META_FL_SYNCFS_GLOBAL 및 sync_file_range() 호출 시 rpo_suppressed 오증가를 막고, AppAware는 dev_id 병행 검증 및 WAL/DB inode 재생성(VACUUM) 대응 방안을 논의에 보강하며, SyncShield는 슬롯 할당 실패(!cfg) 분기에도 +80 ms 전역 페널티를 일관 적용하라.

⚬ P1-5 (논문 서술 투명성 및 조판 점검): §4.5에서 copy_up 페이싱(100파일)과 버스트 계수(500파일), ovl_setattr v3.1(-97.0%)과 v3.3(120/120), 30분 meta_ext Soak 대 5분 비보호 Soak 비교의 조건 차이를 본문에 명확히 구분 기술하고, 30분 NVMe Soak과 동일한 기간의 비보호 대조군(또는 5분 창 단위 비교 명시)을 제시하라. 아울러 PDF 텍스트 추출에서 열 정렬 이상이 감지된 Table 1·Table 7의 최종 LaTeX 조판을 육안 점검하라.

⚬ P1-6 (Artifact Evaluation 배지 획득 패키지 정비): 저장소 루트에 LICENSE(GPL-2.0-only) 파일 추가, Zenodo 등 영구 아카이브 DOI 발급, 내부 개발·감사 문서(GEMINI_*_AUDIT.md, REVIEW_LOG.md, SOSP_BEST_PAPER_PLAN.md) 정리, README.md의 v45/v46 파일명 통일 및 커널 빌드·부팅·.config·최소 실행 예제(MWE)·소요 시간 표기를 완비하라. 또한 SOSP 이중맹검 투고 기간 중 공개 개인 저장소 노출로 인한 익명성 침해 위험을 사전 점검할 것을 권고한다.




Gemini가 보고서에 사용한 소스
  

  io_uring/cancel.c - Linux v7.4-rc7 - /

  6.12.115 - The Linux Kernel Archives

  NVD-CVE-2021-47599 - NIST

  CVE-2021-47599 - ManageEngine

  linux/io_uring/io_uring.c at master · torvalds/linux - GitHub

  linux/kernel/workqueue.c at master · torvalds/linux - GitHub

  fs/jbd2/transaction.c - kernel/common - Git at Google

  fs/jbd2/transaction.c - Linux v7.4-rc7 - /

  linux/fs/ext4/super.c at master · torvalds/linux - GitHub

  io_uring/fs.c · sm8150/7.0-wip - Linux - GitLab

  fs/jbd2/journal.c - kernel/common - Git at Google

  ~agd5f/linux - Unnamed repository; edit this file 'description' to name

  io_uring/rw.c · master · Luis Gerhorst / linux - FAU Gitlab

  [PATCH openEuler-5.10-LTS 01/50] Revert "[Huawei] io_uring:drop

  Lessons from Five Years of Artifact Evaluation at EuroSys - acm sigops

  Call for Artifacts - ACM CCS 2025

  Badges - Systems Research Artifacts

  Changelog in Linux kernel 7.3.5 - OpenNET

  [syzbot] [ext4?] WARNING in ext4_xattr_block_set (2) - Google Groups

  [lvc-project] [PATCH 5.10/6.1] btrfs: fix use-after-free of block device

  io_uring/cancel.c - linux/kernel/git/tip/tip - Git at Google

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  Changelog in Linux kernel 5.15.180 - OpenNET




Gemini가 읽었지만 사용하지 않은 소스
  fs/io_uring.c - kernel/common - Git at Google

  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  https://cgit.freedesktop.org/drm-misc/plain/fs/io_uring.c?id=4801b99588a2e022da50e43ec5f768707de3f862

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  CVE-2026-99796 - CVE Record

  CVE-2026-99796: kernel - OX.Radar

  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  Excessive Platform Resource Consumption within a Loop in kernel

  Changelog - The Linux Kernel Archives

  동시성 디버깅 종합 가이드 - 리눅스 커널 정리 /with MINZKN

  How to not break PREEMPT_RT - Linux Plumbers Conference 2026

  内核学习笔记·扩展路线图（定时任务队列） - GitHub

  Changelog - The Linux Kernel Archives

  of 1985142

  Cloudera AI Release Notes

  CVE-2021-47599: kernel: btrfs - OX.Radar

  linux/fs/btrfs/volumes.c at master · torvalds/linux - GitHub

  CVE-2021-47599 · ZWall Labs

  src-openEuler/kernel - Gitee

  ChangeLog-6.12.111 - The Linux Kernel Archives

  Vulnerability Summary for the Week of June 17, 2024 - CISA

  Wind River Linux 2024-06-25 Security Bulletin

  218353 – procfs: "update-grub" not working in Linux 6.7, but works

  GitHub - sunggonkim/Warewell · GitHub

  io_uring/openclose.c - Linux v7.4-rc4

  io_uring/io_uring.c - Linux v7.4-rc4

  Linux 7.3.0 - The Linux Kernel Archives

  Diff - kernel/common - Git at Google - Android GoogleSource

  Changelog - The Linux Kernel Archives

  ChangeLog-6.1.196 - The Linux Kernel Archives

  Changelog in Linux kernel 6.17.4 - OpenNET

  Updated CVEs | Tenable®

  syzbot

  https://www.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.15.198

  GitHub - zachysun/DailyArXiv: Get arXiv papers everyday (Add Cool

  pre-trained models for code-related tasks

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  Put an io_uring on it - Exploiting the Linux Kernel - chompie at the bits

  [PATCH 0/4] io_uring: add IORING_OP_READ[WRITE]_SPLICE_BUF

  git.odroid Code Review - linux.git/history - fs - Gerrit Code Review

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  cancel.c source code [linux/io_uring/cancel.c] - Codebrowser

  CVE-2026-99796 | Tenable®

  CVSS score 5-6 vulnerabilities - CVEs - page 1 - Feedly

  [PATCH 0/2] io_uring/cancel: cancel all poll matches in one pass

  Vulnerabilities fixed in Dell PowerProtect Data Domain - CERT24

  io_uring/io_uring.c - kernel/common - Git at Google

  [PATCH v3 1/4] io_uring: add REQ_F_IOPOLL - Linux-Kernel Archive

  http://patchew.org/api/v1/projects/12/messages/20260219014335.9061-2-csander@purestorage.com/mbox/

  io_uring.c - Linux - GitLab - BayLibre

  Re: futex+io_uring: futex_q::task can maybe be dangling (but is not

  [PATCH] io_uring: always arm linked timeouts prior to issue

  Workqueue (CMWQ) - 리눅스 커널 정리 /with MINZKN

  workqueue.c source code [linux/kernel/workqueue.c] - Codebrowser

  Per-CPU 변수 - 리눅스 커널 정리 /with MINZKN

  [GIT PULL] scheduler changes for v4.3 - Linux-Kernel Archive

  kernel dw-edma驱动分析- Linux 内核组合技法之一 - CSDN博客

  patch-5.6.19-rt11.patch - OSADL

  notes/kernel/cmwq.md at master - GitHub

  Linux Kernel: Virtual Memory Insights | PDF | Operating System

  linux/include/linux/jbd2.h at master · torvalds/linux - GitHub

  patch-5.4.102-rt53.patch - OSADL

  Merge tag 'ext4_for_linus-6.5-rc3' of git://git.kernel.org/pub/scm/linux

  https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.2.3

  Linux v7.4-rc3 - fs/jbd2/commit.c

  super.c source code [linux/fs/ext4/super.c] - Codebrowser

  patch-2.6.33.9-rt31 - The Linux Kernel Archives

  Re: [PATCH 6/6] percpu: Add preemption checks to __this_cpu ops

  Linux 5.15.61 - The Linux Kernel Archives

  4.1.15-rt18 - LWN.net

  Diff - kernel/msm - Git at Google - Android GoogleSource

  [PATCH v9] blk-mq: add tracepoint block_rq_tag_wait

  IsRelease - syzbot

  bfs-v447-for-3.15.patch - GitHub Gist

  [PATCH] io_uring: Optimization of buffered random write

  of 1953861

  linux/linux/io_uring/ Source Tree - Code Browser

  memory.c source code [linux/mm/memory.c] - Codebrowser

  linux/fs/read_write.c at master · torvalds/linux - GitHub

  [PATCH v3 1/4] rv/reactors: use context ... - Linux-Kernel Archive: Re

  ChangeLog-5.15 - The Linux Kernel Archives

  NS-SA-2025-0118 - NewStart Security Advisory

  Security Bulletin 10 December 2025

  Changelog in Linux kernel 6.18.3 - OpenNET

  ChangeLog-6.19 - The Linux Kernel Archives

  Linux Distros Unpatched Vulnerability : CVE-2026-99796 | Tenable®

  CVE-2026-99796: Undefined Security Weakness - Rapid7

  CVE-2026-99796 advisory | DataHouse Threat Center

  CWE-1050 CVEs and Security Vulnerabilities - OpenCVE

  io_uring/fs.c - kernel/common - Git at Google - Android GoogleSource

  深入解析：[Linux]学习笔记系列-- [kernel]workqueue - 博客园

  Kernel Dependency Mess: BPF and SRCU - Joel Fernandes

  ChangeLog-6.15.4 - The Linux Kernel Archives

  Vulnerability Summary for the Week of February 24, 2025 - CISA

  patch-4.19.127-rt55.patch - OSADL

  List of fixed Common Vulnerabilities and Exposures in Cloudera

  Wind River Linux 2024-10-22 Security Bulletin

  Список изменений в ядре 6.6.2 - OpenNET

  linux/fs/jbd2/journal.c at master · torvalds/linux - GitHub

  fs/jbd2/journal.c · v2.6.31.1 · cip-project / cip-kernel / linux-cip - GitLab

  [v6.1] KASAN: use-after-free Read in ax25_find_cb - Google Groups

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  jbd2: get rid of open coded allocation retry loop - ~agd5f/linux

  Changelog in Linux kernel 6.12 - OpenNET

  GIT: unionfs2-latest: Changes to branch 'master'

  of 1301307

  [PATCH v5 0/5] io_uring/uring_cmd: allow non-iopoll cmds with

  [PATCH v3 0/4] io_uring/uring_cmd: allow non-iopoll cmds with

  io_uring/rw.c - kernel/common - Git at Google - Android GoogleSource

  Linux.io_uring-Top-down-Approach | V3rdant's Blog

  linux/mm/memory.c at master · torvalds/linux - GitHub

  mm/memory.c - kernel/common - Git at Google

  [PATCH v3] mm: Change return type int to vm_fault_t for fault handlers

  mm/memory.c - kernel/common - Git at Google

  Linux 5.11.4内核COW机制源码分析

  mm/memory.c - kernel/common - Git at Google

  of 1429772

  [PATCH 00/17] io_uring passthru over nvme - public-inbox listing

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  [PATCH v2 0/3] io_uring: add getdents64 support - public-inbox listing

  [RFC 0/3] io_uring zerocopy receive

  fs/ext4/super.c - kernel/common - Git at Google

  Linux内核启动、文件系统加载与文件创建全链路解析

  一次挂载的完整旅程：Linux 内核VFS 到ext4 的调用链剖析 - CSDN博客

  Linux内核启动、文件系统加载与文件创建全链路解析 - CSDN博客

  ReproDB: An Open Platform for Discovering Research Artifacts and

  Call for Artifacts

  On Artifacts' evaluation and the CDUR evaluation protocols - HAL

  On Artifacts evaluation and the CDUR evaluation protocols

  Publications - Antonio Paolillo

  Martin L. Putra

  Publications | Power-Aware Computer Systems (PACS) Lab - U.OSU

  io_uring: introduce type alias for io_tw_state - drm-intel - Linux driver

  [PATCH] io_uring/rw: preserve partial result for iopoll

  Merge tag 'io_uring-7.2-20260724' of git://git.kernel.org/pub/scm

  [PATCH v2 1/4] io_uring: add REQ_F_IOPOLL - Linux-Kernel Archive

  Diff - kernel/common - Git at Google - Android GoogleSource

  [RFC 00/12] io_uring dmabuf read/write support

  [PATCH 2/3] io_uring/rw: handle -EAGAIN retry at IO completion time

  - Kernel - mailweb.openeuler.org

  io_uring/cancel.c - Damillora / sm8250-linux - GitLab

  Worker threads idling/stalling when using IOSQE_ASYNC ... - GitHub

  Re: [PATCH] io_uring: Optimization of buffered random write

  io_uring: clean iowq submit work cancellation - drm-misc - Kernel

  Merge tag 'io_uring-5.5-20191212' of git://git ... - FreeDesktop.Org

  https://git.alexrp.com/mirrors/linux/commit/1faccb63949988e4cfdfba2e9d2c3476c6d690e5.diff

  [PATCH V2] io_uring: fix IO hang in ... - public-inbox listing

  [PATCH 11/15] io_uring: enable handing ... - Linux-Kernel Archive

  [RFC PATCH 00/15] io_uring: thread identity handoff for blocking

  CVE-2025-39885 - Red Hat Customer Portal

  https://syzkaller.appspot.com/text?tag=CrashReport&x=17b208a5580000

  CVE-2025-39885 Common Vulnerabilities and Exposures - SUSE

  深入理解Linux内核之脏页跟踪 - 腾讯云

  Latest Debian Vulnerabilities - Feedly

  In the Linux kernel, the following vulnerability has been... - GitHub

  Linux 深入理解脏页(dirty page) - 博客园

  https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.12.48

  [syzbot] [nbd?] possible deadlock in ext4_convert_inline_data (2)

  ext4: add indication of ro vs r/w mounts in the mount message - drm

  Reproduced - syzbot

  [PATCH v9 00/13] Add dmabuf read/write via io_uring

  kernel/workqueue.c - kernel/common - Android GoogleSource

  patch-4.18.7-rt5.patch - OSADL

  kernel/workqueue.c - kernel/common - Git at Google

  CVE-2023-3389 - LinkedPoll

  io_uring/rw.c · v6.1 · BayLibre / Linux - GitLab

  io_uring: introduce attributes for read/write and PI support - drm-misc

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/driver-core

  Life of an io_uring Request - Linux Kernel Internals

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  mm/memory.c - kernel/common - Git at Google

  Список изменений в ядре 6.6 - OpenNET

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  https://cgit.freedesktop.org/drm-misc/plain/io_uring/io_uring.c?id=8e6b9c6ea5a55045eed6526d8ee49e93192d1a58

  [PATCH V4 4/8] io_uring: support SQE group - Ming Lei

  ChangeLog-6.18.60 - The Linux Kernel Archives

  futex.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes and

  io_uring/futex.c - kernel/common - Git at Google

  Changelog in Linux kernel 6.12.115 - OpenNET

  [PATCH 6.12.y 00/13] io_uring fixes for 6.12-stable

  Timeline: Fix a part of a rendered hop from one line - Hugging Face

  Retire the pickle in the hop-cache latent sidecar · sandpies/ComfyUI

  https://kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.17.15

  NACK/Cmnt: [PATCH 3/3] Enable config option CONFIG_PCIE_EDR

  ChangeLog-6.12.23 - The Linux Kernel Archives

  Security Bulletin 08 October 2025

  SSA-265688 - Siemens ProductCERT




생각
