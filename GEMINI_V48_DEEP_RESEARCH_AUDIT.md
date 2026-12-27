SOSP '27 프로그램 위원회 독립 심사 패널 최종 전수 감사 리포트: meta_ext (v4.8)

본 리포트는 SOSP '27 프로그램 위원회(PC) 수석 심사위원 4인(Systems/OS 커널 보안·락 전문가, 스토리지/파일시스템 전문가, eBPF/성능 격리 전문가, Artifact Evaluation 위원장)이 투고 논문(meta_ext_v48_main.pdf, 본문 12페이지·참고문헌 3페이지), Linux 7.4.0 커널 패치 전문(meta_ext_linux74_v48_patch.txt, 45개 파일, +2,341 / -27 LOC), eBPF struct_ops 정책 6종 및 libbpf 제어기(v48_all_bpf_policies.txt, 1,698 LOC), ARM64·x86_64 베어메탈 원시 JSON 41개(v48_all_raw_results.txt), 공개 GitHub 저장소(sunggonkim/Warewell, 태그 v4.8, GPL-2.0-only)를 백지 상태(from scratch)에서 코드·데이터·수치 단위로 전수 교차 감사한 최종 결과입니다.

핵심 심사 판정 요약: 커널 패치 45개 파일과 eBPF 정책 6종을 라인 단위로 감사한 결과, 데드락·UAF(Use-After-Free)·메모리 오염·BPF 검증기 위반에 해당하는 기술적 P0 결함은 0건(P0-Kernel/BPF = 0)입니다. 특히 v4.7 CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y 12/12 PASS 실측 로그, Btrfs RCU 스칼라 dev_t 4곳 전수 적용, mm/memory.c의 FAULT_FLAG_USER 가드, 분리형 kmem_cache 기반 io_uring soft-hrtimer 취소 상태 머신, !CONFIG_BPF_SYSCALL 스텁 완비성은 SOSP 시스템 논문 수락 기준을 충족합니다. 반면, 원고 수치와 원시 JSON 로그 간의 정합성 불일치 3건(P0-Manuscript/Audit = 3)이 발견되었습니다. 첫째, §1(214 µs) 및 §4.1(MAP_SHARED 45→11,029 ms, pwritev2 54→3,189 ms)에 41개 원시 JSON 어디에도 수록되지 않은 구버전 수치가 잔존하여 exp_meta_ext_v47_verify.json(29.6 µs, 52.75→1,403.8 ms, 152.1→6,550.93 ms)과 충돌합니다. 둘째, §5(v3.3, Btrfs 1.52×)·§4.5(v4.3 태그 혼용)·Fig. 8(c)(28.3 구버전 막대)·§4.3(3.84 s)에 이전 버전 수치가 혼재되어 있습니다. 셋째, §4.3의 SQLite WAL 커밋량(22.9 to 29.6 MiB)이 실제 이진 IEC(21.84–28.26 MiB)가 아닌 십진 MB(÷10^6)로 계산되어 논문의 "0.00% IEC 불일치" 서술과 모순됩니다. 심사 패널은 커널·eBPF 코드 재설계는 불필요하다고 판단하며, 상기 원고 수치 정합성 3건 해소(셰퍼딩) 조건부 Accept (패널 평균 4.08 / 5.0)를 최종 판정합니다.

1. 커널 안전성·동시성·락 불변식 전수 검증

Linux 7.4.0 커널 패치 전문(신규 2개 + 수정 43개 = 45개 파일, +2,341 / -27 LOC)을 대상으로 VFS 쓰기, 공유 메모리 페이지 폴트, OverlayFS, io_uring 비동기 링, ext4/jbd2 저널, Btrfs 다중 디바이스, RCU 슬롯 해시테이블 전반의 Zero-Lock Sleep 경계(0-락 안전 슬립 구간 대 락 보유 실행 구간)와 메모리 생명주기를 코드 단위로 감사하였습니다. 분석 결과 크래시·데드락·UAF를 유발하는 P0 커널 버그는 0건이며, 극한 경합·퍼징·randconfig 빌드 환경에서 보강할 P1 동시성·이식성 개선 항목 5건을 식별하였습니다.

1.1 항목별 코드 단위 정밀 감사

1) VFS Write 0-락 수락 (fs/read_write.c: ksys_write, do_writev, vfs_write, vfs_writev): ksys_write()(lines 721–760)와 do_writev()(lines 1125–1165)는 CLASS(fd_pos, f)(fd)가 f_pos_lock 뮤텍스를 획득하기 전에 fdget(fd)로 O_SYNC | O_DSYNC | O_DIRECT | RWF_SYNC | RWF_DSYNC | IS_SYNC() 여부를 선행 조회한 뒤 fdput(pf)로 참조를 반환하고, 완전한 0-락 상태에서 __meta_ext_pre_admit_sleep()을 수행한 다음 meta_ext_admit_enter()로 재진입을 차단합니다. 위치 지정 쓰기(ksys_pwrite64, do_pwritev)는 CLASS(fd)를 사용해 f_pos_lock을 잡지 않으므로 vfs_write/vfs_writev 내부 사전 수락도 0-락 불변식을 지킵니다. 지역 변수 struct meta_admit_verdict mv는 __meta_ext_pre_admit_query() 첫 줄 및 !CONFIG_BPF_SYSCALL 스텁에서 무조건 memset(v_out, 0, sizeof(*v_out))으로 초기화되므로 미초기화 읽기 결함이 없습니다. 다만 P1 경계 조건으로, 파일 디스크립터 테이블을 공유하는 멀티스레드 환경에서 fdput(pf)와 CLASS(fd_pos, f)(fd) 사이에 타 스레드가 dup2()로 일반 fd를 O_SYNC 파일로 교체하거나 fcntl(F_SETFL, O_DIRECT)·chattr +S를 실행하는 TOCTOU 경합 시 meta_pre_guarded == false 상태로 진입해 vfs_write/vfs_writev가 f_pos_lock을 보유한 채 사전 수락에 도달할 수 있습니다. 이 경로에서도 디버그 커널(CONFIG_LOCKDEP=y)은 __meta_ext_pre_admit_sleep()의 current->lockdep_depth > 0 가드로 슬립을 중단하고 경고를 기록하며, 프로덕션에서는 파일 단위 뮤텍스 지연에 국한되어 파일시스템 데드락으로 전이되지 않습니다. 또한 do_writev()의 vlen * 4096ULL 힌트 계산은 UIO_MAXIOV 상한 클램프를 두는 것이 바람직합니다.

2) 공유 메모리 페이지 폴트 (mm/memory.c: wp_page_shared, do_shared_fault 및 FAULT_FLAG_USER): wp_page_shared()(lines 4318–4345)와 do_shared_fault()(lines 6245–6272)는 folio_unlock(folio) 직후이자 do_page_mkwrite() 직전에 (vmf->flags & FAULT_FLAG_USER) && (vmf->flags & FAULT_FLAG_ALLOW_RETRY) && !(vmf->flags & FAULT_FLAG_RETRY_NOWAIT) 조건을 확인합니다. FAULT_FLAG_USER 가드는 read(pipe_fd, mmap_buf, ...)나 get_user_pages() 등 커널 내부 폴트가 pipe->mutex 같은 임의의 커널 락을 쥔 채 폴트에 진입할 때 슬립하는 사고를 차단하는 핵심 장치이며, exp_meta_ext_v47_verify.json에서 "pipe_kernel_fault_ok": true 및 dmesg 경고 0건으로 검증되었습니다. 지연 판정 시 folio_put(folio)와 release_fault_lock(vmf)(per-VMA 락 및 mmap_lock 양쪽 대응)로 참조와 락을 모두 해제한 후 슬립하고 VM_FAULT_RETRY를 반환하므로 참조 누수나 락 보유 슬립이 발생하지 않습니다. 경미한 P1 사항으로, 슬립 도중 형제 스레드가 동일 PTE를 쓰기 가능 상태로 승격시키면 재폴트가 일어나지 않아 current->meta_ext_fault_retried = 1이 남아 다음 쓰기 폴트 1회의 수락을 건너뛸 수 있으나 안전성 결함은 아닙니다.

3) OverlayFS 및 VFS 진입점 (fs/overlayfs/{copy_up,file,super}.c, fs/{namei,open,xattr,utimes}.c): ovl_meta_backing_dev()는 읽기 전용 오버레이(upper == NULL)에 대해 NULL-안전하게 0을 반환하고, 상단 마운트가 Btrfs인 경우에도 meta_ext_backing_dev(upper->mnt_sb)를 재귀 호출해 기저 블록 디바이스 ID를 해석합니다. ovl_open()은 ovl_maybe_copy_up()(내부적으로 ovl_inode_lock 획득) 이전 0-락 지점에서 META_FL_OVL_COPYUP을 사전 수락하고, ovl_maybe_copy_up()과 copy_up.c의 ovl_sync_file()·ovl_copy_up_file() 내부 vfs_fsync() 호출을 meta_ext_admit_enter()/exit()로 감싸 재진입 락 보유 슬립을 차단합니다. 아울러 chmod_common, chown_common, vfs_utimes, vfs_truncate, do_ftruncate, file/filename_{set,remove}xattr, filename_linkat 등 모든 VFS 진입점이 mnt_want_write()·inode_lock() 이전에 meta_ext_dentry_needs_copyup()을 평가하여 v4.7 lockdep 검증의 ovl_setattr 120/120 및 ovl_open 30/30 통과(0 splat)와 정합합니다. fs/namei.c의 lookup_open() 역시 LOOKUP_RCU 상태에서 비블로킹 정책 조회만 수행하고 delay_ns > 0일 때만 try_to_unlazy(nd)(실패 시 -ECHILD)를 거쳐 슬립하므로 RCU-walk 규약을 준수합니다.

4) io_uring 비동기 지연·취소·종료 (io_uring/{io_uring,cancel}.c, include/linux/io_uring_types.h): 분리형 kmem_cache 기반 meta_uring_timer의 3상태(META_TMR_ARMED → FIRED / CANCELING) atomic_cmpxchg 상태 머신을 전수 추적한 결과, 타이머 콜백과 취소/종료 간 UAF 및 데드락 경로가 모두 차단되어 있습니다. meta_ext_uring_timer_cb()(softirq)는 meta_timer_lock이나 uring_lock을 전혀 잡지 않으며 ARMED → FIRED CAS 성공 시 meta_ext_uring_resume_tw()를 task_work로 등록할 뿐 객체를 해제하지 않고, 실제 kmem_cache_free()는 resume_tw 또는 취소 경로가 meta_timer_lock을 해제한 뒤 프로세스/task_work 컨텍스트에서 hrtimer_cancel(&mt->timer)로 타 CPU의 콜백 종료를 완전히 대기한 이후에만 실행됩니다. struct io_kiocb에서 dmabuf_map과 meta_timer가 공용체를 공유하여 sizeof(struct io_kiocb) == 256 B(0% SLUB 팽창)를 유지하며, REQ_F_DMABUF는 __io_issue_sqe() 내부 io_import_dmabuf_map() 이후에야 세팅되고 meta_timer는 __io_issue_sqe() 도달 전 resume_tw나 취소에서 반드시 NULL로 정리되므로 생존 기간이 중첩되지 않습니다. 쓰기 오피코드(WRITE/WRITEV/WRITE_FIXED)는 O_SYNC | O_DSYNC | O_DIRECT | RWF_SYNC | RWF_DSYNC | IS_SYNC(inode)를 모두 검사하며, AT_FDCWD 경로 오피코드(dfd < 0)는 REQ_F_META_ADMITTED를 설정하지 않고 io-wq의 VFS 0-락 진입점으로 위임합니다. meta_ext_uring_cancel_one()은 IORING_ASYNC_CANCEL_ALL 요청을 1패스로 일괄 취소하고 취소 건수 nr을 반환해 Linux 7.3.5+ __io_async_cancel()의 nr += max(ret, 1) 규약과 부합하며, 다음 반복에서 -ENOENT를 반환해 io-wq/poll 취소로 정상 폴스루합니다. 링 종료(io_ring_ctx_cancel) 시에는 meta_ext_uring_cancel_all()이 잔여 타이머를 전량 드레인합니다. P1 개선 사항으로는 ① meta_ext_uring_cancel_one()이 IORING_ASYNC_CANCEL_ALL만 검사하고 IORING_ASYNC_CANCEL_ANY는 포함하지 않아 _ANY 단독 호출 시 1건씩 다중 반복 취소되는 점(안전성 문제는 없음), ② io_uring_create()가 비활성 시에도 meta_ext_current_cgid()로 슬롯을 선할당하고 SQPOLL 링 생성 이후의 부모 slot_bind 상속을 반영하지 못하는 점, ③ 내부 구조체(struct io_rw, struct io_open 등)를 미러링한 meta_uring_{rw,dfd}_cmd에 BUILD_BUG_ON 오프셋 검증이 없고 미사용 지역 변수 pwd/put_pwd가 잔존하는 점이 확인됩니다.

5) Btrfs RCU 스칼라 dev_t 4곳 전수 (fs/btrfs/{super,delayed-ref,transaction,tree-log}.c): btrfs_meta_backing_dev()는 rcu_read_lock() 내부에서 READ_ONCE(fs_info->fs_devices->latest_dev)와 READ_ONCE(dev->bdev)를 읽어 스칼라 dev_t(bdev->bd_dev)만 복사한 뒤 즉시 rcu_read_unlock()을 호출합니다. 업스트림 Btrfs의 디바이스 제거(btrfs_rm_device)는 list_del_rcu 및 synchronize_rcu() 이후에 btrfs_device를 해제하며, struct block_device 역시 bdev_free_inode()를 통해 call_rcu()로 지연 해제되므로 원시 포인터를 RCU 바깥으로 유출하지 않는 스칼라 dev_t 설계는 UAF를 차단합니다. Btrfs 4곳(super.c:.meta_backing_dev, delayed-ref.c:btrfs_add_delayed_tree_ref, transaction.c:btrfs_commit_transaction, tree-log.c:btrfs_sync_log) 모두 예외 없이 meta_ext_backing_dev()와 *_devid()를 사용합니다. P1 사항으로 fs/btrfs/transaction.c lines 2254 및 2648의 cur_trans->delayed_refs.num_heads 비잠금 읽기에 READ_ONCE() 추가가 권장되며, 멀티-디바이스 핫-제거 시 진행 중인 트랜잭션 1건의 dev_t가 어긋날 수 있습니다.

6) ext4_reconfigure RO 선행 quiesce 및 Tier B RPO 안전성 (fs/ext4/{super,fsync,namei}.c): fs/ext4/super.c lines 7067–7093에서 RW → RO 전환(!old_ro && (fc->sb_flags & SB_RDONLY)) 시 __ext4_remount() 호출 이전에 s_meta_rpo_lock 하에 s_meta_rpo_frozen = true를 설정하고 cancel_delayed_work_sync(&sbi->s_meta_rpo_work)를 완료하여 RO 전환 및 저널 정지와 RPO 워치독(jbd2_journal_force_commit)의 경합을 제거했습니다. __ext4_remount() 실패(ret < 0) 시 s_meta_rpo_frozen = false로 정상 롤백되며, ext4_freeze()와 ext4_put_super() 역시 저널 락/파괴 전에 워치독을 quiesce합니다. ext4_rename()과 ext4_cross_rename()은 smp_load_acquire(&EXT4_I(inode)->jinode)를 사용해 jbd2_journal_inode_ranged_write(handle, jinode, 0, LLONG_MAX)를 호출함으로써 휘발성 디스크 캐시 재정렬 하에서도 원자적 rename 순서를 보장합니다. (P1 참고: ext4_freeze() 실패 시 s_meta_rpo_frozen이 true로 남아 보수적으로 워치독이 비활성 유지됩니다.)

7) !CONFIG_BPF_SYSCALL 스텁, RCU 슬롯 해시테이블, 128 B journal_head, v4.7 12/12 Lockdep 로그: include/linux/meta_ext.h의 #else /* !CONFIG_BPF_SYSCALL */ 분기를 전수 대조한 결과, 43개 수정 파일이 호출하는 외부 심볼 26종이 모두 정확한 인라인 스텁으로 정의되어 비활성 커널 빌드에 문제가 없습니다. 단, kernel/bpf/meta_ext.c의 meta_ext_resolve_ancestor_cgid()는 CONFIG_BPF_SYSCALL=y && !CONFIG_CGROUPS 조합에서 cgroup_parent() 호출이 #ifdef CONFIG_CGROUPS로 보호되지 않아 randconfig 컴파일 실패 여지가 있습니다(P1). RCU 더블-버퍼 슬롯 해시테이블(kernel/bpf/meta_ext.c)은 툼스톤 25%(2,048개) 도달 시 워크큐(meta_ext_rehash_workfn)에서 raw_spinlock_t 밖에서 kvzalloc(sizeof(*next), GFP_KERNEL)(32,792 B)을 할당한 뒤 rcu_assign_pointer()로 교체하고 이전 테이블을 call_rcu()로 해제하여 GFP_ATOMIC order-4 실패나 PROVE_RAW_LOCK_NESTING 위반을 방지합니다. 다만 P1 보강점으로 ① meta_ext_slot_free_cgid()가 ops->slot_release(freed_slot)를 call_rcu() 이전에 호출해 극히 좁은 창에서 진행 중인 RCU 리더가 초기화 직후 잔여 카운터를 덮어쓸 수 있는 점(meta_ext_slot_rcu_cb() 내부로 이동 권장), ② meta_ext_ht_free_rcu()의 kvfree()를 kvfree_rcu()로 표준화하고 schedule_work()를 raw_spin_unlock 이후로 분리하는 점, ③ /sys/kernel/meta_ext/slot_bind가 전역 last_bound_* 1쌍에 의존해 다중 제어기 동시 바인딩에 취약한 점이 식별됩니다.

include/linux/journal-head.h에 추가된 u16 b_meta_slots[4](8 B)는 구조체 크기를 112 B → 120 B(pahole 기준)로 유지해 ARM64·x86_64 양측 /proc/slabinfo에서 jbd2_journal_head objsize == 128 B(SLUB 팽창 0%)로 실측되었습니다. 단, P1 동시성 지적으로 fs/jbd2/transaction.c lines 1617–1619는 jh->b_state_lock 하에 jh->b_meta_slots[si]를 기록하는 반면, fs/jbd2/checkpoint.c lines 603–621(__jbd2_journal_remove_checkpoint)은 journal->j_list_lock 하에 이를 읽고 0으로 초기화하므로 체크포인트 대상 핫 버퍼가 신규 트랜잭션에서 동시 재더티될 때 KCSAN 데이터 레이스 및 드문 home-WB 슬롯 유실이 발생할 수 있습니다(슬롯 경계 검사로 크래시·UAF는 차단되며 READ_ONCE/xchg 적용을 권장합니다). 또한 CONFIG_META_EXT_ABLATION_HOOK은 default n으로 프로덕션 커널에서 비활성화되어 있습니다. 마지막으로 exp_meta_ext_v47_lockdep_12path.json(7.4.0-meta_ext+ #32, CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y)은 32-스레드 VFS, ovl_setattr 120/120, io_uring IOSQE_ASYNC 100/100 취소 + 200회 링 종료 경합(io_uring_canceled_delta = 896), F2FS 롤포워드(settle_ratio = 1.0), 동적 rpo_ms=300 워치독, 6종 정책 검증, 20회 BPF_LINK_UPDATE 핫스왑, 16-스레드 30초 MAP_SHARED, 10,000/10,000 임시 cgroup 회수(3.98 s, 실패 0건), 50회 fsfreeze/RO 리마운트, XFS/Btrfs/ovl_open까지 12/12 PASS, dmesg_splat_count = 0, meta_ext_lockdep_violations = 0을 기록하였습니다.

커널 감사 영역	핵심 파일·함수	검증 결과	잔존 결함 등급 및 상세
VFS Write 0-락 수락	fs/read_write.c (ksys_write, do_writev, vfs_write*)	PASS (P0 = 0)	P1: fdget→fdput→CLASS(fd_pos) 사이 dup2/F_SETFL(O_DIRECT) TOCTOU 가능; do_writev vlen 상한 클램프 미적용
공유 메모리 페이지 폴트	mm/memory.c (wp_page_shared, do_shared_fault)	PASS (P0 = 0)	FAULT_FLAG_USER로 파이프/GUP 커널 폴트 차단(pipe_kernel_fault_ok=true). P1: 형제 스레드 해결 시 fault_retried 1회 잔존
OverlayFS copy_up	fs/overlayfs/{file,copy_up,super}.c, VFS 4개 파일	PASS (P0 = 0)	ovl_open/VFS setattr 0-락 수락 및 내부 vfs_fsync 재진입 가드 완비(120/120, 30/30 PASS)
io_uring 비동기 지연·취소	io_uring/{io_uring,cancel}.c, io_uring_types.h	PASS (P0 = 0)	3상태 CAS + hrtimer_cancel 해제 안전성, 256 B 공용체 무충돌 확인. P1: _ANY 플래그 다중 반복, SQPOLL 선할당/상속, BUILD_BUG_ON 부재
Btrfs RCU 스칼라 dev_t	fs/btrfs/{super,delayed-ref,transaction,tree-log}.c	PASS (P0 = 0)	4곳 전수 RCU 스칼라 dev_t 적용(포인터 UAF 제거). P1: num_heads READ_ONCE 누락, 멀티-디바이스 핫제거 시 1-tx 불일치
ext4 RO quiesce & RPO	fs/ext4/{super,fsync,namei}.c	PASS (P0 = 0)	RO 리마운트/동결 선행 quiesce 및 실패 롤백, smp_load_acquire(jinode) 바인딩(1,000/1,000 크래시 통과)
RCU 슬롯 해시 & !BPF 스텁	include/linux/meta_ext.h, kernel/bpf/meta_ext.c	PASS (P0 = 0)	26개 !CONFIG_BPF_SYSCALL 스텁 완비. P1: slot_release RCU-GP 선행 호출, !CONFIG_CGROUPS 가드 누락, kvfree_rcu 권장
128 B journal_head	include/linux/journal-head.h, fs/jbd2/*.c	PASS (P0 = 0)	0% SLUB 팽창(128 B) 실측 확인. P1: b_meta_slots[4] b_state_lock 대 j_list_lock KCSAN 레이스(xchg 권장)

2. eBPF 정책 정확성·동적 수렴·검증기 안전성 감사

2.1 tx_ring_map 원자적 정산 및 검증기 안전성 (meta_ext_slot_helpers.h)

v48_all_bpf_policies.txt의 공통 헤더(meta_ext_common.h 164 LOC + meta_ext_slot_helpers.h 510 LOC = 674 LOC), 6개 정책(694 LOC), 제어기(meta_ext_ctl.c 330 LOC) 총 1,698 LOC을 전수 감사하였습니다. 데이터패스(admit, charge_dirty, charge_commit, slot_release)는 BPF_MAP_TYPE_HASH를 배제하고 5개의 고정 크기 BPF_MAP_TYPE_ARRAY(tenant_cfg_slots[4096], tenant_state_slots[4096], global_cfg_map[1], global_state_map[256], tx_ring_map[256])만 사용하여 j_list_lock·b_state_lock 컨텍스트에서도 락 경합과 검증기 복잡도를 억제했습니다. struct meta_tx_slot은 544 B(256 × 544 B = 139,264 B = 136.0 KiB)로 논문 명세와 정확히 일치하며, 모든 반복문은 #pragma unroll(8회 선형 탐사) 또는 bpf_loop(64, ...)와 컴파일러 장벽(asm volatile("" : "+r"(idx)))·비트마스크(idx &= 63)로 검증기 안전성을 보장합니다.

원자적 정산 로직의 2단계 CAS 센티널(bit 63)은 common_charge_dirty()에서 슬롯 재초기화 시 tx_seq | (1ULL << 63)을 선점해 64개 참여자 배열을 0으로 초기화한 뒤 __sync_lock_test_and_set(&ts->tx_seq, tx_seq)로 공개하며, common_charge_commit()도 tx_settle_cb() 진입 전 bit 63 센티널을 획득해 동시 쓰기 오염을 차단하고 정산 완료 후 tx_seq = 0으로 해제합니다. 또한 tx_settle_cb()가 cfg->priority > 0인 백그라운드 테넌트의 share만 bg_phys_bytes에 합산해 유계 하한(-dev_burst)으로 gst->dev_tokens에서 차감(P0-BPF1 수정)함으로써 Prio-0 DB 커밋이 백그라운드 정책을 200 ms 클램프로 아사시키는 현상을 해소했습니다. 경미한 P1 사항으로는 charge_dirty가 cur_seq 검사를 통과한 직후 charge_commit이 bit 63을 선점·정산 완료할 때의 극히 드문 후행 더티 1건 누락 가능성(크래시 없음), reconcile_and_debit()의 2회 CAS 재시도 실패 시 100 ms stale-refund 전까지의 일시적 이중 차감, BPF_LINK_UPDATE 핫스왑 시 신규 오브젝트의 별도 맵 인스턴스로 인한 교체 순간 1-tx 연속성 단절, 그리고 AppAware의 정적 wal_ino/db_ino가 WAL 재생성(inode 교체) 시 유저스페이스 갱신을 요구하는 점이 확인됩니다.

2.2 6개 정책 검증 및 AutoTailGuard 8/15/30 ms 스윕·3단계 재수렴 분석

6개 정책(TailGuard 107, AutoTailGuard 148, WearBudget 131, ElasticFair 100, AppAware 107, SyncShield 101 LOC) 모두 Linux 7.4 BPF 검증기 통과가 v4.7 lockdep 스위트(p07_all_6_bpf_policies, 6/6 PASS)에서 실증되었으며 각 정책의 제어 경로가 Table 2 기술과 부합합니다. 특히 AutoTailGuard (bpf_autotailguard.bpf.c)의 코드와 exp_meta_ext_v46_autotailguard_dynamic.json 원시 로그를 교차 검증한 결과, 3단계 동적 재수렴은 설계 의도대로 동작하는 반면 SLO 스윕 구간에서는 주목할 만한 비단조 특성이 관찰되었습니다.

첫째, bpf_autotailguard.bpf.c 파일 상단 주석(lines 7–8)은 commit_ns > 0.8 * T_slo일 때 ×0.75 승산 감소를 서술하지만, 실제 autotailguard_charge_commit() 구현은 eff_lat = max(commit_ns, ema) > (slo * 3) / 4(0.75 × SLO)일 때 cur >>= 1(×0.5 절반 감소)을 적용하고, `!fg_active |

| eff_lat < (slo * 3) / 5(0.60 × SLO)일 때 50 ms 에폭마다 +128 KiB/s가산 증가(범위256 KiB/s–16 MiB/s, 초기값 4 MiB/s)를 수행합니다. 둘째, 8 / 15 / 30 ms SLO 스윕(exp_meta_ext_v46_autotailguard_dynamic.json)에서 slo_8ms(MD 임계 6.0 ms)는 하한 256.0 KiB/s(0.25 MiB/s)로 수렴하며 P99를 8.12 ms(TPS 479.78)로 제어하고, slo_15ms(MD 임계 11.25 ms)는 2,232.5 KiB/s(2.18 MiB/s)까지 완화되어 bg_ops_s를 12.4 → 97.13 ops/s로 끌어올리면서도 P99 14.09 ms를 충족합니다. 반면 slo_30ms(MD 임계 22.5 ms)는 P99가 15.09 ms로 목표 대비 충분한 여유가 있음에도 최종 aimd_rate_kibs가 2,265.3 KiB/s(2.21 MiB/s, 초기값 4 MiB/s 미만)에 머물고 bg_ops_s가 53.07 ops/s로 slo_15ms보다 하락하는 비단조성을 보입니다. 이는 eff_lat = max(commit_ns, ema)가 단일 microSD FTL GC 이상치(> 22.5 ms)에 즉각 ×0.5 반감으로 반응한 결과이며(n=1단일 시행의 변동성 중첩), 완만한 SLO에서는×0.75 감쇠 또는 단기 백분위 추정으로 개선할 여지가 있습니다(P1). 셋째, 3단계 동적 재수렴에서는 Phase 1(fg_active=true)의 2,560.0 KiB/s(2.50 MiB/s, 45.33 bg ops/s, 15.09 ms P99)에서 Phase 2(fg_active=false)에 정확히 AIMD_MAX_BPS 상한(16,384.0 KiB/s = 16.00 MiB/s, 194.17 bg ops/s, **4.28×**)까지 확장된 뒤, Phase 3에서 FG 버스트가 재개되자 4,653.0 KiB/s(4.54 MiB/s, 논문 표기 4.5 MiB/s, 91.08 bg ops/s)로 하향 수렴하며 FG P99를 12.98 ms로 복원함이 원시 JSON으로 확인되었습니다. 다만 v4.6로그가n=1`이고 전환 구간 초 단위 시계열이 생략된 점은 P1 보강 항목입니다.

3. 논문 수치 vs. 원시 JSON 1:1 교차 대조표

투고 논문(meta_ext_v48_main.pdf)의 모든 핵심 표·그림·본문 수치를 41개 원시 JSON(v48_all_raw_results.txt) 및 커널 패치·BPF 소스와 1:1 대조한 결과는 다음과 같습니다. (참고: PDF 텍스트 추출 과정에서 Table 7 일부 행과 Table 9의 Unprotected TPS/P99 (ms) 열 순서가 텍스트 추출 오류로 뒤바뀌어 읽히는 구간이 있으나, 논문 §4.2·§4.3 본문 서술과 원시 JSON 수치 자체는 정확히 대응합니다. 카메라레디 단계에서 Table 9 열 헤더 및 Table 10 슬래시 구분자 시각 검수를 P1으로 권고합니다.)

논문 위치	지표 / 실험 항목	논문 보고 수치	원시 JSON / 코드 실측치 (출처 파일)	판정	비고 / 감사 소견
Table 4 / §3.5	커널 패치 파일 수 및 LOC	45파일(2+43), +2,341 / -27 (1,226+666+263+186)	45파일(2+43), +2,341 / -27 (1,226+666+263+186) (meta_ext_linux74_v48_patch.txt)	일치	4개 서브시스템별 합계 1줄 단위 정확 일치
Table 2 / Table 4	BPF 정책(6) + 헤더 + ctl.c	694 + 674 + 330 = 1,698 LOC	694 + 674 + 330 = 1,698 LOC (v48_all_bpf_policies.txt)	일치	GitHub README.md에만 헤더 666 LOC 오기(8줄 차이)
§3.5	meta_ext-user C 소스 LOC	3,439 LOC	505+161+2,609+164 = 3,439 LOC (Warewall-code/src)	일치	workloads.c(1,035) 및 bpf/*(363) 제외 기준
Table 6 / §4.1	32 MiB delalloc 6개 cgroup 원장	Dirty 192,512, kw 61,440(15), Home 49,152(12), Settled 274,430 (2 B 오차)	동일 (exp_meta_ext_g1_g2.json, per_tenant_telemetry.json)	일치	글로벌 커밋 274,432 B 대비 2 B 정수 절사 정확
§4.1 / Abstract	tmpfs 우회 오버헤드 (ARM64)	89,952.9→89,799.6 (0.17%); v3.3 450,663→457,176 (-32.3 ns, -1.45%)	동일 (exp_meta_ext_extra.json, exp_meta_ext_v3_3_unified.json)	일치	x86_64 역시 1.61M→1.68M (-26.0 ns) 정확 일치
§1 Intro (p.3)	io_uring 동시 READ P99	214 µs	29.6 µs (exp_meta_ext_v47_verify.json; 214 전 로그 부재)	불일치 (P0-원고)	§4.1(29.6 µs)과 내부 모순(7.2× 차이, 구버전 미갱신)
§4.1 (p.8)	io_uring 혼합 READ+FSYNC	READ P99 29.6 µs, FSYNC 200.3 ms	read_p99_us: 29.6, fsync_batch_ms: 200.3 (exp_meta_ext_v47_verify.json)	일치	5-오피코드(79.5→4,894.5, 68.8→5,021.9 ms)도 일치
§4.1 (p.8–9)	MAP_SHARED 폴트 페이싱	45 ms → 11,029 ms	52.75 ms → 1,403.8 ms (26.61×, pipe_kernel_fault_ok: true) (exp_meta_ext_v47_verify.json)	불일치 (P0-원고)	45/11,029 수치 41개 JSON 전체에 부재
§4.1 (p.8–9)	pwritev2 (RWF_DSYNC) 페이싱	54 ms → 3,189 ms	152.1 ms → 6,550.93 ms (43.07×) (exp_meta_ext_v47_verify.json)	불일치 (P0-원고)	54/3,189 수치 41개 JSON 전체에 부재
§4.1 / Abstract	v4.7 Lockdep 12/12 PASS	12/12 PASS, 0 splat, 10k cgroup 3.98 s, io_uring_canceled 896	동일 (exp_meta_ext_v47_lockdep_12path.json)	일치	단, §4.3(p.11)은 v3.3 3.84 s, §5(p.12)는 v3.3 잔존
Table 7 / §4.2	45 s 포화 4-테넌트 (8개 구성)	Unprot 162.66, io.max 397.62, Tail 495.64, Wear-B 577.79 (41.37 bg, 2,682 RPO)	전 행·열 소수점 둘째 자리까지 일치 (exp_meta_ext_g7_baselines.json, per_tenant_telemetry.json)	일치	Bg Journal (10.75/10.60/5.67/49.97 MiB) 정확 일치
§4.3 (p.9–10)	45 s SQLite WAL 커밋량 단위	22.9 to 29.6 MiB	22,901,321–29,634,057 B = 21.84–28.26 MiB (per_tenant_telemetry.json, cg 8723)	불일치 (P0-원고)	십진 MB(÷10^6)를 MiB로 오기("0.00% IEC" 주장 위반)
§4.2	통합 v3.3 Pareto (n=5), AppAware, SyncShield	8개 구성 전 수치, AppAware 534.08 (238.4×), SyncShield 3.00×/4.16×, delalloc 1.273×	동일 (exp_meta_ext_v3_3_unified.json)	일치	Welch p-값 및 95% CI 전수 일치
Table 8 / §4.3	20 Hz 간헐적 듀티 사이클 (30 s)	Unprot 7.714 MiB/s/65.96 ms → TailGuard 0.957 MiB/s(-87.6%, 8.06×)/8.49 ms(-87.1%)	동일 (exp_meta_ext_extra.json, per_tenant_telemetry.json)	일치	Wear-B +24.7% bg ops, 199 RPO 계산 일치
Table 9 / §4.3	4-FS 일반화 (ARM64 n=3×15 s)	ext4 2.45×(82.5 MiB, 1.007), XFS 1.55×(72.6, 0.941), F2FS 4.86×(74.1, 1.000), Btrfs 1.72×(92.3, 0.927)	ext4/XFS/F2FS(exp_meta_ext_v3_3_unified.json) + Btrfs(exp_meta_ext_v47_btrfs_4fs.json)	표 일치 / 본문·그림 혼재 (P0-원고)	Fig. 8(c) Btrfs Unprot 28.3(v4.3), §4.5 v4.3 태그, §5 1.52× 잔존
§4.3	인과 소거 실험 A/B/C/D	A 6.88×, B 23.02×(-92.6% P99), C -25.1%/-41.5%, D 474.89 TPS (498/480)	A/C/D(exp_meta_ext_v3_3_unified.json), B(exp_meta_ext_v3_1_task2.json)	일치	10,000 cgroup 3.84 s는 v3.3 기준(v4.7은 3.98 s)
§4.4 / Fig. 9	Open-Loop TBW (1T & M=4) 및 1,000회 크래시	1T +5.86%/12.02×; M=4 RPi5 -2.9%/3.55×, NVMe +2.56%/2.69×; 1,000/1,000 PASS	g3_tbw, v43_rpi5_fixes, phase2_v42_fixes	일치 (스토리지 주의)	v4.2/v4.3 M=4 로그에서 locality_steered_delta == 0 확인(P1)
§4.4 / Fig. 9	300 s microSD 연속 Soak	56,483→176,212 tx (3.12×), 5.81 ms(-69.5%), 2.126→1.498 GiB(-29.5%), 46.86 bg/s	동일 (exp_meta_ext_g8_soak.json, per_tenant_telemetry.json)	일치	P99 감소 정밀값 -69.55%(-69.6%, 0.1 pp 반올림 차이)
Table 10 / §4.5	x86_64 Gen4 NVMe + 2-SSD 샤딩 + dm-thin	AutoTailGuard 2.02×/4.88 ms/26.0 bg/s; Wear-B -31.2% P99 (p=0.016), 7.91× bg; ElasticFair 23× CI/539× var; 2-SSD -50.9%→-2.5%; dm-thin 2.13×/-73.7%/-55.6%/4.00× DRAM	phase2_x86_nvme, phase2_v41_fixes, phase2_v42_fixes	일치	Welch p = 0.0163, AppAware 171.45×(표기 171.5×). NVMe Btrfs는 패치 전 1.01× 유지
§4.5	AutoTailGuard 동적 스윕 & 3단계 수렴	8/15/30 ms (8.12/14.09/15.09 ms, 0.25/2.18/2.21 MiB/s); 3단계 (2.5→16→4.5 MiB/s, 4.28×, 12.98 ms)	동일 (exp_meta_ext_v46_autotailguard_dynamic.json)	일치	30 ms bg_ops_s 비단조성(97.13→53.07)은 본문 미언급
Table 10 / §4.5	30분 NVMe Soak (6×5m)	501,686 tx, 9.7322 GiB, 267.9 vs 137.7 TPS (1.95× 정상상태), P99 7.6–10.0 ms, 36 ovw, rehash 1,904→435	phase2_soak_1800s (w2–6 평균 267.93) 대 phase2_v41_fixes (w3–5 평균 137.66)	일치	SLC 캐시 포화 후 정상상태 비교 및 실시간 RCU 리해시 확인
§4.5	meta_ext-user (WearWall) 기준선	Docker 2.17×, etcd 쓰기 -73.6%–84.5%, 2시간 soak 35.33 GiB/2.44×/1.53% CPU	exp_v14_part3.json, exp_v17_sosp_bestpaper.json	일치	36,179.31 MiB = 35.33 GiB 정확 일치

4. 4인 심사위원 개별 평점, SOSP '27 최종 판정 및 Artifact Evaluation 배지 판정

네 명의 수석 심사위원은 커널 안전성·스토리지 일반화·eBPF 정책 표현력에서 모두 SOSP 수락 기준(4.0 이상)을 충족한다고 평가했으나, Artifact Evaluation 위원장이 원고-로그 수치 불일치 3건 및 아카이브 DOI 요건 미충족에 따른 감점을 적용하여 최종 패널 합의는 셰퍼딩 조건부 Accept (평균 4.08 / 5.0)로 귀결되었습니다.

4.1 심사위원 4인 개별 평점 (1.0–5.0 척도) 및 평가 요지

심사위원	전문 영역	평점 (5.0)	개별 판정	핵심 긍정 평가 및 감점 사유
심사위원 1	Systems/OS 커널 보안·락 전문가	4.3	Accept	Zero-Lock Sleep 불변식(FAULT_FLAG_USER, ksys_write/do_writev 선행 수락), 분리형 io_uring 타이머 상태 머신, Btrfs RCU 스칼라 dev_t 4곳 전수, ext4_reconfigure RO 선행 quiesce, 128 B journal_head, !BPF 스텁, v4.7 12/12 lockdep PASS까지 P0 커널 버그 0건 확인. P1 동시성 경계 5건(dup2 TOCTOU, b_meta_slots 락 도메인 불일치, slot_release RCU-GP 순서 등)으로 -0.7 감점.
심사위원 2	스토리지/파일시스템 전문가	4.1	Accept	4-FS 일반화(ext4/XFS/F2FS/Btrfs), kworker·체크포인트·unwritten-extent 크로스-컨텍스트 과금, Tier A 대 Tier B 영속성 경계의 정직한 규명, dm-log-writes 1,000/1,000 마운트 복구 검증, 4-way dm-thin 비교, 30분 NVMe soak이 매우 탄탄함. x86_64 NVMe Btrfs가 .meta_backing_dev 패치 전 1.01×로 남은 점, M=4 v4.2/v4.3 로그에서 locality_steered_delta == 0인 점, §4.3 MB/MiB 오기 및 §5 1.52× 잔존으로 -0.9 감점.
심사위원 3	eBPF/성능 격리 전문가	4.2	Accept	완전 무잠금 BPF_MAP_TYPE_ARRAY + 136.0 KiB bit-63 2단계 CAS 정산, 256-슬롯 디바이스 샤딩(-50.9%→-2.5%), 100–148 LOC의 6종 정책 표현력(AppAware 238.4×/171.4×, SyncShield 3.00×/4.16×), AutoTailGuard 3단계 동적 수렴(16 MiB/s → 4.54 MiB/s)이 우수함. AutoTailGuard 주석-코드 불일치(×0.75 대 ×0.5) 및 30 ms 비단조성(n=1), 핫스왑 시 1-tx 맵 연속성 공백으로 -0.8 감점.
심사위원 4	Artifact Evaluation 위원장	3.7	Weak Accept	커널 패치·BPF 6종·meta_ext-user·41개 원시 JSON·자동 감사 스크립트의 전면 공개 수준은 최상위권임. 그러나 "0.00% discrepancy" 서술과 달리 §1(214 µs)·§4.1(11,029/3,189 ms) 미수록 수치 충돌, §5·Fig. 8(c) 버전 혼재, §4.3 MiB 오기, GitHub README.md 오기(666 LOC, v45 파일명) 및 내부 감사 로그(GEMINI_*_AUDIT.md, SOSP_BEST_PAPER_PLAN.md) 노출로 -1.3 감점.

4.2 SOSP '27 최종 판정: Accept (셰퍼딩 조건부 수락 — 평균 4.08 / 5.0)

본 연구는 리눅스 공유 파일시스템 메타데이터 격리의 구조적 난제(Shared-Metadata Isolation Trilemma)를 최소 침습 커널 확장(+2,341 LOC)과 BPF_MAP_TYPE_STRUCT_OPS 프로그래밍 평면으로 해결하며, 커널 안전성(P0-Kernel/BPF = 0, CONFIG_PROVE_LOCKING=y 12/12 PASS)과 양대 아키텍처(ARM64 microSD + x86_64 Gen4 NVMe/SATA) 베어메탈 실증 면에서 SOSP 채택 기준을 충족합니다. Strong Accept에 이르지 못한 원인은 커널이나 아키텍처 결함이 아니라 최종 버전(v4.7→v4.8) 반영 과정의 원고-로그 수치 동기화 누락 3건과 x86_64 NVMe Btrfs 미재측정에 있으므로, 커널 재설계 없이 셰퍼딩(camera-ready) 단계에서 해소 가능한 조건부 Accept를 최종 판정합니다.

4.3 Artifact Evaluation 3대 배지 판정 (ACM Artifact Review and Badging v1.1 기준)

ACM v1.1 배지	판정	판정 근거 및 최종 발급 요건
Artifacts Available	조건부 PASS (아카이브 DOI 발급 조건)	공개 GitHub 저장소(sunggonkim/Warewell, 태그 v4.8)에 GPL-2.0-only LICENSE, README.md, 커널 패치, BPF 정책, meta_ext-user, 41개 JSON, LaTeX 소스가 전면 공개되어 있습니다. 다만 ACM v1.1 정책상 GitHub 단독 호스팅은 영구 보존 저장소 요건을 충족하지 않으므로, 최종 배지 발급 전 Zenodo 또는 Software Heritage에 스냅샷을 아카이빙해 영구 DOI를 발급하고 루트의 내부 초안 문서(GEMINI_*_AUDIT.md, SOSP_BEST_PAPER_PLAN.md)를 정리해야 합니다.
Artifacts Evaluated — Functional	PASS	Linux 7.4.0 커널 패치(+2,341 / -27 LOC), 6종 BPF 정책 및 meta_ext_ctl.c, 재현용 Python 드라이버(run_v3_3_*.py, run_phase2_*.py, run_rpi5_*.py), 정적 검증기(verify_prelock_ast.py), 자동 수치 감사기(audit_numbers.py)가 완비되어 있습니다. (README.md의 666→674 LOC 및 v45→v46 오기 수정과 클린 머신용 최소 실행 예제 보강 시 Reusable 격상 가능.)
Results Reproduced	조건부 PASS (원고 수치 3건 동기화 + 베어메탈 AE 검증 조건)	Table 2·4·6·7·8·9·10, 20 Hz, 300 s·30분 soak, 2-SSD 샤딩, dm-thin, dm-log-writes 1,000회 크래시, v4.7 12/12 lockdep, v4.6 동적 AutoTailGuard 등 핵심 주장의 대부분이 41개 원시 JSON과 정밀 일치합니다. 아래 §5.2의 원고 수치 불일치 3건을 최신 원시 로그에 완전히 동기화하고 audit_numbers.py 검증 범위에 포함시킨 뒤 AE 위원회의 베어메탈 재현 확인을 통과하면 최종 발급이 가능합니다.

5. P0 Blocker 목록 및 P1 개선 권고 분리

본 심사 패널은 기술적(커널·eBPF 코드) P0 Blocker와 원고·아티팩트 정합성(셰퍼딩 필수) P0 Blocker를 명확히 구분하여 제시합니다.

5.1 기술적 P0 Blocker (커널 패치 및 eBPF 정책): P0 = 0

Linux 7.4.0 커널 패치 45개 파일(+2,341 / -27 LOC)과 eBPF struct_ops 정책 6종 및 공통 헤더 전수 감사 결과, 데드락·UAF·메모리 손상·권한 상승·BPF 검증기 실패를 유발하는 기술적 P0 Blocker는 0건(P0-Kernel/BPF = 0)입니다.

5.2 원고·아티팩트 정합성 P0 Blocker (셰퍼딩/카메라레디 필수 해소: 3건)

1. P0-MS-1 — §1 및 §4.1의 미수록·충돌 마이크로벤치마크 수치 동기화 (meta_ext_v48_main.pdf, p.3 §1 & p.8–9 §4.1): §1 Intro(p.3)의 io_uring 동시 READ P99 214 µs를 exp_meta_ext_v47_verify.json 및 §4.1 실측치인 29.6 µs로 수정해야 합니다. 또한 §4.1(p.8–9)의 MAP_SHARED(45 ms to 11,029 ms) 및 pwritev2 (RWF_DSYNC)(54 ms to 3,189 ms) 수치는 41개 원시 JSON 어디에도 존재하지 않으므로, 최신 exp_meta_ext_v47_verify.json 실측치인 52.75 ms to 1,403.8 ms (26.61×, pipe_kernel_fault_ok = true) 및 152.1 ms to 6,550.93 ms (43.07×)로 교체(또는 원본 로그를 아티팩트에 추가)해야 합니다.

2. P0-MS-2 — §4.3, §4.5, §5 및 Figure 8(c)의 구버전(v3.3/v4.3) 수치 혼재 정리 (meta_ext_v48_main.pdf, p.10–12): §5 Discussion(p.12)의 v3.3 및 Btrfs 1.52×를 v4.7 및 1.72×(exp_meta_ext_v47_btrfs_4fs.json)로 갱신하고, §4.5(p.11)의 ARM64 v4.3 ... 1.72× 버전 태그를 v4.7로 바로잡아야 합니다. 아울러 Figure 8(c)(p.10)의 Btrfs Unprotected 막대 레이블 28.3(v4.3)을 v4.7 실측치(28.47)에 맞춰 28.5로 수정하고, §4.3(p.11)의 임시 cgroup 회수 시간 3.84 s(v3.3)를 Abstract·§4.1과 동일하게 v4.7 기준 3.98 s로 통일해야 합니다.

3. P0-MS-3 — §4.3 SQLite WAL 커밋량 이진 IEC(MiB) 단위 오류 수정 (meta_ext_v48_main.pdf, p.9–10 §4.3): 본문의 22.9 to 29.6 MiB는 exp_meta_ext_per_tenant_telemetry.json(cg 8723, 22,901,321–29,634,057 B)을 10^6으로 나눈 십진 MB 값이므로, §4의 이진 IEC(1 MiB = 1,048,576 B, 0.00% 오차) 기준에 맞춰 21.84 to 28.26 MiB로 교정하고 audit_numbers.py의 자동 검증 대상에 본문 수치를 전면 포함시켜야 합니다.

5.3 P1 개선 권고 사항 (비차단·품질 고도화 항목)

커널 동시성 및 이식성 측면에서는 다섯 가지 보강을 권고합니다. 첫째, fs/read_write.c(ksys_write, do_writev)에서 fdget()→CLASS(fd_pos) 사이의 dup2/F_SETFL(O_DIRECT) TOCTOU 경합을 차단하고 do_writev의 vlen * 4096ULL 힌트에 UIO_MAXIOV 상한 클램프를 추가하십시오. 둘째, fs/jbd2/checkpoint.c(lines 603–621)와 fs/jbd2/transaction.c(lines 1617–1619) 간 jh->b_meta_slots[si]의 j_list_lock 대 b_state_lock 경합을 READ_ONCE()/xchg(&jh->b_meta_slots[si], 0)로 원자화해 KCSAN 경고를 예방하십시오. 셋째, kernel/bpf/meta_ext.c에서 ops->slot_release(sr->slot) 호출을 meta_ext_slot_rcu_cb()(RCU 유예 기간 경과 후)로 옮기고, meta_ext_resolve_ancestor_cgid()에 #ifdef CONFIG_CGROUPS 가드를 추가하며, meta_ext_ht_free_rcu()를 kvfree_rcu()로 표준화하고 schedule_work()를 raw_spin_unlock 이후에 호출하도록 정리하십시오. 넷째, io_uring/io_uring.c에서 meta_ext_uring_cancel_one()에 IORING_ASYNC_CANCEL_ANY 지원을 추가하고, io_uring_create()의 meta_ext_current_cgid() 선할당·SQPOLL 상속 순서를 보강하며, meta_uring_{rw,dfd}_cmd에 BUILD_BUG_ON 오프셋 검증을 삽입하고 미사용 pwd/put_pwd 지역 변수를 제거하십시오. 다섯째, fs/btrfs/transaction.c(lines 2254, 2648)의 cur_trans->delayed_refs.num_heads 읽기에 READ_ONCE()를 적용하십시오.

eBPF 정책, 실험 보고, 아티팩트 품질 측면에서는 네 가지 보강을 권고합니다. 첫째, meta_ext_bpf/bpf_autotailguard.bpf.c 상단 주석(×0.75, 0.8*T_slo)을 실제 구현(×0.5, 0.75*T_slo)에 맞추고, 30 ms 등 완만한 SLO에서 단일 GC 이상치에 의한 비단조 톱니파를 완화하는 감쇠 설계 및 n ≥ 3 다중 시행·초 단위 과도 응답 트레이스 보강을 권고합니다. 둘째, x86_64 PCIe Gen4 NVMe 환경에서 .meta_backing_dev 적용 커널(v4.7+)로 Btrfs 4-FS 벤치마크를 재실행하여 Table 10의 1.01× 수치를 최신화하고, 카메라레디 조판 시 Table 9 열 정렬과 Table 10 구분자(5.1/6.6/11.7/12.2, 4.00× less DRAM)를 최종 육안 검수하십시오. 셋째, M=4 Open-Loop TBW(v4.2/v4.3) 로그에서 locality_steered_delta == 0으로 기록된 원인(META_CFG_F_LOCALITY 플래그 설정 여부)을 본문에 명시하여 Ablation C(41.5%, 1,000/1,000 steered)와의 차이를 투명하게 설명하십시오. 넷째, 아티팩트 저장소에서 README.md의 666→674 LOC 및 v45→v46 오기를 교정하고, 내부 리뷰·계획 문서(GEMINI_*_AUDIT.md, REVIEW_LOG.md, SOSP_BEST_PAPER_PLAN.md)를 공개 배포 태그에서 분리한 뒤 최종 camera-ready 릴리스에 Zenodo 또는 Software Heritage 영구 DOI를 발급하십시오.




Gemini가 보고서에 사용한 소스
  

  cancel.c source code [linux/io_uring/cancel.c] - Codebrowser

  io_uring/cancel.c - Linux v7.4-rc7 - /

  NVD-CVE-2021-47599 - NIST

  fs/namei.c - kernel/common - Git at Google

  mm/memory: convert wp_page_shared() to use folios - linux-rng

  [syzbot] KASAN: use-after-free Read in disk_part_iter_next (2)

  MMU & TLB - 리눅스 커널 정리 /with MINZKN

  Martins3.github.io/docs/kernel/mm/userfaultfd/basic.md at master

  【CVE.0x00】CVE-2016-5195 “脏牛”漏洞分析及利用 - arttnba3's blog

  [PATCH] ext4: publish jinode after initialization - Linux-Kernel Archive

  ASE 2026 - Artifact Evaluation - ASE 2026 - conf.researchr.org

  Call for Artifacts - ACM CCS 2025

  git.odroid Code Review - linux.git/blob - kernel/sched/psi.c




Gemini가 읽었지만 사용하지 않은 소스
  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  CVE-2026-99796: kernel - OX.Radar

  CVE-2026-99796: Undefined Security Weakness - Rapid7

  ChangeLog-6.18.60 - The Linux Kernel Archives

  CVSS score 5-6 vulnerabilities - CVEs - page 1 - Feedly

  CVE-2026-99796 advisory | DataHouse Threat Center

  linux/fs/btrfs/volumes.c at master · torvalds/linux - GitHub

  fs/btrfs/volumes.h - Linux v7.4-rc3

  volumes.h « btrfs « fs - drm-misc - Kernel DRM miscellaneous fixes

  fs/btrfs/volumes.h - kernel/common.git - Android GoogleSource

  Diff - pub/scm/linux/kernel/git/will/linux.git - Git repositories on kernel

  [toolchain/ci/linux] branch linaro-local/ci/tcwg_gnu_cross_build

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  [PATCH] io_uring/rw: preserve partial result for iopoll

  io_uring/rw.c · v6.1 · BayLibre / Linux - GitLab

  io_uring/rw.c - linux/kernel/git/dhowells/linux-fs - Git at Google

  Put an io_uring on it - Exploiting the Linux Kernel - chompie at the bits

  Merge tag 'io_uring-7.2-20260724' of git://git.kernel.org/pub/scm

  iopoll - Martins3 - GitHub

  【kernel exploit】CVE-2021-41073 内核类型混淆漏洞利用分析

  [PATCH 2/3] io_uring/rw: handle -EAGAIN retry at IO completion time

  linux/fs/ext4/super.c at master · torvalds/linux - GitHub

  super.c source code [linux/fs/ext4/super.c] - Codebrowser

  Reproduced - syzbot

  GitHub - sunggonkim/Warewell · GitHub

  CVE-2021-47599 - ManageEngine

  Latest CVE vulnerabilities, page 2576 - koder.com

  [PATCH stable-5.15.y 1/4] btrfs: convert ... - Linux-Kernel Archive

  src-openEuler/kernel - Gitee

  ChangeLog-5.15.11 - The Linux Kernel Archives

  Boletín de vulnerabilidades | INCIBE

  218353 – procfs: "update-grub" not working in Linux 6.7, but works

  ChangeLog-6.12.111 - The Linux Kernel Archives

  fs/io_uring.c - kernel/common - Git at Google

  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  linux/io_uring/io_uring.c at master · torvalds/linux - GitHub

  io_uring/io_uring.c - kernel/common - Git at Google

  [PATCH 11/15] io_uring: enable handing ... - Linux-Kernel Archive

  Merge tag 'for-6.8/io_uring-2024-01-08' of git://git.kernel.dk/linux

  linux/fs/read_write.c at master · torvalds/linux - GitHub

  fs/read_write.c - pub/scm/linux/kernel/git/torvalds/linux - Git at Google

  KCSAN: data-race in do_writev / do_writev (4) - syzbot

  linux/mm/memory.c at master · torvalds/linux - GitHub

  fs/ext4/super.c - kernel/common - Git at Google

  [syzbot] [ext4?] WARNING in ext4_xattr_block_set (2) - Google Groups

  Diff - pub/scm/linux/kernel/git/s390/linux - Git repositories on kernel

  Here - The Linux Kernel Archives

  Diff - kernel/common - Git at Google - Android GoogleSource

  sched/urgent] sched/fair: Don't NUMA ... - Linux-Kernel Archive: [tip

  June 2021 - Kernel - mailweb.openeuler.org

  [PATCH] sched/fair: don't NUMA balance for ... - Linux-Kernel Archive

  Linux 5.7 - The Linux Kernel Archives

  Merge tag 'io_uring-5.12-2021-03-27' of git://git.kernel.dk/linux-block

  io_uring: BUG: kernel NULL pointer ... - Linux-Kernel Archive: Re

  linux/fs/namei.c at master - torvalds - GitHub

  fs/namei.c - kernel/common - Git at Google - Android GoogleSource

  Linux内核(6.1源码阅读)-文件系统读写open-万字解析原创 - CSDN博客

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  Diff - kernel/common - Git at Google - Android GoogleSource

  走进Linux 内核：从touch 命令到磁盘inode 的完整旅程 - CSDN博客

  Linux内核(6.1源码阅读)-文件系统读写open-万字解析 - kidwjb的小站

  linux/fs/jbd2/journal.c at master · torvalds/linux - GitHub

  fs/jbd2/journal.c - kernel/common - Git at Google

  patch-5.4.102-rt53.patch - OSADL

  include/linux/cgroup.h - kernel/common - Git at Google

  linux/include/linux/cgroup.h at master · torvalds/linux - GitHub

  [PATCH 07/34] sched_ext: Introduce cgroup sub-sched support

  of 1280932

  of 1665127

  CVE-2026-99796 - CVE Record

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  Changelog - The Linux Kernel Archives

  6.12.115 - The Linux Kernel Archives

  [PATCH openEuler-5.10-LTS 01/50] Revert "[Huawei] io_uring:drop

  include/linux/io_uring_types.h - pub/scm/linux/kernel/git/vdubeyko

  [PATCH v9 00/13] Add dmabuf read/write via io_uring

  include/linux/io_uring_types.h - Linux v7.4-rc7 - /

  io_uring/dma-buf.h - pub/scm/linux/kernel/git/vfs/vfs.git - Git at Google

  [PATCH 0/5] allow dma-buf-io ctx reuse across files

  mm/memory.c - kernel/common - Git at Google

  mm/memory.c - kernel/common - Git at Google

  memory.c source code [linux/mm/memory.c] - Codebrowser

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  of 1429772

  io_uring/openclose.c - pub/scm/linux/kernel/git/dtor/input

  io_uring/openclose.c - pub/scm/linux/kernel/git/vishal/kvm

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  [PATCH 06/14] f2fs: prepare mmap write faults for large folios

  Memory Management | What is the Utopian World! - Kernel

  fs/splice.c - kernel/common - Git at Google - Android GoogleSource

  possible deadlock in generic_file_write_iter (2) - Google Groups

  https://git.yoctoproject.org/linux-yocto-dev/plain/fs/splice.c?h=v3.4.1&id=e8cee9ccac68b0ba8a14727d828b030a92a6acc6

  INFO: task hung in pipe_write (2) - Google Groups

  syzbot

  syzbot

  possible deadlock in pipe_lock (5) - syzbot

  RPM Search

  android_kernel_5.10_oppo_mt6983/fs/btrfs/volumes.c at ... - GitHub

  - Kernel - mailweb.openeuler.org

  Security Bulletin 26 June 2024

  Wind River Linux 2024-06-25 Security Bulletin

  - Kernel - mailweb.openeuler.org

  Changelog - The Linux Kernel Archives

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  [PATCH v2 0/3] io_uring: add getdents64 support - public-inbox listing

  [RFC 0/3] io_uring zerocopy receive

  [PATCH 00/17] io_uring passthru over nvme - public-inbox listing

  io_uring/cancel.c - linux/kernel/git/tip/tip - Git at Google

  io_uring: unify STOP_MULTISHOT with IOU_OK - drm-misc - Kernel

  [PATCH RFC POC 21/50] io_uring: commit fds per request

  Merge tag 'for-6.15/io_uring-reg-vec-20250327 ... - FreeDesktop.Org

  of 1953861

  mm/memory.c - kernel/common - Git at Google

  RISC-V 缺页异常处理程序分析（3） - 泰晓科技

  从Linux 内核角度探秘JDK MappedByteBuffer（上） - 稀土掘金

  一文聊透Linux 缺页异常的处理—— 图解Page Faults - 博客园

  fs/ext4/super.c - kernel/common - Git at Google

  [PATCH 1/5 resend] Adding support to freeze and unfreeze a journal

  fs/ext4/super.c - chromiumos/third_party/kernel-capsicum

  + filesystem-freeze-add-error-handling-of-write_super_lockfs

  Diff - third_party/kernel - Git repositories on cos

  [Stable-review] [116/165] ext4: dont return ... - Linux-Kernel Archive: Re

  Linuxのfsfreezeを調査する #kernel - Qiita

  [PATCH v2 1/4] io_uring: add REQ_F_IOPOLL - Linux-Kernel Archive

  http://patchew.org/api/v1/projects/12/messages/20260219014335.9061-2-csander@purestorage.com/mbox/

  Re: futex+io_uring: futex_q::task can maybe be dangling (but is not

  [PATCH] io_uring: always arm linked timeouts prior to issue

  linux/fs/ext4/fsync.c at master · torvalds/linux - GitHub

  Page Cache - 리눅스 커널 정리 /with MINZKN

  WARNING in ext4_write_inode - Google Groups

  Linux write 系统调用源码分析（Linux-6.6.46） - jklincn

  https://www.syzkaller.appspot.com/text?tag=CrashReport&x=15dffe98580000

  https://www.syzkaller.appspot.com/text?tag=CrashReport&x=10ca3002580000

  [v6.1] possible deadlock in ext4_writepages - Google Groups

  [moderation] [mm?] [fs?] KCSAN - Google Groups

  [v11] ext4: keep disksize grow blocked on failed zeroed EOF writeback

  linux/fs/overlayfs/copy_up.c at master · torvalds/linux - GitHub

  [PATCH AUTOSEL 6.11 222/244] ovl: fsync after metadata copy-up

  delayed-ref.h source code [linux/fs/btrfs/delayed-ref.h] - Codebrowser

  Btrfs 파일시스템 - 리눅스 커널 정리 /with MINZKN

  fs/btrfs/delayed-ref.h · v2.6.33-rc7 - Explore projects

  fs/btrfs/delayed-ref.h - kernel/bcm - Git at Google

  bcm-public - kernel - fs - btrfs - delayed-ref.c - GitLab

  fs/btrfs/delayed-ref.c - kernel/msm.git - Android GoogleSource

  fs/btrfs/delayed-ref.c · passt-staging-next · Luis Gerhorst / linux · GitLab

  fs/btrfs/delayed-ref.h - kernel/msm - Git at Google

  fs/btrfs/disk-io.c - kernel/msm.git - Android GoogleSource

  fs/btrfs/delayed-ref.h - pub/scm/linux/kernel/git/namhyung/linux-perf

  cancel.c « io_uring - drm/drm-misc - Kernel DRM miscellaneous

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  Diff - kernel/common - Git at Google - Android GoogleSource

  OverlayFS - 리눅스 커널 정리 /with MINZKN

  fs/overlayfs/copy_up.c - kernel/common.git - Git at Google

  OverlayFS - Linux Kernel Internals

  copy_up.c « overlayfs « fs - drm-misc - Kernel DRM miscellaneous

  fs/overlayfs/copy_up.c - pub/scm/linux/kernel/git/tytso/ext4

  fs/overlayfs/copy_up.c · android-wear-8.0.0_r0.4 - FAU Gitlab

  [PATCH 4/6 v6] overlay filesystem prototype - Linux-Kernel Archive

  [syzbot] [cgroups?] [mm?] [ntfs3?] KASAN - Google Groups

  WireGuard for the Linux kernel - ZX2C4 Git Repository

  Memory Management APIs - The Linux Kernel documentation

  mm/memory.c - kernel/msm - Git at Google - Android GoogleSource

  Memory Management APIs — The Linux Kernel documentation

  mm/memory.c - kernel/common - Git at Google

  [syzbot] [crypto?] KASAN: slab-use-after-free Read ... - Google Groups

  [PATCH] mm/userfaultfd: Fix release hang over concurrent GUP

  [RFC PATCH 00/15] io_uring: thread identity handoff for blocking

  Latest Microsoft Vulnerabilities - Feedly

  Package "linux-hwe-7.0" (noble 24.04) - UbuntuUpdates

  syzbot

  https://lore.gnuweeb.org/io-uring/20261030050319.1448530-3-sim@shangen.org/raw

  ChangeLog - Debian Package Tracker

  Package "linux-nvidia-tegra" (noble 24.04) - UbuntuUpdates

  ChangeLog-7.3.5 - The Linux Kernel Archives

  Package "linux-source-6.8.0" (noble 24.04) - UbuntuUpdates

  [PATCHSET v2] Cancel requests at ring close time

  [3/3] Enable config option CONFIG_PCIE_EDR - Patchwork - OzLabs

  [ubuntu/focal-proposed] linux-oracle-5.15 5.15.0-1006.8~20.04.1

  docker.io/crawlabteam/crawlab:0.6.3-dev - Trivy镜像安全扫描结果

  May 2025 - Kernel - mailweb.openeuler.org

  INFO: task hung in pipe_write (2) - syzbot

  [PATCH 16/43] io_uring/cancel: don't forget that the work was

  [meta-yocto,05/05] yocto-bsps: update to v7.2.15 - Patchwork

  Package "linux-modules-7.0.0-57-generic" - UbuntuUpdates

  Package "linux" (resolute 26.04) - UbuntuUpdates

  Changelog in Linux kernel 7.2.14 - OpenNET

  https://patchwork.yoctoproject.org/project/oe-core/patch/20261116212211.4068570-3-bruce.ashfield@gmail.com/mbox/

  https://patchwork.yoctoproject.org/project/oe-core/patch/095d819ffcd7bc51ef49b5c781c51e9e67c7087e.1797898656.git.yoann.congal@smile.fr/mbox/

  e0b54613aabeb8e9da597f23b9

  release 5.10.0-217.0.0-kernel-AtomGit - GitCode

  [02/10] linux-yocto/5.15: update to v5.15.12 - Patchwork

  NACK/Cmnt: [PATCH 3/3] Enable config option CONFIG_PCIE_EDR

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  5.15.11-rc1 review | Patchew

  [PATCH 1/3] btrfs: detach failed sprout device from transaction

  BUG: unable to handle kernel paging request in ... - syzbot

  ChangeLog-5.15.87 - The Linux Kernel Archives

  Diff - kernel/common - Git at Google - Android GoogleSource

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  ChangeLog-5.10.163 - The Linux Kernel Archives

  Memorizer - Fierce Lab

  https://mirrors.edge.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.4.229

  vm-stuff/pkvm-src/include/linux/cgroup.h

  [PATCH kernel4.19 v3 00/22] support psi feature for kernel 4.19

  [syzbot] possible deadlock in p9_write_work - Google Groups

  INFO: task hung in __generic_file_fsync (2) - Google Groups

  fs/read_write.c - kernel/common - Git at Google

  read_write.c source code [linux/fs/read_write.c] - Codebrowser

  read_write.c « fs - drm-misc - Kernel DRM miscellaneous fixes and

  May 2025 - Kernel - mailweb.openeuler.org

  - Kernel - mailweb.openeuler.org

  Changelog in Linux kernel 6.18.60 - OpenNET

  include/linux/cgroup.h - kernel/common.git - Git at Google

  Badges - Systems Research Artifacts

  Badges - Systems Research Artifacts

  Artifact Evaluation Track - ICPE 2027

  Artifact Evaluation Track - ICPE 2026 - SPEC.org

  ReCodeAgent/STATUS.md at main · Intelligent-CAT-Lab ... - GitHub

  io_uring_register(2) - Linux manual page - man7.org

  Reliable cancelation or wait for completion of specified sqe #608

  liburing/man/io_uring_register.2 at master · axboe/liburing - GitHub

  io_uring_prep_cancel(3) - Linux manual page - man7.org

  io_uring_prep_pipe in liburing_rs - Rust - Docs.rs

  io_uring_register(2) — liburing-dev — Debian unstable

  RPM Search

  Linux manual pages: directory by project - man7.org

  Linux manual pages: alphabetic list of all pages - man7.org

  January 2023 - openSUSE ARM

  [PATCH openEuler-5.10 01/59] psi: support psi under cgroup v1

  Diff - kernel/msm - Git at Google - Android GoogleSource

  Diff - kernel/msm.git - Git at Google - Android GoogleSource

  fs/read_write.c - kernel/common - Git at Google

  [syzbot] [bcachefs?] INFO: task hung in bchfs_fallocate (2)

  copy_file_range: limit size if in compat mode - wireguard-linux

  git.odroid Code Review - linux.git/blob - fs/read_write.c

  include/linux/fs.h - kernel/common - Git at Google

  Tg crashes on Linux on update 2025-01-04 reporting "FATAL - GitHub

  Linux I/O 栈与零拷贝技术全揭秘 - Andy Pan

  INFO: task hung in bch2_mark_pagecache_reserved (3) - syzbot

  Merge tag 'io_uring-6.2-2022-12-29' of git://git.kernel.dk/linux - drm




생각
