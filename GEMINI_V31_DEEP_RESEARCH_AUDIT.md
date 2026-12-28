meta_ext v3.1 (Linux 7.4.0, 1,772 LOC) SOSP '27 PC·AE 교차 포렌식 감사 보고서

meta_ext v3.1(커밋 85d3cc1, Linux 7.4.0-meta_ext+ 1,772 삽입 LOC)에 대한 SOSP '27 프로그램 위원회(PC) 및 아티팩트 평가(AE) 교차 포렌식 감사 결과, 현재 상태의 모의 판정은 Borderline (하향 경향 — Weak Reject ~ Borderline 경계, AE 기준 Reject / Major Revision Required)이며 Best Paper Award에는 미도달한다. v2.1 감사 이후 반영·실측된 구조적 진전—Ablation B 23.02배 우선순위 역전 실증, Ablation A 3.02배 교차 컨텍스트 과금 입증, AppAware-CompactionShield 272.59배(531.55 TPS) 회복, SyncShield 6.08배 방어, dm-log-writes 1,000/1,000 크래시 복구 및 600 ms 유휴 RPO 검증, 그리고 #15 lockdep 커널 0-splat—은 본 시스템의 핵심 아이디어와 엔지니어링 잠재력이 SOSP Accept 본선권에 근접했음을 보여 준다.

그러나 42개 커널 패치 파일 전문, 원시 JSON 3개 배치(#10, #11, #12, #15), 그리고 논문 PDF 본문·표·도식을 라인 및 바이트 단위로 교차 대조한 결과, 커널 동시성·락·메모리 버그 5개군(K1–K5)과 과금·우회·BPF 정책 결함 4개군(A1–A4) 등 총 9개 P0 코드 결함군, 그리고 논문·원시 JSON·패치 간 12건의 과학적·통계적·서술 모순(M1–M12)이 잔존한다. 특히 io_uring 취소 경로의 uring_lock 미보유 호출 및 조기 break에 의한 잔여 타이머 누락·UAF, mm/memory.c의 FAULT_FLAG_RETRY_NOWAIT 계약 위반, ext4_inode_info SLUB 미초기화, 슬롯 해시 테이블의 20,000 사이클 톰스톤 99.8% 포화 및 LIFO ABA 교차 테넌트 오염, Btrfs의 물리 디스크 전체 쓰기량(93.65 MiB)을 +30.8% 초과하는 허위 과금(122.51 MiB), 그리고 원시 JSON 내 WearBudget Tier B 337.34 TPS 퇴행의 본문 누락과 n=1 파레토 우위 주장의 n=3 신뢰구간 역전은 현 상태에서 심사 통과를 가로막는 결정적 결함이다. 또한 첨부 자료에 6종 BPF 정책 C 소스(1,410 LOC)와 구 v2 원시 JSON이 포함되어 있지 않아, BPF 정책 내부 구현의 라인 단위 감사는 불가능하며 원시 JSON 텔레메트리와 커널 인터페이스(meta_ext.h/meta_ext.c)를 통해 역추적한 한계가 존재한다.

이 보고서는 (1) SOSP '27 최종 모의 판정과 Best Paper 격차 분석, (2) 패치·BPF·원시 JSON·논문 간 잔여 결함의 라인·수치 단위 적발, (3) 현재 보유한 Raspberry Pi 5 + Linux 7.4 환경에서 IDE 에이전트에 즉시 지시해 수정·재검증할 수 있는 P0/P1 액션 리스트, (4) 로컬 단일 microSD에서는 물리적으로 불가능하며 외부 CloudLab 서버가 필수인 잔여 항목을 엄격히 분리해 제시한다.

1. 최종 판정: SOSP '27 모의 심사 및 Best Paper 도달 평가

SOSP '27 프로그램 위원회(PC)와 Linux 커널·스토리지 트랙의 엄격한 정확성·재현성 기준을 적용하면, 현재 v3.1 원고와 패치는 "문제 정의와 설계 아이디어는 Accept급이나, 프로덕션 커널 버그와 실험·원고 정합성 붕괴로 인해 현재 상태로 제출할 경우 탈락 가능성이 높은 Borderline (Weak Reject ~ Borderline 경계)"에 머문다.

평가 축 (SOSP PC / AE)	현재 등급	핵심 강점 (v3.1 인정 성과)	치명적 감점 요인 (현 단계 블로커)
문제 정의 및 참신성	Strong Accept	Shared-Metadata Isolation Trilemma 정립; Linux 7.4 blk-iocost + flushiops 한계 실증; sched_ext/cache_ext 계보의 4-FS struct_ops 추상화	G_coal 지역성 힌트가 자체 Ablation C에서 역효과(+1.3%)를 내는데도 핵심 기법으로 유지됨
커널 안전성 및 동시성	Weak Reject	CONFIG_PROVE_LOCKING=y #15 커널 7개 경로 0-splat; v2.1의 4대 락 버그 실제 포착·수정	io_uring 취소 시 uring_lock 미보유·조기 break UAF; FAULT_FLAG_RETRY_NOWAIT 이중 언락; ext4_inode_info SLUB 미초기화; 해시 톰스톤 99.8% 포화 및 LIFO ABA
과금 정확성 및 보안 격리	Weak Reject	AppAware 272.59배, SyncShield 6.08배, ZeroXattr 3.03배, dm-log-writes 1,000/1,000 복구	Btrfs 256 KiB 하드코딩(+30.8% 물리량 초과 허위 과금); kworker 조상 상속 우회; sync(2)·fremovexattr(2)·io_uring RWF_DSYNC/비-cwd 우회; ovl_setattr 100% 오탐
평가 엄밀성 및 통계 신뢰도	Reject / Borderline	Ablation A(3.02배), B(23.02배), D(핫스왑) 설계 의도 우수; Docker overlay2 및 etcd 3.5.16 실전 워크로드 포함	WearBudget Tier B(337.34 TPS) 선택적 누락; n=1 파레토 우위 주장이 자체 n=3 CI(470.42 vs 480.32)와 충돌; 6개 커널 빌드 결과 혼용
원고·도식·AE 일관성	Reject	audit_numbers.py 2진 단위 검증 시도	12건의 심각한 텍스트·표·도식 불일치(Table 9 구버전 v2 수치, Fig 4 798 LOC·-EAGAIN, Abstract lockdep 핫스왑 허위 기재, BPF 6종 C 소스 미첨부)
하드웨어 일반화 범위	Borderline	단일 microSD 엣지 게이트웨이(Home Assistant/자동차 eMMC) 맥락 설득력 높음	4코어 RPi 5 단일 microSD + /dev/zram0 검증에 국한되어 멀티코어 PCIe Gen4 NVMe·다중 디스크 일반화 미증명

Best Paper Award 도달 여부는 현재 시점에서 명확히 불가다. SOSP Best Paper 수준을 충족하려면 (1) 업스트림 커널 메인테이너의 코드 리뷰를 견딜 수 있는 동시성·메모리·ABI 완성도, (2) 단일 최종 커밋에서 100% 재현되는 모순 없는 실험과 통계적 유의성, (3) 엣지 microSD(wrandiops=735, flushiops=218)뿐 아니라 데이터센터급 멀티코어 x86_64 PCIe Gen4 NVMe 및 다중 물리 디스크 환경에서의 보편적 확장성 입증이 동시에 뒷받침되어야 한다. 현실적인 등급 상승 경로는 명확히 이원화된다. 3장(로컬 RPi 5 즉시 수정 P0/P1)을 모두 완결하고 단일 최종 커밋에서 전체 표·그림·원시 JSON을 재통합하면 SOSP '27 안정권 Accept에 진입할 수 있다. 여기에 4장(CloudLab 멀티코어 NVMe + 2nd 물리 디스크 + 12시간 소크 + xfstests/syzkaller)을 추가 완수할 때 비로소 Strong Accept 및 Best Paper Award 후보군에 도달한다.

2. 코드·커널·BPF·데이터 잔여 결함 교차 포렌식 감사

첨부된 1,772 삽입 LOC(+1,772 / -15, 42개 파일) 패치, 원시 JSON, 그리고 논문 PDF를 교차 감사한 결과, 커널 안전성, 과금·우회·정책, 논문·데이터 일관성 세 영역에서 리뷰어 즉사 반론이 될 구체적 결함들이 확인되었다.

2.1 커널 동시성·락 안전성·메모리 버그 (P0, K1–K5)

결함 K1 (io_uring/cancel.c:125, io_uring/io_uring.c:1586-1671): io_uring 취소 경로의 3중 치명 결함 (uring_lock 미보유, 조기 break UAF, 플래그 오취소). 첫째, meta_ext_uring_cancel_one()(io_uring/io_uring.c:1669)은 타이머 취소 후 io_req_defer_failed(req, -ECANCELED)를 직접 호출한다. 그러나 Linux 업스트림 io_req_defer_failed()는 __must_hold(&ctx->uring_lock) 및 lockdep_assert_held(&ctx->uring_lock)를 요구한다. io_try_cancel()(io_uring/cancel.c:125)은 IO_URING_F_UNLOCKED가 설정된 io-wq 비동기 취소(IOSQE_ASYNC) 경로에서 ctx->uring_lock 없이 호출될 수 있으므로, 이 호출은 lockdep 어서션 실패와 CQ 링 경합 손상을 초래한다. v3.1 #15 테스트가 이를 포착하지 못한 이유는 인라인 동기 ASYNC_CANCEL만 제출하여 호출자가 uring_lock을 보유한 경로만 실행했기 때문이다. 둘째, meta_ext_uring_cancel_all()(io_uring/io_uring.c:1586-1620)의 루프에는 잔여 타이머를 누락하는 조기 탈출 버그가 존재한다. 리스트 선두 항목이 이미 META_TMR_FIRED 상태일 때 else 분기가 해당 항목을 언링크하고 mt = NULL;로 설정한 직후, 락 해제 다음 줄의 if (!mt) break;(1611–1612행)가 리스트가 비어 있지 않은데도 루프 전체를 즉시 종료해 버린다. 리스트에 [FIRED, ARMED] 순서로 타이머가 존재하면 뒤따르는 ARMED 타이머가 취소되지 않은 채 링이 해제되어 Use-After-Free 또는 링 종료 행(hang)으로 이어진다. 셋째, meta_ext_uring_cancel_one()(io_uring/io_uring.c:1647-1649)은 업스트림 io_cancel_req_match()를 무시하고 (cd->flags & IORING_ASYNC_CANCEL_ALL)이면 무조건 첫 타이머를 취소한다. 이로 인해 IORING_ASYNC_CANCEL_ALL | IORING_ASYNC_CANCEL_FD가 전혀 다른 파일 디스크립터의 요청을 파괴하며, 단일 IORING_ASYNC_CANCEL_FD 호출은 user_data == cd->data(0)와 오비교되어 무관한 요청을 취소할 수 있다.

결함 K2 (mm/memory.c:4318-4338, mm/memory.c:6238-6258): FAULT_FLAG_RETRY_NOWAIT 계약 위반에 의한 이중 mmap_lock 해제 및 슬립 크래시. wp_page_shared()와 do_shared_fault()의 프리-어드미션 훅은 (vmf->flags & FAULT_FLAG_ALLOW_RETRY)만 검사한 뒤 release_fault_lock(vmf)와 __meta_ext_pre_admit_sleep()을 실행하고 VM_FAULT_RETRY를 반환한다. 그러나 Linux MM 규약상 FAULT_FLAG_RETRY_NOWAIT가 함께 설정된 경우(FOLL_NOWAIT 기반 get_user_pages, KVM, io_uring 비동기 폴트 등), 핸들러는 절대 슬립하거나 mmap_lock을 해제하지 않은 채 VM_FAULT_RETRY를 반환해야 한다. !(vmf->flags & FAULT_FLAG_RETRY_NOWAIT) 가드가 누락되어, 호출자가 여전히 mmap_lock을 보유 중이라고 가정하고 언락할 때 이중 언락 패닉이 발생한다. 또한 슬립 중 SIGKILL이나 GUP 중단으로 폴트가 재시도되지 않으면 current->meta_ext_fault_retried = 1이 태스크에 잔류해 후속 무관한 페이지 폴트의 어드미션을 누락시킨다.

결함 K3 (fs/ext4/ext4.h:1075-1076, fs/ext4/super.c, fs/namei.c:4486, 5136): SLUB 생성자 캐시 미초기화로 인한 ext4_inode_info 오염 및 locality_hint 누수. 패치는 struct ext4_inode_info에 u8 i_meta_rpo_pending과 u8 i_meta_coal_pinned를 추가했으나, ext4_alloc_inode()나 init_once()(fs/ext4/super.c) 어디에서도 두 필드를 0으로 초기화하지 않는다. ext4_inode_cachep는 init_once 생성자를 사용하는 SLUB 캐시이므로 객체 재사용 시 자동 0-초기화되지 않는다. 더구나 i_meta_coal_pinned는 __ext4_new_inode()에서 1로 설정된 뒤 패치 전체에서 0으로 초기화되는 코드가 전혀 없으며, i_meta_rpo_pending 역시 rename()을 거치지 않은 파일에서는 해제되지 않는다. 결과적으로 최초 할당 시 미초기화 쓰레기값(CONFIG_KMSAN 결함)을 읽거나, 배경 테넌트 아이노드 축출 후 슬랩을 재사용한 Priority-0 SQLite WAL 아이노드가 i_meta_coal_pinned = 1 또는 i_meta_rpo_pending = 1을 오염 상속받아 배경 블록 그룹(G_coal)에 데이터 익스텐트가 강제 배치되거나 불필요한 jbd2_journal_inode_ranged_write(0, LLONG_MAX)를 유발한다. 유사하게 lookup_open()(4486행)과 filename_create()(5136행)가 설정한 current->meta_ext_locality_hint 역시 __ext4_new_inode()에서만 해제되므로, 기존 파일에 대한 open(O_TRUNC)·open(O_CREAT) 실패·비-ext4 마운트 경로에서 태스크에 힌트가 잔류해 후속 파일 생성을 오염시킨다.

결함 K4 (fs/ext4/fsync.c:150-164, fs/ext4/super.c:803-810, fs/sync.c:194): Tier B 유휴 RPO 워치독의 데드라인 밀림, fsfreeze/RO 리마운트 레이스, 및 overlay2 무력화. ext4_sync_file()은 억제 발생 시 mod_delayed_work(system_wq, &sbi->s_meta_rpo_work, msecs_to_jiffies(500))를 호출한다. 첫째, 500 ms가 커널에 하드코딩되어 BPF 정책의 rpo_ms 설정값과 괴리된다. 둘째, mod_delayed_work()는 이미 예약된 워치독 마감 시간을 매 호출마다 500 ms 뒤로 계속 연장하므로, 테넌트 A가 억제 후 유휴 상태에 들어가도 동일 슈퍼블록의 타 테넌트 B가 400 ms 간격으로 억제를 반복하면 A의 미커밋 데이터가 rpo_ms 상한을 무기한 초과한다. 최초 마감 시점을 지키려면 queue_delayed_work()를 사용해야 한다. 셋째, ext4_meta_rpo_work_fn()은 sb_rdonly(sbi->s_sb), ext4_forced_shutdown(), is_journal_aborted()를 검사하지 않으며, ext4_reconfigure()(읽기 전용 리마운트)와 ext4_freeze()에서 s_meta_rpo_work를 취소하지 않아 fsfreeze 중 jbd2_journal_force_commit() 호출로 데드락이 발생할 수 있다. 넷째, fs/sync.c:194가 inode->i_sb->s_magic != EXT4_SUPER_MAGIC이면 무조건 META_FL_RPO_UNSUPPORTED를 세우므로, Docker overlay2(상위 레이어가 ext4여도 s_magic == OVERLAYFS_SUPER_MAGIC) 내부에서는 Tier B가 원천 차단된다.

결함 K5 (kernel/bpf/meta_ext.c: meta_ext_ht_lookup_lockless, meta_ext_slot_for_cgid, meta_ext_slot_free_cgid, meta_ext_current_slot_and_cgid, slot_bind_store/show): 슬롯 해시 테이블의 톰스톤 99.8% 영구 포화, LIFO ABA 교차 테넌트 상속, kworker 조상 상속 우회. meta_ext_ht_slot[8192]는 삭제 시 0xFFFF 톰스톤을 남기지만 재해싱이나 톰스톤 압축 로직이 전혀 없다. 실제 커널의 hash_64(cgid, 13)으로 시뮬레이션한 결과, 단 10,000회의 임시 cgroup 생성·삭제(v3.1 테스트 규모)만으로 해시 테이블의 95.0%(7,779/8,192)가 톰스톤으로 뒤덮이고 평균 미스 프로브 길이가 1.00에서 16.71로 폭증하며, 20,000회에 도달하면 99.8%(8,176/8,192, 빈 버킷 0개)가 포화되어 미스 룩업의 100.0%가 매 조상 레벨마다 32회 atomic_read 상한을 소진한다. 여기에 더해 meta_ext_free_stack이 RCU 유예 기간이나 세대 번호(generation) 없는 단순 LIFO 스택이고, struct meta_qos_ops에 slot_release(u16 slot) 콜백이 부재하다. 따라서 사망한 악성 테넌트 A가 반납한 슬롯(예: slot 42)을 직후 신규 컨테이너 B가 즉시 재할당받으면, (1) 아직 jbd2 체크포인트 리스트에 남아 있던 jh->b_meta_slots[] = 42의 HOME_WB 비용이 B에게 오과금되고, (2) BPF 맵 tenant_cfg_slots[42]/tenant_state_slots[42]에 잔류한 A의 쿼터·토큰 부채·RPO_OPTIN 비트를 B가 그대로 상속받는 ABA 격리 파괴가 발생한다. 아울러 fs/ext4/inode.c:2989-2990 및 4612가 wbc->wb->blkcg_css->cgroup의 리프 cgroup_id를 current->meta_ext_wbc_cgid에 직접 대입하고, meta_ext_current_slot_and_cgid()와 meta_ext_current_cgid()가 meta_ext_wbc_cgid != 0이면 조상 탐색을 건너뛰고 즉시 리프 cgid를 반환하므로, 자식 cgroup이 delalloc kworker 쓰기백(및 쓰기백 중 초기화되는 ext4_rsv_work) 경로로 부모 쿼터를 우회하는 구멍이 열려 있다. 마지막으로 slot_bind_store()/slot_bind_show()의 전역 변수 last_bound_cgid/last_bound_slot은 락 없이 공유되어 다중 meta_ext_ctl 호출 시 슬롯 ID 반환 레이스를 일으킨다.

2.2 과금 어댑터·정책·우회 경로 허점 (P0/P1, A1–A4)

결함 A1 (fs/btrfs/tree-log.c:3485-3496, fs/btrfs/transaction.c:2644-2654, fs/btrfs/delayed-ref.c:1149-1154): Btrfs 256 KiB 하드코딩에 의한 물리 쓰기량 +30.8% 초과 허위 과금. btrfs_sync_log()는 실제 기록된 트리 로그 바이트를 계측하지 않고 u64 lbytes = (u64)fs_info->nodesize * 16ULL;—표준 16 KiB 노드 크기에서 무조건 256 KiB—을 하드코딩해 charge_dirty와 charge_commit에 동시 투입하고 commit_ns에는 0을 전달한다. 이 결함은 원시 JSON(exp_meta_ext_v3_0_all_gates.json → gate_v2_4fs.btrfs)에서 물리적 모순으로 드러난다. 해당 20초 실행에서 디스크 전체가 쓴 물리 쓰기 총량(SQLite + 배경 + 데이터 + 메타데이터 전부 합산)은 93.65 MiB(98.20 MB)였는데, meta_ext는 배경 메타데이터만으로 bg_dirty_bytes = 121,733,120 B(116.09 MiB) 및 bg_committed_bytes = 128,457,113 B(122.51 MiB)를 보고했다. 즉 디스크 전체 쓰기량보다 +30.8% 더 많은 배경 메타데이터를 과금한 셈이다(233 bg_ops × 2 fsync × 256 KiB = 116.50 MiB). 게다가 논문 §4.3은 이를 검증 없이 인용하면서 10진수 MB(121.73 MB / 128.46 MB)를 2진수 "121.7 MiB dirty / 128.5 MiB settled"로 오기하여, §4에서 내세운 audit_numbers.py 0.00% 2진 IEC 단위 검증 주장과도 정면 충돌한다. 아울러 Btrfs 3개 파일 모두 latest_dev만 검사하고 latest_dev->bdev != NULL을 확인하지 않아 멀티디바이스·시드·결손 볼륨 환경에서 NULL 역참조 위험이 남는다.

결함 A2 (fs/f2fs/file.c:434, 477-484, fs/f2fs/gc.c:1967): F2FS 롤포워드 tx_seq 충돌 및 백그라운드 f2fs_gc 루트 cgroup 오귀속. f2fs_do_sync_file()은 전역 카운터 get_nr_caches(sbi, F2FS_DIRTY_NODES)(모든 테넌트의 더티 노드 총합)를 읽어 커밋 크기로 삼고, tx_seq에 체크포인트와 동일한 cur_cp_version(F2FS_CKPT(sbi))를 전달한다. 체크포인트 사이 수십 번의 롤포워드 fsync()가 일어나는 동안 cur_cp_version은 증가하지 않으므로, 동일 tx_ring_map 슬롯에 반복 정산 충돌이 발생해 item1_f2fs_settlement의 settle_ratio가 1.74(bg_dirty_bytes 3.15 MB 대비 5.49 MB 과다 정산)로 부풀려졌다. 또한 fs/f2fs/gc.c:1967의 do_garbage_collect()는 백그라운드 GC 스레드(f2fs_gc-*) 컨텍스트에서 실행될 때 meta_ext_current_cgid()를 호출해 루트 cgroup(cgid=1)에 과금하므로, GC 비용의 테넌트 귀속이라는 목표를 충족하지 못한다.

결함 A3 (fs/open.c, fs/utimes.c, fs/xattr.c, fs/sync.c, io_uring/io_uring.c, fs/jbd2/transaction.c): 4대 우회 벡터·OverlayFS 100% 오탐·프로덕션 테스트 훅 잔존.

1. OverlayFS ovl_setattr 100% 오탐 및 xattr/truncate 누락: chmod_common(), chown_common(), vfs_utimes()는 s_magic == OVERLAYFS_SUPER_MAGIC만으로 META_FL_OVL_COPYUP을 부여해 이미 upper 레이어에 복사된 파일에도 영구적으로 copy-up 플래그를 부과한다. 원시 JSON에서도 120개 파일에 chmod+utime을 수행한 item4_ovl_setattr_copyup의 카운터가 120이 아닌 240(lockdep 50파일 테스트에서는 100)으로 정확히 2배 부풀려졌다. 반대로 실제 copy-up을 일으키는 setxattr/removexattr/truncate에는 META_FL_OVL_COPYUP이 빠져 있다.

2. sync(2)·fremovexattr(2)·linkat(2) 완전 우회: fs/sync.c는 syncfs(2)만 계측하고 호스트 전체 슈퍼블록을 플러시하는 ksys_sync()(sync(2))를 계측하지 않아 SyncShield를 1줄 시스템콜로 무력화할 수 있다. fs/xattr.c의 file_removexattr()(fremovexattr(2))와 fs/namei.c의 do_linkat()(linkat(2))도 프리-어드미션 훅이 누락되었다.

3. io_uring RWF_DSYNC 미검사·cwd 경로 우회·dmabuf_map 유니온 위험: meta_ext_uring_admit()(io_uring/io_uring.c:1696)은 IORING_OP_WRITE*에서 req->file->f_flags만 확인하고 SQE별 RWF_SYNC | RWF_DSYNC 플래그를 확인하지 않는다. 또한 경로 오프코드(OPENAT/UNLINKAT/RENAMEAT/MKDIRAT)에서 meta_ext_uring_path_sb()(io_uring/io_uring.c:1622-1634)가 current->fs->pwd만 조회하므로, cwd가 tmpfs인 프로세스가 절대경로나 dirfd로 플래시 파티션을 조작하면 어드미션을 100% 우회하며, path_put(&pwd) 직후 참조가 해제된(unpinned) sb 포인터를 반환하는 잠재적 UAF까지 내포한다. io_kiocb의 union { dmabuf_map; meta_timer; } 역시 REQ_F_DMABUF 체크 없이 덮어쓸 위험이 있다.

4. 프로덕션 커널 내 msleep() 테스트 훅 잔존: jbd2_journal_dirty_metadata()(fs/jbd2/transaction.c:1710-1712)에 Ablation B용 msleep(meta_ext_post_entry_ms)와 /sys/kernel/meta_ext/post_entry_test가 Kconfig 가드 없이 프로덕션 커널에 컴파일되어 있다.

결함 A4 (BPF prov_outstanding_end 영구 미환급 및 v3.0 WearBudget Tier B 337.34 TPS 폭주). delalloc_4000_reconciliation 원시 JSON에서 committed(2,360,374) + ckpt_home(1,105,920) + prov_outstanding_end(636,874) = 4,103,168 B의 바이트 항등식이 0바이트 오차로 성립한다. 즉 1.184배 초과 차감분(전체 차감액의 15.5%, 물리 메타데이터 대비 +18.4%) 전액은 정산 완료 후에도 환급되지 않고 영구 잔류하는 가과금(prov_outstanding)이다. 반대로 v3_pareto_and_autotailguard JSON의 meta_ext_wearbudget_B는 v3.0 정산 도입 이후 배경 bg_ops_s가 269.5 ops/s(비보호 109.9 ops/s의 2.45배)로 폭주했고, 그 여파로 SQLite가 337.34 TPS(io.max wiops=4 436.66 TPS 대비 -22.75% 열위)로 추락했다. BPF bpf_wearbudget 소스 파일이 첨부되지 않아 정확한 내부 수식은 미확인이나, 원시 텔레메트리상 RPO 억제 경로에서 배경 처리량 상한/토큰 차감이 v3.0 정산 모델과 맞지 않는 정책 결함이 명확하다.

위 진단 그래프에서 확인되듯, v3.1의 10,000-cgroup 테스트는 해시 테이블이 붕괴하기 직전의 임계 지점(95.0% 톰스톤, 빈 버킷 397개 잔존)에서 정확히 멈추었기 때문에 slot_alloc_fail = 0을 통과했을 뿐이며, 20,000 사이클을 넘기는 순간 탐색 성능과 미스 비용이 구조적으로 무너진다. 또한 4,000-파일 delalloc 정산의 1.184배 비율은 물리적 반올림 오차가 아니라 전액 영구 미환급 가과금의 결과임이 바이트 합산으로 확인된다.

2.3 논문·원시 JSON·패치 간 12대 수치·API·도식 모순 (리뷰어 즉사 포인트, M1–M12)

원고 본문·표·도식과 원시 실측 JSON 사이에서 적발된 핵심 과학적 모순 3축(n=3 신뢰구간 vs n=1 파레토 우위 주장 및 WearBudget Tier B 누락, Btrfs 물리 쓰기량 초과 과금, 4-FS 구버전 표와 신버전 본문 혼재)은 아래 대조 차트에서 명확히 드러난다.

SOSP PC 심사에서 리뷰어들이 가장 먼저 문제 삼는 영역은 "원고의 핵심 승리 주장이 저자 자신의 원시 데이터나 다른 문단과 충돌하는 지점"이다. 위 3대 실측 모순을 포함해 패치·원시 JSON·논문 간에서 적발된 12건의 전체 불일치 원장은 다음과 같다.

번호	분류	논문 위치 및 주장	실제 패치 / 원시 JSON 근거	리뷰어 공격 치명도
M1	선택적 누락	§4.2: v3_pareto_and_autotailguard에서 TailGuard·ElasticFair·AutoTailGuard만 인용하고 Tier B는 구 45s 표(577.79 TPS) 참조	동일 JSON 블록(#10)의 meta_ext_wearbudget_B는 337.34 TPS(-22.75% vs wiops=4), bg_ops_s=269.5로 대폭 퇴행	치명 (AE/PC 신뢰성 즉사)
M2	통계 모순	Abstract·§4.2: io.max wiops=4 대비 "+12.8% 엄격 파레토 우위"	n=1 단일 20초 실행(492.77 vs 436.66). 바로 앞 문단의 n=3 95% CI에서는 TailGuard(470.42±58.77)가 wiops=4(480.32±55.35)보다 평균 열위이며 신뢰구간이 크게 겹침	치명 (통계적 기각 사유)
M3	6.8배 자가 모순	§1·§4.4·§5: M=4 공유 디렉터리 Tier A TBW -36.7%(52.66→33.33 KiB/op) 및 G_coal 성과 강조	§4.3 v4_ablation_c_gcoal(동일 M=4×250 공유 디렉터리): G_coal OFF -6.6%(48.30), G_coal ON -5.4%(48.92, OFF보다 +1.3% 악화)	치명 (기법 무효화·수치 충돌)
M4	구버전 표·도식	Table 9·Fig 8(c)·Fig 8 캡션: ext4 4.06x, XFS 2.20x, F2FS 6.13x, Btrfs 0.92x (-7.8% 퇴행)	§4.3 본문은 v3.0 Btrfs 1.06x(및 MB→MiB 오기)와 v3.1 F2FS 4.34x를 인용하면서 v3.0 ext4(2.52x, P99 -4.2%)·XFS(1.64x, 호스트 쓰기 +6.5%)는 미기재	치명 (버전 혼재·체리피킹 의심)
M5	Lockdep 허위 기재	Abstract: #15 lockdep 커널이 "live BPF_LINK_UPDATE hot-swaps"까지 0-splat 검증했다고 명시	item4_v31_lockdep_proof 7개 항목에 라이브 핫스왑 없음(6개 정책 로드만 수행); policy_hotswaps 카운터가 Ablation D·lockdep JSON 모두에서 미기록	치명 (과장/허위 검증 기재)
M6	동일 섹션 모순	Abstract·§4.1(p.8 우단): tmpfs 바이패스 28.2 ns/call (0.85%)	§1·§2.3·Fig 3(a)·§3.1·Fig 4·Table 3·§4.1(p.8 좌단)·§4.5·§7: 13.7 ns/call (0.17%) — 같은 페이지 §4.1 내에서 두 수치가 충돌	높음 (교정 부실 노출)
M7	구조체 크기 오기	Abstract·§1·§3.3: sizeof(struct journal_head) == 120 B	include/linux/journal-head.h:39 주석 및 §4.1 /proc/slabinfo: 128 B(스톡 120 B + u16[4] 8 B = 128 B, 128 B SLUB 내 0% 블로트)	높음 (커널 전문성 의심)
M8	구버전 도식	Fig 4 하단 바 798 LOC; Fig 4·5 io_uring (NONBLOCK -EAGAIN io-wq) 및 io-wq Sleep; Fig 4·6 jh->b_meta_cgid	실제 v3.1은 1,772 LOC, detached kmem_cache soft-hrtimer, jh->b_meta_slots[4]	높음 (v1/v2 그림 방치)
M9	API·반환값 오기	§3.1 meta_admit_ctx에 cgroup_slot 누락; charge_commit(..., u32 fl, u32 k) 표기; §3.2 -EIOCBQUEUED 반환	실제 meta_ext.h:76-97은 cgroup_slot 포함 및 charge_commit(..., u32 flushes_kind, u64 commit_ns); io_uring.c:1755는 IOU_ISSUE_SKIP_COMPLETE 반환	높음 (코드-원고 괴리)
M10	정책 수량 불일치	Abstract·§3.5·§7: 6종 정책 주장	§3.4("our three verifier-checked eBPF policies"), Table 2(3행, 663 LOC), Fig 4(3종)에 AutoTailGuard, AppAware, SyncShield 설계·LOC 전면 누락	높음 (설계 섹션 누락)
M11	LOC·훅·카운터 오차	§3.2 18개 pre-admit 지점; §3.5 16개 per-CPU 카운터; Table 4 VFS 529, ext4 192, 타 FS 108	실제 패치는 23개 pre-admit 지점, 18개 per-CPU 카운터; 실제 삽입 라인은 VFS/ovl/mm/uring 504(+미기재 3파일 10), ext4/jbd2 203, 타 FS 112(총합 +1,772 / -15)	중간 (AE 정밀 감사 감점)
M12	6개 빌드 혼용	논문 전체가 단일 v3.1 결과인 것처럼 서술	Linux 6.18(Table 10), 구 v2(Tables 6–9, Figs 1/3/7/8/9, n=3 CI), #10, #11, #12, #15 6개 빌드 결과 혼용; BPF 6종 C 소스(1,410 LOC) 및 v2 원시 JSON 미첨부	치명 (AE 재현성 실패)

3. 로컬(현 RPi 5 + Linux 7.4) 즉시 수정·검증 가능한 P0/P1 개선 액션 리스트

현재 보유한 Raspberry Pi 5(4코어 ARM Cortex-A76, 8 GiB RAM, 256 GiB microSD, Linux 7.4.0-meta_ext+) 환경만으로도 위의 P0 코드 결함 9개군과 P0/P1 재실험·논문·도식·AE 모순 10개 작업(총 19개 로컬 항목) 전부를 지금 즉시 수정하고 단일 최종 커밋에서 완결 검증할 수 있다. 아래 로드맵은 로컬 즉시 수정 범위(Accept 달성 관문)와 4장의 외부 CloudLab 필수 범위(Best Paper 달성 관문)의 분리를 정리한다.

IDE 코딩 에이전트에게 그대로 복사·지시할 수 있도록 커널·BPF 코드 수정(3.1절)과 로컬 재실험·논문·AE 패키징 수정(3.2절)을 파일명·함수명·목표 수치·통과 기준으로 명세한다.

3.1 P0 커널 및 BPF 코드 수정 액션

ID	우선순위	대상 파일 및 함수명	IDE 에이전트 지시 수정 내용	목표 수치 및 통과 기준 (Pass Gate)
P0-K1	P0	io_uring/io_uring.c: meta_ext_uring_cancel_all(), meta_ext_uring_cancel_one(), meta_ext_uring_admit(), meta_ext_uring_path_sb(); io_uring/cancel.c: io_try_cancel()	(1) cancel_one에서 io_req_defer_failed() 대신 io_req_task_queue_fail(req, -ECANCELED) 사용(락 독립 안전 완료) 및 io_cancel_req_match(mt->req, cd) 호출; CANCEL_ALL 시 전체 매칭 항목을 루프 취소하고 io_try_cancel에서 CANCEL_ALL이면 하위 취소 경로로 fall-through. (2) cancel_all에서 list_empty() 여부와 mt == NULL을 분리해 FIRED 분기에서 continue;로 잔여 ARMED 타이머 전수 소진(리스트가 완전히 빌 때만 break). (3) WRITE*에서 sqe->rw_flags의 RWF_SYNC | RWF_DSYNC 검사 및 !(req->flags & REQ_F_DMABUF) 가드 추가. (4) path_sb()에서 dirfd 해석(AT_FDCWD 외 fd 지원) 및 sb 참조 수명 보장(어드미션 조회 완료 후 path_put).	#final lockdep 커널에서 IOSQE_ASYNC 취소 100/100, CANCEL_FD | CANCEL_ALL 선택 취소 정확도 100%, [FIRED, ARMED] 동시 링 종료 레이스 200/200, cwd=/dev/shm 상태에서 flash OPENAT 우회 차단율 100%, dmesg_splat=0
P0-K2	P0	mm/memory.c: wp_page_shared(), do_shared_fault()	(1) 진입 조건에 && !(vmf->flags & FAULT_FLAG_RETRY_NOWAIT) 필수 추가. (2) 인라인 if (!meta_ext_backing_bdev(minode->i_sb)) 선행 체크로 tmpfs mmap 함수 호출 제거. (3) meta_ext_fault_retried를 시그널 중단 반환 경로에서도 즉시 클리어하여 후속 무관 폴트 누락 방지.	#final lockdep 커널에서 16스레드 MAP_SHARED msync+madvise+GUP(FOLL_NOWAIT) 스트레스(30초) lockdep_violations=0, dmesg_splat=0, mmap 페이싱 정상 동작
P0-K3	P0	fs/ext4/super.c: ext4_alloc_inode(), init_once(); fs/namei.c: lookup_open(), filena[span_15](start_span)[span_15](end_span)[span_17](start_span)[span_17](end_span)me_create()	(1) ext4_alloc_inode()에 ei->i_meta_rpo_pending = 0; ei->i_meta_coal_pinned = 0; 명시적 초기화 추가. (2) lookup_open()은 open_flag & O_CREAT일 때만 locality_hint 설정하고, 반환 전 current->meta_ext_locality_hint = 0; 정리하여 스테일 누수 원천 차단.	ext4 아이노드 10만 개 생성·삭제·재사용 후 Priority-0 SQLite 아이노드의 i_meta_coal_pinned == 0 및 i_meta_rpo_pending == 0 100% 검증
P0-K4	P0	fs/ext4/fsync.c: ext4_sync_file(); fs/ext4/super.c: ext4_meta_rpo_work_fn(), ext4_freeze(), ext4_reconfigure(); fs/syn[span_19](start_span)[span_19](end_span)c.c: vfs_fsync_range()	(1) mod_delayed_work()를 queue_delayed_work()로 교체해 최초 RPO 마감 시간 밀림 방지. (2) verdict 상위 비트(예: bit 41..51)로 정책의 rpo_ms를 전달받아 워치독 딜레이를 동적 설정(하드코딩 500 ms 제거). (3) ext4_meta_rpo_work_fn()에 !sb_rdonly(sb) && !ext4_forced_shutdown(sbi) && !is_journal_aborted(j) 가드 추가, ext4_freeze()/ext4_reconfigure()(RO)에서 cancel_delayed_work_sync(&sbi->s_meta_rpo_work) 호출. (4) fs/sync.c에서 ovl 하부 bdev가 ext4일 때 판단 보완(또는 비지원 범위를 논문에 명시).	다중 테넌트 동시 Tier B 실행 중 유휴 테넌트 A의 커밋 지연 ≤ rpo_ms + 100 ms 100% 보장; fsfreeze -f/-u 및 mount -o remount,ro 반복 50회 데드락·splat 0건
P0-K5	P0	kernel/bpf/meta_ext.c: meta_ext_ht_slot, meta_ext_slot_for_cgid(), meta_ext_slot_free_cgid(), meta_ext_current_slot_and_cgid(), slot_bind_store(), meta_qos_ops; fs/ext4/inode.c: ext4_do_writepages(), ext4_iomap_writepages()	(1) 톰스톤 압축/리해시: tombstone_count 추적 후 META_HT_SIZE / 4(2,048개) 도달 시 meta_ext_slot_lock 하에서 8,192 버킷 인플레이스 리빌드 구현. (2) LIFO ABA 제거: meta_ext_free_stack을 FIFO 링 큐 + RCU 지연 반납으로 교체하고 ops->slot_release(u16 slot) 콜백을 추가해 BPF tenant_cfg_slots[slot]/tenant_state_slots[slot] 즉시 초기화. (3) kworker 조상 상속 수정: ext4_do_writepages()/ext4_iomap_writepages()에서 wbc->wb->blkcg_css->cgroup를 받아 조상 설정 여부를 해석하는 헬퍼(meta_ext_resolve_ancestor_cgid(cgrp))로 meta_ext_wbc_cgid 기록. (4) slot_bind_store/show에 meta_ext_reg_lock 동기화 또는 per-fd 조회 적용.	30,000회 임시 cgroup 생성·삭제 후 tombstone_pct < 25%, 평균 미스 프로브 < 2.0, slot_alloc_fail = 0; 사망 cgroup 슬롯 재할당 시 신규 cgroup으로의 오과금·쿼터 상속 0건; 자식 cgroup delalloc 32 MiB 쓰기의 100%가 부모 cgroup에 귀속
P0-K6	P0	fs/btrfs/tree-log.c: btrfs_sync_log(); fs/btrfs/transaction.c; fs/btrfs/delayed-ref.c	(1) lbytes = nodesize * 16ULL 하드코딩 전면 삭제; btrfs_sync_log() 진입 전후 log_root_tree의 실제 기록된 로그 페이지/익스텐트 바이트와 실제 경과 시간 ktime_get_ns() - log_t0을 commit_ns로 전달. (2) 모든 Btrfs 훅에 latest_dev->bdev != NULL 체크 추가.	Btrfs 20초 4-FS 벤치마크에서 bg_committed_bytes <= total_host_disk_bytes(물리량 절대 초과 금지), settle_ratio 0.85–1.25 수렴, commit_ns > 0 실측
P0-K7	P0	fs/f2fs/file.c: f2fs_do_sync_file(); fs/f2fs/gc.c: do_garbage_collect()	(1) f2fs_do_sync_file()에서 체크포인트와 충돌하지 않도록 롤포워드 전용 단조 시퀀스 tseq = (cp_ver << 20) | (atomic64_inc_return(&sbi->meta_rf_seq) & 0xFFFFF)를 사용하고, f2fs_fsync_node_caches() 전후 해당 inode의 실제 플러시된 노드 페이지 수를 계측(전역 F2FS_DIRTY_NODES 오귀속 제거). (2) fs/f2fs/gc.c의 백그라운드 do_garbage_collect() 루트 오귀속을 희생 세그먼트 아이노드 귀속 또는 글로벌 웨어 버짓 전용 태그로 정립하고 논문에 정확히 명시.	F2FS 롤포워드 settle_ratio 0.90–1.20 수렴(기존 1.74 과다 정산 해소), tps_gain >= 3.5x, lockdep_violations=0
P0-K8	P0	fs/open.c: chmod_common(), chown_common(), vfs_truncate(); fs/utimes.c: vfs_utimes(); fs/xattr.c: file_removexattr(), filename_setxattr(); fs/namei.c: do_linkat(); fs/sync.c: ksys_sync(); fs/jbd2/transaction.c	(1) super_operations에 bool (*meta_needs_copyup)(struct dentry *dentry)(OverlayFS에서 !ovl_dentry_upper(dentry) 반환) 추가해 이미 upper인 파일의 META_FL_OVL_COPYUP 오탐 100% 제거, setxattr/truncate에도 동일 검사 적용. (2) ksys_sync(), file_removexattr(), do_linkat()에 프리-어드미션 게이트 추가. (3) jbd2_journal_dirty_metadata()의 meta_ext_post_entry_ms와 post_entry_test sysfs를 CONFIG_META_EXT_ABLATION_HOOK Kconfig로 분리하고 meta_ext.c 로그 버전을 정합화.	ovl_setattr 120파일(chmod+utime) 시 ovl_copyup_admitted_delta == 120(기존 240 오탐 제거); sync(2) DoS 공격 시 SQLite TPS ≥ 5배 방어; fremovexattr/linkat 우회 차단 100%
P0-K9	P0	BPF 정책 소스 (bpf_wearbudget.bpf.c, meta_ext_common.h, meta_ext_slot_helpers.h)	(1) WearBudget Tier B에서 rpo_suppress=1 반환 시에도 배경 쓰기 및 리네임 폭주를 억제하도록 최소 페이싱/토큰 차감 하한 보정(v3.0의 bg_ops_s=269.5, SQLite 337.34 TPS 퇴행 해결). (2) prov_outstanding에 대해 커밋 정산 완료 또는 유휴 타임아웃 시 미소진 가과금을 토큰 버킷에 환급하는 reconciliation 보완. (3) 6종 BPF 정책 모두에 slot_release 처리 반영.	20초 포화 실행에서 WearBudget Tier B SQLite TPS ≥ 480 TPS(기존 337.34 TPS 해결) 및 bg_ops_s 40–80 ops/s 유지; delalloc_4000 debit_to_phys_meta_ratio <= 1.05x

3.2 P0/P1 로컬 재실험·논문·도식·AE 패키징 수정 액션

ID	우선순위	대상 파일 / 섹션	IDE 에이전트 지시 수정 내용	목표 수치 및 통과 기준 (Pass Gate)
P0-E1	P0	단일 최종 커밋 재실험 스위트 (run_all_v32_unified.py)	P0-K1–K9 패치 적용 후 단일 프로덕션 커널 빌드(1개 버전)에서 논문 내 모든 표·그림(Tables 6–9, Figs 1, 3, 7, 8, 9, Pareto, 4-FS, Ablation A–D, Docker overlay2, etcd 3.5.16)을 일괄 재실행해 단일 JSON 세트로 고정(6개 빌드 혼용 종식).	모든 표·그림의 원시 JSON에 동일한 커널 버전 해시(git rev-parse HEAD) 기록; audit_numbers.py 0.00% 불일치 통과
P0-E2	P0	§4.2 Pareto 검증 스크립트 (v3_pareto_and_autotailguard)	n=1 단일 20초 실행을 폐기하고, n=5 인터리브드 30초 실행(95% CI, 웰치 t-검정 p-value 포함)으로 Unprotected, io.max wiops=4, io.max wiops=10, TailGuard, AutoTailGuard, WearBudget Tier A/B, ElasticFair 8종을 전부 보고(누락 0건).	TailGuard가 io.max wiops=4 대비 TPS·bg ops/s 모두에서 95% CI 비겹침(또는 p < 0.05)으로 우위 입증, 혹은 TPS 동등(p > 0.05) + bg ops/s 2배 + ZeroXattr 3배 우위로 정직하게 리프레이밍; WearBudget Tier B 수치 투명 공개
P0-E3	P0	#lockdep 검증 스크립트 (item4_v32_lockdep_proof)	CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y 빌드에서 기존 7개 경로에 더해 (8) 라이브 BPF_LINK_UPDATE 핫스왑(20회 연속, policy_hotswaps_delta == 20), (9) MAP_SHARED wp_page_shared/do_shared_fault 16스레드, (10) io_uring IOSQE_ASYNC 취소 + 링 종료 레이스, (11) ext4 fsfreeze/RO 리마운트, (12) XFS/Btrfs/ovl_open까지 12개 전 경로 통합 실행.	12개 전체 경로 dmesg_splat_count == 0, meta_ext_lockdep_violations == 0, policy_hotswaps_delta >= 20 원시 JSON 기록
P0-E4	P0	§4.3 Ablation C & §4.4 Open-Loop TBW (G_coal 진단)	§4.4의 -36.7%와 Ablation C의 -5.4%/-6.6% 6.8배 괴리 원인을 단일 커밋에서 재측정해 통일. G_coal이 단일 공유 디렉터리에서는 Orlov 지역성을 깨므로 다중 디렉터리(M=4 독립 디렉터리) 조건에서 재실험하고, 다중 디렉터리에서도 유의미한 TBW 절감(≥10%)이 없으면 G_coal을 커널 패치(ialloc.c/mballoc.c)에서 과감히 제거(LOC 감축 + 복잡도 제거).	§4.3과 §4.4 수치 100% 일치; G_coal 유지 시 G_coal ON < G_coal OFF 통계적 증명(≥10% 추가 절감), 미달 시 코드·논문에서 깔끔히 삭제
P0-E5	P0	§4.3 Table 9 & Fig 8(c) (4-FS 통합 갱신)	P0-K6(Btrfs) 및 P0-K7(F2FS) 수정 후 단일 프로덕션 커널에서 ext4, XFS, F2FS, Btrfs 4종을 동일 프로토콜(n=3, 20초)로 재측정해 Table 9, Fig 8(c), Fig 8 캡션, §4.3 본문을 단일 수치로 완전 일치시킴.	4개 FS 모두 TPS gain > 1.0x, bg_committed_bytes <= total_host_disk_bytes, Table 9·Fig 8(c)·본문 간 오차 0.00%
P1-M1	P1	논문 Fig 4, Fig 5, Fig 6 재생성	구버전 도식 전면 교체: Fig 4 하단 798 LOC → 실제 최종 LOC, Fig 4·5의 -EAGAIN io-wq Sleep → detached kmem_cache soft-hrtimer + io_tw_lock, Fig 4·6의 jh->b_meta_cgid → jh->b_meta_slots[4], Fig 4 캡션 (3)/(3) 오타 → (3)/(4) 수정, Fig 4 정책 박스에 6종 정책 전부 표기.	패치 구현과 도식 라벨 간 100% 1:1 일치 검증
P1-M2	P1	논문 §3.1, §3.2, §3.4, §3.5, Table 2, Table 4	(1) §3.1 코드 스니펫에 cgroup_slot과 charge_commit(..., u32 flushes_kind, u64 commit_ns) 정확히 반영. (2) §3.2 -EIOCBQUEUED → IOU_ISSUE_SKIP_COMPLETE, 프리-어드미션 지점 수 실제 개수(23+추가분)로 갱신. (3) §3.4 및 Table 2에 AutoTailGuard(AIMD/EMA 수식), AppAware-CompactionShield(inode 필터), SyncShield(SYNCFS_GLOBAL) 3종 정책 설계와 정확한 LOC 추가. (4) Table 4에 sched.h, super_types.h, cgroup.c 명시 및 git diff --numstat 기반 정확한 행별 LOC 재집계; §3.5 per-CPU 카운터 개수(18+) 정정.	git diff --numstat 자동 파싱 스크립트로 Table 4 전 행 및 본문 API·카운터 수 100% 일치 확인
P1-M3	P1	논문 Abstract, §1, §2.3, §3.3, §4.1, Table 1, Table 3, §7 교정	(1) tmpfs 바이패스 수치를 단일 최종 빌드 5회 반복 실측값 1개로 전 논문 통일(13.7 ns vs 28.2 ns 충돌 제거). (2) sizeof(struct journal_head)를 전 논문에서 128 B (stock 120 B + 8 B slots, 0% SLUB bloat in 128 B cache)로 통일. (3) Table 1 기호·열 정렬 오타(A → Δ, Queueing (BFQ) Fair, OptFS/cache_ext 행 분리) 및 Table 6·7·8·§4.3 MB/MiB 단위 표기 통일.	전체 PDF 텍스트 자동 grep 검사 시 상충 수치 0건
P1-M4	P1	아티팩트(AE) 패키지 완결화	누락된 6종 BPF 정책 C 소스(1,410 LOC), meta_ext_ctl.c, audit_numbers.py, 전체 재현 스크립트, 그리고 단일 최종 커밋의 모든 원시 JSON(Tables 6–10 포함)을 하나의 재현 가능한 Git 태그(v3.2-sosp-ae)로 패키징.	클린 체크아웃 후 make && ./run_all_ae.sh && ./audit_numbers.py 무인 통과
P1-M5	P1	§4.3 Ablation D 워밍업 및 핫스왑 계측 보강	v4_ablation_d_hotswap_timeseries의 t=0–2 s 58 ms 초기 스파이크 원인(워크로드/정책 어태치 순서 레이스)을 수정해 t=0부터 정책 활성 상태로 측정하고, 핫스왑 전후 policy_hotswaps_delta == 2 및 슬립 중단 0건 로그를 JSON에 추가.	t=0–29 s 전 구간 P99 < 10 ms, policy_hotswaps_delta == 2, lockdep_violations == 0

IDE 에이전트 실행은 반드시 다음 4단계 순차 파이프라인으로 진행해야 버전 혼재 재발을 원천 차단할 수 있다.

1. 커널·BPF 코드 수정(P0-K1–P0-K9)을 단일 브랜치에 반영하고 컴파일 경고를 0건으로 정리한다.

2. Lockdep #final 커널(CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y)로 부팅해 12-경로 통합 검증(P0-E3)을 0-splat으로 통과시킨다.

3. 프로덕션 #final 커널(CONFIG_LOCKDEP=n, 동일 커밋 해시)로 재부팅해 전 실험(P0-E1, P0-E2, P0-E4, P0-E5, P1-M5)을 일괄 실행하고 단일 원시 JSON 세트를 확정한다.

4. 확정된 JSON과 git diff --numstat에서 표·도식·본문 수치·AE 패키지를 자동 생성·검증(P1-M1–P1-M4)한다.

4. 외부 하드웨어(CloudLab x86_64 PCIe Gen4 NVMe, 2nd 물리 디스크, 12시간 소크) 전용 잔여 항목

아래 6개 항목은 현재 로컬 환경(4코어 ARM64 Raspberry Pi 5 + 단일 256 GiB microSD)에서는 물리적으로 재현·검증이 불가능하며, 3장의 로컬 수정과는 철저히 분리하여 외부 서버(CloudLab x86_64 멀티코어 + 듀얼 PCIe Gen4 NVMe) 확보 시 수행해야 한다. 이 6개 항목은 SOSP '27에서 단순 Accept를 넘어 Strong Accept 및 Best Paper Award에 도달하기 위한 최종 관문이다.

ID	외부 전용 검증 항목	로컬 RPi 5 단일 microSD에서 물리적 불가 사유	필수 외부 하드웨어 사양 및 권장 실험 프로토콜	방어하는 리뷰어 반론 및 통과 기준
E1	x86_64 멀티코어 + PCIe Gen4 NVMe 고속 대역 격리·확장성	RPi 5는 4코어·wrandiops=735/flushiops=218 microSD(비보호 SQLite P50 4.61–5.06 ms)에 불과해, 서브-밀리초 fsync·고병렬 IOPS 대역의 PCIe Gen4 NVMe에서 meta_ext 어드미션 지연, 42 KiB BPF 맵 원자적 CAS 경합, meta_ext_slot_lock 캐시라인 바운싱을 실측할 수 없음(/dev/zram0는 물리 장치 플러시·FTL 부재)	CloudLab x86_64 멀티코어(32–64코어) + PCIe Gen4 NVMe. 4–64 컨테이너 동시 포화(SQLite/RocksDB + AtomicJSON/ZeroXattr), NVMe 실측 캘리브레이션 blk-iocost + flushiops 대비 비교, 4-FS(ext4/XFS/F2FS/Btrfs) 네이티브 NVMe 파티션 재측정	"느린 SD카드에서만 통하는 트릭 아닌가? 빠른 NVMe·멀티코어에서는 BPF 원자적 CAS와 15 ms 배칭이 오버헤드·병목이 된다." → NVMe에서도 0-lock 격리 우위(≥2배 P99 절감), 64컨테이너 선형 확장(≤3% CPU 오버헤드) 증명
E2	다중 물리 디스크 / 다중 컨트롤러 간 장치 독립성(dev_id 격리) 검증	단일 /dev/mmcblk0 1개만 존재하므로, 2개 이상의 독립 물리 블록 장치(dev_id A, dev_id B)에 걸친 per-device 토큰 버킷 독립성과 교차 장치 무간섭을 검증할 수 없음	최소 2개의 독립 물리 PCIe Gen4 NVMe(/dev/nvme0n1, /dev/nvme1n1). Disk A에 극한 메타데이터 폭풍(AtomicJSON + syncfs) 주입 시 Disk B의 Priority-0 DB 및 백그라운드 테넌트 처리량·P99 변화 측정	"글로벌 정책이나 sync()/BPF 맵이 무관한 2번 물리 디스크의 워크로드까지 지연시키는가?" → Disk A 포화 시 Disk B 처리량 저하 < 1%, P99 변동 < 2% 증명
E3	Raw 물리 블록 기반 4× dm-thin vs 공유 파티션 전면 비교 (DRAM + IOPS + FTL WA)	단일 microSD에 루프백 파일(losetup --direct-io=on)을 얹는 방식은 호스트 파일시스템 오버헤드가 섞여 순수 블록 장치 dm-thin의 실제 IOPS·지연시간·SSD FTL 쓰기 증폭(NVMe SMART 물리 쓰기량)을 측정할 수 없음	2nd 전용 물리 NVMe 파티션 위에 4개 dm-thin 볼륨(ext4) 직접 구성 vs 동일 NVMe 공유 ext4 파티션 비교. 공통 베이스 이미지 DRAM 페이지 캐시 중복률 + 동시 OLTP TPS/P99 + NVMe SMART 물리 쓰기량 실측	"dm-thin 루프백 비교는 인위적이며, 실제 NVMe에서는 dm-thin 격리가 더 낫지 않은가?" → Raw NVMe dm-thin에서도 3.5–4배 DRAM 낭비 + 메타데이터 풀 경합 실증, 공유 ext4+meta_ext 우위 확인
E4	12–24시간 연속 장시간 소크 및 동적 컨테이너 턴오버·플래시 정상상태(Steady-State) 검증	현재 300초(5분) 소크는 NVMe/microSD SLC 캐시 고갈 이후의 FTL 백그라운드 GC 정상상태 전이, 수만–십수만 회 cgroup 생성·삭제에 따른 장기 메모리/슬롯 누수, 야간 안정성을 검증하기에 절대적으로 짧으며, RPi 5 microSD 장시간 포화는 카드 자체의 물리적 마모 위험이 큼	CloudLab 전용 NVMe에서 12–24시간 연속 4-테넌트 + 동적 임시 컨테이너 턴오버(예: 분당 100회 생성·삭제 기준 12–24시간 72,000–144,000 cgroup 사이클) 소크. 매 10분마다 TPS/P99, NVMe SMART 누적 TBW, /proc/slabinfo, kmemleak, active_slots, 톰스톤 비율 시계열 기록	"5분짜리 단기 벤치마크는 캐시 효과일 뿐이며, 장기 운영 시 슬롯 누수·해시 저하·FTL 노화가 발생한다." → 12시간 이상 구간 TPS/P99 드리프트 < 5%, 누적 물리 TBW ≥30% 절감, 메모리/슬롯 누수 0바이트 증명
E5	프로덕션급 멀티코어 워크로드(PostgreSQL OLTP, RocksDB WAL+Compaction, 3-node etcd, 32+ Docker 컨테이너)	RPi 5의 4코어·8 GiB RAM으로는 실제 데이터센터급 PostgreSQL(pgbench 다중 클라이언트), 멀티스레드 RocksDB(db_bench 실제 LSM 컴팩션+WAL), 32개 이상의 실시간 Docker overlay2 컨테이너 밀집 환경을 메모리 스와핑 없이 구동 불가	CloudLab x86_64 멀티코어·대용량 RAM 서버. (1) PostgreSQL OLTP + 16개 배경 로거 컨테이너, (2) 단일 컨테이너 내 실제 RocksDB WAL vs 백그라운드 SST 컴팩션(AppAware-CompactionShield 실전 검증), (3) 32컨테이너 Docker overlay2 동시 구동	"SQLite와 합성 AtomicJSON만으로는 서버·클라우드 프로덕션 적용성을 증명하기 부족하다." → 실전 PostgreSQL·RocksDB에서 P99 60–80% 이상 절감 및 AppAware의 실제 RocksDB 컴팩션 간섭 차단 입증
E6	CONFIG_KASAN=y + CONFIG_KMSAN=y + CONFIG_PROVE_LOCKING=y 풀 xfstests 및 syzkaller 12시간 퍼징	KASAN/KMSAN+lockdep 동시 활성 커널은 높은 메모리·CPU 오버헤드를 유발하므로 RPi 5에서 수백 개 xfstests(ext4/XFS/F2FS/Btrfs) 케이스와 syzkaller 병렬 퍼징을 완주하기 어려움	CloudLab x86_64 멀티코어 VM 팜에서 meta_ext 활성 상태로 xfstests(ext4/xfs/f2fs/btrfs -g quick + crash/overlay 그룹) 전수 회귀 테스트 및 syzkaller(openat/fsync/renameat2/io_uring/mmap/bpf 타겟) 12시간 연속 퍼징	"1,772줄의 VFS·MM·io_uring·4-FS 커널 패치에 숨은 메모리·락·파일시스템 회귀 버그가 없음을 어떻게 믿는가?" → xfstests 0 신규 실패, syzkaller 12시간 0 크래시·0 KASAN/KMSAN/lockdep 리포트 달성

요약하면, 3장의 19개 로컬 항목(P0-K1–P0-K9, P0-E1–P1-M5)은 지금 즉시 RPi 5에서 완결해야 하는 "SOSP '27 Accept 필수 통과선"이며, 4장의 6개 외부 항목(E1–E6)은 CloudLab 서버 확보 후 수행할 "Strong Accept / Best Paper 도약선"이다. 현 시점에서 가장 먼저 IDE 에이전트에 투입해야 할 작업은 P0-K1(io_uring 취소 락·조기 break), P0-K2(mm NOWAIT), P0-K3(ext4 SLUB 초기화), P0-K5(해시 톰스톤·ABA·kworker 조상 상속), P0-K6(Btrfs 256 KiB 제거), P0-K9(WearBudget Tier B 퇴행 수정) 6대 커널·BPF 치명 결함의 일괄 패치 및 단일 최종 커밋 재측정이다.




Gemini가 보고서에 사용한 소스
  

  fs/namei.c - kernel/common - Git at Google

  linux/io_uring/io_uring.c at master · torvalds/linux - GitHub

  io_uring.c - Linux - GitLab - BayLibre

  linux/mm/memory.c at master · torvalds/linux - GitHub

  cancel.c source code [linux/io_uring/cancel.c] - Codebrowser

  io_uring/cancel.c - Linux v7.4-rc7 - /

  Diff - kernel/common - Git at Google - Android GoogleSource

  Linux 缺页异常处理流程分析与CVE-2021-5195分析-安全KER

  linux/fs/ext4/super.c at master · torvalds/linux - GitHub

  linux/mm/filemap.c at master · torvalds/linux - GitHub

  [PATCH RFC v3 13/35] mm: memory: Introduce fault-on-access

  [PATCH RFC 00/11] mm/filemap: split out folio wait and VFS code

  fs/f2fs/gc.c - kernel/msm - Git at Google - Android GoogleSource

  NVD-CVE-2022-49738 - NIST

  linux/fs/xattr.c at master · torvalds/linux - GitHub

  super.c source code [linux/fs/ext4/super.c] - Codebrowser

  fs/sync.c - kernel/common - Git at Google - Android GoogleSource

  pread / pwrite and RWF flags - Linux Kernel Internals

  [原创] PageCache详细分析(读写/写回) 基于Linux 6.12.32版本




Gemini가 읽었지만 사용하지 않은 소스
  linux/fs/namei.c at master - torvalds - GitHub

  [v6.6] possible deadlock in run_unpack_ex - Google Groups

  namei.c source code [linux/fs/namei.c] - Codebrowser

  ChangeLog-6.13 - The Linux Kernel Archives

  Vulnerability Summary for the Week of February 24, 2025 - CISA

  fs/namei.c - kernel/common - Git at Google - Android GoogleSource

  Changelog in Linux kernel 4.19.323 - OpenNET

  Re: [PATCH v3 09/14] vfs: add O_CREAT|O_DIRECTORY to open*(2)

  [PATCH 08/12] vfs: add O_CREAT|O_DIRECTORY to open*(2)

  [PATCHSET 0/3] Move io_kiocb from task_struct to io_uring_task

  of 1647240

  fs/jbd2/journal.c - kernel/common - Git at Google

  linux/fs/jbd2/journal.c at master · torvalds/linux - GitHub

  fs/jbd2/journal.c · v2.6.31.1 · cip-project / cip-kernel / linux-cip - GitLab

  patch-5.4.102-rt53.patch - OSADL

  Diff - kernel/msm.git - Git at Google - Android GoogleSource

  of 1301307

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  io_uring/io_uring.c - kernel/common - Git at Google

  Linux-Kernel Archive: [PATCH v2 2/4] io_uring: remove

  Linux-Kernel Archive: Re: [PATCH 2/3] io_uring/uring_cmd

  Merge tag 'for-6.8/io_uring-2024-01-08' of git://git.kernel.dk/linux

  Diff - kernel/common - Git at Google - Android GoogleSource

  Linux.io_uring-Top-down-Approach | V3rdant's Blog

  [RFC PATCH 00/15] io_uring: thread identity handoff for blocking

  [PATCH RFC 02/12] vfs: allow the parent lock to be shared for

  SSA-784472 - Siemens ProductCERT

  [syzbot] [ocfs2?] possible deadlock in ocfs2_xattr_set_handle (2)

  [syzbot] [lsm?] KASAN: slab-use-after-free Read in

  possible deadlock in ocfs2_lock_global_qf - syzbot

  SSA-457936 - Siemens ProductCERT

  Re: [syzbot] [serial?] KASAN: slab-use-after-free ... - Google Groups

  https://syzkaller.appspot.com/text?tag=CrashReport&x=174e1b09580000

  mm/memory.c - kernel/common - Git at Google

  mm/memory: convert wp_page_shared() to use folios - linux-rng

  [syzbot] [btrfs?] kernel BUG in wait_subpage_spinlock

  mm/memory.c - kernel/common - Git at Google

  memory.c source code [linux/mm/memory.c] - Codebrowser

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  of 1429772

  io_uring/cancel.c - linux/kernel/git/gregkh/driver-core - Git at Google

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  Linux Kernel io_uring IORING_OP_ASYNC_CANCEL Idempotent

  Diff - kernel/common - Git at Google - Android GoogleSource

  ENOENT Invariant (io_uring/cancel.c) - autoprize

  poll.c source code [linux/io_uring/poll.c] - Codebrowser

  poll.c « io_uring - drm-tip - DRM current development and nightly trees

  io_uring: add mshot helper for posting CQE32 - drm-tip

  of 1953861

  include/linux/journal-head.h - kernel/common - Git at Google

  Linux 文件系统（FS）之Ext4 文件系统磁盘布局与数据结构

  Diff - kernel/common - Git at Google - Android GoogleSource

  Vulnerability Summary for the Week of June 16, 2025 | CISA

  Linux 3.9-rc4 - The Linux-Kernel Archive

  misc - The Linux Kernel Archives

  Once more: Recovering a damaged ext4 fs?

  [Oraclevm-errata] OVMSA-2017-0057 Important: Oracle VM 3.3

  Security Bulletin 19 June 2025

  File: changelog - Debian Sources

  [PULL] drm-intel-next - Mailing Lists

  CVE-2016-5195复现 - 196082's blog

  drop mmap_sem before calling balance_dirty_pages() in write fault

  README.md - ASUKA39/CVE-2016-5195 - GitHub

  fs/jbd2/transaction.c - kernel/common - Git at Google

  io_uring.h source code [linux/io_uring/io_uring.h] - Codebrowser

  io_uring: only initialize io_kiocb rsrc_nodes when needed - drm/drm

  [PATCH OLK-6.6 v4 20/48] io_uring: kill dead code in ... - openEuler

  [PATCHSET RFC 0/3] Add support for ring resizing

  [PATCH 4/5] io_uring: add mshot helper for posting CQE32 - Pavel

  [PATCH] Fix typos - The Mail Archive

  fs/jbd2/transaction.c - kernel/common - Git at Google

  fs/jbd2/transaction.c - Linux v7.4-rc7 - /

  Linux fsync和fdatasync系统调用实现分析（Ext4文件系统） 原创

  195729 – JBD2: Spotted dirty metadata buffer (dev = sda1, blocknr

  SUSE-SU-2025:02923-1: important: Security update for the Linux

  SB20251013109 - Debian update for linux - Cybersecurity Help

  Linux内核启动、文件系统加载与文件创建全链路解析

  一次挂载的完整旅程：Linux 内核VFS 到ext4 的调用链剖析 - CSDN博客

  Linux内核启动、文件系统加载与文件创建全链路解析 - CSDN博客

  mm/filemap.c - kernel/common - Git at Google - Android GoogleSource

  [PATCH v6 5/6] mm: handle swap page faults under per-VMA lock

  linux/include/linux/mm.h at master · torvalds/linux - GitHub

  internal.h source code [linux/mm/internal.h] - Codebrowser

  [PATCH v7 6/6] mm: handle userfaults under ... - Linux-Kernel Archive

  Diff - kernel/common - Git at Google - Android GoogleSource

  Re: [PATCH v2 1/5] mm: Make per-VMA locks available universally

  Linux v7.4-rc3 - include/linux/journal-head.h

  CVE-2026-99796 - CVE Record

  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  CVE-2026-99796: kernel - OX.Radar

  CVE-2026-99796 in kernel-uek-modules-desktop

  In the Linux kernel, the following vulnerability has been... - GitHub

  CVE-2026-99796: linux Fix Available - Moderate | TridentStack

  Excessive Platform Resource Consumption within a Loop in kernel

  [PATCH 2/2] io_uring/poll: cancel all matching requests in one pass

  Changelog - The Linux Kernel Archives

  include/linux/io_uring_types.h - Linux v7.4-rc7 - /

  [v7] Add dmabuf read/write via io_uring | Patchew

  [PATCH v9 00/13] Add dmabuf read/write via io_uring

  Thread: [f2fs-dev] [PATCH] f2fs: fix to check curseg w/ sentry_lock in

  fix to check curseg w/ sentry_lock in do_garbage_collect() | linux-f2fs

  Уязвимость CVE-2022-49738 в Red Hat CVE — exploitDog

  Vulnerability Summary for the Week of March 24, 2025 | CISA

  KASAN: use-after-free Read in do_garbage_collect - Google Groups

  fs/ext4/mballoc.c - kernel/common - Git at Google

  linux/fs/ext4/mballoc.c at master - GitHub

  mballoc.c source code [linux/fs/ext4/mballoc.c] - Codebrowser

  fs/ext4/mballoc.c - kernel/msm - Git at Google - Android GoogleSource

  fs/ext4/mballoc.c - kernel/common - Git at Google

  Rework metadata_csum/gdt_csum flag handling inkernel

  Changelog in Linux kernel 5.15.203 - OpenNET

  Linux-Kernel Archive: [PATCH 4.4 49/49] ext4: fix reference counting

  [PATCH v5 4/8] ext4: call ... - Linux-Kernel Archive

  [syzbot] [ntfs3?] possible deadlock in ntfs_unlink_inode

  Diff - kernel/common - Git at Google - Android GoogleSource

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  [syzbot] [ntfs3?] possible deadlock in mi_read (2) - Google Groups

  possible deadlock in mi_read (2) - syzbot

  xattr.c source code [linux/fs/xattr.c] - Codebrowser

  xattr.c « fs - drm-misc - Kernel DRM miscellaneous fixes and cross

  [PATCH RFC -next 03/12] fs: pass struct path to xattr helpers

  [PATCH RFC v2 05/15] fs: add F_OFD_SEAL_META

  [PATCH RFC 04/13] fs: add F_OFD_SEAL_META

  Re: [PATCH v3 1/2] fs: make file_listxattr and file_removexattr

  【NO.228】操作系统与存储：解析Linux内核全新异步IO引擎io_uring

  Diff - kernel/common - Git at Google - Android GoogleSource

  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  of 1430000

  [v9] ext4: deferred iput framework for EA inodes | Patchew

  Linux 文件系统（FS）之Ext4 性能优化与文件系统调试 - CSDN博客

  fs/ext4/super.c - kernel/common - Git at Google

  kernel-hardening - [PATCH 10/36] ext4: Define usercopy region in

  [PATCH 01/13] fs: Use a common define for inode slab caches

  fs/ext4/super.c - kernel/common - Git at Google

  Convert to use mapping->invalidate_lock | linux-f2fs - SourceForge

  kernel/include/linux/journal-head.h - bcm - GitLab

  走进Linux 内核：从touch 命令到磁盘inode 的完整旅程 - CSDN博客

  Linux open 系统调用源码分析（Linux-6.6.46） - jklincn

  Merge branch 'work.namei' of git://git.kernel.org/pub/scm/linux/kernel

  Linux内核(6.1源码阅读)-文件系统读写open-万字解析原创 - CSDN博客

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  Java 创建文件：从File.createNewFile() 到ext4 的完整内核之旅原创

  Memorizer - Fierce Lab

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  linux/fs/sync.c at master · torvalds/linux - GitHub

  INFO: task hung in sync_inodes_sb - Google Groups

  CVE-2026-31465 - CVE Record

  深入解析Linux VFS：从根文件系统挂载到缓存一致性 - 社区

  Linux Distros Unpatched Vulnerability : CVE-2026-31465 | Tenable®

  ChangeLog-6.1.26 - The Linux Kernel Archives

  INFO: task hung in deactivate_super - Google Groups

  fix null-ptr-deref write in bdi_split_work_to_wbs - Kernel - openEuler

  INFO: task hung in inode_sleep_on_writeback (3) - syzbot

  linux/fs/open.c at master · torvalds/linux - GitHub

  fs/open.c - kernel/common - Git at Google - Android GoogleSource

  https://git.yoctoproject.org/linux-yocto/plain/fs/open.c?h=v5.7/standard/preempt-rt/bcm-2xxx-rpi&id=592346d5dc9b61e7fb4a3876ec498aa96ee11ac8

  pass struct path and struct file to the inode_setattr hook

  fs/open.c - kernel/msm.git - Android GoogleSource

  fs/open.c - kernel/common - Git at Google

  为什么alpha_user2改不了test_file.txt还删不掉？权限设置有啥门道？

  utimes.c « fs - drm-misc - Kernel DRM miscellaneous fixes and cross

  [syzbot] [fs?] INFO: rcu detected stall in sys_utimensat (3)

  [PATCH RFC v2 05/15] fs: add F_OFD_SEAL_META - Josef Bacik

  of 1429725

  linux-yocto-3.19 - Unnamed repository; edit this file 'description' to

  [v4,5/8] ext4: account the metadata request of write operations in

  - Kernel - mailweb.openeuler.org

  [PATCH 3.14 29/29] ext4: fix reference counting bug on block

  linux/fs/ext4/ext4_jbd2.c at master · torvalds/linux - GitHub

  fs/ext4/ext4_jbd2.c - pub/scm/linux/kernel/git/netdev/net-next

  Changelog in Linux kernel 6.12.41 - OpenNET

  Vulnerability Summary for the Week of June 30, 2025 | CISA

  Save information about built-in modules in separate file - Kernel

  inode.c source code [linux/fs/ext4/inode.c] - Codebrowser

  ChangeLog-2.6.32.68 - The Linux Kernel Archives

  Security Bulletin 16 July 2025

  fs/ext4/inode.c - kernel/msm - Git at Google - Android GoogleSource

  [PATCH v6 04/16] fs: allocate inode by using alloc_inode_sb()

  IsRelease - syzbot

  The Linux Journalling API - The Linux Kernel documentation

  Linux Kernel: fs/jbd2/transaction.c File Reference - Huihoo

  linux/include/linux/jbd2.h at master · torvalds/linux - GitHub

  include/linux/jbd2.h - kernel/msm.git - Android GoogleSource

  kernel-core-4.18.0-553.16.1.el8_10.x86_64.rpm

  Index — The Linux Kernel documentation

  syzbot

  索引— Linux 内核文档

  io_uring: futex wakeups that a preempted lower-priority task can't

  [PATCHSET v2] Cancel requests at ring close time

  fs/f2fs/file.c - kernel/common - Git at Google - Android GoogleSource

  Thread: [f2fs-dev] [PATCH] f2fs: wait for node writeback completion

  fs/jbd2/journal.c - kernel/common - Git at Google

  jbd2: get rid of open coded allocation retry loop - ~agd5f/linux

  [v6.1] KASAN: use-after-free Read in ax25_find_cb - Google Groups

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  ~agd5f/linux - Unnamed repository; edit this file 'description' to name

  Android ARMv7 Debug Log Analysis | PDF - Scribd

  https://syzkaller.appspot.com/text?tag=CrashReport&x=110b7fcd580000

  mm/memory.c - kernel/common - Git at Google

  [syzbot] possible deadlock in do_page_mkwrite - Google Groups

  [syzbot] [btrfs?] possible deadlock in ... - Linux-Kernel Archive: Re

  ARM64内存管理十五：do_page_fault缺页中断 - GitHub Pages

  Linux mem 2.6 Rmap 内存反向映射机制- pwl999 - 博客园

  fs/jbd2/transaction.c - kernel/common - Git at Google

  https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.2.3

  Merge tag 'ext4_for_linus-6.5-rc3' of git://git.kernel.org/pub/scm/linux

  Linux 6.18.63 - The Linux Kernel Archives

  of 1662598

  mm/memory.c - kernel/common - Git at Google

  mm/memory.c - kernel/common - Git at Google

  eBPF 기반 보안 정책 - 리눅스 커널 정리 /with MINZKN

  Struct ops 'sched_ext_ops' - eBPF Docs

  Program Type 'BPF_PROG_TYPE_STRUCT_OPS' - eBPF Docs

  BPF Architecture and Program Types - Linux Kernel Internals

  https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.3.8

  unix package - github.com/rwinkhart/sys-freebsd-13-xucred/unix

  Syscall commands - eBPF Docs

  Program Type 'BPF_PROG_TYPE_SYSCALL' - eBPF Docs

  fsync, fdatasync, and O_SYNC - Linux Kernel Internals




생각
