SOSP '27 Peer Review 및 Artifact Evaluation 감사 보고서: meta_ext

본 보고서는 SOSP '27 제출 논문 "meta_ext: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing" (meta_ext_v43_main.pdf)와 동봉된 Linux 7.4.0 커널 패치 (meta_ext_linux74_v43_patch.txt, 45 files, +2,204/-26 LOC), eBPF struct_ops 정책 및 meta_ext_ctl.c (v43_all_bpf_policies.txt, 1,691 LOC), 15개의 원시 실험 JSON 번들 (v43_all_raw_results.txt), 그리고 공개 미러(sunggonkim/Warewell)를 제1원리(first principles)에서 교차 검증한 독립 감사 결과이다.

핵심 결론 요약: meta_ext가 정식화한 Shared-Metadata Isolation Trilemma와, 0-Lock Pre-Admission을 Cross-Context Causal Charging으로부터 분리하여 BPF_MAP_TYPE_STRUCT_OPS로 결합한 3-평면 커널 아키텍처는 SOSP급 시스템 기여를 갖춘다. ARM64(Raspberry Pi 5 microSD)와 bare-metal x86_64(Intel i9-12900K, PCIe Gen4 NVMe + SATA SSD) 두 아키텍처에 걸친 4-FS(ext4, XFS, F2FS, Btrfs), CONFIG_PROVE_LOCKING=y 12-path 검증, dm-log-writes 1,000/1,000 풀-마운트 크래시 리플레이, 30분 NVMe soak 평가의 폭 또한 매우 우수하며, 동봉된 원시 JSON에 수록된 55개 이상의 핵심 비율 및 IEC 이진 변환(0.00% 오차)과 eBPF/컨트롤러 LOC(1,691 LOC)는 정확히 일치한다.

그러나 현 v4.3 제출본은 그대로 Accept할 수 없는 4개 범주(총 9개 항목: 커널·eBPF 안전성 결함 6건 + 원고·아티팩트 정합성 결함 3건)의 명확한 P0 Blocker를 포함하고 있다. 첫째, io_uring 경로에서 meta_ext_uring_resume_tw()의 hrtimer_cancel() 누락으로 인한 SMP Use-After-Free(UAF)와 IORING_OP_SETXATTR(struct io_xattr)의 유저 공간 포인터를 fdget()에 전달하는 커널 Type-Confusion 버그가 존재한다. 둘째, vfs_fallocate()(OverlayFS ovl_fallocate() 재진입) 및 IS_SYNC(inode) vfs_write()/vfs_writev()의 락 보유 중 슬립 재진입 결함과 raw_spinlock_t 보유 중 32,792 B(order=4 / 64 KiB) GFP_ATOMIC 할당 위반(CONFIG_PROVE_RAW_LOCK_NESTING)이 남아 있다. 셋째, eBPF tx_ring_map의 CLEARING CAS 이전 tx_settle_cb() 실행 레이스 및 tx_add_cb() torn publication, 그리고 F2FS GC의 하한선 없는 dev_tokens 차감 버그가 확인되었다. 넷째, 급격한 버전 패치 과정에서 원고 내부 자기모순과 원시 JSON 불일치(Btrfs 1.52x 대 1.00x 인접 문장 충돌, M=4 Open-Loop TBW의 논문 주장 -36.7%/8.14x 대 동봉된 v4.2·v4.3 JSON의 -2.56%~+2.89%/2.69x~3.55x 정면 모순, Ablation B 23.02x 등 주요 헤드라인의 원시 JSON 누락, 커널 LOC 2,204 대 2,167 불일치)가 발생했다. 이에 따라 최종 SOSP '27 PC 판정은 Weak Reject (2.8 / 5.0)이며, 현 상태에서는 ACM Artifact Evaluation 3개 배지 모두 통과 기준에 미달한다. 다만 코어 설계가 탄탄하고 모든 P0 결함이 국소 패치(~100 LOC)와 2~3개 실험 재실행·동기화로 해소 가능하므로, 수정 후 재제출 시 Accept (3.8–4.1 / 5.0) 수준에 도달할 잠재력이 분명하다.

1. 논문 논리 구조 및 행 단위 수치 교차 감사 (Paper Narrative & Claim Verification)

1.1 서사 구조의 일관성 평가 (Abstract → Conclusion)

전체 서사 흐름(Abstract → §1 Intro → §2 Background → §3 Design → §4 Evaluation → §5 Discussion → §6 Related Work → §7 Conclusion)의 핵심 기술 논증은 매우 설득력 있게 설계되어 있다. §2는 블록 계층의 컨텍스트 소실(jbd2, XFS CIL, F2FS checkpoint, Btrfs CoW, kworker delalloc가 root blkcg에서 실행되어 Linux 7.4의 최신 blk-iocost flushiops까지 우회함), 파일시스템 진입 후 스로틀링의 락 우선순위 역전(inode_lock, sb_writers, T_RUNNING), 유저 공간 seccomp_unotify의 IPC 오버헤드 및 io_uring/비동기 writeback 누락 문제를 "Shared-Metadata Isolation Trilemma"로 체계화하여 문제의 본질을 명료하게 규정한다. §3의 3-평면 분리 설계(Pre-Lock Admission / Cross-Context Causal Charging / BPF_MAP_TYPE_STRUCT_OPS)와 커널 안전 불변식 대 정책 계약을 명시적으로 구분한 Table 3 역시 구조적 완성도가 높다.

그러나 v3.3 → v4.0 → v4.1 → v4.2 → v4.3에 걸친 연쇄 수정 과정에서 원고 본문, 표, 그림, 그리고 동봉된 15개 원시 JSON 간의 동기화가 깨졌다. 특히 §4.3, §4.4, §4.5, §5에서 구버전(v3.3/v4.0) 서술과 신버전(v4.2/v4.3) 수치가 한 단락 안에서 충돌하며, 원시 JSON에 수록된 다수 지표의 높은 정밀도에도 불구하고 논문 전체의 신뢰도를 저해한다.

위 감사 요약에서 커널 LOC와 BPF LOC를 엄밀히 구분할 필요가 있다. meta_ext_linux74_v43_patch.txt의 모든 @@ hunk 헤더를 수학적으로 합산하면 실제 커널 패치는 45 files (2 new + 43 modified), +2,204 / -26 LOC이며, Table 4와 Fig. 4 다이어그램에 남아 있는 2,167 LOC / 44 files는 v4.3(fs/btrfs/super.c 추가 등) 이전의 구버전 수치이다. 반면 v43_all_bpf_policies.txt를 직접 줄 단위로 계수한 결과 meta_ext_common.h(166) + meta_ext_slot_helpers.h(508) = 674 LOC, 6개 BPF 정책(107 + 147 + 131 + 100 + 107 + 95 = 687 LOC), meta_ext_ctl.c(330 LOC)로 합계 1,691 LOC가 되어, Table 2와 Table 4의 BPF/컨트롤러 LOC는 실제 코드와 1줄 오차 없이 정확히 일치함을 확인했다.

1.2 치명적 원고 불일치 및 누락 항목 전수 감사

모든 수치, 비율, 신뢰구간(95% CI), LOC, 표·그림을 원시 JSON 및 코드와 대조한 결과는 아래 표와 같다.

감사 항목	원고 기재 위치 및 내용 (meta_ext_v43_main.pdf)	실제 코드·원시 JSON 근거 (patch / bpf / results)	판정
Btrfs 4-FS 성능	Abstract·Intro·Table 9·§7: 1.52x (28.33→43.00 TPS). 반면 Fig. 8 캡션, §4.3 바로 다음 문장(30.69→30.72 TPS, 1.00x), §5: 1.00x 패리티.	v4.3 RPi5 JSON: 28.33→43.00 (1.52x, p = 0.000145). v3.3 JSON(패치 전): 30.69→30.72 (1.00x, settle 1.628). Table 9 Btrfs 행은 v4.3 TPS·P99 + v4.3 bg_committed_mib(4.1 MiB bg를 Host MiB 열에 오기입) + v3.3 settle_ratio(1.628)를 혼합함. x86_64 Table 10은 v4.0 구버전(1.01x) 미갱신.	중대 자기모순 (P0)
M=4 Open-Loop TBW	§4.4·§5: M=4 (1,000 ops, 공유 디렉터리)에서 Tier A -36.7% (52.66→33.33 KiB/op), Tier B 8.14x (6.47 KiB/op).	v4.3 RPi5 JSON (p0_5_m4_openloop_tbw_v43, 600 ops): Tier A +2.89% (43.30→42.05, locality_steered_delta = 0), Tier B 3.55x (12.21 KiB/op). v4.2 NVMe JSON (600 ops): Tier A -2.56% 악화, Tier B 2.69x. 원고의 36.7% / 8.14x 원시 JSON은 번들에 부재.	정면 모순·근거 부재 (P0)
커널 패치 LOC 및 파일 수	Abstract·Intro·Fig. 4 캡션·§7: 2,204 LOC. 반면 Fig. 4 다이어그램·§3.5·Table 4: 2,167 LOC, 2 new + 42 modified (44 files).	실제 패치 @@ hunk 합산: 45 files (2 new + 43 modified, fs/btrfs/super.c 포함), +2,204 / -26 LOC (Core +1,155 vs 1,143; VFS/ovl/mm/uring +618 vs 607; ext4/jbd2 +249 vs 252; XFS/F2FS/Btrfs 13 files +182 vs 12 files 165).	내부 모순·구버전 잔존 (P0)
원시 JSON 누락 헤드라인 주장	Ablation B (23.02x), RPi5 ZeroXattr (3.03x), RPi5 BFQ+io.max (289.25 TPS), Table 7 테넌트별 Atom/MQTT 분리 및 Bg Journal, io_uring 214.2 µs/SQPOLL/mmap/64-cg zram0, 500-file copy_up (-95.5%), child_escape (-97.0%), meta_ext-user (Linux 6.18).	15개 JSON 번들(v43_all_raw_results.txt)에 해당 원시 실험 JSON 미포함으로 독립 검증 불가. (Table 7의 총 admit_calls - tx와의 차이는 179–237 calls/45 s로 호스트 데몬 호출 수준이라 개연성은 있으나 독립 재계산 불가.)	재현 근거 누락 (P0/AE)
Table 8 20 Hz 배경 처리량	§4.3: WearBudget B가 TailGuard 대비 "40% more background operations" 완료 서술.	exp_meta_ext_extra.json: admit_calls - 601 기준 TailGuard 550 대 WearBudget B 674로 +22.55%. 테넌트별 덤프 미첨부로 40% 검증 불가.	수치 불일치·미검증 (P1)
RPi5 4x dm-thin DRAM	§1·§4.5: 3.96x (128.37 vs. 32.44 MiB).	동봉된 exp_meta_ext_v2_dmthin_etcd.json: 7.65x (268.92 vs. 35.14 MiB) 기록. (x86_64 NVMe 4.00x = 256.0/64.0 MiB는 정상 일치.)	로그 불일치 (P1)
Table 5 표기 및 PDF 레이아웃 점검	Table 5 etcd 3.5.16: "(meta_ext-user suite)" 오기. Fig. 8(c) Btrfs 바 및 Table 7 열 정렬 시각 검수 필요.	exp_meta_ext_v2_2_j7_j10_ci.json은 7.4.0-meta_ext+ 커널에서 직접 실행된 결과임. PDF 텍스트 추출상 Fig. 8(c) 바 라벨과 Table 7 정렬의 교란 정황이 있어 카메라레디 전 LaTeX 원본 시각 검수 필수.	오기·시각 검수 필요 (P1)

반면, 원시 JSON이 동봉된 항목들의 정량 일치도는 매우 높다. Pre-admission 호출 지점은 meta_ext_pre_admit_sb 20곳과 __meta_ext_pre_admit_query 6곳(meta_ext_uring_admit 포함)으로 원고가 주장한 26곳과 정확히 일치하며, tx_ring_map의 크기 역시 sizeof(struct meta_tx_slot) = 416 B × 256 = 104.0 KiB로 정확하다. 모든 로그의 IEC 이진 변환(MiB / 1024 = GiB)은 소수점 5–6자리까지 0.00% 오차로 검증되었다. 또한 v3.3 unified의 delalloc_4000(1.273x), pareto_n5 8개 설정의 평균·SD·95% CI, Ablation A(6.88x), Ablation C(-41.5%, -25.1%, 1,000/1,000 steered), Ablation D(474.89 TPS), AppAware(2.84x / 238.4x), SyncShield(3.00x / 4.16x), etcd 5/25/50 Hz, Docker overlay2(3.85x), x86_64 NVMe WearBudget B vs wiops=20 P99(-31.2%, Welch p = 0.0163), ElasticFair vs wiops=100(SD 23.2x 축소, 분산 539.0x 축소), 4x dm-thin(2.13x, -73.7% P99, -55.6% writes, 4.00x DRAM), 30-min NVMe soak(501,686 tx, 9.7322 GiB, steady-state 1.95x), 1,000/1,000 dm-log-writes 모두 원시 JSON과 정밀하게 부합한다.

2. Linux 7.4 커널 패치 및 동시성·안전성 감사 (Kernel Safety Audit)

meta_ext_linux74_v43_patch.txt의 45개 파일을 줄 단위로 감사한 결과, 논문은 CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y에서 12/12 PASS와 0 splats를 달성했다고 보고하지만, 테스트 스위트가 실행하지 않은 코드 경로에서 치명적인 메모리 안전성(UAF), 타입 혼동(Type Confusion), 락 보유 중 슬립 재진입, 그리고 raw_spinlock_t 내부 메모리 할당 위반 등 4건의 커널 P0 결함이 발견되었다.

2.1 io_uring 비동기 프리어드미션·타이머·취소 경로 감사 (P0 결함 2건)

가장 치명적인 첫 번째 결함(P0-K1)은 io_uring/io_uring.c의 meta_ext_uring_resume_tw()에서 발생하는 SMP Use-After-Free(UAF)이다. meta_ext_uring_timer_cb()는 softirq 컨텍스트(__hrtimer_run_queues())에서 atomic_cmpxchg(&mt->state, META_TMR_ARMED, META_TMR_FIRED)에 성공한 직후 io_req_task_work_add(req)를 호출한다. 이로 인해 다른 CPU에서 소유 태스크가 즉시 깨어나 meta_ext_uring_resume_tw()를 실행할 수 있는데, 이 함수는 mt를 리스트에서 제거한 직후 hrtimer_cancel(&mt->timer)를 호출하지 않고 곧바로 kmem_cache_free(meta_uring_timer_cache, mt)를 실행한다. 반면 meta_ext_uring_cancel_all()과 meta_ext_uring_cancel_one()은 kmem_cache_free() 전에 hrtimer_cancel(&mt->timer)를 올바르게 호출한다. Linux 커널 hrtimer 규약상 타이머 콜백이 아직 반환하지 않았거나 코어가 콜백 반환 직후 timer->base/timer->state를 정리하는 도중에 struct hrtimer를 포함한 객체를 해제하면 즉각적인 커널 UAF와 슬랩 오염이 발생한다. 따라서 meta_ext_uring_resume_tw()에서 spin_unlock_irqrestore() 이후 반드시 hrtimer_cancel(&mt->timer)를 호출해 콜백 종료를 동기화한 뒤 kmem_cache_free()해야 한다.

두 번째 치명적 결함(P0-K2)은 meta_ext_uring_admit()이 IORING_OP_SETXATTR을 처리할 때 발생하는 커널 타입 혼동(Type Confusion)이다. meta_ext_uring_admit()은 req->file == NULL인 경로 오피코드에 대해 일괄적으로 struct meta_uring_dfd_cmd *dc = io_kiocb_to_cmd(req, struct meta_uring_dfd_cmd);로 캐스팅한 뒤 if (dc->dfd >= 0) dfd_file = fdget(dc->dfd);를 실행한다. 이 레이아웃은 IORING_OP_OPENAT/OPENAT2(struct io_open, offset 8 = dfd), UNLINKAT(struct io_unlink, offset 8 = dfd), MKDIRAT, RENAMEAT(struct io_rename, offset 8 = old_dfd), LINKAT(struct io_hardlink, offset 8 = old_dfd), SYMLINKAT(struct io_symlink, offset 8 = new_dfd)과는 우연히 맞물린다. 그러나 Linux 커널 io_uring/xattr.c의 실제 struct io_xattr는 { struct file *file; struct kernel_xattr_ctx ctx; struct filename *filename; }이며, struct kernel_xattr_ctx의 첫 필드는 유저 공간 xattr 값 버퍼 포인터 union { const void __user *cvalue; void __user *value; }이다. 즉, IORING_OP_SETXATTR에는 dfd 필드 자체가 없으며(항상 AT_FDCWD 사용), meta_ext_uring_admit()은 유저 공간 포인터 cvalue의 하위 32비트를 파일 디스크립터 번호로 해석해 fdget()을 호출한다. 64비트 리틀엔디안 환경에서 하위 32비트가 음이 아닐 확률은 50%이며, 우연히 열린 fd와 겹치면 전혀 무관한 마운트에 오과금되거나 우회된다. 더불어 AT_FDCWD 폴백 시 현재 작업 디렉터리(pwd)가 tmpfs이면 get_fs_root()로 폴백하는 로직은 tmpfs 상대경로 연산을 / 블록 장치로 오과금하는 P1 결함이며, struct meta_uring_rw_cmd(실제 struct io_rw를 복제 선언) 역시 BUILD_BUG_ON 검증 없이 중복 정의되어 취약하다. (참고로 §3.2 본문은 실제 패치에 포함된 SETXATTR/FSETXATTR/LINKAT/SYMLINKAT을 오피코드 목록에서 누락했다.)

한편 meta_ext_uring_cancel_one()은 (void)cancel_all; break;로 호출당 1개만 취소하지만, 상위 io_uring/cancel.c의 __io_async_cancel()이 IORING_ASYNC_CANCEL_ALL 시 -ENOENT가 반환될 때까지 반복 호출하므로 기능은 동작한다(단, 대량 취소 시 O(K·N) 비용 발생 및 META_TMR_FIRED 상태 요청에 -EALREADY 대신 -ENOENT 반환). include/linux/io_uring_types.h에서 meta_timer를 dmabuf_map과 공용체(union)로 결합하고 REQ_F_DMABUF 요청을 우회하여 sizeof(struct io_kiocb) == 256 B(0% SLUB bloat)를 유지한 점은 실측 슬랩 로그(slabs_start/slabs_end 모두 256 B)로 확인된다.

2.2 VFS, OverlayFS, mm 락 순서 및 재진입 안전성 감사 (P0 결함 1건 + P1 2건)

세 번째 커널 P0 결함(P0-K3)은 두 VFS 경로에서의 락 보유 중 슬립 재진입이다. 먼저 fs/open.c의 vfs_fallocate()는 진입부에서 meta_ext_pre_admit_sb()를 호출하지만, 이어지는 file_start_write() 및 file->f_op->fallocate() 호출을 meta_ext_admit_enter()/exit()로 감싸지 않았다. OverlayFS 파일에 fallocate()를 호출하면 vfs_fallocate(ovl_file)가 쓰기 보호(sb_writers)를 잡은 채 ovl_fallocate()로 진입하고, ovl_fallocate()가 다시 vfs_fallocate(realfile, ...)를 재귀 호출할 때 meta_ext_admitted_depth == 0이므로 락을 보유한 상태에서 meta_ext_pre_admit_sb() 슬립이 발생한다. 동일하게 fs/read_write.c의 vfs_write() 및 vfs_writev()는 file->f_flags & (O_SYNC | O_DSYNC | O_DIRECT)만 검사하여 meta_ext_admitted_depth++를 설정하고 IS_SYNC(inode)(-o sync 마운트 또는 chattr +S)를 누락했다. 따라서 S_SYNC 파일에 일반 write()를 수행하면 file_start_write(file)(sb_writers) 보유 상태에서 generic_write_sync() → vfs_fsync_range()로 진입해 락 보유 중 슬립이 트리거된다. 동봉된 12-path lockdep 스위트에 ovl_fallocate 및 IS_SYNC 쓰기가 포함되지 않아 이 결함이 탐지되지 않았다.

반면 fs/namei.c의 lookup_open()은 Linux 7.x에서 inode_lock 획득이 mnt_want_write() 이후로 이동되었기 때문에, 패치의 프리어드미션 위치(4471행)는 실제로 mnt_want_write()와 inode_lock 이전이며 LOOKUP_RCU일 때만 try_to_unlazy(nd)를 지연 호출해 0-Lock 불변식을 만족한다. 다만 lookup_open()의 out_dput: 에러 경로에서 current->meta_ext_locality_hint = 0; 초기화가 빠져 힌트가 다음 O_CREAT로 누수될 수 있고, filename_create()는 호출자가 vfs_mkdir/vfs_mknod를 실행하기도 전 out:에서 meta_ext_locality_hint를 0으로 지우는 경미한 P1 결함이 있다.

mm/memory.c의 wp_page_shared()와 do_shared_fault()는 folio_unlock(folio) 이후 FAULT_FLAG_ALLOW_RETRY && !FAULT_FLAG_RETRY_NOWAIT 조건하에서 folio_put(folio)와 release_fault_lock(vmf)를 호출한 뒤 0-Lock 구간에서 슬립하고 VM_FAULT_RETRY를 반환하여 Linux 7.4의 per-VMA lock(FAULT_FLAG_VMA_LOCK) 프로토콜에 부합한다. 다만 재시도 중 경쟁 스레드가 페이지를 먼저 writable로 전환하거나 비치명 시그널이 개입하면 current->meta_ext_fault_retried가 1로 남아 다음 1회 폴트가 어드미션을 건너뛰는 경미한 P1 엣지 케이스가 있다. 또한 __meta_ext_pre_admit_query()의 PF_KTHREAD 빠른 우회는 kworker/jbd2/loop kthread의 데드락과 이중 과금을 차단하면서도 PF_IO_WORKER를 사용하는 io-wq 및 SQPOLL 스레드는 정상 어드미션되도록 Linux 7.4 스레드 모델과 정확히 합치한다.

2.3 동적 RCU 슬롯 리해싱, 4-FS 과금, Btrfs .meta_backing_bdev 및 Tier B 크래시 일관성 감사

네 번째 커널 P0 결함(P0-K4)은 kernel/bpf/meta_ext.c의 동적 RCU 이중 버퍼 리해싱(call_rcu(..., meta_ext_ht_free_rcu)) 경로에 있다. meta_ext_ht_rehash_locked()는 raw_spin_lock_irqsave(&meta_ext_slot_lock, flags)를 보유한 상태에서 kzalloc(sizeof(struct meta_ext_ht), GFP_ATOMIC)을 호출한다. struct meta_ext_ht는 rcu_head(16 B) + bool dynamic(패딩 포함 4 B) + atomic_t slot[8192](32,768 B)로 총 32,792 B(32 KiB 초과 → 4 KiB 페이지 기준 order=4 / 64 KiB 연속 할당)이다. Linux 커널에서 raw_spinlock_t 보유 중 일반 spinlock_t(SLUB local_lock 및 zone->lock)를 획득하는 kzalloc()을 호출하는 것은 CONFIG_PROVE_RAW_LOCK_NESTING(Invalid wait context) 및 PREEMPT_RT 위반이다. 저자의 lockdep 빌드가 이를 잡지 못한 이유는 bcm2712_defconfig에서 CONFIG_PROVE_RAW_LOCK_NESTING이 기본 비활성화되어 있기 때문이다. 게다가 메모리 압박 시 64 KiB GFP_ATOMIC 할당이 실패하면 meta_ext_ht_tombstones가 임계치 이상으로 고정되어 모든 cold miss마다 64 KiB 원자 할당을 반복 시도한다. 새 테이블을 meta_ext_slot_lock 외부(workqueue + GFP_KERNEL/kvmalloc)에서 사전 할당한 뒤 RCU 포인터만 스왑하도록 수정해야 하며, meta_ext_slot_free_cgid()의 ops->slot_release(freed_slot) 역시 RCU 유예 기간 종료 시점(meta_ext_slot_rcu_cb)으로 옮겨야 진행 중인 RCU 리더와의 일시적 0-초기화 레이스를 없앨 수 있다.

4-FS 어댑터 및 Btrfs .meta_backing_bdev 경로에서는 두 가지 P1 결함이 확인되었다. 첫째, v4.3에서 btrfs_meta_backing_bdev()와 재귀적 ovl_meta_backing_bdev() → meta_ext_backing_bdev(upper->mnt_sb)를 추가해 sb->s_bdev == NULL인 Btrfs에서 1.52x 가속을 회복한 점은 유효하나, btrfs_meta_backing_bdev()가 rcu_read_unlock() 이후 참조 카운트 없는 원시 struct block_device * 포인터를 반환하므로 라이브 btrfs device remove와 경합 시 잠재적 UAF 위험이 존재한다(포인터 대신 dev_t 반환으로 단순화하면 완전히 해결된다). 둘째, fs/xfs/xfs_log_cil.c의 xlog_cil_insert_items()는 meta_ext_enabled() 가드 없이 meta_ext_charge_dirty(meta_ext_current_cgid(), ...)를 호출하므로, meta_ext가 비활성화된 상태에서도 모든 XFS CIL 삽입마다 meta_ext_current_cgid()의 RCU 조상 탐색과 해시 조회를 수행하는 불필요한 오버헤드가 발생한다. 반면 struct journal_head의 u16 b_meta_slots[4](8 B)는 기존 패딩에 수납되어 jbd2_journal_head == 128 B(0% SLUB bloat)를 유지함이 실측 로그로 확인된다.

Tier B 크래시 일관성(dm-log-writes) 측면에서 ext4_sync_file()의 data=ordered && BARRIER && !JOURNAL_FAST_COMMIT 마운트 가드와 ext4_rename()/ext4_cross_rename()의 smp_load_acquire(&EXT4_I(...)->jinode) + jbd2_journal_inode_ranged_write(handle, jinode, 0, LLONG_MAX) 결합은 Linux 7.x의 jinode release-acquire 규칙과 부합하며, AtomicJSON 패턴에서 1,000/1,000 풀-마운트 dm-log-writes 리플레이를 무결하게 통과했다. 다만 P1 계약 틈새로, Tier B 컨테이너가 파일 생성·리네임 없이 기존 파일을 제자리 덮어쓰기(overwrite-in-place) 후 fdatasync()만 호출할 경우 실행 중인 저널 트랜잭션(j_running_transaction)이 없을 수 있다. 이때 rpo_ms 후 실행되는 ext4_meta_rpo_work_fn()은 jbd2_journal_force_commit(sbi->s_journal)만 호출하는데, 활성 트랜잭션이 없으면 디스크 캐시 플러시(blkdev_issue_flush())를 발행하지 않고 반환한다. 일반 워크로드까지 ≤ rpo_ms 계약을 엄밀히 보장하려면 ext4_meta_rpo_work_fn()에 blkdev_issue_flush() 폴백을 추가해야 한다.

3. eBPF struct_ops 정책 및 샤딩 감사 (eBPF Policy & Sharding Audit)

v43_all_bpf_policies.txt의 공용 헤더 2종, 6개 BPF_MAP_TYPE_STRUCT_OPS 정책, 및 meta_ext_ctl.c를 감사한 결과, eBPF Verifier 안전성은 탄탄하다(읽기 전용 mctx, 패킹된 64비트 반환값, 전 경로 BPF_MAP_TYPE_ARRAY, asm volatile 배리어 + bpf_loop(64) 상수 바운드). 그러나 락프리 tx_ring_map CAS 프로토콜, F2FS GC 토큰 차감, 그리고 AutoTailGuard 제어 동역학에서 중대한 결함들이 확인되었다.

3.1 tx_ring_map 2-Phase CAS 프로토콜 및 tx_add_cb() 레이스 (meta_ext_slot_helpers.h)

첫 번째 eBPF P0 결함(P0-B1)은 tx_ring_map의 두 동시성 레이스이다. common_charge_commit()은 tx_ring_map[ridx]가 (dev_id, tx_seq)와 일치함을 확인한 뒤 ts->tx_seq에 BIT(63)(CLEARING) 센티넬을 세우기 전에 먼저 bpf_loop(META_TX_MAX_PARTIC, tx_settle_cb, ...)를 실행한다. 이 정산 루프 도중 다른 CPU에서 같은 링 인덱스로 해싱되는 새 트랜잭션이 common_charge_dirty()에 진입하면 CAS(&ts->tx_seq, cur_seq, new_seq | BIT(63))가 성공하여 진행 중인 tx_settle_cb() 발밑에서 tx_zero_cb()가 slots[]와 dirty[]를 0으로 덮어쓴다. CLEARING CAS를 bpf_loop(tx_settle_cb) 이전으로 이동해야 2-Phase CAS 프로토콜이 성립한다.

또한 tx_add_cb()는 CAS(&c->ts->nr_entries, idx64, idx64 + 1)로 엔트리 수를 먼저 증가시킨 뒤 비원자적으로 c->ts->slots[idx] = c->slot; c->ts->dirty[idx] = c->bytes;를 기록한다. 동일 슬롯의 다른 CPU가 이 사이에 진입하면 slots[idx] == 0을 읽어 중복 엔트리를 만들거나, __sync_fetch_and_add(&c->ts->dirty[idx], bytes2)로 누적한 값을 첫 CPU의 대입(=)이 덮어써 유실시킨다. 더불어 common_charge_dirty()에서 두 CPU가 동일 신규 tx_seq에 동시 진입할 때 INITING CAS에서 패배한 CPU가 재시도 없이 즉시 return;하여 해당 dirty 바이트가 링 정산에서 누락된다. slots[idx]를 직접 CAS(0 -> slot)로 선점하고 dirty[idx]는 항상 __sync_fetch_and_add로 누적하도록 수정해야 한다.

3.2 256-Slot Linear-Probed global_state_map 및 F2FS GC 과금 감사

두 번째 eBPF P0 결함(P0-B2)은 F2FS GC 토큰 차감이다. common_charge_dirty()는 slot == 0이고 META_FL_FS_GC가 설정된 경우(f2fs_gc-* 백그라운드 커널 스레드) debit_tokens_bounded() 대신 __sync_fetch_and_sub(&gst->dev_tokens, (__s64)bytes);를 호출한다. 이는 common_charge_commit() 주석(P0-BPF1)에서 스스로 금지한 무제한 음수 누적 결함의 재발이며, 사용률이 높은 F2FS 볼륨에서 대규모 GC가 발생하면 gst->dev_tokens가 바닥 없이 추락해 WearBudget 배경 테넌트들을 장시간 200 ms 클램프에 가둔다. 반드시 gcfg->dev_cap_bps > 0 확인 후 debit_tokens_bounded(&gst->dev_tokens, bytes, dburst)를 사용해야 한다.

한편 get_dev_state()의 256-slot 샤딩은 dev_id == 0(ksys_sync)을 슬롯 0에 예약하고 dev_id != 0을 슬롯 1..255에 8-step CAS 선형 탐사로 매핑하며 60초 유휴 슬롯을 last_activity_ns 기반으로 회수한다. 이는 x86_64 2-SSD 배경 교차 간섭을 -50.9%에서 -2.5%로 차단하는 실효성을 보였다. 다만 P1 성능 결함으로, get_dev_state()가 매 admit()/charge_dirty()/charge_commit() 호출마다 bpf_ktime_get_ns()를 부르고 공유 맵 엔트리에 무조건 gst->last_activity_ns = now;를 기록하므로, 멀티코어 부하에서 단일 캐시라인의 심각한 MESI 바운싱을 유발한다. if (now > gst->last_activity_ns + META_NS_PER_SEC) 조건으로 초당 1회만 갱신하도록 최적화해야 한다.

3.3 50 ms Epoch-Damped AutoTailGuard 및 meta_ext_ctl.c 감사

원시 JSON 감사 결과, AutoTailGuard는 x86_64 NVMe 5/5 시행 (p0_4a_autotailguard_fixed_n5, target_slo_ms = 5)과 ARM64 RPi5 3/3 시행 (p0_4_autotailguard_epoch_n3) 전부에서 예외 없이 aimd_rate_kibs == 512.0 (sd = 0.0)에 고착되었다. 포화 부하에서 실제 커밋 지연(ema_commit_ns ≈ 6.4–7.8 ms)이 0.8 × SLO를 상회하여 매 50 ms마다 ×0.75 감소가 일어나고 결국 하드코딩된 AIMD_MIN_BPS = 512 KiB/s 하한선에 붙어버리기 때문이다. 즉, 포화 시나리오에서 "Zero-Tuning AIMD"로 보고된 성능(NVMe 2.02x, RPi5 3.53x)은 사실상 고정 512 KiB/s 정적 하한선 + 15 ms coalescing과 구별되지 않는다. 더욱이 소스 주석의 "converging in < 100 ms"는 50 ms 에포크 댐핑 하에서 수학적으로 불가능하다(4096 → 512 KiB/s 하강에 최소 8 에포크 = 400 ms, 512 KiB/s → 200 MiB/s 상승에 3,192 에포크 = 159.6초 소요). 진정한 폐루프 적응성을 입증하려면 부하 급변(idle ↔ burst) 및 다양한 SLO 목표에서 중간 평형 속도로 수렴·회복하는 시계열 데이터가 필요하다.

meta_ext_ctl.c의 CLI 검증은 parse_u64_strict()를 통해 --dev-cap-kibs, --coalesce-ms, --target-slo-ms의 음수·오버플로우·후행 문자를 차단하고 --tenant 파싱 오류 시 exit code 2를 반환한다. 그러나 P1 미비점으로 (a) --ablation-mode는 검증 없는 strtoul()을 사용하며 상한(≤ 3)도 확인하지 않고, (b) bind_kernel_slot()은 전역 sysfs 파일(/sys/kernel/meta_ext/slot_bind)에 쓰기 후 별도 fopen("r")로 읽는 TOCTOU 구조이며 실패(slot == 0) 시 오류 종료 대신 WARN: 후 무시하며, (c) --hotswap(bpf_link__update_map) 실행 시 새 BPF 오브젝트가 새 맵 인스턴스를 생성하므로 기존 정책의 토큰 잔액, ema_commit_ns, 미정산 tx_ring_map 상태가 승계되지 않고 초기화된다.

4. 실험 엄밀성 및 베이스라인 공정성 감사 (Experimental Rigor & Baseline Fairness)

4.1 베이스라인 보정 및 공정성 검증

저자들은 통상적인 시스템 논문보다 훨씬 공격적이고 다면적인 베이스라인을 설계했다. Linux 7.4의 신규 blk-iocost flushiops를 기본 auto 모드뿐 아니라 /dev/mmcblk0 실측 보정값(flushiops=218)까지 별도 평가했고, io.max를 wiops=4·10·20·100 파레토 스윕과 0-byte ZeroXattr·동일 cgroup AppAware로 대비시켰으며, 4x LVM dm-thin을 uncapped뿐 아니라 io.max로 배경 처리량을 맞춘 iso-bg 조건(dmthin_4x_iomax_iso_bg)까지 비교해 TailGuard의 P99 -32.4%·1.60x 배경 처리량 우위와 WearBudget B의 2.13x TPS·4.00x DRAM 절감을 동시에 보여주었다.

다만 스톡 커널 대조군인 meta_ext-user (3,420 LOC, SECCOMP_RET_USER_NOTIF + jbd2 tracepoint)의 비교 공정성에는 명확한 한계가 있다. 원고는 meta_ext-user를 동일 Linux 7.4가 아닌 Linux 6.18에서 별도 실행한 수치(7.28–10.42 µs IPC, Docker overlay2 2.17x, etcd -73.6%~-84.5%, 2시간 soak 2.44x)로 인용하면서도, meta_ext-user의 소스 코드와 원시 JSON(Fig. 3(a) 포함)을 모두 제출 번들에서 누락하여 독립 검증이 불가능하다. 또한 원시 JSON을 정밀 해부한 결과, 논문이 축소하거나 누락한 중요한 파레토 트레이드오프와 실험 편향들이 추가로 드러났다.

4.2 통계적 엄밀성, 멀티아키텍처·4-FS, 크래시 및 30분 Soak 심층 감사

교차 실행 비교(Cross-Run Comparison) 및 헤드라인 선택 편향: 초록·서론·Fig. 1(a)은 단일 시행(n = 1, 45 s)인 exp_meta_ext_g7_baselines.json의 577.8 TPS (3.55x, rpo_ms = 1000)를 대표 수치로 내세우지만, 훨씬 엄밀한 인터리브드 n = 5 통합 스위트(exp_meta_ext_v3_3_unified.json)에서 WearBudget B (rpo_ms = 500)는 469.21 ± 20.57 TPS (2.45x)이다. 마찬가지로 Table 10과 §4.5의 x86_64 NVMe AutoTailGuard 2.02x(433.05 TPS, 26.0 bg/s)는 21:08에 수행된 v4.2 JSON(p0_4a_autotailguard_fixed_n5)을 약 3시간 전(18:23) 수행된 v4.0 JSON의 unprotected(214.07 TPS)로 나눈 교차 실행 비율이어서 SLC/FTL 상태 변화가 통제되지 않았다. 통계 검정 세목에서 v3.3 unified JSON의 welch_tests는 정확한 Student-t 분포 대신 정규 Z-근사(p = 0.89755 대 정확값 0.90078)를 사용했으나 결론에는 영향이 없다. x86_64 NVMe WearBudget B vs wiops=20 P99는 정확한 양측 Welch t-검정에서 t = -3.077, df = 7.54, p = 0.0163으로 논문의 p = 0.016과 일치하며, ElasticFair vs wiops=100은 분산이 539.0x 작고 SD가 23.2x 좁지만 평균 TPS 차이(332.0 vs 301.9) 자체는 Welch p = 0.212로 유의수준 0.05에서 유의하지 않다.

누락된 트레이드오프 및 이상치 투명성 부족: exp_meta_ext_phase2_v42_fixes.json의 인터리브드 n = 3 2-SSD A/B 테스트에서 870 EVO의 배경 드리프트는 -50.9 ± 0.9%에서 -2.5 ± 6.3%로 극적으로 개선되었다(Welch p = 0.00075). 그러나 동일 JSON에 기록된 포그라운드 SQLite 드리프트(fg_drift_pct)는 Unsharded가 +2.30%인 반면 Sharded가 -16.43 ± 55.48% ([-42.20%, -4.29%, -2.79%])였음에도 원고에서 완전히 생략되었다. 원시 데이터를 보면 Trial 1 도중 870 EVO의 SLC 캐시가 포화되며 1,068.7 → 617.7 TPS로 급락한 뒤 Trial 2–3에서는 645–650 → 622–627 TPS(-3.5%)로 안정화된 물리적 아티팩트임이 드러나므로, 사전 SLC 워밍업 후 재측정하거나 솔직히 논의해야 한다. 또한 exp_meta_ext_g3_tbw.json의 단일 스레드 Open-Loop 테스트에서 Tier A는 TBW +5.86% 악화뿐 아니라 완료 시간이 29.97 s → 500.16 s(16.7x 지연), P50이 9.83 ms → 668.48 ms(68x 폭증), P99가 62.30 ms → 703.39 ms로 붕괴했고 Tier B(1s)도 P99가 311.33 ms(5.0x)로 상승했으나 원고 §4.4는 이 지연 페널티를 누락했다. tmpfs 측정 역시 초기 exp_meta_ext_g1_g2.json에서는 "pass": false(-2.004%)였고, x86_64 tmpfs(-26.0 ns)는 baseline Trial 1의 이상치(1.26M 대 나머지 4회 1.70M) 영향을 받았으나, 이상치 제외(Trials 2–5) 시 1.700M vs 1.710M(-3.5 ns)으로 <10 ns 노이즈 플로어 자체는 실측과 부합한다.

4-FS 일반화, 1,000/1,000 dm-log-writes, 및 30분 NVMe Soak 평가: ARM64 4-FS의 ext4 2.45x, XFS 1.55x, F2FS 4.86x(settle 1.000), v4.3 Btrfs 1.52x(Welch p = 0.000145)는 원시 JSON으로 뒷받침되지만, x86_64 NVMe Table 10의 Btrfs는 .meta_backing_bdev 이전 빌드(v4.0) 결과(1.01x)이므로 v4.3 재측정이 필요하다. 또한 x86_64 PM9A1 NVMe 실험이 호스트 데이터를 보존하기 위해 네이티브 파티션이 아닌 losetup --direct-io=on 루프백 이미지 위에서 수행된 점(870 EVO만 네이티브 ext4)은 본문에 명시되어 투명하나, 루프백 kthread 우회 및 추가 오버헤드 영향을 §5 한계에 정리할 필요가 있다. exp_meta_ext_v43_rpi5_fixes.json의 p0_5_dmlogwrites_1000_full_mount는 55개 억제 배리어·203개 로그 엔트리·30개 flush 에포크에 대해 1,000/1,000 e2fsck 통과(rc = 0: 112회, rc = 1 정상 저널 리플레이: 888회) 및 전체 1,000/1,000 읽기전용 마운트 JSON 파싱 검사, zero_byte_files: 0, corrupt_json_files: 0을 기록하여 AtomicJSON 크래시 일관성 검증으로 매우 높은 수준을 달성했다. 30분 Gen4 NVMe soak(exp_meta_ext_phase2_soak_1800s.json) 역시 501,686 tx, 9.7322 GiB, 윈도우 3→4 라이브 RCU 해시 리해시(ht_tombstones: 1,904 → 435), 3,630개 cgroup 회수, 0 슬롯 실패, 0 SLUB 누수(io_kiocb 256 B, jbd2_journal_head 128 B 불변)를 보여주었다. 다만 30분 soak JSON에 bg_ops_s가 기록되지 않아 장시간 배경 기아 여부를 독립 확인할 수 없고, 대조군인 unprotected soak이 30분이 아닌 5분(300 s)짜리인 점(post-SLC 정상상태 윈도우 2–6 대 3–5 비교로 267.9 / 137.7 = 1.95x를 구분 표기하긴 했으나)은 보완이 바람직하다.

5. 최종 SOSP '27 판정 및 실행 가능한 트리아지 (Final Verdict & Actionable Triage)

5.1 SOSP '27 PC 최종 판정 및 4인 심사위원단 점수 분포

⚬ Unambiguous SOSP '27 PC Decision: Weak Reject (P0 해결 및 재검증 전 채택 불가; P0 해소 시 Accept 승격 가능)

⚬ Overall Numerical Score: 2.8 / 5.0

심사위원 역할 (Simulated 4-Reviewer SOSP '27 PC Panel)	점수 (/ 5.0)	개별 판정	핵심 근거 요약
R1 (Storage & FS Systems Generalist)	3.5	Weak Accept	Shared-Metadata Trilemma 정식화와 4-FS struct_ops 추상화가 탁월함. 단, Btrfs 자기모순과 M=4 TBW 불일치 정리 필수.
R2 (Linux Kernel & io_uring/Concurrency Maintainer)	2.0	Reject	meta_ext_uring_resume_tw() SMP hrtimer UAF, IORING_OP_SETXATTR 타입 혼동 fdget(), ovl_fallocate/IS_SYNC 락 중 슬립, raw_spinlock 내 64 KiB GFP_ATOMIC 등 커널 안전성 결함이 치명적임.
R3 (eBPF & OS Extensibility Specialist)	2.8	Weak Reject	락프리 슬롯/링 설계는 참신하나 tx_settle_cb() CLEARING CAS 순서 오류, tx_add_cb() torn init, F2FS GC 무제한 차감, AutoTailGuard의 512 KiB/s 하한 고착 수정 필요.
R4 (Artifact Evaluation Chair / Experimentalist)	2.9	Weak Reject	55+ 지표의 정밀도, BPF 1,691 LOC 일치, 1,000/1,000 dm-log-writes·30분 soak는 인상적이나, M=4 TBW 정면 모순, Ablation B 등 핵심 JSON 누락, 커널 LOC/README 미동기화, 2-SSD FG 드리프트 누락으로 현 상태 AE 불가.
PC Panel Mean	2.80	Weak Reject	코어 아이디어는 Accept급(~4.0/5.0)이나, 커널·eBPF 안전성 버그 및 원고·아티팩트 정합성 결함으로 현 제출본은 채택 기준 미달.

5.2 P0 Blockers (Accept 도달을 위해 반드시 해결해야 할 필수 과제 — 총 4개 범주 / 9개 항목)

커널 안전성 P0 Blockers (4개 항목):

1. P0-K1 (io_uring/io_uring.c) — hrtimer SMP UAF 수정: meta_ext_uring_resume_tw()에서 kmem_cache_free(meta_uring_timer_cache, mt) 호출 직전에 반드시 hrtimer_cancel(&mt->timer)를 호출하여 softirq 콜백 완료를 동기화할 것.

2. P0-K2 (io_uring/io_uring.c) — IORING_OP_SETXATTR 타입 혼동 제거: IORING_OP_SETXATTR은 struct io_xattr이며 dfd가 없으므로 struct meta_uring_dfd_cmd 캐스팅 및 fdget()을 즉시 금지하고 AT_FDCWD 전용 분기(또는 실제 커널 구조체 공유 + BUILD_BUG_ON)로 분리할 것.

3. P0-K3 (fs/open.c, fs/read_write.c) — ovl_fallocate() 및 IS_SYNC vfs_write() 락 중 슬립 차단: vfs_fallocate()의 file->f_op->fallocate() 호출을 meta_ext_admit_enter()/exit()로 감싸고, vfs_write()/vfs_writev() 가드 조건에 IS_SYNC(inode)를 추가하며, 이를 12-path CONFIG_PROVE_LOCKING=y 스위트(14-path로 확장)에 편입해 재검증할 것.

4. P0-K4 (kernel/bpf/meta_ext.c) — raw_spinlock_t 내 64 KiB GFP_ATOMIC 할당 제거: meta_ext_ht_rehash_locked()의 kzalloc(32,792 B, GFP_ATOMIC)을 meta_ext_slot_lock 밖(workqueue + GFP_KERNEL/kvmalloc)으로 이동하고, CONFIG_PROVE_RAW_LOCK_NESTING=y + CONFIG_KASAN=y 활성화 커널에서 확장 lockdep 스위트 0 splat를 재검증할 것.

eBPF 정책·자료구조 P0 Blockers (2개 항목):
5. P0-B1 (meta_ext_slot_helpers.h) — tx_ring_map 2-Phase CAS 및 tx_add_cb() 레이스 수정: common_charge_commit()에서 bpf_loop(tx_settle_cb) 이전에 CAS(&ts->tx_seq, tx_seq, tx_seq | BIT(63))를 선점하고, tx_add_cb()는 slots[idx]를 CAS(0 -> slot)로 선점한 뒤 dirty[idx]에 항상 __sync_fetch_and_add를 수행하도록 수정할 것.
6. P0-B2 (meta_ext_slot_helpers.h) — F2FS GC 하한선 있는 토큰 차감 적용: META_FL_FS_GC 분기의 무제한 __sync_fetch_and_sub(&gst->dev_tokens, bytes)를 if (gcfg && gcfg->[span_1](start_span)[span_1](end_span)dev_cap_bps > 0) debit_tokens_bounded(&gst->dev_tokens, bytes, dburst);로 교체할 것.

원고 정합성 및 아티팩트 P0 Blockers (3개 항목):
7. P0-M1 — Btrfs 자기모순 해소 및 x86_64 v4.3 재측정: §4.3의 구버전 문장(30.69→30.72, 1.00x), Fig. 8 캡션, §5 Discussion의 1.00x 문구를 모두 v4.3 .meta_backing_bdev 결과로 통일하고, Table 9 Btrfs 행에서 v3.3 settle_ratio와 Host MiB 열의 4.1 MiB bg 혼용을 수정하며, x86_64 NVMe Btrfs도 v4.3 패치로 재실행해 Table 10을 갱신할 것.
8. P0-M2 — M=4 Open-Loop TBW 정면 모순 해결: §4.4·§5의 -36.7%/8.14x 주장을 실제 재현 가능한 M=4(locality_steered > 0 확인 포함) 원시 JSON으로 교체하거나, 실제 v4.3 실측값(+2.89%/3.55x)에 맞추어 원고를 수정할 것.
9. P0-M3 — 누락된 헤드라인 원시 JSON 전수 보강 및 커널 LOC/파일 수 통일: Ablation B (23.02x), RPi5 ZeroXattr (3.03x), Table 7 테넌트별 덤프, RPi5 dm-thin(3.96x vs 7.65x 일치), io_uring/mmap/copy_up/child_escape, meta_ext-user 원시 JSON을 번들에 포함시키고, Fig. 4 다이어그램·§3.5·Table 4·GitHub README의 커널 LOC/파일 수를 실제 패치(45 files, +2,204 / -26 LOC)와 100% 일치시킬 것.

5.3 P1 Minor / Camera-Ready Suggestions (완성도 제고 권고)

1. AutoTailGuard 적응성 실증 및 동일 실행 대조군: 포화 시 512 KiB/s 하한선 고착(sd = 0.0)을 넘어 부하 급변(idle ↔ burst) 및 다양한 target_slo_ms에서 중간 평형 속도로 수렴·복구하는 시계열을 추가하고, 코드 주석(converging in < 100 ms)을 50 ms 에포크 실제 수렴 시간(400 ms 하강)과 일치시키며, NVMe AutoTailGuard 비교 시 동일 실행 내 인터리브드 unprotected 대조군을 함께 측정할 것.

2. 2-SSD 샤딩 FG 드리프트, 30분 Soak 및 Open-Loop 지연 투명화: 870 EVO SLC 사전 워밍업 후 n = 3 2-SSD A/B의 fg_drift_pct를 함께 보고하고, 30분 NVMe soak JSON에 bg_ops_s를 기록하며, 단일 스레드 Open-Loop Tier A의 500.2 s 완료 시간(668 ms P50) 트레이드오프를 §4.4에 명시할 것.

3. 커널·eBPF 엣지 케이스 하드닝: ext4_meta_rpo_work_fn()에 j_running_transaction == NULL 시 blkdev_issue_flush() 폴백 추가(overwrite-in-place fdatasync RPO 보장), fs/xfs/xfs_log_cil.c에 if (meta_ext_enabled() && ...) 가드 추가, btrfs_meta_backing_bdev()의 원시 bdev * 반환을 dev_t 반환으로 변경, get_dev_state()의 last_activity_ns 갱신을 초당 1회로 스로틀링, ops->slot_release()를 meta_ext_slot_rcu_cb()로 이동, lookup_open() out_dput:에서 meta_ext_locality_hint 초기화, io_uring AT_FDCWD tmpfs 오귀속 방지 및 meta_ext_ctl.c의 --ablation-mode 엄격 파싱 + slot_bind 실패 시 비정상 종료 처리를 적용할 것.

4. 원고 표·그림 최종 검수 및 한계 보완: Table 5의 etcd 괄호 (meta_ext-user suite) 제거, Table 8 "40% more"를 JSON 근거(+22.5% 또는 테넌트 덤프 실측값)와 일치, Fig. 8(c) 바 라벨과 Table 7 정렬의 최종 PDF 시각 검수, §3.2의 io_uring 오피코드 목록 갱신, §5에 x86_64 NVMe 루프백(--direct-io=on) 사용·nfsd PF_KTHREAD 우회·핫스왑 시 맵 상태 초기화 한계 명시를 수행할 것.

5.4 ACM Artifact Evaluation 배지 판정 (현 상태 기준)

ACM AE Badge	현 상태 판정	근거 및 통과 조건
Artifacts Available	Fail As-Is (Conditionally Eligible)	공개 GitHub 미러(sunggonkim/Warewell, 49 commits)가 존재하나, README 기준 커널 패치(2,167 LOC / 44 files)와 결과 JSON(5개)이 v4.3 제출본과 미동기화 상태이며(하위 코드 디렉터리 상세 목록은 직접 조회 불가), 리포지토리 루트에 내부 LLM 감사·기획 문서(GEMINI_V33/V34_DEEP_RESEARCH_AUDIT.md, REVIEW_LOG.md, SOSP_BEST_PAPER_PLAN.md)가 잔존하고, 영구 아카이브 DOI(Zenodo 등)와 릴리스 태그가 없다. v4.3 동기화·내부 문서 정리·Zenodo DOI 발급 시 즉시 통과 가능.
Artifacts Evaluated — Functional	Fail As-Is	패치 적용·컴파일·실행이 두 아키텍처에서 입증되었고 BPF/컨트롤러 1,691 LOC가 정확히 일치하나, 6건의 P0 커널·BPF 안전성 결함(hrtimer UAF, IORING_OP_SETXATTR 타입 혼동, ovl_fallocate/IS_SYNC 락 중 슬립, raw_spinlock 64 KiB kzalloc, tx_ring_map 레이스, F2FS GC 무제한 차감)이 존재하고, 제출 번들에 자동화 벤치마크 스크립트 및 meta_ext-user 소스가 빠져 있다. P0 패치 + 원클릭 재현 스크립트 동봉 시 통과 가능.
Artifacts Evaluated — Reproduced	Fail As-Is	15개 JSON의 55+ 핵심 지표 및 IEC 변환(0.00% 오차)은 정확히 일치하나, M=4 Open-Loop TBW(36.7% / 8.14x vs 첨부 JSON 2.89% / 3.55x)의 정면 충돌, Btrfs Table 9의 버전 혼합, 그리고 Ablation B(23.02x)·RPi5 ZeroXattr(3.03x)·Table 7 테넌트별 로그·RPi5 dm-thin(3.96x)·meta_ext-user 원시 JSON 누락으로 인해 논문의 핵심 주장을 현 아티팩트만으로 완전 재현할 수 없다. 누락 로그 보강 및 M=4/Btrfs 재실행 동기화 후 통과 가능.




Gemini가 보고서에 사용한 소스
  

  blk-iocost: charge flushes and zone appends - LWN.net

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  CVE-2026-99796: kernel - OX.Radar

  io_uring/cancel.c - Linux v7.4-rc7 - /

  io_uring/xattr.c - pub/scm/linux/kernel/git/mda/linux-next

  io_uring/xattr.c - pub/scm/linux/kernel/git/aliceryhl/linux

  io_uring/fs.c · sm8150/7.0-wip - Linux - GitLab

  [PATCH RFC 02/12] vfs: allow the parent lock to be shared for

  [PATCH] ext4: publish jinode after initialization - Linux-Kernel Archive

  Linux 5.10.162 - LWN.net

  linux/kernel/fork.c at master · torvalds/linux - GitHub

  [PATCH V3 3/9] fork: move PF_IO_WORKER's ... - Linux-Kernel Archive

  [PATCH openEuler-5.10-LTS 01/50] Revert "[Huawei] io_uring:drop

  file.c source code [linux/fs/overlayfs/file.c] - Codebrowser

  Re: [RFC v2 3/4] overlayfs: Optimize credentials usage

  include/linux/fs.h - kernel/common - Git at Google

  linux/include/linux/fs.h at master · torvalds/linux - GitHub

  Linux write 系统调用源码分析（Linux-6.6.46） - jklincn

  Error Trace | Linux Verification Center

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  ChangeLog-6.13.11 - mirrors.kernel.org

  ChangeLog-5.10.4 - mirrors.kernel.org




Gemini가 읽었지만 사용하지 않은 소스
  linux/block/blk-iocost.c at master · torvalds/linux - GitHub

  drm-tip - DRM current development and nightly trees

  红山开源极速下载/linux：Linux 内核源码树。 Linux kernel source tree

  mirrors/linux - git.alexrp.com

  fs/namei.c - kernel/common - Git at Google

  linux/fs/namei.c at master - torvalds - GitHub

  ChangeLog-6.13 - The Linux Kernel Archives

  [syzbot] [ocfs2?] possible deadlock in ocfs2_get_system_file_inode

  fs/namei.c - kernel/common - Git at Google - Android GoogleSource

  [syzbot] [kernfs?] possible deadlock in mnt_want_write (6)

  Vulnerability Summary for the Week of February 24, 2025 - CISA

  Changelog in Linux kernel 4.19.323 - OpenNET

  namei.c source code [linux/fs/namei.c] - Codebrowser

  [PATCH 08/12] vfs: add O_CREAT|O_DIRECTORY to open*(2)

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  CVE-2026-99796 - CVE Record

  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  Excessive Platform Resource Consumption within a Loop in kernel

  Changelog - The Linux Kernel Archives

  6.12.115 - The Linux Kernel Archives

  GitHub - sunggonkim/Warewell · GitHub

  xattr.c « io_uring - DRM current development and nightly trees

  io_uring: for requests that require async, force it - drm-tip

  [PATCH v4 0/3] io_uring: add fremovexattr and flistxattr support

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  Merge tag 'io_uring-7.0-20260216' of git://git.kernel.org/pub/scm

  - Kernel - mailweb.openeuler.org

  [PATCH v9 00/13] Add dmabuf read/write via io_uring

  openclose.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes

  io_uring: Add IORING_OP_DUP - LWN.net

  Merge tag 'for-6.8/io_uring-2024-01-08' of git://git.kernel.dk/linux

  [PATCH] io_uring/openclose: allow an empty path with

  [v3,06/38] vfs: break parent dir delegations in open ... - Patchwork

  [PATCH RFC v2 06/28] vfs: break parent dir ... - Linux-Kernel Archive

  走进Linux 内核：从touch 命令到磁盘inode 的完整旅程 - CSDN博客

  Diff - kernel/common - Git at Google - Android GoogleSource

  Diff - kernel/common - Git at Google - Google Open Source

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-code

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-Paper

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-code/results

  https://github.com/sunggonkim/Warewell/tree/main/Warewall-code/scripts

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  Life of an io_uring Request - Linux Kernel Internals

  Merge tag 'io_uring-7.2-20260724' of git://git.kernel.org/pub/scm

  io_uring: introduce attributes for read/write and PI support - drm-misc

  [PATCH] io_uring/rw: preserve partial result for iopoll

  [PATCH v2 1/4] io_uring: add REQ_F_IOPOLL - Linux-Kernel Archive

  [RFC 00/12] io_uring dmabuf read/write support

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  xattr.c « fs - Kernel DRM miscellaneous fixes and cross-tree changes

  [PATCH RFC -next 03/12] fs: pass struct path to xattr helpers

  Linux v7.4 - fs/internal.h

  of 1302984

  [PATCH v4 0/3] io_uring: add fremovexattr and flistxattr support

  [PATCH RFC 04/13] fs: add F_OFD_SEAL_META

  of 1943922

  of 1279309

  KMSAN: uninit-value in __crc32c_le_base (4) - syzbot

  [PATCH 3.2 071/153] Btrfs: fix extent state leak from tree log

  [syzbot] [crypto?] KMSAN: uninit-value in __crc32c_le_base (4)

  ChangeLog-5.8.3 - The Linux Kernel Archives

  BTRFS on SMR HDD switches to Read-only mode #415 - GitHub

  https://www.kernel.org/pub/linux/kernel/v3.x/ChangeLog-3.16.57

  https://syzkaller.appspot.com/text?tag=CrashReport&x=1173d1f8580000

  KMSAN: uninit-value in __crc32c_le_base (3) - syzbot

  io_uring: futex wakeups that a preempted lower-priority task can't

  [RFC PATCH 00/15] io_uring: thread identity handoff for blocking

  api.github.com

  ChangeLog-6.18.60 - The Linux Kernel Archives

  Changelog in Linux kernel 6.12.115 - OpenNET

  include/linux/io_uring_types.h - pub/scm/linux/kernel/git/vdubeyko

  include/linux/io_uring_types.h - Linux v7.4-rc7 - /

  [v7] Add dmabuf read/write via io_uring | Patchew

  [v4] Add dmabuf read/write via io_uring | Patchew

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  BUG: unable to handle kernel paging request in ... - syzbot

  linux/mm/memory.c at master · torvalds/linux - GitHub

  memory.c source code [linux/mm/memory.c] - Codebrowser

  [PATCH 06/14] f2fs: prepare mmap write faults for large folios

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  Memory Management | What is the Utopian World! - Kernel

  of 1429772

  io_uring/io_uring.c - Linux v7.4-rc7

  io_uring.c « io_uring - linux-toradex.git - Linux kernel for Apalis and

  io_uring/sync.c - linux/kernel/git/gregkh/driver-core - Git at Google

  sync.c source code [linux/io_uring/sync.c] - Codebrowser

  mm/memory.c - GitLab

  fs/ext4/inode.c - kernel/common - Git at Google

  linux/fs/ext4/inode.c at master - torvalds - GitHub

  inode.c source code [linux/fs/ext4/inode.c] - Codebrowser

  SSA-457936 - Siemens ProductCERT

  RHSA-2026:3634 - Vulnerability-Lookup - CIRCL

  jbd2: Fix oops in jbd2_journal_file_inode() - linux-yocto-3.19

  [PATCH openEuler-1.0-LTS] ext4: publish jinode after initialization

  Re: [PATCH] ext4: attach jinode before inline data conversion in setattr

  Memorizer - Fierce Lab

  mm/memory.c - kernel/common - Git at Google

  mm/memory.c - kernel/common - Git at Google

  mm/memory.c - kernel/common - Git at Google

  Allow the [page|pfn]_mkwrite callbacks to drop the mmap_sem

  RISC-V 缺页异常处理程序分析（3） - 泰晓科技

  Linux 内核之旅（二十）：内核视角下的共享内存 - 熊喵君的博客

  Linux mem 1.2 用户态进程空间布局--- mmap()详解- pwl999 - 博客园

  Linux(x86-32bit)のページフォルトハンドラを読んでみる(その6) - Qiita

  页错误异常处理(page fault)的实现原创 - CSDN博客

  linux/io_uring/io_uring.c at master · torvalds/linux - GitHub

  io_uring/io_uring.c - kernel/common - Git at Google

  Re: [PATCH] io_uring: Optimization of buffered random write

  [PATCH] io_uring: Optimization of buffered random write

  io_uring/io_uring.c - linux/kernel/git/gregkh/driver-core - Git at Google

  Martins3.github.io/docs/kernel/iouring/async/epoll.md at master

  Who Ran While You Waited? Culprit-Attributed CPU Contention for

  SchedBlame: Who Ran While You Waited? - arXiv

  SchedBlame: Who Ran While You Waited? Culprit-Attributed CPU

  Who Ran While You Waited? Culprit-Attributed CPU Contention for

  Honglei Wang (disambiguation) - dblp

  Connected Papers | Find and explore academic papers

  [PDF] SchedBlame: Who Ran While You Waited? Culprit-Attributed

  Detecting Noisy Neighbors in CPU-Isolated Cgroups Environments

  Apple Podcast：《Condor Currents》〈SchedBlame: Who Ran

  Sascha Winkelhofer's research works | Vrana GmbH (Germany

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Locked In, Leaked Out: Measuring Isolation via Kernel Locks - arXiv

  Michael Swift - Computer Sciences - University of Wisconsin–Madison

  Michael Swift 0001 - DBLP

  Advancing Cloud Infrastructure Supportability - HTTPS Not Available

  shows examples (code snippets) of private, shared, and incidentally

  Operating Systems Jul 2025 - arXiv

  SICE: A hardware-level strongly isolated computing environment for

  Cache_ext: Customizing the Page Cache with eBPF for SOSP 2025

  cache_ext: Customizing the Page Cache with eBPF - Asaf Cidon

  김도현 SOSP`25 참석후기 - KAIST OS Lab

  GitHub - cache-ext/cache_ext

  cache_ext: Customizing the Page Cache with eBPF - Tal Zussman

  SOSP 2025: The 31st Symposium on Operating Systems Principles

  cache_ext: Customizing the Page Cache with eBPF | Request PDF

  Calendar | BU Systems Seminar

  kernel/fork.c - kernel/common - Git at Google - Android GoogleSource

  Here - The Linux Kernel Archives

  ELSA-2023-12786 - Unbreakable Linux Network - Oracle

  Oracle Linux 8 ELSA-2023-12974 Critical: Kernel Security Update

  ChangeLog-7.2.14 - The Linux Kernel Archives

  fork: Make init and umh ordinary tasks | Patchew

  [PATCH 4/5] io_uring: add symlink opcode for current working

  linux/fs/overlayfs/file.c at master - torvalds - GitHub

  fs/overlayfs/file.c - kernel/common - Git at Google

  xfs_file.c « xfs « fs - linux-dev - see feature branches

  [PATCH OLK-5.10 v3 000/107] NTFS read-write driver GPL

  linux/fs/xfs/xfs_file.c at master - GitHub

  xfs_file.c source code [linux/fs/xfs/xfs_file.c] - Codebrowser

  file.c source code [linux/fs/exfat/file.c] - Codebrowser

  include/linux/fs.h · sc7280-6.17-wip - GitLab

  동시성 디버깅 종합 가이드 - 리눅스 커널 정리 /with MINZKN

  Cloudera AI Release Notes

  Diff - kernel/common - Git at Google - Android GoogleSource

  xfs_log_cil.c « xfs « fs - drm-intel - Linux driver for Intel graphics

  [PATCH openEuler-5.10 01/28] xfs: fix an ABBA deadlock in

  linux-yocto-3.19 - Unnamed repository; edit this file 'description' to

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  [PATCH openEuler-23.09 1/2] xfs: fix per-cpu CIL structure

  [PATCH openEuler-5.10 001/129] ipvlan: Introduce l2e mode - Kernel

  fs/btrfs/delayed-ref.c - kernel/msm.git - Android GoogleSource

  linux-yocto-4.4 - Linux 4.4 Embedded Kernel - Yocto git

  https://cdn.kernel.org/pub//linux/kernel/v4.x/ChangeLog-4.3.3

  openSUSE Security Update : the Linux Kernel ... - Tenable

  btrfs: delayed-ref: double free in btrfs_add_delayed_tree_ref() - drm

  SUSE-SU-2019:1532-1: important: Security update for the Linux

  linux-next: Tree for Aug 5 - Linux-Kernel Archive

  [PATCH v4 12/22] lib/stackdepot: use read ... - Linux-Kernel Archive: Re

  Patch "Btrfs: fix regression running delayed references when using

  [security-announce] openSUSE-SU-2019:1579-1: important




생각
