SOSP '27 독립 심사 및 아티팩트 감사 보고서: meta_ext

본 심사는 제출 논문 *"meta_ext: Extensible Cross-Context Storage Metadata Isolation and Pre-Lock Coalescing"*과 동반된 Linux 7.4.0 커널 패치, 6종의 eBPF struct_ops 정책 및 컨트롤러, 원시 실험 JSON 로그, 그리고 공개 저장소(Warewell)를 제1원리에서 전면 교차 감사한 결과입니다. 결론부터 명확히 제시하면, 본 논문은 SOSP '27 최종 판정 Weak Reject (종합 점수 2.9 / 5.0, 4인 PC 패널 분포 2.5 / 3.0 / 2.6 / 3.5)입니다.

본 연구가 정식화한 Shared-Metadata Isolation Trilemma(블록 계층의 cgroup 신원 소실, 파일시스템 진입 후 락 우선순위 역전, 유저스페이스 seccomp_unotify의 IPC·비동기 I/O 장벽)와 이를 풀기 위한 3계층 커널 아키텍처(0-lock pre-admission, 0%-SLUB-bloat cross-context causal charging, BPF_MAP_TYPE_STRUCT_OPS 기반 원자적 BPF_LINK_UPDATE)는 SOSP급 시스템 설계 기여를 갖추고 있습니다. 특히 CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y 하에서 12개 경로 전수 통과(0 dmesg splats, 0 lockdep violations), io_kiocb(256 B) 및 jbd2_journal_head(128 B)의 0% SLUB 팽창 유지, io.max 파레토 프런티어 정직 비교, 그리고 공정한 4-way dm-thin 평가는 수준 높은 시스템 엔지니어링 역량을 보여줍니다.

그럼에도 불구하고 소스 코드와 원시 JSON을 한 줄씩 대조한 냉정한 감사에서 Accept를 가로막는 3개 범주의 치명적 P0 Blockers가 확인되었습니다. 첫째, Btrfs는 멀티디바이스 익명 슈퍼블록을 사용하여 sb->s_bdev == NULL임에도 fs/btrfs/super.c에 .meta_backing_bdev가 구현되지 않아 모든 Btrfs VFS/io_uring/mmap 호출이 tmpfs 고속 우회(bypass)로 빠지며 ops->admit()가 단 한 번도 실행되지 않는 커널 결함이 존재합니다. 논문은 Btrfs의 1.00x 성능 동등성을 CoW 직렬화 때문이라고 해석했으나, 원시 JSON의 Btrfs 백그라운드 커밋량(20,442,391 B = 19.50 MiB / 15 s = 1.30 MiB/s = 1,330.9 KiB/s, 설정 상한 350 KiB/s의 3.80배)이 제어 우회의 결정적 증거입니다. 둘째, eBPF tx_ring_map의 미초기화 배열 대상 publish-before-write 데이터 오염 레이스, 6개 정책 중 4개에서 사문화된(dead code) 256-slot 디바이스 회수 로직, VFS pre-admission의 PF_KTHREAD 예외 누락, io_uring의 SETXATTR/FSETXATTR/LINKAT/SYMLINKAT 완전 우회 및 AT_FDCWD 경로 우회가 코드에서 직접 확인되었습니다. 셋째, 원시 JSON과 논문 서술 간에 중대한 보고·실험 타당성 괴리(dm-log-writes 1,000회 중 실제 JSON 마운트 검증은 100회뿐임에도 미고지, v4.2 NVMe AutoTailGuard 5회 전수 512.0 KiB/s 하한선 고착 및 약 2시간 45분 전 세션과의 비인터리브 비교, v4.2 M=4 Open-Loop TBW의 부정적 Tier A 결과(-2.56%, locality_steered_delta = 0) 누락, loop --direct-io=on 기반 NVMe 측정이 네이티브 SATA SSD보다 2.7–3.1배 느린 하드웨어 교란, 그리고 논문 주요 표·그림의 원시 JSON 로그 절반가량 부재)가 존재합니다. 이 P0 결함들을 모두 수정하고 재검증한다면 본 논문은 높은 가능성으로 Accept (4.2+ / 5.0) 반열에 도달할 잠재력을 지닙니다.

1. 논문 서사 및 행 단위 수치·클레임 전수 교차 감사

논문의 전체 논리 전개(Abstract → Intro → Background → Design → Evaluation → Discussion → Related Work → Conclusion)는 문제 동기화에서 설계 원칙 도출, 인과적 제거 실험(Ablation A–D), 다중 아키텍처 확장까지 매끄럽게 이어집니다. 특히 Linux 7.4의 최신 업스트림 기능인 blk-iocost flushiops를 직접 인용·보정한 뒤에도 공유 jbd2 스레드가 루트 cgroup에서 실행되는 구조적 한계로 인해 격리가 실패함을 실증한 서사는 설득력이 높습니다. 다만 논문 본문·표·그림의 개별 수치와 코드를 원시 로그(v42_all_raw_results.txt) 및 패치 파일과 행 단위로 대조한 결과, 정밀하게 검증된 결과들과 함께 간과할 수 없는 보고 괴리 및 아티팩트 누락이 드러났습니다.

1.1 코드 규모(LOC) 및 정적 계측 지점 전수 검증

유니파이드 디프(unified diff)의 모든 헝크 헤더(@@ -a,b +c,d @@)와 삭제 행을 정확히 합산한 결과, 42개 수정 파일의 총 변경량은 +1,046 / -26줄로 논문이 주장한 삭제 행 수(26 deleted) 및 3개 서브시스템의 추가 행 수(VFS/ovl/mm/uring 607, ext4 & jbd2 252, XFS/F2FS/Btrfs 165)와 단 한 줄의 오차도 없이 정확히 일치합니다. 또한 논문이 주장한 26개 0-lock pre-admission 삽입 지점 역시 실제 패치에서 fs/namei.c(6), fs/open.c(5), fs/utimes.c(1), fs/xattr.c(4), fs/read_write.c(2), fs/sync.c(4), fs/overlayfs/file.c(1), mm/memory.c(2), io_uring/io_uring.c(1)로 정확히 26개임이 확인되었으며, tx_ring_map 메모리 크기 또한 sizeof(struct meta_tx_slot) = 416 B × 256 = 106,496 B = 104.0 KiB로 정확히 일치합니다.

위 요약 보드의 해석 시 중요한 교차 검증 보정이 필요합니다. 상단 4개 핵심 지표(Lockdep 12/12 PASS, Pre-Admit 26개 지점, dm-log-writes JSON 마운트 검증 100/1,000, AutoTailGuard NVMe 512.0 KiB/s 하한선 고착)는 원시 로그와 패치에서 확정된 사실입니다. 반면 하단 막대 그래프에 반영된 자동 행 계수(Core 776, BPF/ctl 1,434)는 공백·주석을 제외한 추정치나 과소 집계치에 해당하며, 실제 제출된 원본 파일(meta_ext_linux74_v42_patch.txt 및 v42_all_bpf_policies.txt)의 물리적 개행 수(wc -l)를 직접 행 단위로 전수 검수한 결과는 다음과 같습니다. 42개 수정 파일의 +1,046 / -26줄(Core 수정 +22, VFS/ovl/mm/uring +607, ext4 & jbd2 +252, XFS/F2FS/Btrfs +165)에 신규 2개 파일(include/linux/meta_ext.h 278줄, kernel/bpf/meta_ext.c ~843줄)을 합산하면 Core struct_ops는 논문의 1,143줄(총 커널 추가 LOC 2,167)과 정합하며, eBPF 측 역시 meta_ext_common.h(162줄) + meta_ext_slot_helpers.h(478줄) = 640줄, 6개 정책(TailGuard 107, AutoTailGuard 139, WearBudget 131, ElasticFair 100, AppAware 107, SyncShield 95, 합계 679줄), meta_ext_ctl.c(317줄)로 확인됩니다. 따라서 LOC 자체에서는 Table 2 정책 합계(679)와 Table 4(683) 사이의 사소한 4줄 불일치(P1)만 존재합니다. 대신 실제 빌드·문서 아티팩트 결함은 공개 GitHub 저장소 README.md가 커널 빌드 시 CONFIG_META_EXT=y 활성화를 지시하는 데 반해, 실제 kernel/bpf/Kconfig에는 CONFIG_META_EXT 심볼 자체가 존재하지 않고 CONFIG_META_EXT_ABLATION_HOOK만 정의되어 있으며 kernel/bpf/Makefile은 CONFIG_BPF_SYSCALL에 무조건 연결되어 있다는 점입니다.

1.2 원시 JSON 대조 결과: 검증 통과 항목 vs. 중대 괴리·누락 항목

첨부된 6개 원시 JSON(v42_all_raw_results.txt)의 모든 평균, 표준편차, 95% 신뢰구간(t-분포), 비율, 가속비, Welch t-검정 p-값을 독립 재계산하여 논문 본문 및 표와 대조한 결과는 아래 표와 같습니다.

검증 영역 / 지표	논문 주장 (meta_ext_v42_main.pdf)	원시 JSON / 코드 실측 (v42_all_raw_results.txt 등)	감사 판정 및 사유
ARM64 Lockdep 12-Path	12/12 PASS, 0 splats, 0 violations, 10k cgroup 3.84 s	overall_pass: true, dmesg_splat_count: 0, 10,000 in 3.84 s, 896 uring cancel	완전 일치 (PASS)
ARM64 v3.3 tmpfs & delalloc	450.7k -> 457.2k ops/s (-32.3 ns, -1.45%), 1.273x (3.99 vs 3.13 MiB)	450,663.39 -> 457,175.51, -32.3 ns, 4,184,064 / 3,286,491 = 1.2731x	완전 일치 (PASS)
ARM64 v3.3 Pareto (n=5), AppAware, SyncShield, Ablation A/C/D	8개 구성 전수 보고, AppAware 238.4x, SyncShield 3.00x/4.16x, Ablation A 6.88x, C -41.5%, D 474.89 TPS	모든 평균·SD·CI95(t=2.776 적용)·가속비 소수점 2자리까지 정확히 일치	완전 일치 (PASS)
4-FS 일반화 (Table 9 & Table 10)	ARM64 2.45/1.55/4.86/1.00x, NVMe 1.70/1.62/2.98/1.01x, Btrfs "CoW 직렬화"	수치 자체는 일치하나 Btrfs는 sb->s_bdev == NULL로 admit() 100% 우회 (19.50 MiB / 15 s = 1.30 MiB/s)	치명적 오진 (P0)
dm-log-writes 1,000-Replay	1,000/1,000 e2fsck (110/890) 및 "0 zero-byte or corrupt JSONs"	replays_total: 1000, nr_log_entries: 195, mount_json_checked: 100 (10%만 마운트 검증)	과장/미고지 (P0)
NVMe AutoTailGuard (v4.2)	slo=5 ms, 433.1 TPS (2.02x), 4.88 ms P99, 26.0 bg/s	5회 전수 aimd_rate_kibs = 512.0 (SD=0.0, 하한선 고착); 2.02x는 약 2시간 45분 전 세션 unprotected 사용	제어 실패·비인터리브 (P0)
M=4 Open-Loop TBW (v4.2)	§4.4/§5: 1,000 ops, Tier A -36.7% (52.66 -> 33.33 KiB/op), Tier B 8.14x (6.47 KiB/op)	첨부 v4.2 로그(p0_1_m4_openloop_tbw_v42, 600 ops): Tier A -2.56% 악화 (locality_steered_delta: 0), Tier B 2.69x — 논문에서 완전 누락	부정적 결과 누락 (P0)
2-SSD Sharding (n=3 A/B)	Unsharded -50.9 ± 0.9% vs Sharded -2.5 ± 6.2%	Sharded BG CI95 = 6.28% (6.3%로 반올림해야 함); Sharded FG drift -16.43 ± 55.48% (Trial 1 -42.2% SLC 절벽) 미공개	반올림 오류·교란 미고지 (P1)
30분 NVMe Soak (1800 s)	501,686 tx, 9.7322 GiB, 1.95x steady-state, 7.1–10.0 ms post-SLC, 36 overwrites = 0.007%	36 / 501,686 = 0.00718%이나 분모가 total_commits가 아닌 SQLite tx 수; post-SLC P99는 7.61–9.96 ms (7.13 ms는 SLC 포화 전 W1); total_commits·bg_ops_s·사용 정책 미기록	분모 오류·로그 불완전 (P1)
사소한 반올림 / 표기 오차	ARM64 300 s soak P99 -69.6%; NVMe AppAware 171.4x; Table 2 정책 합 679 vs Table 4 683	실측 (5.81/19.08-1) = -69.55% (-69.5%); 437.19/2.55 = 171.45x (171.5x); 6개 정책 실측 합 679 LOC	경미한 표기 오류 (P1)
아티팩트 원시 로그 완전성	Table 6·7·8, Fig 1·3·7·8a–b·9, Docker, etcd, calibrated flushiops, Ablation B	v42_all_raw_results.txt 및 GitHub Warewall-code/results/에 해당 원시 JSON 파일 부재	재현 아티팩트 누락 (P0/AE)

핵심적으로 짚어야 할 점은, v3.3 ARM64 통합 스위트와 x86_64 4-way dm-thin 및 WearBudget B/ElasticFair 파레토 수치 자체는 조작 없이 정직하게 계산되었다는 사실입니다(TailGuard vs wiops=4의 Welch p=0.898 동등성까지 숨기지 않고 보고함). 그러나 v4.2 마감 직전 추가된 패치·실험(dm-log-writes, AutoTailGuard, 2-SSD sharding, M=4 Open-Loop TBW, 30-min soak)에서 서둘러 결과를 통합하며 발생한 검증 누락, 하한선 고착, 비인터리브 비교, 부정적 로그 배제가 논문의 신뢰도를 크게 훼손하고 있습니다.

2. Linux 7.4 커널 패치 및 동시성·안전성 심층 감사

meta_ext_linux74_v42_patch.txt의 모든 변경 파일을 VFS, OverlayFS, io_uring, mm, jbd2, ext4, XFS, F2FS, Btrfs, cgroup 계층별로 추적한 결과, 설계상의 영리한 구현들과 함께 Lockdep 테스트가 잡아내지 못한 실제 커널 버그 및 설계 결함이 다수 확인되었습니다. 아래 표는 커널 및 eBPF 계층의 핵심 결함 경로를 심각도별로 집약한 감사 매트릭스입니다.

심각도	서브시스템 / 파일	결함 메커니즘	실제 시스템 영향
P0	Btrfs (fs/btrfs/super.c 누락) & OverlayFS (fs/overlayfs/super.c)	Btrfs 익명 슈퍼블록의 sb->s_bdev == NULL에 대한 .meta_backing_bdev 미구현; OverlayFS도 upper->mnt_sb->s_bdev 직접 반환	모든 Btrfs VFS/io_uring/mmap 및 Btrfs 상단 OverlayFS 호출이 tmpfs 고속 우회로 빠지며 ops->admit() 100% 미실행
P0	VFS Pre-Admit (include/linux/meta_ext.h, kernel/bpf/meta_ext.c)	current->flags & PF_KTHREAD 예외 검사 부재	drivers/block/loop.c lo_req_flush()의 vfs_fsync() 등이 SyncShield 하에서 강제 수면되어 블록 워커 우선순위 역전 유발
P0	io_uring (io_uring/io_uring.c)	IORING_OP_SETXATTR/FSETXATTR/LINKAT/SYMLINKAT 누락 및 AT_FDCWD 시 current->fs pwd 기준 판정	io_uring ZeroXattr가 do_setxattr() 직행으로 100% 우회; tmpfs CWD + 플래시 절대경로 조합 시 io-wq 워커 내부 블로킹 수면 발생
P0	ext4 Tier B (fs/ext4/fsync.c, fs/ext4/namei.c)	무저널(!s_journal) 검사 이전에 RPO 우회 분기 배치; EXT4_I()->jinode를 smp_load_acquire() 없이 역참조	-O ^has_journal 마운트에서 영구 플러시 누락 및 ARM64 약한 메모리 순서에서 미초기화 jinode 레이스 위험
P0	Slot Allocator & jbd2 (kernel/bpf/meta_ext.c, fs/jbd2/*)	raw_spin_lock 내 무유예 RCU 이중 버퍼 덮어쓰기, 64-probe 슬롯 누수, 정책 교체 시 slot_configured[] 미초기화, b_meta_slots[4] 세대 태그 부재	고빈도 cgroup 회전 시 선점된 RCU 리더의 상속 누락, 슬롯 영구 누수, 장기 체크포인트 버퍼의 ABA 타 테넌트 오과금
P1	F2FS (fs/f2fs/gc.c, fs/f2fs/file.c) & VFS (fs/namei.c)	F2FS GC가 cgid=0 전달 후 BPF slot==0에서 즉시 탈출; 롤포워드 cbytes 동일값 2회 전달; 비-ext4 경로에서 locality_hint 잔류	F2FS GC 과금 100% 사문화; settle_ratio=1.000의 구조적 동어반복; 에러/타 FS 경로 후속 생성 시 힌트 누수

2.1 치명적 P0 커널 결함: Btrfs sb->s_bdev == NULL으로 인한 Pre-Admission 100% 우회

include/linux/meta_ext.h의 meta_ext_backing_bdev(sb)는 sb->s_bdev가 NULL일 경우 sb->s_op->meta_backing_bdev(sb) 콜백에 의존하며, 이마저 NULL이면 meta_ext_pre_admit_sb(), __meta_ext_pre_admit_query(), meta_ext_uring_admit(), 그리고 mm/memory.c 폴트 훅이 즉시 tmpfs 우회로 판정하고 ops->admit()를 호출하지 않은 채 반환합니다. 그러나 Btrfs는 다중 디바이스 풀링을 위해 익명 슈퍼블록을 사용하므로 sb->s_bdev가 항상 NULL입니다. 실제로 저자들 자신도 이를 인지하여 fs/btrfs/delayed-ref.c, fs/btrfs/transaction.c, fs/btrfs/tree-log.c에서는 sb->s_bdev 대신 fs_info->fs_devices->latest_dev->bdev를 직접 역참조했습니다.

문제는 패치 내 수정 파일 목록에 fs/btrfs/super.c가 아예 빠져 있고 btrfs_super_ops에 .meta_backing_bdev가 구현되지 않았다는 점입니다. 그 결과 Btrfs 위에서 실행되는 모든 fsync, open(O_CREAT), rename, unlink, io_uring, mmap 호출은 tmpfs로 오인되어 100% 우회되며, meta_ext_common.h와 bpf_tailguard.bpf.c에 특별히 작성된 META_BTRFS_SUPER_MAGIC 분기 로직마저 도달 불가능한 사문화 코드(dead code)가 되었습니다. 이 결함은 원시 JSON 데이터로도 직접 뒷받침됩니다. ARM64 4-FS 실험(exp_meta_ext_v3_3_unified.json)에서 350 KiB/s 상한의 TailGuard를 걸었음에도 Btrfs 백그라운드 테넌트는 15초 동안 20,442,391 B(19.50 MiB, 즉 1.30 MiB/s = 1,330.9 KiB/s로 설정 상한의 3.80배이며 ext4의 1.78 MiB 대비 10.92배)를 제지 없이 커밋했고, 그 결과 SQLite TPS가 30.69 -> 30.72 (1.00x), NVMe에서도 118.89 -> 120.36 (1.01x)로 무효화된 것입니다. 아울러 fs/overlayfs/super.c의 ovl_meta_backing_bdev()도 upper->mnt_sb->s_bdev를 직접 반환하므로 Btrfs 기반 Docker overlay2에서도 동일하게 우회됩니다(재귀적으로 meta_ext_backing_bdev(upper->mnt_sb)를 호출해야 함).

2.2 VFS, PF_KTHREAD, OverlayFS, mm, 및 ext4 Tier B 안전성 감사

Linux 7.4에서는 NeilBrown의 VFS 리팩토링으로 mnt_want_write()와 부모 디렉터리 inode_lock() 획득이 lookup_open() 내부로 이동했으므로, fs/namei.c 4471행(got_write = !mnt_want_write() 직전)에서의 pre-admission은 실제로 0-lock 상태를 만족하며 LOOKUP_RCU 하에서 지연이 필요할 때만 try_to_unlazy(nd)를 호출하는 설계는 정교하고 안전합니다. 다만 lookup_open()의 에러 분기(out_dput:)는 4631행의 current->meta_ext_locality_hint = 0;을 건너뛰며, filename_create() 역시 정상 반환 시 설정한 meta_ext_locality_hint를 ext4의 __ext4_new_inode()가 소비해 초기화할 것에 의존하므로 비-ext4 파일시스템이나 후속 생성 실패 경로에서 힌트가 다음 호출로 잔류할 수 있습니다.

보다 심각한 커널 안전성 결함은 include/linux/meta_ext.h와 kernel/bpf/meta_ext.c 어디에도 current->flags & PF_KTHREAD 예외 검사가 존재하지 않는다는 점입니다. Linux 커널에서 drivers/block/loop.c의 lo_req_flush()는 루프 디바이스 커널 워커 스레드 문맥에서 vfs_fsync(lo->lo_backing_file, 0)를 직접 호출하며, nfsd나 ksmbd 역시 VFS 경로를 탑니다. 특히 SyncShield는 명시적으로 Priority-0로 등록되지 않은 모든 cgroup(루트 cgroup 1 포함)의 META_OP_SYNC_BARRIER를 최대 28.4 ms(20 ms 에폭 잔여 시간 + 0–8.4 ms 지터) 지연시키므로, PF_KTHREAD 예외가 없는 현 패치는 loop 플러시 워커를 강제로 재워 전체 마운트의 I/O 우선순위 역전을 유발할 위험이 큽니다.

반면 OverlayFS와 MAP_SHARED 경로의 락 경계 처리는 전반적으로 견고합니다. ovl_open()은 do_dentry_open() 경로에서 0-lock 상태로 호출되므로 ovl_maybe_copy_up() 이전의 pre-admission과 ovl_copy_up_file() 내부 vfs_fsync()의 meta_ext_admit_enter()/exit() 래핑은 Lockdep 안전성을 잘 확보했습니다. mm/memory.c의 wp_page_shared()와 do_shared_fault() 역시 folio_unlock() 이후 do_page_mkwrite() 직전에 folio_put(folio)와 release_fault_lock(vmf)(per-VMA vma_end_read 및 mmap_read_unlock 모두 호환)를 수행한 뒤 0-lock 수면 후 VM_FAULT_RETRY를 반환하며, FAULT_FLAG_VMA_LOCK 폴백 재시도 시 이중 수면을 막기 위해 current->meta_ext_fault_retried 플래그를 둔 점은 세심합니다. 단, 수면 중 다른 스레드가 해당 VMA를 munmap/mprotect하거나 비치명적 시그널·SIGBUS 경로로 빠지면 meta_ext_fault_retried가 1로 남아 다음 무관한 페이지 폴트 1회를 우회하는 엣지 케이스가 존재합니다.

ext4 Tier B 크래시 일관성 구현에서도 fs/ext4/namei.c의 ext4_rename()/ext4_cross_rename()에서 jbd2_journal_inode_ranged_write()로 데이터 순서를 고정하고 ext4_freeze() 및 RO 리마운트 시 s_meta_rpo_frozen + cancel_delayed_work_sync()로 워크큐를 정지시키는 구조는 잘 설계되었습니다. 그러나 두 가지 결함이 남아 있습니다. 첫째, fs/ext4/fsync.c에서 Tier B RPO 우회 분기가 if (!EXT4_SB(inode->i_sb)->s_journal) 검사보다 앞에 배치되어 있어, 무저널 ext4(-O ^has_journal) 마운트에서는 ext4_fsync_nojournal()을 건너뛰고 워치독(sbi->s_journal NULL 체크)도 무시되어 영구 플러시 누락이 발생할 수 있습니다. 둘째, EXT4_I(old.inode)->jinode를 Linux 업스트림의 smp_load_acquire()(ARM64 약한 메모리 순서에서 ext4_inode_attach_jinode()와의 조기 게시 레이스 방지) 없이 직접 역참조하며, i_meta_rpo_pending 접근에도 READ_ONCE/WRITE_ONCE가 빠져 있습니다.

2.3 io_uring 비동기 타이머, 취소 및 오퍼코드 우회 감사

분리형 kmem_cache 기반 meta_uring_timer와 dmabuf_map 공용체(union)를 활용해 struct io_kiocb를 256 B(0% SLUB 팽창)로 유지하고 REQ_F_DMABUF를 가드한 설계, 그리고 META_TMR_ARMED/FIRED/CANCELING 3상태 atomic_cmpxchg로 hrtimer 만료(resume_tw)와 cancel_all 간의 UAF를 막은 점은 우수합니다. 또한 meta_ext_uring_cancel_one()은 break;로 호출당 1건만 취소하나, 업스트림 __io_async_cancel()이 IORING_ASYNC_CANCEL_ALL 시 -ENOENT까지 반복 호출하므로 기능적으로는 동작합니다(다만 CVE-2026-99796과 유사하게 대량 취소 시 $O(K \cdot N)$ 비용 발생).

그러나 io_uring 계층에는 두 가지 중대한 우회·안정성 취약점이 확인됩니다. 첫째, meta_ext_uring_admit()의 switch (req->opcode)에 IORING_OP_SETXATTR, IORING_OP_FSETXATTR, IORING_OP_LINKAT, IORING_OP_SYMLINKAT이 완전히 누락되어 있습니다. 특히 Linux io_uring/xattr.c의 io_setxattr()/io_fsetxattr()는 file_setxattr()/filename_setxattr()를 거치지 않고 mnt_want_write() 직후 do_setxattr()를 직접 호출하므로, 공격 컨테이너가 io_uring 기반 ZeroXattr 폭주를 일으키면 meta_ext를 100% 우회합니다. 둘째, req->file == NULL인 경로 오퍼코드(OPENAT*, UNLINKAT, MKDIRAT, RENAMEAT)에서 dc->dfd == AT_FDCWD이면 current->fs의 현재 작업 디렉터리(pwd)로 슈퍼블록을 판정합니다. 컨테이너가 작업 디렉터리를 /dev/shm(tmpfs)으로 바꾼 뒤 절대경로(/var/lib/flash/x)로 io_uring 경로 작업을 제출하면 meta_ext_uring_admit()가 tmpfs로 오인하여 REQ_F_META_ADMITTED 없이 통과시키고, 결과적으로 io-wq 워커 스레드 내부의 VFS 훅에서 동기 수면(__meta_ext_pre_admit_sleep)이 발생하여 논문의 핵심 주장("io-wq 워커 풀 비블로킹")이 깨집니다. 반대로 pwd가 ext4이면 /dev/shm 대상 tmpfs 작업이 부당하게 지연됩니다. 아울러 IORING_SETUP_ATTACH_WQ 공유 SQPOLL 환경에서는 fdget(dc->dfd)가 다른 태스크의 fd 테이블을 참조할 위험이 있고, meta_uring_dfd_cmd/meta_uring_rw_cmd 섀도우 구조체에 BUILD_BUG_ON(offsetof(...)) 검증이 빠져 있습니다.

2.4 RCU 이중 버퍼 해시 리해시, 슬롯 할당기 및 4-FS 과금 결함

kernel/bpf/meta_ext.c의 슬롯 할당기와 4-FS 어댑터에서도 네 가지 동시성·정확성 결함이 드러났습니다. 첫째, meta_ext_ht_rehash_locked()는 raw_spin_lock_irqsave 내부에서 실행되므로 synchronize_rcu()를 호출할 수 없습니다. PREEMPT_DYNAMIC 커널에서 10,000개 임시 cgroup이 3.84초 만에 회전(초당 2,604개, META_HT_REHASH_THRESH = 2,048 기준 약 0.79초마다 리해시 발동)할 때 선점된 RCU 리더가 구 버퍼를 순회하는 도중 연속 리해시가 발생하면 next->slot[0..8191]이 즉시 0으로 초기화되어 리더가 설정된 상위 cgroup 슬롯을 놓치고 자식 cgroup이 할당량을 탈출할 수 있습니다. 게다가 리해시 루프(probe < 64)에서 빈 칸을 못 찾으면 해당 슬롯이 해시 테이블에서 조용히 탈락하여 영구 누수됩니다.

둘째, FIFO 큐 + 1회 call_rcu()는 단일 RCU 유예 기간 내의 즉각적 LIFO ABA만 막을 뿐, 5–30초 이상 생존하는 jbd2 체크포인트 버퍼(jh->b_meta_slots[4])에 저장된 원시 u16 슬롯 번호의 세대(generation) 검증이 없습니다. 슬롯 4,095개가 한 바퀴 재사용되면(10k churn에서 2.4바퀴 회전) 사망한 컨테이너 A의 HOME_WB 체크포인트 쓰기가 새로 슬롯을 배정받은 무고한 컨테이너 B에 오과금될 수 있습니다. 또한 정책 언레지스터/핫스왑 시 meta_ext_slot_configured[] 배열이 초기화되지 않아 이전 정책의 부모 슬롯 설정이 새 정책의 자식 상속을 가로챌 수 있으며, slot_bind sysfs의 전역 변수(last_bound_cgid/last_bound_slot) 기반 쓰기-후-읽기 인터페이스는 동시 meta_ext_ctl 호출 시 레이스에 취약합니다.

셋째, 4-FS 어댑터 중 fs/f2fs/gc.c는 백그라운드 GC를 글로벌 풀로 과금하겠다며 cgid = 0으로 meta_ext_charge_dirty()를 호출하지만, meta_ext_slot_for_cgid(0)는 0을 반환하고 BPF common_charge_dirty()는 if (slot == 0) return;으로 즉시 탈출하므로 F2FS GC 과금은 100% 사문화(no-op)되어 있습니다. 또한 fs/f2fs/file.c의 롤포워드 동기화 경로는 고유 tseq에 대해 동일한 cbytes를 charge_dirty()와 charge_commit()에 연속 2줄로 넘기므로, 논문이 강조한 F2FS settle_ratio = 1.000은 독립적 정산 일치가 아니라 구조적 동어반복(tautology)이며 rf_node_block_count 차분은 동시 fsync 시 타 테넌트 노드를 혼입합니다. (외부 로그 디바이스를 쓰는 XFS 역시 log->l_targ->bt_bdev와 sb->s_bdev의 dev_id가 달라 샤딩 슬롯이 분리되는 제약이 있습니다.)

3. eBPF struct_ops 정책, 샤딩 및 meta_ext_ctl.c 감사

v42_all_bpf_policies.txt의 모든 헤더, 헬퍼, 6개 정책, 유저스페이스 컨트롤러를 검토한 결과, 핫패스에서 BPF_MAP_TYPE_HASH를 완전히 배제하고 BPF_MAP_TYPE_ARRAY + bpf_loop() 기반으로 verifier 안전성을 확보한 구조는 깔끔하며 6개 정책 모두 Linux 7.4 커널 검증기를 통과했습니다. 그러나 락프리 동시성 구현의 핵심부에서 실제 데이터 오염 및 로직 사문화 버그가 확인되었습니다.

3.1 tx_ring_map 2단계 CAS 초기화 및 tx_add_cb() 데이터 오염 레이스 (P0)

meta_ext_slot_helpers.h의 common_charge_dirty(), tx_add_cb(), common_charge_commit()에는 세 가지 동시성 결함이 존재합니다. 가장 심각한 결함은 미초기화 재사용 배열에 대한 Publish-Before-Write 교차 오염입니다. common_charge_dirty()는 링 슬롯을 재사용할 때 ts->slots[0..63]과 ts->dirty[0..63] 배열을 0으로 초기화하지 않은 채 ts->nr_entries = 0만 기록합니다. 이후 tx_add_cb()가 CAS(&ts->nr_entries, idx64, idx64 + 1)로 원소 수를 먼저 증가시킨 뒤 ts->slots[idx] = c->slot; ts->dirty[idx] = c->bytes;를 기록하므로, 그 짧은 창(window) 사이에 다른 CPU가 tx_add_cb()나 tx_settle_cb()로 진입하면 idx < nr_entries를 통과해 이전 트랜잭션의 잔여 slots[idx]와 dirty[idx]를 읽게 되며, 동시 fetch_and_add가 CPU 1의 덮어쓰기에 소실되거나 타 테넌트 슬롯에 바이트가 교차 과금되는 데이터 오염이 발생합니다.

이에 더해 2단계 CAS INITING 센티넬(bit 63) 경합 시에도 조용한 과금 유실이 발생합니다. CPU 1이 새 트랜잭션 시퀀스에 대해 bit 63을 세우고 초기화하는 동안 동일한 tx_seq로 진입한 CPU 2는 if (cur_seq & (1ULL << 63)) return; 또는 CAS 실패 분기로 즉시 반환하여 자기 dirty_bytes를 tx_ring_map에서 영구 누락시킵니다. 마지막으로 common_charge_commit()은 정산 종료 시 ts->tx_seq = 0; ts->dev_id = 0; ts->total_dirty = 0; ts->nr_entries = 0;을 센티넬 없이 순차 기록하므로, ts->tx_seq = 0 직후 같은 링 인덱스로 해싱된 신규 트랜잭션이 CPU 2에서 초기화를 시작하면 CPU 1의 후속 0-쓰기가 신규 트랜잭션의 상태를 파괴할 수 있습니다.

3.2 256-Slot 선형 탐사 global_state_map 회수 로직의 사문화 및 상태 누수 (P0)

get_dev_state()(slot 0을 dev_id == 0 전역 ksys_sync 전용으로 예약하고 1..255 슬롯을 8단계 선형 탐사) 자체는 다중 SSD 격리에 효과적인 구조입니다. 그러나 60초 유휴 스테일 슬롯 회수(stale-slot reclamation) 구현에는 결정적 결함이 존재합니다. 회수 조건은 gst->last_dev_refill_ns > 0 && now > gst->last_dev_refill_ns + 60s인데, last_dev_refill_ns는 오직 refill_dev_tokens()에서만 갱신됩니다. 그런데 refill_dev_tokens()는 WearBudget과 ElasticFair 2개 정책에서만(그것도 dev_cap_bps > 0이고 백그라운드 테넌트가 진입할 때만) 호출되며, TailGuard, AutoTailGuard, AppAware, SyncShield 4개 정책에서는 단 한 번도 호출되지 않아 last_dev_refill_ns == 0으로 영구 고정됩니다. 즉, 6개 정책 중 4개에서 스테일 디바이스 회수는 100% 사문화된 데드 코드입니다. 설령 WearBudget/ElasticFair에서 회수가 발동하더라도 ema_commit_ns, dev_tokens, last_dev_refill_ns 3개 필드만 초기화하고 last_fg_ns, aimd_rate_bps, total_commits, total_commit_bytes, total_flushes를 초기화하지 않아 이전 디바이스의 FG 활성 상태와 AIMD 속도가 새 디바이스로 누수되며, dev_tokens = 0 설정으로 초기 버스트(dburst)까지 상실합니다.

3.3 AutoTailGuard fg_active 게이팅 AIMD, 토큰 버킷 CAS 및 meta_ext_ctl.c 감사

bpf_autotailguard.bpf.c는 charge_commit() 호출마다 별도의 시간 창(epoch/RTT damping) 없이 fg_active && lat > 0.8 * slo이면 즉시 cur = (cur * 3) >> 2 (×0.75)를 적용합니다. 초당 433회 커밋되는 NVMe 환경에서 초기값 4 MiB/s가 하한선 AIMD_MIN_BPS = 512 KiB/s로 추락하는 데 필요한 커밋 수는 단 $\lceil \log(512/4096) / \log(0.75) \rceil = 8$회(약 18 ms)에 불과합니다. slo = 5 ms (0.8 * slo = 4.0 ms) 조건에서 loop ext4의 ema_commit_ns가 5–7 ms로 상시 4.0 ms를 초과하므로, v4.2 p0_4a_autotailguard_fixed_n5 5회 시행 전부가 aimd_rate_kibs = 512.0 (SD = 0.0)에 영구 고착되어 폐루프 AIMD가 아닌 고정 512 KiB/s 정적 상한으로 작동했습니다. 또한 파일 상단 주석은 가산 증가 임계값을 0.5 * T_slo라고 명시했으나 실제 코드(104행)는 (slo * 3) / 5 (0.6 * T_slo)를 사용하며, aimd_rate_bps와 ema_commit_ns 갱신에 원자적 연산이 빠져 있습니다. 유사하게 debit_tokens_bounded()의 fetch_and_add 후 단일 CAS(tok, after, floor) 역시 다중 CPU 동시 차감·충전 경합 시 CAS가 실패하여 토큰이 -burst 하한 밑으로 드리프트할 수 있습니다.

meta_ext_ctl.c의 CLI 검증은 알 수 없는 옵션과 필드 3개 미만 --tenant 인자를 return 2로 거부하는 기본 검증을 갖췄으나, 엄격한 프로덕션 검증 기준에는 못 미칩니다. strtoull(argv[++i], NULL, 10)에서 endptr과 errno를 전혀 검사하지 않아 --target-slo-ms abc 같은 비숫자 인자가 에러 없이 0으로 파싱되고, 음수(-1) 입력은 부호 없는 대형 정수로 랩어라운드됩니다. 또한 n_tenants >= 256 초과 시 엉뚱한 "unknown or incomplete option"을 출력하며, bind_kernel_slot() 실패 시 에러 종료 대신 경고 후 continue;로 테넌트를 비보호 상태로 방치하고 bpf_map__update_elem() 반환값도 검사하지 않습니다.

4. 실험 엄밀성 및 기준선 공정성 감사

전반적으로 저자들이 구축한 실험 매트릭스(ARM64 RPi 5 microSD + x86_64 i9-12900K PCIe Gen4 NVMe & SATA SSD, io.max 다중 wiops 스윕, Linux 7.4 flushiops 보정, 공정 4-way dm-thin, 2-SSD 인터리브 A/B, 1,000-replay dm-log-writes, 30분 장기 소크)는 의도와 범위 면에서 SOSP 기준에 부합하는 폭넓은 평가입니다. 특히 io.max wiops=4와의 동등성을 정직하게 인정하면서 ZeroXattr(3.03x / 1.42x), AppAware(238.4x / 171.4x), 고처리량 WearBudget B(6.4x / 7.91x bg ops/s), 그리고 공정한 4-way dm-thin(io.max-capped dm-thin 대비 -32.4% P99 및 1.60x bg ops/s)으로 차별화한 기준선 전략은 매우 설득력이 높습니다.

그러나 원시 JSON을 정밀 분석한 결과, 네 가지 심각한 실험 타당성 및 보고 공정성 약점이 도출되었습니다.

첫째, loop --direct-io=on 기반 "PCIe Gen4 NVMe" 평가가 심각한 하드웨어 교란을 동반합니다. 논문 §4.5는 호스트 데이터 보존을 위해 PM9A1 NVMe를 --direct-io=on 루프 파일(ext4 on /dev/loop20)로 평가했다고 간략히 언급하지만, 그 성능 왜곡의 크기는 논의하지 않았습니다. 원시 로그(exp_meta_ext_phase2_x86_nvme.json)를 보면 네이티브 ext4로 마운트된 Samsung 870 EVO SATA SSD가 1,155.69 TPS (0.783 ms P50, 1.933 ms P99)를 기록하는 반면, 훨씬 빨라야 할 Samsung PM9A1 PCIe Gen4 NVMe는 loop 이중 파일시스템·이중 vfs_fsync 플러시(lo_req_flush) 병목 탓에 370.9–433.1 TPS (2.0–2.2 ms P50, 4.88–6.19 ms P99, ema_commit_ns 5–7 ms)로 SATA SSD보다 2.7–3.1배 느리게 동작했습니다. 이 왜곡은 AutoTailGuard가 slo = 5 ms에서 하한선 512 KiB/s에 즉각 고착된 직접적 원인이기도 하며, 본 결과가 진정한 서브밀리초 네이티브 PCIe Gen4 NVMe 환경으로 일반화된다는 주장을 약화시킵니다.

둘째, 2-SSD 샤딩 A/B 인과성(n=3)의 백그라운드 격리 효과는 명확하나 미고지 SLC 교란이 존재합니다. 백그라운드 크로스토크 차단 인과성은 통계적으로 강하게 뒷받침됩니다(-50.90 ± 0.86% vs -2.48 ± 6.28%, Welch p = 0.00075). 그러나 원시 트라이얼을 보면 870 EVO의 SLC TurboWrite 캐시가 정확히 Sharded Trial 1의 idle 구간(1,068.66 TPS)과 saturated 구간(617.68 TPS) 사이에서 소진되어 Sharded FG TPS가 Trial 1에서 -42.2% 급락했습니다(정상 상태인 Trial 2–3에서는 649.9 -> 622.1 -4.29%, 645.2 -> 627.1 -2.79%). 논문은 fg_drift_pct(-16.43 ± 55.48%)를 완전히 생략하고 6.28%를 6.2%로 절삭 표기했습니다. 사전 워밍업(pre-conditioning)으로 SSD를 정상 상태에 진입시킨 뒤 A/B를 수행했어야 공정합니다.

셋째, 1,000-Replay dm-log-writes 크래시 증명의 10% 마운트 샘플링 미고지와 v4.2 M=4 TBW 누락이 발견되었습니다. p0_3_dmlogwrites_1000_v42는 195개 로그 엔트리(31개 flush epoch)에서 1,000개 리플레이를 생성해 e2fsck는 1,000/1,000 (rc=0: 110, rc=1: 890) 수행했으나, 실제 마운트 후 JSON 파일 무결성·0바이트 여부를 검증한 것은 mount_json_checked = 100 (10%)뿐입니다. 나머지 900개에서는 파일시스템 메타데이터 복구만 확인되었을 뿐 애플리케이션 레벨 파일 정합성은 검증되지 않았으므로 "1,000회 모두 0 zero-byte/corrupt JSON"이라는 표현은 정정 또는 전수 마운트 재검증이 필수입니다. 또한 p0_1_m4_openloop_tbw_v42에서 G_coal이 작동하지 않아(locality_steered_delta = 0, 플래그 미전달 또는 단일 블록 그룹 조건 ngroups <= 1 의심) Tier A TBW가 -2.56% 악화된 사실을 숨기고 원시 로그가 첨부되지 않은 과거 수치(-36.7%)만 실은 점은 중대한 보고 편향입니다.

넷째, 통계적 검정력, 단일 시행(n=1) 범위 및 30분 소크 로그 공백을 보완해야 합니다. x86_64 파레토 n=5에서 WearBudget B vs wiops=20 P99(p=0.016) 및 WearBudget B vs wiops=100 전 지표(p<0.004)는 통계적으로 유의하나, TailGuard vs wiops=20 TPS(p=0.651)·P99(p=0.063)와 ElasticFair vs wiops=100 TPS(p=0.212)·P99(p=0.055)는 p>0.05입니다(다만 ElasticFair의 분산 539배 축소 효과는 실제합니다). AutoTailGuard 2.02x는 약 2시간 45분 차 세션 간 비인터리브 비교이고, 4x dm-thin·ZeroXattr·AppAware·SyncShield·Ablation A–D는 모두 n=1입니다. 30분 소크(exp_meta_ext_phase2_soak_1800s.json)는 501,686 tx, 9.7322 GiB, 라이브 RCU 리해시(1,904 -> 435), 0 슬랩 누수, 정상 상태 1.95x TPS 유지 등 장기 안정성이 매우 우수하나, ring_overwrites = 36의 비율(0.007%)을 total_commits 대신 SQLite 트랜잭션 수로 나누는 분모 오류가 있으며 post-SLC P99 범위(7.61–9.96 ms)에 SLC 포화 전 Window 1(7.13 ms)을 혼입했고 bg_ops_s와 사용 정책이 로그에 기록되지 않았습니다. 아울러 meta_ext-user는 Linux 7.4가 아닌 Linux 6.18에서 실행되었고, blk-iocost + flushiops는 x86_64 NVMe에서 평가되지 않았습니다.

5. 최종 SOSP '27 PC 판정, P0/P1 트리아지 및 ACM 아티팩트 배지 평가

5.1 SOSP '27 PC 최종 판정 및 시뮬레이션 4인 패널 점수 분포

⚬ 최종 SOSP '27 PC Decision: Weak Reject (명확한 P0 결함 수정 및 재검증 후 재투고 강력 권고; P0 해소 시 Accept 승격 유력)

⚬ 최종 종합 점수: 2.9 / 5.0 (1.0 Strong Reject · 2.0 Reject · 3.0 Borderline/Weak Accept · 4.0 Accept · 5.0 Strong Accept)

시뮬레이션 PC 위원 프로파일	점수 (/ 5.0)	판정 성향	핵심 평가 요약
R1 (Linux 커널 VFS·FS 메인테이너)	2.5	Weak Reject	Lockdep 12/12 PASS 및 0% SLUB bloat는 탁월하나, Btrfs sb->s_bdev==NULL 100% 우회, PF_KTHREAD 미보호, io_uring setxattr/경로 우회, RCU 이중 버퍼 및 b_meta_slots ABA가 Accept 차단
R2 (eBPF·커널 확장성 전문가)	3.0	Weak Accept	struct meta_qos_ops 설계와 BPF_LINK_UPDATE 핫스왑은 높게 평가하나, tx_ring_map publish-before-write 오염, 4/6 정책 디바이스 회수 사문화, AutoTailGuard 하한선 고착 수정 필수
R3 (스토리지 시스템·실험 엄밀성 전문가)	2.6	Weak Reject	io.max 파레토 정직성과 4-way dm-thin은 강점이나, loop-NVMe가 SATA보다 3배 느린 교란, dm-log-writes 100/1000 JSON 샘플링 미고지, M=4 TBW 부정적 로그 누락, 원시 JSON 절반가량 부재가 치명적
R4 (클라우드 컨테이너·시스템 일반)	3.5	Weak Accept	Shared-Metadata Isolation Trilemma 프레임워크와 ARM64·컨테이너 실증이 매력적이며, P0 버그와 실험 정합성만 바로잡히면 SOSP 논문으로 손색없음
PC 패널 평균 (Consensus)	2.90	Weak Reject	높은 잠재력을 지녔으나 코드·데이터 감사에서 확인된 P0 결함 해소 없이 채택 불가

5.2 실행 가능한 트리아지: P0 Blockers vs. P1 Minor / Camera-Ready 항목

P0 Blockers (Accept 도달을 위해 반드시 수정·재실행해야 할 항목)

1. [P0-1] Btrfs .meta_backing_bdev 구현 및 OverlayFS 재귀 조회 수정 후 4-FS 재평가: fs/btrfs/super.c의 btrfs_super_ops에 fs_info->fs_devices->latest_dev->bdev를 반환하는 .meta_backing_bdev 콜백을 추가하고, ovl_meta_backing_bdev()가 meta_ext_backing_bdev(upper->mnt_sb)를 재귀 호출하도록 수정한 뒤, ARM64와 x86_64 양쪽에서 Btrfs 4-FS 실험을 재측정하여 실제 제어 하의 Btrfs 성능과 META_BTRFS_SUPER_MAGIC 동작을 재보고해야 합니다.

2. [P0-2] eBPF tx_ring_map 동시성 오염 및 global_state_map 사문화 회수 수정: (a) common_charge_dirty()에서 링 슬롯 재사용 시 slots/dirty를 초기화하거나 tx_add_cb()가 slots[idx]/dirty[idx]를 슬롯 선점 후 완료 비트(또는 per-entry CAS)로 게시하여 publish-before-write 오염을 제거하고, common_charge_commit() 해제에도 2단계 CLEARING CAS 센티넬을 도입해야 합니다. (b) meta_global_state에 last_activity_ns를 추가하여 6개 정책 모두 admit/charge_commit에서 갱신하게 만들고, 60초 스테일 회수 시 last_fg_ns·aimd_rate_bps·누적 카운터를 포함한 전체 상태를 초기화해야 합니다.

3. [P0-3] 커널 안전성 패치 보완 (PF_KTHREAD, io_uring, RCU 재해시, ext4 무저널): (a) VFS pre-admission 진입부에 if (unlikely(current->flags & PF_KTHREAD)) 예외를 추가하여 loop 워커(lo_req_flush) 등의 우선순위 역전을 차단해야 합니다. (b) meta_ext_uring_admit()에 IORING_OP_SETXATTR, IORING_OP_FSETXATTR, IORING_OP_LINKAT, IORING_OP_SYMLINKAT을 추가하고 BUILD_BUG_ON(offsetof(...))를 삽입하며, AT_FDCWD 절대경로 판정 오류(CWD=tmpfs 우회)를 해결해야 합니다. (c) fs/ext4/fsync.c의 Tier B 우회 조건에 && EXT4_SB(inode->i_sb)->s_journal을 추가하고 fs/ext4/namei.c에서 smp_load_acquire(&EXT4_I(inode)->jinode)를 사용해야 합니다. (d) meta_ext_ht_rehash_locked()의 무유예 이중 버퍼 덮어쓰기 방지(동적 할당 + call_rcu 해제 또는 세대 카운터), 64-probe 초과 폴백, 정책 해제 시 meta_ext_slot_configured[] 초기화, 그리고 jh->b_meta_slots[4] 세대 태그 또는 체크포인트 ABA 대응을 보강해야 합니다.

4. [P0-4] AutoTailGuard AIMD 시간창 감쇠(Epoch Damping) 수정 및 네이티브 NVMe 인터리브 재측정: bpf_autotailguard.bpf.c의 AIMD 조정을 커밋당 즉시 감쇠에서 시간 간격 기반(예: 50–100 ms당 1회)으로 변경하여 하한선 고착(512 KiB/s, SD=0.0)을 해결하고, loop 파일 대신 네이티브 NVMe 파티션(또는 별도 NVMe 네임스페이스)에서 인터리브 n=5 실험으로 진정한 서브밀리초 NVMe 환경의 폐루프 수렴 곡선을 제시해야 합니다.

5. [P0-5] 실험 보고 정합성 및 아티팩트 완전성 회복: (a) dm-log-writes 1,000회 리플레이 전수(1,000/1,000)에 대해 실제 마운트 및 JSON 무결성 검증을 실행해 보고하거나, 샘플링 비율(100/1,000)을 본문에 투명하게 명시해야 합니다. (b) p0_1_m4_openloop_tbw_v42에서 locality_steered_delta = 0이었던 원인을 규명·수정하고 M=4 Open-Loop TBW 원시 JSON을 포함해야 합니다. (c) README.md의 존재하지 않는 CONFIG_META_EXT=y를 실제 Kconfig에 맞게 정정하고, 논문에 인용된 모든 실험(Table 6·7·8, Docker, etcd, calibrated flushiops, Ablation B 등)의 원시 JSON을 저장소에 완비해야 합니다.

P1 Minor / Camera-Ready 개선 제안

⚬ F2FS GC 과금 및 롤포워드 정산 보완: common_charge_dirty()가 cgid=0, META_FL_FS_GC를 디바이스 토큰 풀(dev_tokens)에 실제 반영하도록 수정하고, f2fs_do_sync_file()의 settle_ratio = 1.000이 동일 cbytes 전달에 의한 결과임을 명확히 기술하며 per-inode 쓰기량 추적으로 동시 fsync 혼입을 줄이십시오.

⚬ 2-SSD Sharding 사전 워밍업 및 수치 표기 정정: 870 EVO SLC 캐시를 사전 포화시킨 상태에서 n=3–5 인터리브 A/B를 재수행하고 fg_drift_pct와 bg_drift_pct를 함께 보고하십시오. 또한 Sharded CI95 6.28%는 6.3%로, 300 s RPi5 soak P99 감소율은 -69.5%로, NVMe AppAware 가속비는 171.5x로, Table 4의 6개 정책 합(683)은 Table 2(679)와 일치하도록 정정하십시오.

⚬ 30분 NVMe Soak 로깅 보강: exp_meta_ext_phase2_soak_1800s.json에 total_commits, bg_ops_s, 활성 정책/캡 구성을 기록하고, ring_overwrites 비율의 분모를 SQLite tx가 아닌 실제 total_commits로 산출하며 post-SLC P99 범위를 정확히 7.6–10.0 ms로 표기하십시오.

⚬ 커널·컨트롤러 방어 코드 정리: meta_ext_ctl.c의 strtoull endptr/errno/음수 검사 및 bpf_map__update_elem() 에러 체크 강화, slot_bind sysfs의 단일 ioctl/원자적 조회 전환, lookup_open() 에러 경로 및 비-ext4 경로에서의 meta_ext_locality_hint 잔류 방지, io_uring meta_ext_uring_cancel_one()의 단일 패스 IORING_ASYNC_CANCEL_ALL 지원, mm/memory.c의 meta_ext_fault_retried 잔류 방지, debit_tokens_bounded()의 루프 CAS 보완, bpf_autotailguard.bpf.c 주석(0.5 vs 0.6) 일치, 그리고 ext4_inode_cache /proc/slabinfo 수치 보고를 권장합니다.

5.3 ACM Artifact Evaluation 배지 판정

ACM Artifact 배지	현재 판정	감사 근거 및 통과 요건
Artifacts Available	CONDITIONAL PASS	공개 저장소(github.com/sunggonkim/Warewell)에 패치·BPF·스크립트·논문·주요 JSON이 공개되어 있음. 최종 배지 수여를 위해 Zenodo/Figshare 영구 DOI 발급, v42_fixes.json 및 누락된 RPi5 JSON 전체 동기화, README.md의 비존재 CONFIG_META_EXT=y 정정이 필요함.
Artifacts Evaluated — Functional	FAIL (현 상태)	ARM64 Lockdep 12/12 PASS 및 x86_64 빌드는 동작하나, (1) README.md 빌드 옵션 오류, (2) Btrfs pre-admission 완전 불능, (3) 4/6 정책의 스테일 디바이스 회수 사문화, (4) F2FS GC 과금 사문화, (5) v4.2 M=4 Open-Loop의 locality_steered_delta = 0 미작동으로 인해 기능적 완전성 기준 미달. P0-1~P0-3 수정 시 PASS.
Results Reproduced	FAIL (현 상태)	v3.3 ARM64 파레토 및 v4.1 dm-thin 등은 정밀 재현되나, (1) 논문 표·그림 절반가량의 원시 JSON 부재, (2) dm-log-writes 100/1,000 JSON 검증 미고지, (3) M=4 TBW 부정적 v4.2 결과 누락, (4) AutoTailGuard 하한선 고착 및 비인터리브 비율, (5) 30분 소크 분모 오류 및 정책 미기록으로 인해 재현성 감사 불합격. P0-4~P0-5 해소 시 PASS.




Gemini가 보고서에 사용한 소스
  

  blk-iocost: charge flushes and zone appends - LWN.net

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  CVE-2026-99796: kernel - OX.Radar

  [PATCH RFC 02/12] vfs: allow the parent lock to be shared for

  linux/drivers/block/loop.c at master - torvalds - GitHub

  loop.c source code [linux/drivers/block/loop.c] - Codebrowser

  [PATCH] ext4: publish jinode after initialization - Linux-Kernel Archive




Gemini가 읽었지만 사용하지 않은 소스
  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  linux/block/blk-iocost.c at master · torvalds/linux - GitHub

  drm-tip - DRM current development and nightly trees

  红山开源极速下载/linux：Linux 内核源码树。 Linux kernel source tree

  mirrors/linux - git.alexrp.com

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  Merge tag 'ext4_for_linus' of git://git.kernel.org/pub/scm/linux/kernel

  Diff - device/linaro/dragonboard-kernel - Git at Google

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  Diff - kernel/prebuilts/5.10/arm64 - Git at Google

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  GitHub - sunggonkim/Warewell · GitHub

  fs/namei.c - kernel/common - Git at Google

  ChangeLog-6.13 - The Linux Kernel Archives

  linux/fs/namei.c at master - torvalds - GitHub

  [syzbot] [ocfs2?] possible deadlock in ocfs2_get_system_file_inode

  Vulnerability Summary for the Week of February 24, 2025 - CISA

  fs/namei.c - kernel/common - Git at Google - Android GoogleSource

  namei.c source code [linux/fs/namei.c] - Codebrowser

  Changelog in Linux kernel 4.19.323 - OpenNET

  ChangeLog-5.4.285 - mirrors.kernel.org

  [syzbot] [kernfs?] possible deadlock in mnt_want_write (6)

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  io_uring/rw.c · v6.1 · BayLibre / Linux - GitLab

  [PATCH] io_uring/rw: preserve partial result for iopoll

  io_uring/rw.c - linux/kernel/git/dhowells/linux-fs - Git at Google

  Put an io_uring on it - Exploiting the Linux Kernel - chompie at the bits

  Merge tag 'io_uring-7.2-20260724' of git://git.kernel.org/pub/scm

  【kernel exploit】CVE-2021-41073 内核类型混淆漏洞利用分析

  iopoll - Martins3 - GitHub

  [PATCH 2/3] io_uring/rw: handle -EAGAIN retry at IO completion time

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  CVE-2026-99796 - CVE Record

  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  io_uring/cancel.c - Linux v7.4-rc7 - /

  Excessive Platform Resource Consumption within a Loop in kernel

  Changelog - The Linux Kernel Archives

  6.12.115 - The Linux Kernel Archives

  fs/jbd2/commit.c - kernel/common - Git at Google

  ext4のnobarrierとjournal_async_commitの詳細 - Qiita

  Diff - kernel/common - Git at Google - Google Open Source

  io_uring.c - linux - GitLab

  linux/include/linux/jbd2.h at master · torvalds/linux - GitHub

  fs/jbd2/transaction.c - kernel/common - Git at Google

  fs/jbd2/transaction.c - Linux v7.4-rc7 - /

  https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.2.3

  patch-5.4.102-rt53.patch - OSADL

  openclose.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes

  io_uring: Add IORING_OP_DUP - LWN.net

  Merge tag 'for-6.8/io_uring-2024-01-08' of git://git.kernel.dk/linux

  [PATCH] io_uring/openclose: allow an empty path with

  io_uring/fs.c - kernel/common - Git at Google - Android GoogleSource

  io_uring: for requests that require async, force it - drm-tip

  include/linux/io_uring_types.h - Linux v7.4-rc7 - /

  Linux v7.4-rc3 - include/linux/journal-head.h

  linux/fs/jbd2/journal.c at master · torvalds/linux - GitHub

  fs/jbd2/journal.c - kernel/common - Git at Google

  of 1301307

  linux/mm/memory.c at master · torvalds/linux - GitHub

  https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.3.8

  ChangeLog-6.6.165 - The Linux Kernel Archives

  memory.c source code [linux/mm/memory.c] - Codebrowser

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  Memory Management | What is the Utopian World! - Kernel

  of 1429772

  [F][PATCH 1/5] jbd2: introduce/export functions jbd2_journal_submit

  Re: Linux 5.1.21 - The Mail Archive

  fs/f2fs/f2fs.h - Linux v7.4-rc7 - /

  linux/io_uring/io_uring.c at master · torvalds/linux - GitHub

  io_uring/io_uring.c - kernel/common - Git at Google

  [PATCH v2 1/4] io_uring: add REQ_F_IOPOLL - Linux-Kernel Archive

  http://patchew.org/api/v1/projects/12/messages/20260219014335.9061-2-csander@purestorage.com/mbox/

  io_uring.c - Linux - GitLab - BayLibre

  Re: futex+io_uring: futex_q::task can maybe be dangling (but is not

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  [PATCH v5 0/2] io_uring: add support for IORING_OP_GETDENTS

  fs/jbd2/transaction.c - kernel/common - Git at Google

  Merge tag 'ext4_for_linus-6.5-rc3' of git://git.kernel.org/pub/scm/linux

  [PATCH v3 2/2] io_uring: add support for IORING_OP_GETDENTS

  fs.c « io_uring - drm/drm-misc - Kernel DRM miscellaneous fixes and

  [RFC 0/3] io_uring zerocopy receive

  io_uring/opdef.c - pub/scm/linux/kernel/git/sre/linux-hsi

  opdef.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes and

  [RFC PATCH 00/15] io_uring: thread identity handoff for blocking

  CVSS score 5-6 vulnerabilities - CVEs - page 1 - Feedly

  Vulnerabilities fixed in Dell PowerProtect Data Domain - CERT24

  [PATCH 0/2] io_uring/cancel: cancel all poll matches in one pass

  mm/memory.c - kernel/common - Git at Google

  mm/memory.c - kernel/common - Git at Google

  Список изменений в ядре 6.6 - OpenNET

  OverlayFS - 리눅스 커널 정리 /with MINZKN

  overlayfs.h source code [linux/fs/overlayfs/overlayfs.h] - Codebrowser

  overlayfs.h « overlayfs « fs - wireguard-linux - WireGuard for the

  drivers/block/loop.c - kernel/common - Git at Google

  https://uscope-linux.github.io/object_explorer/linux/drivers/block/loop.c.html

  drivers/block/loop.c - kernel/common - Git at Google

  Re: [PATCH v6 5/5] loop: Add support for provision requests

  Merge branch 'for-4.4/drivers' of git://git.kernel.dk/linux-block - Yocto git

  [PATCH v2 5/6] block: loop: introduce ... - Linux-Kernel Archive

  io_uring/fs.c · sm8150/7.0-wip - Linux - GitLab

  io_uring/xattr.c - linux/kernel/git/gregkh/char-misc - Git at Google

  xattr.c « io_uring - DRM current development and nightly trees

  linux-rng - Development tree for the kernel CSPRNG

  io_uring源码分析 - 先知社区

  drm-intel - Linux driver for Intel graphics - FreeDesktop.Org

  【NO.228】操作系统与存储：解析Linux内核全新异步IO引擎io_uring

  fs/io_uring.c - kernel/common - Git at Google

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  操作系统与存储：解析Linux内核全新异步IO引擎io_uring设计与实现

  mm/memory.c - GitLab

  ChangeLog-5.15.99 - mirrors.kernel.org

  of 1955563

  linux/fs/jbd2/checkpoint.c at master · torvalds/linux · GitHub

  fs/jbd2/checkpoint.c File Reference - Linux Kernel - Huihoo

  fs/jbd2/checkpoint.c - kernel/msm.git - Android GoogleSource

  [PATCH 3.2 106/107] jbd2: avoid infinite loop when destroying

  include/linux/jbd2.h - kernel/msm.git - Android GoogleSource

  fs/jbd2/commit.c - kernel/msm.git - Android GoogleSource

  fs/jbd2/checkpoint.c · master · Amogh Bhagwat / cs614-tiered

  [5/5] jbd2: fix a race when checking checkpoint buffer busy - Patchwork

  https://www.syzkaller.appspot.com/text?tag=CrashReport&x=16a38dd1580000

  linux/fs/overlayfs/file.c at master - torvalds - GitHub

  file.c source code [linux/fs/overlayfs/file.c] - Codebrowser

  Linux OverlayFS 文件系统源代码深度分析 - CSDN博客

  [syzbot] [overlayfs?] possible deadlock in ... - Linux-Kernel Archive

  [syzbot] [overlayfs?] possible deadlock in ovl_copy_up_start (2)

  Linux Containers & Docker 커널 내부 - 리눅스 커널 정리 /with MINZKN

  possible deadlock in ovl_maybe_copy_up - Google Groups

  possible deadlock in ovl_maybe_copy_up - Linux-Kernel Archive

  possible deadlock in ovl_maybe_copy_up - syzbot

  fs/io_uring.c - kernel/common - Git at Google

  [RFC PATCH] io_uring: add support for IORING_OP_GETDENTS64

  [PATCH 00/17] io_uring passthru over nvme - public-inbox listing

  [PATCH] io_uring: Optimization of buffered random write

  io_read request on TCP socket going to Async execution despite not

  Re: [PATCH] io_uring: Optimization of buffered random write

  io_uring-5.12-2021-04-02 · 1faccb6394 - mirrors/linux - git.alexrp.com

  io_uring: clean iowq submit work cancellation - drm-misc - Kernel

  Merge tag 'io_uring-5.5-20191212' of git://git.kernel.dk/linux-block

  Worker threads idling/stalling when using IOSQE_ASYNC ... - GitHub

  Diff - kernel/common - Git at Google - Android GoogleSource

  MMU & TLB - 리눅스 커널 정리 /with MINZKN

  [原创]Linux 内核攻击:Punch hole (2025 Backdoor skernel 复现)

  Linux v7.4-rc3 - io_uring/sqpoll.c

  小谈io_uring.md - GitHub

  [PATCH v2 1/1] selftests/arm64: GCS must survive io_uring SQPOLL

  GCS must survive io_uring SQPOLL worker exit - Linux-Kernel Archive

  Exploring the Performance of the io_uring Kernel I/O Interface

  io_uring: make SQPOLL thread parking saner - drm-misc - Kernel

  Diff - kernel/common - Git at Google - Android GoogleSource

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  Page Cache - 리눅스 커널 정리 /with MINZKN

  fsync, fdatasync, and O_SYNC - Linux Kernel Internals

  fs/ext4/fsync.c · v5.8-rc6 · BayLibre / Linux · GitLab

  [Drbd-dev] [PATCH 05/17] block: use an on-stack bio in

  of 1279295

  fs/ext4/inode.c - kernel/common - Git at Google

  linux/fs/ext4/inode.c at master - torvalds - GitHub

  fs/ext4/inode.c - kernel/common - Git at Google

  inode.c source code [linux/fs/ext4/inode.c] - Codebrowser

  jbd2: Fix oops in jbd2_journal_file_inode() - linux-yocto-3.19

  [PATCH v7 02/31] ext4: factor out ext4_truncate_[up|down]()

  partial zero eof block on unaligned inode size extension

  SSA-457936 - Siemens ProductCERT

  Re: [PATCH] ext4: attach jinode before inline data conversion in setattr




생각
