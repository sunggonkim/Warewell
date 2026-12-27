meta_ext v3.3 (커밋 786fd23) SOSP '27 PC·AE 교차 포렌식 감사 보고서

첨부된 4종의 아티팩트(meta_ext_v33_main.pdf, meta_ext_linux74_v33_patch.txt, v33_all_bpf_policies.txt, v33_all_raw_results.txt)를 코드, 원시 JSON, 논문 본문 간 교차 포렌식 감사한 결과, Round 2에서 지적된 10건의 로컬 수정 가능 P0 블로커 중 9건(P0-K10, P0-K11, P0-K12, P0-BPF1, P0-BPF2, P0-BPF3, P0-BPF4, P0-AE1, P0-DOC2)은 해소(PASS)되었으나, 1건(P0-DOC1)은 잔여 문서-데이터 불일치 4건이 확인되어 FAIL 판정을 내립니다. 핵심 커널 메커니즘과 BPF 정책, 그리고 CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y 기반 12-path 동시성 검증(#25 Lockdep: 12/12 PASS, dmesg splat 0건, lockdep 위반 0건) 계층에는 로컬(Raspberry Pi 5)에서 수정해야 할 커널·BPF P0 블로커가 0건으로 수렴했습니다.

그러나 문서-데이터 정합성 계층(P0-DOC1)에서 로컬에서 즉시 수정 가능한 P0 블로커 4건이 객관적으로 확인되었으므로, 현 스냅샷(커밋 786fd23)에 대해 "로컬 P0 블로커 0건"을 선언할 수 없습니다. 구체적으로 (1) 논문 Page 10 Table 9의 ext4 비보호 기준선에서 TPS(71.85)와 P99(42.05 ms) 열 값이 전치되어 §4.3 본문, Fig 8(c), 원시 JSON과 충돌하고, (2) §4가 audit_numbers.py의 이진 IEC(MiB) 변환 오차 0.00%를 공언했음에도 §4.2(delalloc_4000: 4.18/3.29 MiB, 실제 3.99/3.13 MiB)와 §4.3(Btrfs: 20.44 MiB, 실제 19.50 MiB)에서 십진 MB 수치를 MiB로 오기한 3건의 단위 오류가 존재하며, (3) 실제 커널 패치의 추가 LOC는 2,167줄(44파일, 삭제 26줄)임에도 초록·§1·Fig 4·§3.5·Table 4·§7이 일괄 2,158줄(ext4 -7줄, f2fs -2줄 누락)로 구버전 통계를 유지하고 있고, (4) §2.3·§3.1·§4.1에 구버전 tmpfs 수치(-6.6 ns, -0.29%, 452k ops/s)와 v3.1 io_uring 잔재, 누락된 task_struct 필드 및 미기재 dev_cap 파라미터가 혼재되어 있습니다.

이에 따라 현재 제출본(v3.3, 커밋 786fd23) 기준 SOSP '27 모의 판정 등급은 Borderline(상향 경계, Borderline — Leaning Weak Accept)으로 판정합니다. 커널·BPF 설계 완성도와 AE 검증 수준은 이미 SOSP 본선 심사 경쟁력을 갖추었으나, 현 상태의 문서-데이터 불일치 4건은 엄격한 PC/AE 교차 검증에서 신뢰성 감점 요인이 되며, 단일 Raspberry Pi 5 microSD 환경만으로는 주류 서버·클라우드 스토리지 위원회의 하드웨어 일반화 요구(x86_64 멀티코어 PCIe Gen4 NVMe)를 완전히 충족하기 어렵습니다. 로컬 P0-DOC1 4건과 경량 P1 하드닝 2건을 보완하면 RPi5 단독 투고 기준 Weak Accept, 외부 CloudLab NVMe·멀티코어·네이티브 dm-thin·장기 소크 스위트를 결합하면 Accept 수준(상위권 Strong Accept 도전권)으로 도약할 수 있을 것으로 판단됩니다.

1. Round 2 로컬 P0 블로커 10건 전수 판정 (PASS/FAIL)

Round 2에서 지적된 10건의 로컬 수정 가능 P0 블로커에 대해 커널 패치(meta_ext_linux74_v33_patch.txt), BPF 정책·제어기 소스(v33_all_bpf_policies.txt), #25 Lockdep 및 #26 Production 원시 JSON(v33_all_raw_results.txt), 논문 PDF(meta_ext_v33_main.pdf)를 교차 대조한 판정 결과는 다음과 같습니다.

블로커 ID	Round 2 지적 사항 및 v3.3 수정 주장	판정	코드·JSON·PDF 교차 검증 근거	잔여 유의사항
P0-K10	io_uring hrtimer_setup 락 전 이동, list_add_tail+hrtimer_start 원자화, cancel_one 1건 반환 규약, cancel_all META_TMR_FIRED 처리	PASS	io_uring/io_uring.c에서 락 전 hrtimer_setup(), 락 내 list_add_tail()+hrtimer_start(), cancel_one 1건 break+return 0, cancel_all list_del_init() 확인; #25 p03_uring_p0k1 PASS (100/100 취소, 200 exit race, 0 splat)	수정 요약의 cpu_relax() 추가 주장은 패치에 부재(실제는 더 안전한 list_del_init 사용)
P0-K11	meta_ext.c 해시테이블 RCU 더블 버퍼, slot_free_cgid 비보호 선조회 제거, 프로브 상한 64 통일	PASS	meta_ext_ht_bufs[2] + rcu_assign_pointer(meta_ext_ht_cur, next) 전환, slot_free_cgid 락 직행, 4개 루프 모두 probe < 64 통일; #25 p10 10,000/10,000 회수(3.84 s, 0 실패)	P1 서버 하드닝: 연속 리해시 시 RCU GP 경과 폴링 및 slot_release 호출 시점 보강 권장
P0-K12	F2FS 롤포워드 tseq 분리·set_node_addr 필터링, ext4 s_meta_rpo_lock·최단 마감·freeze/RO 보호	PASS	f2fs meta_rf_seq 비트 분리 및 !fsync_done && !wb_sync_req[NODE] 필터(#25 p05·#26 f2fs 모두 settle_ratio=1.000); ext4 s_meta_rpo_lock·최단 dl·freeze/reconfigure 보호(#25 p06·p11 PASS)	P2 엣지케이스: ext4_freeze 실패 롤백 시 s_meta_rpo_frozen 해제 경로 보완 권장
P0-BPF1	토큰 음수 하한(-burst), dev_tokens에서 Prio-0 분리, ElasticFair 해방	PASS	debit_tokens_bounded() 음수 하한 적용, tx_settle_cb()가 priority > 0만 bg_phys_bytes 누적; #26 ElasticFair 442.27 TPS, 7.70 ms P99, 10.62 bg ops/s(wiops=10 대비 전 항목 점추정 우위)	TPS/P99는 n=5 95% CI 중첩, bg_ops_s는 p < 0.00001로 통계적 유의
P0-BPF2	refill_tokens/dev_tokens/tx_ring_map 64-bit CAS 원자화, tx_settle_cb 무조건 prov_outstanding 초기화 제거	PASS	meta_ext_slot_helpers.h 전역 64-bit __sync_val_compare_and_swap 및 __sync_fetch_and_add 적용, share > d일 때만 reconcile_and_debit 호출; #26 delalloc_4000 정산비 1.273×	링 슬롯 재할당 시 미세 경합창(P2) 있으나 단일 FS 순차 tx_seq에서 실질 영향 없음
P0-BPF3	META_CFG_F_CONFIGURED 도입으로 미등록 cgroup Default-Allow 차단	PASS	meta_ext_common.h 플래그 정의, meta_ext_ctl.c 자동 주입, bpf_syncshield.bpf.c에서 (cfg->flags & META_CFG_F_CONFIGURED) && cfg->priority == 0만 우회 허용, 나머지 5종 정책도 일관 검사	없음
P0-BPF4	SyncShield 스코프를 sync(2)/syncfs(2) 글로벌 플러시 DoS 방어로 정직하게 규정	PASS	bpf_syncshield.bpf.c 주석 및 PDF 초록·Table 2·§4.2 모두 글로벌 플러시 DoS 방어로 통일(sync 3.00×, syncfs 4.16×), #26 JSON과 소수 둘째 자리까지 일치	없음
P0-AE1	#25 Lockdep JSON 12/12 PASS, p02=120/120, p05=1.000, p10=10,000/10,000, overall_pass: true	PASS	exp_meta_ext_v3_3_lockdep_12path.json에서 12/12 경로 모두 pass: true, dmesg_splat_count=0, meta_ext_lockdep_violations=0, proc_lockdep_present=true 직접 확인	#26 JSON git_sha는 f9b0f97(제출 커밋 786fd23과 태그 연동 필요)
P0-DOC1	논문 내 19건 자가모순 전수 정리 및 표·그림·코드·JSON 동기화	FAIL	초록 파레토 서술·BPF LOC(1,536)·26개 진입점은 정확히 동기화되었으나, Table 9 ext4 열 전치, IEC MiB/SI MB 오기 3건, 커널 LOC 2,167 vs 2,158 불일치, 구버전 tmpfs/v3.1/파라미터 혼재 4건 잔존	로컬 P0 블로커 4건 즉시 수정 필수 (상세 §2)
P0-DOC2	Section 1~7 본문 12.0쪽 이내 수렴 (Page 13 References 시작)	PASS	meta_ext_v33_main.pdf 페이지 경계 검증 결과 Abstract~Section 7 본문이 1~12쪽(12쪽 우측 칼럼 종료)에 정확히 수렴, References [1]–[54]는 13~15쪽 배치	없음

1.1 커널 계층 블로커 감사 (P0-K10 ~ P0-K12)

P0-K10 (io_uring 타이머 생명주기 및 취소 규약 — PASS, 요약문 불일치 지적): io_uring/io_uring.c의 meta_ext_uring_admit()은 kmem_cache_alloc() 직후 mt->req, mt->state = META_TMR_ARMED, req->meta_timer = mt 및 hrtimer_setup(&mt->timer, ..., HRTIMER_MODE_REL_SOFT)를 락 외부에서 완료한 뒤, spin_lock_irqsave(&req->ctx->meta_timer_lock, flags) 내부에서 list_add_tail()과 hrtimer_start()를 원자적으로 실행합니다. 소프트 타이머 콜백 meta_ext_uring_timer_cb()는 meta_timer_lock을 획득하지 않고 atomic_cmpxchg(ARMED -> FIRED) 성공 시 io_req_task_work_add()만 호출하며, hrtimer_cancel() 역시 락 외부에서 실행되므로 락 역전 경로가 방지됩니다. 또한 meta_ext_uring_cancel_one()은 일치하는 META_TMR_ARMED 타이머 1건만 취소하고 즉시 break 후 0을 반환하도록 정렬되어, Linux io_uring/cancel.c의 __io_async_cancel()이 IORING_ASYNC_CANCEL_ALL 루프에서 취소 건수를 정확히 누적하는 업스트림 규약과 일치합니다. 경로 오피코드(OPENAT*, UNLINKAT, MKDIRAT, RENAMEAT)와 WRITE* 커맨드 구조체 캐스팅(meta_uring_dfd_cmd, meta_uring_rw_cmd)도 업스트림 struct io_open/io_unlink/io_mkdir/io_rename/io_rw의 선두 메모리 레이아웃과 합치합니다.

다만 포렌식 대조에서 수정 요약문과 실제 패치 코드 간의 불일치가 발견되었습니다. 요약문은 cancel_all에 "META_TMR_FIRED 시 cpu_relax()를 추가했다"고 서술했으나, 실제 패치 전체에 cpu_relax() 호출은 단 한 건도 존재하지 않습니다. 대신 meta_ext_uring_cancel_all()은 cmpxchg 실패(META_TMR_FIRED) 분기에서 list_del_init(&mt->list); mt = NULL;로 리스트에서 분리한 뒤 mt 해제를 이미 큐잉된 meta_ext_uring_resume_tw()(req->meta_timer를 통해 접근하며 멱등 list_del_init 수행)에 위임합니다. 스핀 대기(cpu_relax())는 단일 코어나 동일 태스크 문맥에서 라이브락 위험을 낳을 수 있으므로 실제 구현인 list_del_init() 분리가 공학적으로 더 안전하며, #25 Lockdep p03_uring_p0k1(100/100 async_ecanceled, 선택 취소 4/4, 200회 ring-exit 경합, io_uring_canceled_delta = 896, 0 splat)로 동시성 안전성이 검증되었습니다. 따라서 커널 결함 자체는 PASS이나 변경 이력 기술의 정합성은 바로잡아야 합니다.

P0-K11 (kernel/bpf/meta_ext.c RCU 해시테이블 및 슬롯 회수 — PASS, 서버 규모 P1 주의): kernel/bpf/meta_ext.c는 정적 이중 버퍼 meta_ext_ht_bufs[2]와 rcu_assign_pointer(meta_ext_ht_cur, next)를 도입해 25% 툼스톤 도달 시 비활성 버퍼에 재해싱 후 포인터를 교체함으로써, Round 2의 라이브 테이블 인플레이스 초기화로 인한 독자 오탐(false miss) 버그를 해소했습니다. meta_ext_slot_free_cgid()의 비보호 선조회도 제거되어 무조건 meta_ext_slot_lock 하에서 동기화되며, 재해시·조회·할당·해제 4개 루프 모두 프로브 상한이 64로 통일되었습니다. #25 Lockdep p10_reclaim_30k_and_kworker는 10,000개의 단명 cgroup을 3.84초 만에 100% 할당·회수(slot_alloc_fail_delta = 0, 최종 툼스톤 1,914개 = 23.36%, 4회 풀 리해시 유발)하면서도 0 splat을 달성했습니다. 다만 2개 정적 버퍼를 교체할 때 직전 교체 이후 RCU 유예 기간(grace period) 경과 여부를 poll_state_synchronize_rcu()로 확인하지 않는 점과, ops->slot_release()를 call_rcu() 이전 시점에 호출하는 점은 초당 수만 회 cgroup이 해제되는 다중 코어 서버에서 잠재적 경합창이 될 수 있어 §2의 로컬 P1 하드닝 항목으로 분리 기록합니다.

P0-K12 (F2FS 정산 정밀도 및 ext4 RPO 보호 — PASS): F2FS는 struct f2fs_sb_info에 atomic64_t meta_rf_seq를 추가해 f2fs_do_sync_file()의 롤포워드 트랜잭션 시퀀스를 (cur_cp_version << 20) | (meta_rf_seq & 0xFFFFF)로 체크포인트 에폭과 분리하고, set_node_addr()에서 NULL_ADDR/NEW_ADDR/fsync_done/wb_sync_req[NODE] 조건을 필터링해 물리 노드 쓰기만 체크포인트에 귀속시킵니다. 그 결과 #25 Lockdep p05_f2fs_rollforward(352,256 / 352,256 B)와 #26 Production four_fs_n3.f2fs(839,680 / 839,680 B, 4.86× TPS) 모두 정확히 settle_ratio = 1.000을 달성했습니다. ext4는 s_meta_rpo_lock과 s_meta_rpo_deadline_ns를 도입해 복수 테넌트가 상이한 rpo_ms를 사용할 때도 최단 마감 시한(dl < s_meta_rpo_deadline_ns)이 유지되도록 mod_delayed_work()를 보호하며, ext4_freeze(), ext4_unfreeze(), ext4_reconfigure()(RO 전환 시), ext4_put_super()에서 s_meta_rpo_frozen 플래그와 cancel_delayed_work_sync()를 일관되게 연동했습니다. #25 Lockdep p06_tierb_dynamic_rpo(rpo_ms=300) 및 p11_fsfreeze_remount_ro_50(50회 동결·RO 재마운트, 0 splat) 통과로 검증되었습니다.

1.2 BPF 정책 및 원자성 계층 감사 (P0-BPF1 ~ P0-BPF4)

v33_all_bpf_policies.txt 전체 9개 파일(1,536 LOC, Table 2·Table 4와 1줄의 오차 없이 일치)을 전수 감사한 결과, 4건의 BPF P0 블로커 모두 소스 수준과 #26 Production 원시 데이터 양면에서 해소되었습니다.

P0-BPF1과 관련하여 meta_ext_slot_helpers.h의 debit_tokens_bounded()는 테넌트 st->tokens와 전역 gst->dev_tokens의 음수 하한을 -burst / -dburst로 제한하며, tx_settle_cb()와 common_charge_commit()은 (cfg->flags & META_CFG_F_CONFIGURED) && cfg->priority > 0인 백그라운드 테넌트의 물리 커밋 바이트(sctx.bg_phys_bytes)만 gst->dev_tokens에서 차감합니다. 이로써 Priority-0 포그라운드 DB의 정상 WAL 커밋이 전역 예산을 고갈시켜 백그라운드 정책을 200 ms 클램프에 가두던 구조적 결함이 제거되었습니다. P0-BPF2 역시 refill_tokens(), refill_dev_tokens(), debit_provisional(), reconcile_and_debit(), tx_ring_map(tx_seq, nr_entries, dirty[idx], total_dirty) 전 경로가 64-bit __sync_val_compare_and_swap 및 __sync_fetch_and_add로 원자화되었고, tx_settle_cb()에서 동시 진행 중인 타 트랜잭션의 prov_outstanding을 지우던 무조건 초기화 코드가 삭제되어 share > d 초과분만 정산합니다. 그 결과 #26 delalloc_4000에서 total_tokens_debited / (committed + ckpt_home) 비율이 1.273×로 안정적으로 수렴했습니다.

P0-BPF3은 meta_ext_common.h에 META_CFG_F_CONFIGURED (1U << 3)를 정의하고 meta_ext_ctl.c가 등록된 테넌트에만 이를 주입하며, bpf_syncshield.bpf.c가 if ((cfg->flags & META_CFG_F_CONFIGURED) && cfg->priority == 0) return 0;로 우회 조건을 강화함으로써 BPF_MAP_TYPE_ARRAY 초기값(priority == 0)을 악용한 미등록 컨테이너의 Default-Allow 탈출 경로를 차단했습니다. P0-BPF4 역시 bpf_syncshield.bpf.c와 논문 초록·Table 2·§4.2 모두 부채널 방어 과장을 배제하고 sync(2) 3.00×(129.16 -> 387.39 TPS, 호출 749 -> 105회) 및 syncfs(2) 4.16×(97.11 -> 404.19 TPS, 호출 612 -> 108회) 글로벌 플러시 DoS 방어로 정직하게 스코프를 규정했습니다.

위 #26 Production 원시 데이터(n=5)에 대해 Welch Student-t 검정을 독립 재산출한 결과, 논문 초록과 §4.2의 파레토 서술은 Round 2 대비 현저히 정직해졌습니다. 엄격한 POSIX 모드인 TailGuard(486.66 TPS)와 WearBudget-A(488.84 TPS)가 io.max wiops=4(484.69 TPS)와 TPS에서 통계적 동등(Welch t = 0.129, p = 0.901)이고 P99가 소폭 낮으나(7.08 / 6.98 ms vs 7.34 ms), 백그라운드 처리량은 더 낮음(2.75 vs 4.11 bg ops/s, t = -25.475, p = 0.00001)을 누락 없이 보고했습니다. 반면 ElasticFair는 wiops=10 대비 백그라운드 처리량(10.62 vs 10.05, t = 46.540, p < 0.00001)에서 통계적으로 유의한 우위를 보이면서 TPS(442.27 vs 436.31, p = 0.778)와 P99(7.70 vs 10.88 ms, p = 0.271) 점추정에서도 모두 앞서며, WearBudget-B는 wiops=4 대비 6.4배(26.30 bg ops/s, t = 98.163, p < 0.00001)의 백그라운드 진행을 확보합니다. 더욱이 io.max wiops=4가 효과를 발휘하지 못하는 0-byte ZeroXattr(3.03×, 475.53 vs 156.87 TPS) 및 동일 컨테이너 내부 AppAware-CompactionShield(238.4×, 534.08 vs 2.24 TPS) 결과가 meta_ext의 근본적 차별성을 뒷받침합니다. 다만 exp_meta_ext_v3_3_unified.json의 welch_tests 필드가 소표본(n=5)에서 Student-t 분포 대신 정규 z-근사(0.89755, 0.76985 vs 정확한 Student-t 0.90078, 0.77836)를 사용한 점은 AE 스크립트 정밀도를 위해 보정하는 것이 바람직합니다.

1.3 아티팩트 검증 및 문서 분량 감사 (P0-AE1, P0-DOC2)

P0-AE1 (PASS): exp_meta_ext_v3_3_lockdep_12path.json(#25, CONFIG_PROVE_LOCKING=y, CONFIG_DEBUG_ATOMIC_SLEEP=y, CONFIG_PROVE_RCU=y)은 12개 경로 전 항목 pass: true, dmesg_splat_count = 0, meta_ext_lockdep_violations = 0, overall_pass: true를 충족합니다. 특히 Round 2에서 취약했던 p02_ovl_setattr_120(120/120), p05_f2fs_rollforward(settle_ratio = 1.0), p10_reclaim_30k_and_kworker(10,000/10,000, 3.84 s, slot_alloc_fail_delta = 0)가 모두 100% 기준선을 통과했습니다. 아울러 패치 내 zero-lock 사전 진입 지점 수도 직접 계수한 결과 fs/namei.c(6), fs/open.c(5), fs/overlayfs/file.c(1), fs/read_write.c(2), fs/sync.c(4), fs/utimes.c(1), fs/xattr.c(4), io_uring/io_uring.c(1), mm/memory.c(2)로 정확히 26개가 확인되었습니다.

P0-DOC2 (PASS): meta_ext_v33_main.pdf는 총 15쪽이며, Abstract 및 Section 1~7(Conclusion) 본문이 1쪽~12쪽 우측 칼럼 안에 정확히 수렴하고 Page 13 좌측 상단에서 References([1]–[54])가 시작되어 SOSP 12쪽 본문 제한을 준수합니다.

2. 잔여 로컬 수정 가능 P0 블로커 및 P1 하드닝 포렌식 감사

교차 포렌식 감사 결과, 커널·BPF·AE 실행 계층의 로컬(Raspberry Pi 5) P0 블로커는 0건이나, 논문-데이터 정합성(P0-DOC1) 계층에서 로컬에서 즉시 수정 가능한 P0 블로커 4건이 남아 있습니다. 이 4건은 단순 오탈자가 아니라, 심사위원이 원시 JSON이나 커널 패치를 대조하는 즉시 논문 신뢰도(audit_numbers.py 0.00% discrepancy 주장 포함)에 직접 영향을 미치는 객관적 사실 불일치입니다.

2.1 잔여 로컬 P0 블로커 4건 (모두 P0-DOC1 잔여분, 1시간 내 수정 가능)

로컬 P0-1 — Page 10 Table 9의 ext4 비보호 TPS / P99 열 값 전치: 원시 JSON(four_fs_n3.ext4)과 §4.3 본문, Fig 8(c) 모두 비보호 ext4의 성능을 71.85 TPS, 42.05 ms P99(개선 후 175.77 TPS, 2.45×)로 기록하고 있습니다. 그러나 Page 10 Table 9의 Unprotected Linux 7.4 스패너 하단 헤더는 좌측 P99 (ms), 우측 TPS 순으로 배치되어 있으며, XFS(46.53 | 111.94), F2FS(110.32 | 33.60), Btrfs(74.55 | 30.69)는 P99 | TPS 순서를 따른 반면 ext4 행만 좌측 P99 (ms) 열에 71.85, 우측 TPS 열에 42.05가 전치되어 출력되었습니다. 이로 인해 표만 읽는 심사위원에게는 비보호 ext4가 42.05 TPS(Fig 8(c) 71.9 및 2.45×와 모순)로 오독됩니다. Unprotected Linux 7.4 하위 열 순서를 우측 meta_ext-TailGuard와 동일하게 TPS | P99 (ms)로 통일하고 4개 파일시스템 행을 모두 (TPS, P99) 순으로 정렬해야 합니다.

로컬 P0-2 — 이진 MiB vs 십진 MB 단위 오류 3건 (§4 "0.00% discrepancy" 주장 위반): 논문 §4(Page 8)는 audit_numbers.py가 모든 결과 로그에서 정확한 이진 IEC 변환(1 GiB = 1,024 MiB, 1 MiB = 1,048,576 B)을 0.00% 오차로 검증했다고 명시합니다. 그러나 원시 JSON 바이트 값을 1,048,576으로 직접 나누어 검증한 결과, 세 개의 본문 수치가 십진 MB(1,000,000으로 나눈 값)를 계산한 뒤 단위만 MiB로 잘못 표기했습니다. 첫째, §4.2 delalloc_4000의 total_tokens_debited = 4,184,064 B는 3.99 MiB(4.18 MB)이고, committed + ckpt_home = 3,286,491 B는 3.13 MiB(3.29 MB)임에도 논문은 4.18 MiB debited vs. 3.29 MiB로 표기했습니다(비율 1.273×는 무차원이므로 정확). 둘째, §4.3 four_fs_n3.btrfs의 bg_committed_bytes_mean = 20,442,391 B는 19.50 MiB(20.44 MB)인 반면, 같은 괄호에 병기된 total_host_disk_bytes_mean = 99,343,018 B는 이진 94.74 MiB(94.7 MiB)로 변환하여, 논문은 (20.44 MiB vs. 94.7 MiB host writes)처럼 동일 괄호 안에서 십진 MB와 이진 MiB를 혼용하는 +4.86% 단위 오류를 범했습니다.

로컬 P0-3 — 커널 패치 LOC 수치 불일치 (실제 2,167줄 vs 논문 일괄 2,158줄): meta_ext_linux74_v33_patch.txt의 신규 2파일(include/linux/meta_ext.h 278줄 + kernel/bpf/meta_ext.c 843줄 = 1,121줄)과 수정 42파일의 모든 unified diff 헝크(@@ -a,b +c,d @@)를 전수 합산한 결과, 실제 추가 LOC는 2,167줄(삭제 26줄)입니다. 반면 논문 초록, §1, Fig 4, §3.5, Table 4, §7은 모두 2,158줄을 기재했습니다. 이는 P0-K12 마무리 단계에서 ext4(+7줄: 실제 252 vs Table 4 245)와 f2fs(+2줄: 실제 165 vs Table 4 163)에 추가된 9줄이 논문 표와 본문에 재동기화되지 않았기 때문입니다. 대조적으로 BPF·meta_ext_ctl.c 9개 파일은 실제 1,536줄(헤더 581 + 정책 679 + 제어기 276)로 Table 2·Table 4와 정확히 일치합니다.

로컬 P0-4 — 본문 내 잔여 구버전(tmpfs, v3.1), 누락 필드 및 파라미터 미명시: 첫째, tmpfs 우회 오버헤드 서술이 논문 내부에서 자가모순을 보입니다. 초록과 §4.1 첫 문단은 #26 JSON에 부합하는 -32.3 ns / -1.45% at 451k ops/s(450,663 -> 457,176 ops/s)를 보고하지만, §2.3은 -6.6 ns at 452k ops/s, §3.1은 452k ops/s, 그리고 §4.1 세 번째 문단은 불과 두 문단 아래에서 -0.29% at 452k ops/s라는 구버전 수치를 그대로 방치했습니다. 둘째, §4.1 세 번째 문단이 v3.3 검증 바로 위에서 레거시 On v3.1, ... 100 ring-exit races, io_uring_canceled_delta 100을 병기해 직후 v3.3의 200 ring-exit races와 혼선을 유발하며, kernel/bpf/meta_ext.c의 pr_info 문자열도 여전히 initialized v3.2로 남아 있습니다. 셋째, include/linux/sched.h에는 6개 필드가 추가되었으나 §3.3은 u16 meta_ext_rpo_ms를 누락해 5개만 열거합니다. 넷째, §4 서두는 45초 Table 7 기준의 300 KiB/s 테넌트 쿼터와 1,500 KiB/s 디바이스 상한만 기술하고 §4.2의 v3.3 pareto_n5는 350 KiB/s 쿼터와 ElasticFair 1,400 KiB/s를 사용하면서도 cli_config에 실제 설정된 WearBudget dev_cap = 700 KiB/s를 본문에 명시하지 않았습니다. 아울러 Btrfs가 Table 9에서 1.00× TPS 및 P99 74.55 -> 85.05 ms로 소폭 증가하는 배경(Btrfs rename+dir fsync의 전역 CoW 트랜잭션 직렬화)을 한 문장으로 보충하면 PC 심사위원의 의문을 선제적으로 해소할 수 있습니다.

2.2 로컬 수정 가능 잔여 P0 및 권장 P1/P2 하드닝 통합 체크리스트

등급	항목	위치	정확한 수정 방법	예상 소요
로컬 P0-1	Table 9 ext4 열 전치 수정	PDF Page 10 Table 9	Unprotected Linux 7.4 헤더를 TPS | P99 (ms)로 통일하고 4개 FS 전 행을 (TPS, P99) 순으로 재정렬	5분
로컬 P0-2	IEC MiB 단위 오류 3건 수정	PDF §4.2, §4.3, audit_numbers.py	4.18 -> 3.99 MiB, 3.29 -> 3.13 MiB, 20.44 -> 19.50 MiB로 교정하고 audit_numbers.py에 JSON 바이트→MiB 자동 단언 추가	15분
로컬 P0-3	커널 LOC 2,158 -> 2,167 동기화	PDF 초록·§1·Fig 4·§3.5·Table 4·§7	Table 4 ext4 & jbd2: 252, XFS/F2FS/Btrfs: 165, 총합 2,167로 전수 동기화	10분
로컬 P0-4	구버전 tmpfs/v3.1/task_struct/파라미터 정리	PDF §2.3·§3.1·§3.3·§4·§4.1·§4.2, meta_ext.c	452k/-6.6 ns/-0.29% 제거 후 -32.3 ns @ 451k로 통일, v3.1 문장 정리, u16 meta_ext_rpo_ms 추가, WearBudget 700 KiB/s 명시, pr_info v3.3 갱신	20분
로컬 P1-1	해시테이블 더블 버퍼 RCU GP 폴링 및 slot_release 지연	kernel/bpf/meta_ext.c	start_poll_synchronize_rcu()/poll_state_synchronize_rcu() 또는 kvzalloc+call_rcu로 연속 리해시 안전성 보강; slot_release()를 RCU 콜백 내부로 이동해 재사용 직전 상태 오염 방지	30분
로컬 P1-2	Welch p-value 정확화 및 git_sha 단일화	AE 평가 스크립트, git 태그	welch_tests의 정규 z-근사를 Welch-Satterthwaite Student-t 분포로 교체하고, 최종 커밋 SHA로 #25/#26 JSON git_sha 통일	20분
로컬 P2	엣지케이스 3건 경량 방어	ext4/super.c, meta_ext_ctl.c, io_uring.c	(a) ext4_freeze() 에러 반환 시 s_meta_rpo_frozen = false 복구; (b) slot_bind 읽기에 out_cg == cgid 검증 추가; (c) cancel_one 미사용 cancel_all 변수 정리 및 커밋 요약에서 부재한 cpu_relax() 문구 삭제	15분

3. 외부 하드웨어 전용 항목 분리 및 SOSP '27 최종 판정

로컬 Raspberry Pi 5 환경에서 물리적으로 대체할 수 없는 외부 하드웨어 전용 검증 항목은 위의 로컬 P0/P1과 명확히 분리하여 CloudLab 등 서버급 환경에서 별도 수행해야 합니다. 이 항목들은 현재 구현의 버그가 아니라, 논문을 엣지 플래시 특화 시스템(Weak Accept)에서 범용 리눅스 클라우드·데이터센터 스토리지 시스템(Accept / Strong Accept)으로 승격시키는 핵심 평가 관문입니다.

외부 전용 검증 항목	로컬(RPi5) 수행 불가 사유	SOSP '27 PC가 요구할 핵심 검증 지표 및 코드 기반 잠재 리스크
1. x86_64 멀티코어(32–64+ 코어) + PCIe Gen4/Gen5 NVMe 평가	RPi5는 4코어 Cortex-A76 + 단일 microSD(커밋 지연 6~10 ms, ~735 write IOPS)에 국한	서브밀리초 커밋(50–300 µs) 환경에서 (a) AutoTailGuard target_slo_ns = 0.5 ms AIMD 수렴 속도, (b) 15 ms 병합 창(coalesce_ns)이 NVMe 처리량을 과도하게 억제하지 않는지, (c) 64코어 동시 진입 시 meta_ext_slot_lock raw spinlock 및 BPF st->tokens/gst->dev_tokens 캐시라인 바운싱 오버헤드 측정
2. 멀티 NVMe (독립 2–4개 블록 디바이스) 동시 격리	RPi5 단일 /dev/mmcblk0 환경에서는 장치 간 간섭 분리 실증 불가	tx_ring_map의 (dev_id, tx_seq) 해시 격리와 함께, 현재 max_entries = 1 단일 엔트리로 구현된 global_cfg_map/global_state_map이 멀티 디바이스 환경에서 장치 간 dev_tokens·ema_commit_ns·last_fg_ns를 교차 오염시키지 않도록 dev_id별 샤딩 필요성 검증
3. 네이티브 원시 파티션 기반 dm-thin 비교	RPi5는 루프백 --direct-io=on 기반 4× dm-thin DRAM 복제(3.96×) 측정만 수행	실제 원시 NVMe 블록 디바이스 위의 dm-thin 풀 vs 공유 ext4 + meta_ext 간 메타데이터 프로비저닝 오버헤드, 페이지 캐시 중복, 꼬리 지연 직접 비교
4. Linux 7.4 meta_ext 12~24시간 연속 장기 소크(Soak)	현재 Linux 7.4 소크는 300초(2시간 소크는 구버전 Linux 6.18 meta_ext-user)	장시간 부하에서 슬롯 테이블 툼스톤 리해시 안정성, meta_uring_timer_cache 슬랩 메모리 불변성, FTL GC 개입 하의 누적 TBW 절감 및 P99 드리프트 0 검증

외부 확장 시 특히 주목할 코드 기반 아키텍처 사항은 meta_ext_slot_helpers.h의 global_cfg_map과 global_state_map이 현재 max_entries = 1 전역 단일 슬롯으로 설계되어 있다는 점입니다. 단일 microSD 장치에서는 아무런 문제가 없으나, 외부 멀티 NVMe 평가에서는 장치 A의 메타데이터 폭주가 장치 B의 dev_tokens, ema_commit_ns, aimd_rate_bps, last_fg_ns를 오염시켜 AutoTailGuard와 ElasticFair가 오동작할 수 있으므로, 멀티 NVMe 착수 시 dev_id별 디바이스 상태 배열로 샤딩하는 보강이 필요합니다.

SOSP '27 최종 모의 판정

현재 제출본(v3.3, 커밋 786fd23)의 최종 SOSP '27 모의 판정 등급은 Borderline (상향 경계 — Borderline, Leaning Weak Accept)입니다. 시스템 공학 및 아티팩트 완성도 측면에서 2,167 LOC의 비침습적 3-plane 커널 확장, 26개 zero-lock 진입점, 0% SLUB 블로트(io_kiocb 256 B / journal_head 128 B), 4개 파일시스템(ext4/XFS/F2FS/Btrfs) 일반화, 6종 원자적 BPF 정책과 무중단 BPF_LINK_UPDATE, 1,000/1,000 dm-log-writes 크래시 검증, 그리고 #25 Lockdep 12/12 PASS(0 splat, 0 violation)는 이미 SOSP 상위권 아티팩트 기준에 도달해 있습니다.

그럼에도 현시점 판정이 Borderline에 머무는 이유는 두 가지입니다. 첫째, 로컬 P0-DOC1 잔여 4건(Table 9 ext4 전치, 3건의 MiB/MB 단위 오류, 2,167 vs 2,158 LOC 불일치, 구버전 tmpfs 자가모순)이 남아 있어 현 PDF 그대로 투고할 경우 AE·포렌식 심사에서 정량적 신뢰성 감점을 피하기 어렵습니다. 둘째, 단일 Raspberry Pi 5 microSD 하드웨어 스코프는 SOSP PC 회의에서 "엣지 플래시 특화 시스템 대 범용 리눅스 서버 일반화" 논쟁을 유발할 가능성이 높습니다. 단계별 등급 상향 경로는 아래와 같습니다.

제출 시나리오	필수 완료 조건	예상 SOSP '27 판정 등급	비고
현 스냅샷 (v3.3, 786fd23)	추가 수정 없이 즉시 제출	Borderline (Leaning Weak Accept)	커널·BPF 로컬 P0 0건이나 P0-DOC1 4건 잔존
로컬 완결본 (RPi5 단독)	로컬 P0-DOC1 4건 + P1 2건 해소 (약 1~2시간 소요)	Weak Accept	로컬 P0 블로커 0건 달성, Artifact Evaluated — Functional & Reusable 배지 유력
외부 서버 확장본 (CloudLab 결합)	로컬 완결본 + x86_64 PCIe Gen4 NVMe + 멀티 NVMe 디바이스 샤딩 + 네이티브 dm-thin + 12h+ 소크	Accept (Strong Accept 도전권)	엣지·데이터센터 전 계층을 포괄하는 범용 리눅스 확장으로 승격




Gemini가 보고서에 사용한 소스
  

  io_uring/cancel.c - Linux v7.4-rc7 - /

  Changelog - The Linux Kernel Archives

  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  fs.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes and

  complete single futex or waitid cancel with 0 - Linux-Kernel Archive




Gemini가 읽었지만 사용하지 않은 소스
  cancel.c « io_uring - linux-rng - Development tree for the kernel

  CVE-2026-99796 - CVE Record

  CVE-2026-99796: kernel - OX.Radar

  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  Excessive Platform Resource Consumption within a Loop in kernel

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  6.12.115 - The Linux Kernel Archives

  ktime / Clock - 리눅스 커널 정리 /with MINZKN

  kernel/sched/core.c - pub/scm/linux/kernel/git/torvalds/linux

  Driver Basics - The Linux Kernel documentation

  ChangeLog-6.6.130 - The Linux Kernel Archives

  core.c source code [linux/kernel/sched/core.c] - Codebrowser

  wireguard-linux - WireGuard for the Linux kernel

  linux/kernel/sched/core.c at master - GitHub

  ChangeLog-7.1 - The Linux Kernel Archives

  커널 역사 (Kernel History) - 리눅스 커널 정리 /with MINZKN

  ChangeLog-6.12.78 - The Linux Kernel Archives

  linux/fs/ext4/super.c at master · torvalds/linux - GitHub

  fs/ext4/super.c - kernel/common - Git at Google

  Linux 6.18.63 - The Linux Kernel Archives

  Linux内核启动、文件系统加载与文件创建全链路解析

  [syzbot] [ext4?] WARNING in ext4_xattr_block_set (2) - Google Groups

  Linux内核启动、文件系统加载与文件创建全链路解析 - CSDN博客

  GitHub - sunggonkim/Warewell · GitHub

  fs/io_uring.c - kernel/common - Git at Google

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  CVSS score 5-6 vulnerabilities - CVEs - page 1 - Feedly

  super.c source code [linux/fs/ext4/super.c] - Codebrowser

  io_uring/fs.c - kernel/common - Git at Google - Android GoogleSource

  [PATCH v3 2/2] io_uring: add support for IORING_OP_GETDENTS

  io_uring: for requests that require async, force it - drm-tip

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  [PATCH v5 0/2] io_uring: add support for IORING_OP_GETDENTS

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  io_uring/rw.c - kernel/common - Git at Google - Android GoogleSource

  Re: [PATCH v8 03/10] fs: Initial atomic write support

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  [PATCH RFC 00/11] mm/filemap: split out folio wait and VFS code

  linux/mm/memory.c at master · torvalds/linux - GitHub

  memory.c source code [linux/mm/memory.c] - Codebrowser

  ChangeLog-6.6.165 - The Linux Kernel Archives

  https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.3.8

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  Memory Management | What is the Utopian World! - Kernel

  of 1429772

  fs/f2fs/f2fs.h - kernel/common - Git at Google - Android GoogleSource

  fs/f2fs/f2fs.h - Linux v7.4-rc7 - /

  [PATCH] f2fs: parameterize node helpers and macros

  fs/f2fs/node.c - pub/scm/linux/kernel/git/ti/linux - Git at Google

  fs/ext4/super.c - kernel/common - Git at Google

  fs/ext4/super.c - chromiumos/third_party/kernel-capsicum

  [PATCH 1/5 resend] Adding support to freeze and unfreeze a journal

  + filesystem-freeze-add-error-handling-of-write_super_lockfs

  [Stable-review] [116/165] ext4: dont return ... - Linux-Kernel Archive: Re

  Diff - third_party/kernel - Git repositories on cos

  Linuxのfsfreezeを調査する #kernel - Qiita

  io_uring/rw.c · v6.1 · BayLibre / Linux - GitLab

  O_DONTCACHE実装に向けた調査

  [PATCH] io_uring/openclose: allow an empty path with

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  - Kernel - mailweb.openeuler.org

  Diff - kernel/common - Git at Google - Android GoogleSource

  filesystem freeze: add error handling of write_super_lockfs/unlockfs

  fs/ext4/super.c - chromiumos/third_party/kernel-capsicum - Google Git

  [PATCH 08/49] ext4: Simplify ext4_commit_super()'s function signature

  Save information about built-in modules in separate file - Kernel

  cancel.c « io_uring - drm-misc - Kernel DRM miscellaneous fixes

  Diff - kernel/common - Git at Google - Android GoogleSource

  Thread: [f2fs-dev] [PATCH] f2fs: wait for node writeback completion

  fs/f2fs/file.c - Linux v7.4-rc7

  Diff - kernel/common - Git at Google - Android GoogleSource

  of 1662598

  F2FS：通过Linux 内核源码了解文件系统实现 - Caturra's Blog

  [PATCH 05/14] f2fs: trace elapsed time for node_write lock

  [PATCH 1/2] f2fs: improve write performance ... - Linux-Kernel Archive

  f2fs 系列之四：写操作的相关流程_51CTO博客_f2fs教程

  linux-f2fs-devel Mailing List for linux-f2fs (Page 1615) - SourceForge

  Linux-Kernel Archive: [PATCH AUTOSEL 5.6 128/129] f2fs: fix to

  io_uring/fs.c - pub/scm/linux/kernel/git/torvalds/linux - Git at Google

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  [PATCH v2 0/3] io_uring: add getdents64 support - public-inbox listing

  [RFC 0/3] io_uring zerocopy receive




생각
