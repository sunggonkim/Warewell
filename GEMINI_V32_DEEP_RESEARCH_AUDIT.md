meta_ext v3.2 교차 포렌식 감사 보고서 (SOSP '27 PC 및 AE 기준 — Round 2)

최종 판정: Borderline (Round 1 Borderline 대비 등급 유지 — 로컬 P0 블로커 총 10건 잔존, "로컬 P0 블로커 0건" 판정 불가). Round 1에서 지적된 커널 핵심 결함(P0-K1~K9)에 대한 수정으로 커널 코어와 lockdep 안정성은 실질적으로 반 단계 이상 개선되었습니다(#19 PROVE_LOCKING+DEBUG_ATOMIC_SLEEP+PROVE_RCU 12개 경로 전 구간 dmesg_splat_count=0, meta_ext_lockdep_violations=0, delalloc_4000 정산 정확도 1.000×, Btrfs 실측 로그 바이트 도입 등). 그러나 이번 Round 2에서 처음 공개된 6종 BPF 정책 C 소스(v32_all_bpf_policies.txt)와 44개 파일 커널 패치(meta_ext_linux74_v32_patch.txt), #21/#19 원시 JSON(v32_all_raw_results.txt), 그리고 논문 PDF(meta_ext_v32_main.pdf)를 교차 포렌식 감사한 결과, 로컬에서 즉시 해결해야 할 치명적 P0 블로커 10건(신규·잔여 커널 버그 3건, BPF 정책 핵심 결함 4건, 실험·AE·원고 통합성 파괴 결함 3건)이 확인되었습니다.

현 상태(f9b0f97) 그대로 SOSP '27에 투고할 경우 다섯 가지 즉각적인 리젝트 사유에 노출됩니다. 첫째, io_uring 타이머 리스트 조기 발행에 의한 미초기화 hrtimer 역참조 패닉·UAF 및 무잠금 해시테이블 제자리 리해시(in-place rehash)로 인한 영구 슬롯 누수가 남아 있습니다. 둘째, 전 6종 BPF 정책에 gst->dev_tokens 무제한 음수 폭주, st->tokens 하한 부재(TailGuard·WearBudget A·ElasticFair가 #21 JSON에서 모두 동일한 2.75 bg ops/s 200 ms 클램프 바닥으로 추락한 배경), 다중 코어 비원자적 데이터 레이스, 그리고 미등록 cgroup 영(0) 초기화 기본 허용(Default-Allow) 취약점이 존재합니다. 셋째, 제출된 #19 Lockdep JSON 하단에 "all_12_paths_pass": false, "overall_pass": false가 명시되어 있습니다. 넷째, 초록의 "io.max 엄격 파레토 지배" 주장이 #21 원시 JSON과 정면으로 충돌합니다. 다섯째, 본문 내부에 19건의 수치·결론 자가모순이 공존하며 Section 6(Related Work)과 Section 7(Conclusion) 전체가 13쪽으로 넘어가 SOSP 12쪽 본문 제한을 위반합니다.

다만 적발된 로컬 P0 블로커 10건은 모두 외부 CloudLab NVMe 장비 없이 기존 Raspberry Pi 5 로컬 환경에서 단기간 내 완전히 해소 가능한 항목입니다. 이하에서는 심사 축별 최종 판정 근거, 로컬 수정 가능 P0/P1 결함의 코드·수치 포렌식 증거, 그리고 외부 하드웨어 전용 잔여 항목을 명확히 구분해 정리합니다.

1. 최종 판정 및 Round 1 대비 등급 변화

Round 1(Borderline)에서 Round 2(Borderline)로 종합 등급이 제자리에 머문 원인은 진전이 없어서가 아니라, 커널 안전성 개선(+0.5단계)이 새로 공개된 BPF C 소스 결함과 불완전한 원고·데이터 통합(-0.5단계)에 상쇄되었기 때문입니다. SOSP '27 6대 심사 축별 변화는 아래와 같습니다.

SOSP '27 심사 축	Round 1 판정	Round 2 (v3.2) 판정	핵심 변화 및 등급 정체 사유
문제 정의 및 아이디어 독창성	Accept	Accept	Shared-Metadata Isolation Trilemma와 0-lock pre-admission + 4-FS struct_ops 분리 구조는 SOSP급 독창성 유지
커널 메커니즘 안전성·정확성	Weak Reject	Borderline+ (상승)	io_req_task_queue_fail, FAULT_FLAG_RETRY_NOWAIT, ext4 SLUB 초기화, lockdep 0 splat 달성. 단, io_uring 타이머 UAF, 해시테이블 제자리 리해시 레이스, F2FS tx_seq 충돌 3건 신규 적발
eBPF 정책 정확성·보안성	미공개 (감사 보류)	Weak Reject (신규 하락)	첫 공개된 6종 C 소스에서 dev_tokens 무제한 음수 폭주, refill_tokens/tx_ring_map 비원자적 레이스, 미등록 cgroup priority==0 기본 허용, SyncShield 진입 지터 한계 적발
실험 Rigor 및 AE 재현성	Borderline	Weak Reject (하락)	#19 JSON이 "overall_pass": false (p02, p05 실패). #21 통합 JSON이 논문 표·그림 절반 이상을 포괄하지 못하며 task2 JSON은 구빌드 #12/#15 혼재
원고 일관성 및 형식 준수	Borderline	Weak Reject (하락)	구버전 문단·도표 옆에 신버전 문단을 덧붙여 19건 자가모순 발생(Ablation C 정반대 결론, 4-FS 4벌 수치, 초록 파레토 불일치 등) + Section 6·7 전체가 13쪽 초과
하드웨어 일반화 범위	Weak Accept (외부 보류)	Weak Accept (외부 보류)	RPi5 단일 microSD + zram0 검증 유지. 다중 코어 NVMe 및 12시간 소크는 외부 하드웨어 단계로 분리
종합 모의 판정	Borderline	Borderline (현상태 투고 시 Weak Reject 고위험)	로컬 P0 10건 해결 시 Weak Accept~Accept, CloudLab NVMe + 12시간 소크 추가 시 Accept~Strong Accept 도달 가능

2. 로컬 수정 가능 P0 블로커 정밀 적발 (총 10건)

2.1 커널 패치(44개 파일, 약 2,115–2,116 added LOC) 신규·잔여 P0 결함 (3건)

P0-K10: io_uring 미초기화 hrtimer 역참조 패닉 및 동시 취소 UAF + CANCEL_ALL 카운트 손실

io_uring/io_uring.c의 meta_ext_uring_admit()에서 지연 타이머 mt를 ctx->meta_timer_list에 발행하는 순서가 뒤바뀌어 있습니다.

[c]
mt = kmem_cache_alloc(meta_uring_timer_cache, GFP_ATOMIC);
if (likely(mt)) {
    mt->req = req;
    atomic_set(&mt->state, META_TMR_ARMED);
    req->meta_timer = mt;

    spin_lock_irqsave(&req->ctx->meta_timer_lock, flags);
    list_add_tail(&mt->list, &req->ctx->meta_timer_list);
    spin_unlock_irqrestore(&req->ctx->meta_timer_lock, flags);

    hrtimer_setup(&mt->timer, meta_ext_uring_timer_cb,
                  CLOCK_MONOTONIC, HRTIMER_MODE_REL_SOFT);
    hrtimer_start(&mt->timer, ns_to_ktime(mv.delay_ns),
                  HRTIMER_MODE_REL_SOFT);


kmem_cache_alloc()은 슬랩 객체를 0으로 초기화하지 않는데, hrtimer_setup()과 hrtimer_start()를 호출하기도 전에 mt를 META_TMR_ARMED 상태로 전역 취소 리스트 ctx->meta_timer_list에 공개하고 스핀락을 해제합니다. 이 창 사이에 다른 스레드가 IORING_OP_ASYNC_CANCEL(meta_ext_uring_cancel_one())이나 링 종료(meta_ext_uring_cancel_all())를 실행해 atomic_cmpxchg(ARMED -> CANCELING)에 성공하면, 초기화되지 않은 mt->timer에 hrtimer_cancel()을 호출해 커널 패닉(손상된 timer->base 역참조)이 발생하거나, kmem_cache_free(mt) 직후 원래 스레드가 해제된 mt에 hrtimer_start()를 실행하는 Use-After-Free(UAF)가 발생합니다. hrtimer_setup()을 락 획득 전에 마치고 hrtimer_start()와 list_add_tail()을 동일한 meta_timer_lock 임계 구역 내부에서 원자적으로 수행해야 합니다.

io_uring 취소 경로에는 두 가지 연쇄 결함이 더 남아 있습니다. 첫째, meta_ext_uring_cancel_all()의 else 분기는 mt->state == META_TMR_FIRED인 항목을 단순히 list_del_init()하고 루프를 넘어갑니다. softirq(meta_ext_uring_timer_cb())가 cmpxchg(ARMED -> FIRED) 직후 아직 io_req_task_work_add(req)를 완료하기 전에 meta_ext_uring_cancel_all()이 반환되면, io_ring_ctx_cancel()의 task_work 드레인 시점에 해당 req가 누락되는 링 종료 레이스가 생깁니다. 둘째, io_uring/cancel.c의 io_try_cancel()은 업스트림 __io_async_cancel()이 IORING_ASYNC_CANCEL_ALL 시 io_try_cancel()이 0을 반환할 때마다 취소 건수를 1씩 누적하는 루프로 동작합니다. 그러나 meta_ext_uring_cancel_one()은 CANCEL_ALL에서 매칭되는 nr개의 타이머를 일괄 취소하고 0을 단 한 번 반환하므로 CQE 반환 카운트가 nr이 아닌 1로 축소되며, 후속 io_async_cancel_one()이나 io_poll_cancel()이 -EALREADY를 반환하면 (ret == -ENOENT && meta_ret == 0)이 거짓이 되어 이미 취소한 타이머 결과마저 -EALREADY로 덮어써집니다. meta_ext_uring_cancel_one()을 호출당 1건 취소 규약으로 정렬해 상위 루프와 정합시켜야 합니다.

P0-K11: kernel/bpf/meta_ext.c 무잠금 해시테이블 제자리 리해시로 인한 쿼터 탈출 및 영구 슬롯 누수

kernel/bpf/meta_ext.c의 meta_ext_ht_rehash_locked()는 다른 CPU들이 락 없이(meta_ext_ht_lookup_lockless()) 읽고 있는 전역 해시테이블 meta_ext_ht_slot[8192]를 제자리에서 전부 0으로 초기화한 뒤 재삽입합니다.

[c]
static void meta_ext_ht_rehash_locked(void)
{
    for (i = 0; i < META_HT_SIZE; i++)
        atomic_set(&meta_ext_ht_slot[i], 0);
    meta_ext_ht_tombstones = 0;
    for (i = 1; i < META_EXT_MAX_SLOTS; i++) { ... }
    smp_wmb();
}


이 제자리 초기화는 멀티코어에서 세 가지 연쇄 오동작을 유발합니다. 우선 meta_ext_slot_free_cgid(cgid)가 스핀락 획득 전 if (!meta_ext_ht_lookup_lockless(cgid)) return;으로 빠른 탈출을 수행하기 때문에, CPU 0이 톰스톤 2,048개에 도달해 해시테이블을 0으로 지우는 순간 CPU 1의 css_release_work_fn()이 호출되면 해제가 조용히 건너뛰어져 영구 슬롯 누수가 발생합니다. 동시에 meta_ext_current_slot_and_cgid()와 meta_ext_resolve_ancestor_cgid()가 리해시 도중 조상 cgroup을 조회하면 0을 반환받아 설정된 부모 쿼터를 무시하고 자식 리프 cgroup으로 이탈하는 계층 쿼터 탈출이 일어납니다. 여기에 meta_ext_ht_rehash_locked()는 최대 META_HT_SIZE(8,192)칸까지 탐색해 삽입하는 반면, meta_ext_ht_lookup_lockless()·meta_ext_slot_for_cgid()·meta_ext_slot_free_cgid()는 32칸까지만 탐색하므로 클러스터 길이가 32를 넘으면 재삽입된 슬롯을 찾지 못해 중복 슬롯 할당이나 누수가 생깁니다. RCU 포인터 교체 방식의 더블 버퍼 해시테이블(또는 seqcount 재시도)로 전환하고, meta_ext_slot_free_cgid()의 비보호 선조회를 제거하며, 삽입과 조회의 프로브 상한을 일치시켜야 합니다.

P0-K12: F2FS 롤포워드 tx_seq 충돌(#19 p05 실패 원인) 및 ext4 Tier B 워치독 동결·다중 RPO 레이스

F2FS 롤포워드 정산 실패(#19 JSON p05_f2fs_rollforward: pass=false, settle_ratio=0.512)의 직접 원인이 커널 패치에 그대로 남아 있습니다. fs/f2fs/f2fs.h에 atomic64_t meta_rf_seq;를 선언해 놓고도 패치 어느 곳에서도 사용하지 않은 채 방치했으며, fs/f2fs/node.c(set_node_addr), fs/f2fs/file.c(f2fs_do_sync_file), fs/f2fs/checkpoint.c(f2fs_write_checkpoint) 세 지점 모두 tx_seq로 동일한 (u64)cur_cp_version(F2FS_CKPT(sbi))를 전달합니다. 두 체크포인트 사이에 롤포워드 fsync가 실행되면 common_charge_commit()이 해당 fsync의 일부 노드 블록만 정산한 뒤 tx_ring_map[ridx]의 ts->total_dirty = 0; ts->nr_entries = 0;을 통째로 비워버립니다. 그 결과 동일 cp_version에 쌓여 있던 다른 미정산 dirty 노드 바이트들이 증발해 #19 테스트에서 dirty_bytes=335,872 대비 committed_bytes=172,032(settle_ratio=0.512)로 정산이 절반 가까이 누락된 것입니다. Btrfs의 btrfs_sync_log()처럼 체크포인트 시퀀스와 롤포워드 시퀀스를 분리하거나 롤포워드 시 차감 정산하도록 수정해야 합니다.

같은 맥락에서 fs/ext4/super.c와 fs/ext4/fsync.c의 Tier B s_meta_rpo_work에도 파일시스템 동결(fsfreeze)/읽기 전용 리마운트 레이스와 다중 RPO 계약 위반이 잔존합니다. vfs_fsync_range() → ext4_sync_file()은 sb_start_write()를 잡지 않고 실행되므로, ext4_freeze()가 cancel_delayed_work_sync(&sbi->s_meta_rpo_work)를 호출한 직후 동시 실행 중인 ext4_sync_file()이 queue_delayed_work()로 워치독을 재예약할 수 있습니다. 또한 ext4_meta_rpo_work_fn()은 !sb_rdonly() 검사 이후 jbd2_journal_force_commit() 사이에 s_umount나 동결 보호가 없으며, ext4_reconfigure()는 리마운트 전환이 끝난 가장 마지막에 cancel_delayed_work_sync()를 호출합니다. 아울러 슈퍼블록당 delayed_work가 1개인데 queue_delayed_work()는 이미 예약된 타이머를 앞당기지 못합니다. 컨테이너 A(rpo_ms=1000)가 t=0 ms에 1,000 ms 뒤로 타이머를 예약한 직후 컨테이너 B(rpo_ms=100)가 t=10 ms에 fsync 억제를 받으면 queue_delayed_work(..., 100 ms)가 무동작(no-op)하여 컨테이너 B의 100 ms RPO 보장이 최대 1,000 ms(계약의 약 10배)까지 지연됩니다. sbi에 최단 마감 시각(s_meta_rpo_deadline)을 추적하고 더 이른 마감이 들어오면 mod_delayed_work()로 단축해야 합니다.

2.2 신규 공개 6종 BPF 정책 소스(v32_all_bpf_policies.txt) P0 결함 (4건)

이번 Round 2에서 6종 BPF C 소스가 처음 공개되면서, #21 원시 JSON에 나타난 핵심 이상 현상들의 코드상 원인이 규명되었습니다. 특히 초록의 "io.max 엄격 파레토 지배" 주장과 실제 #21 pareto_n5 8종 실측 사이의 괴리 및 TailGuard·WearBudget A·ElasticFair 3종이 소수점 둘째 자리까지 똑같이 2.75 bg ops/s로 추락한 패턴이 아래 지표 분해에서 선명하게 드러납니다.

P0-BPF1: gst->dev_tokens 무제한 음수 폭주 및 st->tokens 하한 부재 (2.75 bg ops/s 클램프 바닥 붕괴)

meta_ext_slot_helpers.h의 common_charge_commit()은 장치 전체의 모든 물리 커밋 바이트(phys_bytes)를 Priority-0 포그라운드 SQLite 커밋까지 포함해 예외 없이 전역 gst->dev_tokens에서 차감하며 음수 하한(floor)을 두지 않습니다.

[c]
__sync_fetch_and_add(&gst->dev_tokens, -(__s64)phys_bytes);


논문 §4(8쪽)의 기본 설정(dev_cap_bps = 1,500 KiB/s, meta_ext_ctl.c 기준 dburst = 750 KiB = 0.73 MiB) 하에서 포그라운드 SQLite가 초당 약 4 MiB(4,096 KiB/s, Table 7 포화 호스트 쓰기 4.81–5.91 MiB/s 기준 보수적 모델링)의 커밋을 발생시킨다고 추산하면, gst->dev_tokens는 매초 2,596 KiB/s씩 순감소합니다. 이 모델에 따르면 실행 1초 만에 dev_tokens = -1.80 MiB(미클램프 지연 1,231 ms → 200 ms 클램프, 유휴 복구 1.5 s), 10초 시점 -24.62 MiB(유휴 복구 17.1 s), 20초 시점 -49.97 MiB(유휴 복구 34.4 s)까지 끝없이 추락합니다. 결과적으로 bpf_wearbudget.bpf.c는 백그라운드 테넌트가 dev_tokens < 0 분기에 영구 구속되어 모든 호출이 200 ms로 클램프되고, bpf_elasticfair.bpf.c의 핵심인 work-conserving 분기(gst->dev_tokens > (dburst >> 1), 즉 +0.37 MiB 초과 조건)는 포화 워크로드에서 사실상 사문화됩니다.

더 나아가 테넌트별 st->tokens 역시 음수 하한이 없으므로, TailGuard·WearBudget A·ElasticFair 모두에서 테넌트 누적 정산 바이트가 할당 속도를 웃돌면 모든 admission 호출이 커널 상한 META_EXT_MAX_DELAY_NS = 200 ms에 고정됩니다. AtomicJSON(연산당 4회 admission)과 MQTTSpool(연산당 3회 admission)이 모든 호출에서 200 ms 슬립과 연산당 약 40 ms의 microSD 실행 시간을 겪을 때의 이론 하한은 1 / (4 × 0.200 + 0.040) = 1.19 ops/s + 1 / (3 × 0.200 + 0.040) = 1.56 ops/s = 합계 2.75 ops/s로, #21 pareto_n5에서 성격이 서로 다른 세 정책이 똑같이 기록한 2.75 bg ops/s와 정확히 일치합니다. (#21 JSON에 pareto_n5의 실제 CLI 인자 rate_bps/dev_cap_bps가 기록되지 않은 점도 AE 메타데이터 누락이며, ElasticFair가 구버전 Table 7의 23.94 bg ops/s에서 8.7배 급락해 io.max wiops=4 대비 -33.1%로 역전된 배경과 WearBudget B만 37.79 bg ops/s를 기록한 조건 차이를 투명하게 규명해야 합니다.) dev_tokens와 st->tokens 모두에 음수 하한(예: -burst)을 두고, dev_tokens에서 Priority-0 포그라운드 지분을 분리해 백그라운드 영구 동결을 방지해야 합니다.

아래 진단 시계열은 이러한 gst->dev_tokens의 모델링 폭주 궤적과 더불어, #21 JSON의 ablation_d_hotswap 초당 원시 로그가 노출한 3초 콜드스타트 절벽(§4.2가 "warmup-fixed"라 기술했음에도 t=0..2 s에서 164–222 TPS, P99 60.48 ms 기록)을 함께 보여줍니다.

P0-BPF2: meta_ext_slot_helpers.h 다중 코어 비원자적 데이터 레이스 및 크로스-트랜잭션 선차감 오환급

논문은 전 6종 정책을 "six CAP_BPF-verified atomic policies"로 기술하지만, 6종 정책이 공통으로 include하는 meta_ext_slot_helpers.h 핵심 연산에 세 가지 비원자적 레이스와 정산 오류가 존재합니다. 첫째, debit_provisional()과 reconcile_and_debit()은 __sync_fetch_and_add(&st->tokens, ...)를 쓰는 반면 refill_tokens()는 st->tokens = nt;와 100 ms 만료 환급(st->prov_outstanding = 0; st->tokens += refund; st->total_tokens_debited -= refund;)을 모두 일반 비원자적 로드-저장으로 수행합니다. 그 결과 CPU 0이 리필하는 사이 CPU 1의 charge_dirty()/charge_commit()이 차감한 바이트가 통째로 덮어써지며, bpf_wearbudget.bpf.c와 bpf_elasticfair.bpf.c의 gst->dev_tokens = nt;도 동일한 손실 갱신(lost update)과 중복 리필을 일으킵니다. last_refill_ns를 CAS로 선점한 뒤 __sync_fetch_and_add 및 CAS 상한 클램프를 적용해야 합니다.

둘째, common_charge_dirty(), tx_add_cb(), common_charge_commit()은 tx_ring_map의 ts->tx_seq, ts->nr_entries, ts->total_dirty, ts->slots[idx], ts->dirty[idx]를 단 하나의 락이나 원자 연산도 없이 갱신합니다. 32개 스레드가 같은 ext4 트랜잭션에 동시 진입할 때 두 CPU가 같은 idx = ts->nr_entries에 서로의 slot을 덮어쓰거나, 새 tx_seq 초기화 시 이미 기록된 dirty 바이트를 덮어 지울 수 있으며, total_dirty += bytes 유실 시 tx_settle_cb()의 share = (phys_bytes * d) / total_dirty가 phys_bytes를 초과하는 비정상 정산값으로 튈 수 있습니다. struct meta_tx_slot 내부에 bpf_spin_lock을 도입하거나(검증기 bpf_loop 제약을 고려해 고정 루프 또는 원자적 CAS 슬롯 할당 사용) 동시성을 보호해야 합니다.

셋째, tx_settle_cb()는 어떤 트랜잭션 tx #N이 커밋될 때마다 참가 테넌트의 st->prov_outstanding을 무조건 0으로 비우고 전액 st->tokens로 환급합니다. 동일 테넌트가 이미 다음 트랜잭션 tx #N+1용 연산을 admit()해 선차감해 둔 상태라면 아직 커밋되지 않은 선차감까지 공짜로 환급되어 버리며, 뒤따르는 if (st->total_tokens_debited >= rem) __sync_fetch_and_add(&st->total_tokens_debited, -(__s64)rem); 역시 check-then-act 레이스이므로 동시 커밋 시 u64 언더플로 위험을 안고 있습니다.

P0-BPF3: 전 6종 BPF 정책의 BPF_MAP_TYPE_ARRAY 영(0) 초기화 기본 허용(Default-Allow) 보안 결함

tenant_cfg_slots는 BPF_MAP_TYPE_ARRAY로 선언되어 로드 시 4,096개 엔트리가 모두 0으로 초기화됩니다. 따라서 meta_ext_ctl이 --tenant로 명시 등록하기 전의 모든 신규 컨테이너나 미등록 cgroup은 cfg != NULL이면서 cfg->priority == 0, cfg->rate_bps == 0, cfg->wal_ino == 0을 반환합니다. 그런데 6종 BPF 정책 전부가 cfg->priority == 0(또는 || cfg->rate_bps == 0, && cfg->wal_ino == 0)을 Priority-0 포그라운드 DB로 간주해 지연 0으로 즉시 통과시키고, 6종 중 5종(SyncShield 제외)은 gst->last_fg_ns = now까지 갱신합니다. 이로 인해 SyncShield에서는 악성 신규 컨테이너가 데몬 등록 전 sync()/syncfs()를 무제한으로 쏟아부어 격리를 우회할 수 있으며, QoS 정책에서는 미등록 일반 백그라운드 작업이 gst->last_fg_ns를 계속 갱신해 fg_active = 1 상태를 유지시킴으로써 정상 등록된 타 백그라운드 테넌트의 유휴 2배 가속을 막고 강제 15 ms 지연에 가두는 역방향 DoS가 발생합니다. 명시적 설정 비트 META_CFG_F_CONFIGURED를 추가해 설정된 Priority-0 DB와 미등록 cgroup의 기본 정책을 분리해야 합니다.

P0-BPF4: bpf_syncshield.bpf.c 진입 시점 지터 보안 주장과 실제 방어 모델의 괴리

bpf_syncshield.bpf.c 주석은 USENIX Security '24 Sync+Sync 공유 저널 타이밍 부채널을 "20 ms 에폭 경계 양자화 + 0..10 ms 난수 지터"로 완화한다고 서술합니다. 그러나 구현을 분석하면 사전 진입(pre-entry) 지연만으로는 fsync 실행 시간 누출을 차단할 수 없습니다. 공격자는 fsync() 호출 직전 clock_gettime(CLOCK_MONOTONIC)으로 현재 시각 now를 알고 있으므로 결정적 대기 시간 rem = 20 ms - (now % 20 ms)를 정확히 차감할 수 있고, 남는 관측값은 T_actual_fsync + U[0, 8.389 ms](SHIELD_JITTER_MASK = 0x007FFFFF ns = 8.389 ms로 주석의 10 ms와도 불일치)가 됩니다. 균일 분포 U[0, 8.389 ms]의 표준편차는 8.389 / √12 = 2.422 ms이므로, 피해자의 경쟁 저널 커밋이 fsync 지연을 5–10 ms 늘릴 때 공격자가 단 4회만 평균해도 표준오차가 1.211 ms로 줄어 신호대잡음비(SNR)가 4.13σ–8.26σ에 달합니다(2 ms의 미세 지연도 16회 평균 시 3.30σ). 더구나 논문 전체에 Sync+Sync 부채널 공격자 복원율이나 상호정보량 실측 실험은 존재하지 않고 sync()/syncfs() DoS 방어 실험만 수록되어 있습니다. SyncShield의 범위를 sync()/syncfs() 글로벌 플러시 DoS 방어 및 호출 주기 제한 정책으로 정직하게 규정하거나, 부채널 방어를 주장하려면 완료 시점(post-completion) 에폭 패딩과 공격자 분류 정확도 실측을 추가해야 합니다.

2.3 실험·AE·원고 통합성 P0 블로커 (3건 — 19개 교차 모순 전수 목록)

P0-AE1: #19 Lockdep 12-경로 JSON 자체의 overall_pass: false 및 30,000 cgroup 회수 불일치

사용자 설명과 초록(2쪽)은 #19 Lockdep에서 12개 전 경로 통과 및 30,000 ephemeral cgroup 11.78% 톰스톤을 제시하지만, 첨부된 exp_meta_ext_v3_2_lockdep_12path.json의 원시 데이터는 이를 뒷받침하지 않습니다. 구체적으로 p02_ovl_setattr_120은 "files": 120, "ovl_copyup_admitted_delta": 121, "pass": false를 기록해 "정확히 120/120 오탐 0" 주장과 배치되며(논문 §4.5 11쪽에는 아예 구버전 오탐 수치인 240/240이 잔존), p05_f2fs_rollforward는 "dirty_bytes": 335872, "committed_bytes": 172032, "settle_ratio": 0.512, "pass": false로 실패했습니다. 그 결과 JSON 최하단에 "all_12_paths_pass": false, "overall_pass": false가 찍혀 있습니다.

또한 p10_reclaim_30k_and_kworker는 ephemeral_cgroups = 30000을 기록하면서도 slots_reclaimed_delta = 3000(정확히 10%)에 머물러 있고, ht_tombstones = 971(3000 - 2048 = 952 + 호스트 ~19건 → 971 / 8192 = 11.85%, 초록의 11.78%와 불일치)을 보고합니다. 이는 30,000개 중 27,000개 cgroup은 내부에서 메타데이터 I/O를 실행하지 않아 슬롯 할당 자체가 일어나지 않았고 실제 슬롯을 할당·회수한 cgroup은 3,000개(리해시 1회)에 불과함을 시사합니다. 30,000개 전량에 대해 슬롯 할당·회수를 수행하면 slots_reclaimed_delta >= 30000 및 리해시 14회 이상이 관측되어야 합니다.

P0-DOC1: 논문 PDF 내부 19건의 수치·도식·결론 자가모순

단일 빌드 #21 기준으로 전 표·수치를 통합했다고 되어 있으나, 실제 meta_ext_v32_main.pdf를 전수 대조하면 구버전(v3.0/v3.1) 문단·도표·캡션이 삭제되지 않은 채 v3.2 문장이 덧붙여져 같은 페이지와 인접 문장에서 수치와 과학적 결론이 정면 충돌합니다. 아래 요약 시각화는 그중 가장 두드러진 4-FS 3벌 수치 드리프트, 코드 대비 Table 2/Table 4 LOC 오차, 그리고 #19 Lockdep 12-경로 합부 현황을 집약합니다.

4종 산출물 간 교차 대조에서 적발된 19건의 불일치 전수 목록은 다음과 같습니다.

#	항목	최신 코드 / #21·#19 원시 JSON 진실값	논문 PDF / 타 구간 충돌 서술	심각도
1	파레토 지배 주장	#21: TailGuard·WearA·ElasticFair 모두 2.75 bg ops/s(-33.1% vs wiops=4); AutoTailGuard P99 8.26 ms(+8.7% 악화); WearB TPS -2.8%	초록(2쪽): "strictly Pareto-dominates io.max wiops=4 (+12.8% TPS, +36.3% bg) and wiops=10 (+10.9% TPS, +15.9% bg)"	P0
2	Ablation C (G_coal) 결론 충돌	#21 (§4.2, 9쪽): 독립 디렉터리 M=4, 67.41 → 46.77 (OFF) → 40.14 KiB/op (ON, -14.2%) — G_coal 절감 입증	§4.3(10쪽): 공유 디렉터리 M=4, 51.70 → 48.30 (OFF) → 48.92 KiB/op (ON, +1.3% 악화) — "savings stem primarily from coalescing"	P0
3	4-FS 일반화 다중 수치 충돌	#21 Table 9 & §4.3(10쪽, n=3, 15 s): ext4 2.60×, XFS 1.43×, F2FS 4.22× (1.016), Btrfs 1.00× (1.679)	Intro(3쪽): 4.06× / 2.20× / 4.34–6.13× / 1.06×; Fig 8(c)(10쪽, 20 s): 4.06× / 2.20× / 6.13× / -7.8%; §5(12쪽): Btrfs 1.055/1.06×, F2FS 1.74/4.34×	P0
4	#19 Lockdep 12-경로 통과 여부	#19 JSON: p02(121), p05(0.512) 실패로 all_12_paths_pass: false, overall_pass: false	초록(2쪽)·결론(13쪽): 12개 경로 검증 완료 주장; §4.1(8쪽): 구버전 "v3.1 7-path suite" 잔존	P0
5	AppAware 이중 수치	#21 (§4.2, 9쪽): 520.98 TPS (5.72 ms P99, 2.89× vs unp 179.98, 231.5× vs wiops=4 2.25)	초록(2쪽)·Intro(3쪽)·§4.2 두 문장 뒤(9쪽)·결론(13쪽): 531.55 TPS (5.35 ms, 2.83× vs 187.99, 272.59× vs 1.95)	P0
6	AutoTailGuard 이중 수치	#21 (§4.2, 9쪽): 478.36 ± 25.39 TPS, 6.09 bg ops/s, P99 8.26 ms(본문 미기재)	§4.2 두 문장 뒤(9쪽): 438.05 TPS, 16.45 bg ops/s (1.92× wiops=4), 268.8 KiB/s, 6.15 ms EMA	P0
7	Ablation A 이중 수치	#21 (§4.2, 9쪽): 8.64× (27.66 → 238.94 TPS)	초록(2쪽)·§4.3(10쪽): 3.02× (14.52 → 43.86 TPS)	P0
8	Ablation D 이중 수치 + 콜드스타트	#21 (§4.2, 9쪽): 474.53 TPS (6.98 ms), 그러나 per_sec[0..2] = 164/174/222 TPS (60.48 ms P99)	§4.2(9쪽)은 *"warmup-fixed"*라 서술; §4.3(10쪽)은 구버전 449.98 TPS (7.13 ms) 잔존	P0
9	SyncShield 이중 실험	#21 (§4.2, 9쪽): sync(2) DoS 2.91× (134.06 → 389.99 TPS, 828 → 112 calls)	초록(2쪽)·§4.2(9쪽): 구버전 syncfs() DoS 6.08× (58.48 → 355.32 TPS, #21 JSON 미포함)	P1
10	ovl_setattr 120파일 3중 충돌	#19 JSON p02: 121 (pass: false); 프롬프트: 120/120	§4.5(11쪽): 구버전 오탐 수치 240/240 잔존	P0
11	30,000 cgroup 회수 & 톰스톤	#19 JSON p10: 30,000 cgroup 중 회수 3,000, tombstone_pct = 11.85%	초록(2쪽): 30,000, 11.78%; §4.3(10쪽): 구버전 10,000 (10,001 reclaimed in 5.09 s)	P0
12	커널 패치 LOC 및 파일 수	실제 패치: 44개 파일, 약 2,115–2,116 added LOC (24 removed)	Fig 4(5쪽): 2,115 LOC; Intro(2쪽)·Table 4(7쪽)·§3.5(7쪽)·결론(13쪽): 1,772 LOC (42개 파일)	P0
13	BPF + ctl LOC 및 Table 2	실제 9개 파일 합계: 1,441 LOC (TailGuard 99, WearBudget 169, ElasticFair 118, AutoTailGuard 134, AppAware 113, SyncShield 100)	Table 4(7쪽): 1,410 LOC; Table 2(7쪽): 3종만 수록 + 구 LOC(218 / 241 / 204)	P1
14	tmpfs 우회 오버헤드	#21 (초록·§2.3·§4.1): -6.6 ns (<10 ns)	Fig 3(a)(4쪽) 및 재빌드된 Fig 4(5쪽): 구버전 +13.7 ns 라벨 잔존	P1
15	Fig 4 / Fig 5 / Fig 6 아키텍처 도식 오기	v3.2 코드: jh->b_meta_slots[4], io_uring detached soft-hrtimer + io_tw, 6종 정책, commit_ns/slot_release	재빌드된 Fig 5(5쪽): 구버전 io-wq (0 Locks): Sleep → Issue 잔존; Fig 4(5쪽)·Fig 6(6쪽): 구버전 jh->b_meta_cgid 잔존	P0
16	§3.1 구조체 ABI 코드 불일치	meta_ext.h: cgroup_slot, charge_commit(..., u64 commit_ns), slot_release(u16) 포함	§3.1(5쪽): 세 필드·콜백 모두 누락, 구버전 u32 k 표기	P1
17	Table 8 열 정렬 오류	20 Hz 30초 실험 커밋 횟수 = 666, 662	Table 8(10쪽): 열 제목은 Settle Ratio인데 값은 커밋 횟수 666, 662 기재	P0
18	Table 9 열 공백 및 시간 오기	#21 4-FS: n=3, 15 s (JSON에 P99 미기록)	Table 9(10쪽): 캡션은 20 s, Unprotected와 TailGuard 양쪽 P99 (ms) 열이 완전히 공백	P0
19	프리어드밋 사이트 수 · sysfs 카운터 수	패치 실제: 26개 pre-admit 지점, 18개 per-CPU 카운터 (총 21줄 출력)	§3.2(5쪽): 18 zero-lock sites; §3.5(7쪽): 16 per-CPU counters	P1

P0-DOC2: SOSP 12쪽 본문 제한 초과(Section 6·7 전체가 13쪽 침범) 및 단일 빌드 프로비넌스 미완성

meta_ext_v32_main.pdf의 페이지 구성을 확인하면 Section 5(Discussion and Limitations)의 마지막 문장이 12쪽 하단에서 잘려 넘어가고, Section 6(Related Work) 전체와 Section 7(Conclusion) 전체가 13쪽을 차지한 뒤 References가 13~15쪽에 배치되어 있습니다. SOSP 본문 12쪽 제한(참고문헌 제외)을 약 0.7쪽 이상 초과하므로 현상태로는 형식 심사(Desk Reject) 리스크가 큽니다. 앞서 적발한 §4.2–§4.3의 구버전 중복 문단(이중 기재된 AppAware, AutoTailGuard, Ablation A·C·D 등)을 제거하는 것만으로 본문은 자연스럽게 12쪽 이내로 수렴합니다.

단일 빌드 프로비넌스 역시 아직 완결되지 않았습니다. #21 통합 JSON(exp_meta_ext_v3_2_unified.json)의 git_sha는 85d3cc1로 푸시된 커밋 f9b0f97과 일치하지 않으며, exp_meta_ext_v3_1_task2.json은 구 커널 빌드 #12와 #15의 산출물입니다. 나아가 Table 6(32 MiB ledger), Table 7 & Fig 7(45 s 포화, WearBudget B = 577.79 TPS vs #21 459.32 TPS), Table 8 & Fig 8(a–b)(20 Hz), Fig 9(750 ops & 300 s soak), Docker overlay2, etcd 3.5.16, ZeroXattr, 64-cgroup zram, 1,000-replay dm-log-writes 결과는 #21 JSON에 없는 이전 빌드 데이터로 남아 있습니다. AE 기준을 만족시키려면 최종 수정 빌드(프로덕션 빌드 + Lockdep 빌드)에서 핵심 표·그림 전부를 단일 커밋 태그로 재수집하고, 자동 스크립트가 JSON에서 LaTeX 수치 매크로와 도표를 직접 생성하도록 파이프라인을 고정해야 합니다.

3. 로컬 수정 가능 P1 결함 및 설계·코드 위생 항목

P0 블로커를 수정하는 과정에서 커널 유지관리자 및 SOSP 심사위원의 세부 질의를 선제 차단하기 위해 함께 정비해야 할 로컬 P1 항목 8건입니다.

#	위치	결함 내용 및 수정 권고
P1-1	fs/namei.c (lookup_open) & fs/open.c (vfs_fallocate)	lookup_open()이 out_dput: 에러 경로로 빠질 때 current->meta_ext_locality_hint = 0; 초기화를 건너뛰어 다음 무관한 파일 생성으로 힌트가 누수됨. 또한 vfs_fallocate()는 meta_ext_dentry_needs_copyup() 체크를 누락함.
P1-2	io_uring/io_uring.c (meta_ext_uring_admit)	IORING_OP_OPENAT/OPENAT2가 open->how.flags & (O_CREAT | O_TRUNC)를 확인하지 않아 읽기 전용 O_RDONLY 오픈까지 META_OP_CREATE_UNLINK로 스로틀링함. 또한 업스트림 struct io_open/io_rw/io_rename 레이아웃을 수동 복제(meta_uring_dfd_cmd, meta_uring_rw_cmd)하면서 BUILD_BUG_ON 오프셋 검증을 두지 않았고 LINKAT/SYMLINKAT도 미처리함.
P1-3	mm/memory.c (wp_page_shared, do_shared_fault)	VM_FAULT_RETRY 재시도 시 타 스레드가 이미 PTE를 쓰기 가능으로 바꿨거나 다른 폴트 경로를 타면 current->meta_ext_fault_retried = 1이 잔류해 다음 무관한 페이지 폴트 1회의 admission을 조용히 건너뜀.
P1-4	kernel/bpf/meta_ext.c (slot_bind, slot_free) & meta_ext_ctl.c	slot_bind가 단일 전역 변수(last_bound_cgid, last_bound_slot)로 쓰기-읽기 2단계 통신을 하고 meta_ext_ctl.c가 반환된 out_cg == cgid를 검증하지 않아 동시 바인딩 시 타 테넌트 슬롯 오할당 위험 존재. 또한 ops->slot_release()를 call_rcu() 이전에 호출해 RCU 유예기간 중 진행 중인 charge_dirty()가 비워진 슬롯을 다시 오염시킬 수 있으므로 유예기간 종료 콜백 또는 재할당 시점 초기화로 이동 필요.
P1-5	bpf_wearbudget.bpf.c & fs/sync.c	vfs_fsync_range()가 EXT4_SUPER_MAGIC만 확인하고 안전하지 않은 ext4 마운트 옵션(data=writeback, nobarrier, fast_commit)이나 sync()/syncfs()/sync_file_range()에 META_FL_RPO_UNSUPPORTED를 세우지 않아, 실제 커널은 억제를 거부하는데 BPF만 rpo_suppressed 증가 및 절반 지연·4 KiB 선차감을 적용하는 상태 불일치 발생.
P1-6	bpf_appaware.bpf.c	mctx->ino == cfg->wal_ino 비교 시 mctx->dev_id를 확인하지 않아 다중 마운트 환경에서 타 파일시스템의 동일 inode가 오매칭됨. WAL 파일 로테이션(SQLite 체크포인트 재오픈, RocksDB .log 교체) 시 정적 CLI inode 핀이 무효화되는 한계를 §5에 명시하거나 동적 갱신 방안을 보완해야 함.
P1-7	bpf_autotailguard.bpf.c	단일 전역 gst->aimd_rate_bps가 백그라운드가 참여하지 않은 포그라운드 단독 커밋 지연에도 반응해 128 KiB/s 바닥까지 불필요하게 감속되며, 비원자적 대입(gst->aimd_rate_bps = cur) 및 locality_hint 미전달(loc = 0 고정) 문제가 있음.
P1-8	fs/btrfs/transaction.c	btrfs_commit_transaction()이 cur_trans->delayed_refs.num_heads * nodesize를 정산 바이트로 쓰는데, num_heads에 데이터 익스텐트 ref head까지 포함되어 btrfs_add_delayed_tree_ref()의 메타데이터 dirty 바이트 대비 settle_ratio=1.679 과대 정산 발생. 메타데이터 전용 카운터를 쓰면 1.0×에 수렴함.

4. 외부 하드웨어(CloudLab NVMe / 12시간 소크) 전용 잔여 항목

로컬 Raspberry Pi 5(4코어 ARM64 + 단일 microSD) 환경에서는 원천적으로 검증할 수 없으며, 외부 서버 하드웨어(CloudLab x86_64 + PCIe Gen4/Gen5 NVMe) 확보 후 수행해야 할 항목은 네 가지로 명확히 분리됩니다.

첫째, 32~64코어 x86_64 + PCIe Gen4/Gen5 NVMe 고속 스토리지 실측입니다. microSD(1–10 ms 커밋 지연)와 달리 저지연(50–300 µs)·고병렬 NVMe 환경에서 AutoTailGuard의 target_slo = 0.5 ms AIMD 수렴 안정성, 32~64코어 동시 메타데이터 경합 시 meta_ext_slot_lock과 tx_ring_map의 실제 확장성, 그리고 고IOPS io_uring + MAP_SHARED 환경의 꼬리 지연 격리 폭을 검증해야 합니다.

둘째, 멀티 NVMe(독립 블록 장치 2대 이상) 격리 검증 및 global_state_map 장치별 분리입니다. 현재 meta_ext_slot_helpers.h의 global_state_map과 global_cfg_map은 max_entries = 1 단일 전역 엔트리로 구현되어 있습니다. 단일 microSD에서는 드러나지 않지만 NVMe 2대 이상이 공존하는 서버에서는 장치 A의 ema_commit_ns, aimd_rate_bps, dev_tokens, last_fg_ns가 장치 B의 정책 판단을 오염시키므로, 멀티 디바이스 검증 시 dev_id별 맵 키(또는 커널 u8 dev_slot) 분리가 필요합니다.

셋째, 네이티브 Raw NVMe 파티션 기반 dm-thin 대 공유 파일시스템 성능·DRAM 정면 대조입니다. 현재 4× dm-thin 테스트는 단일 microSD 위 --direct-io=on 루프백으로 구조적 DRAM 페이지 캐시 3.96× 중복만 입증했습니다. CloudLab NVMe에 네이티브 LVM dm-thin 풀을 구성해 실제 멀티테넌트 TPS·P99·TBW·DRAM을 정면 비교해야 "컨테이너마다 별도 볼륨을 나누면 해결되지 않느냐"는 SOSP 단골 반론을 종결할 수 있습니다.

넷째, 12시간 이상 장기 연속 소크(Long-Running Soak)입니다. 현재 v3.2 커널의 최장 소크는 300초(5분)이며 2시간 소크는 구 Linux 6.18 커널의 meta_ext-user 기록입니다. NVMe/eMMC가 FTL 가비지 컬렉션 정상 상태(steady-state)에 진입하는 12시간 이상 소크를 통해 장기 처리량 안정성, 누적 TBW 절감, 슬롯·메모리·토큰 드리프트 부재를 최종 입증해야 합니다.

5. SOSP '27 Accept 도달을 위한 최단 로컬 수정 실행 순서

1. 1일 차 (커널 P0 3건 + BPF P0 4건 수정): io_uring 타이머 초기화·시작을 meta_timer_lock 내부로 이동 및 CANCEL_ALL 1건 반환 규약 정렬(P0-K10), meta_ext_ht_slot RCU 더블 버퍼링/seqcount 리해시(P0-K11), F2FS meta_rf_seq 분리 및 ext4 s_meta_rpo_work 동결 보호·최단 마감 갱신(P0-K12), BPF dev_tokens/st->tokens 음수 하한 + Priority-0 분리 + 원자적 리필/tx_ring 보호 + META_CFG_F_CONFIGURED 도입 + SyncShield 스코프 정정(P0-BPF1~4)을 일괄 패치합니다.

2. 2일 차 (단일 최종 빌드 전수 재실험): 새 Lockdep 빌드에서 all_12_paths_pass: true, overall_pass: true(p02=120/120, p05 settle_ratio ≈ 1.0, p10 실제 30,000 슬롯 할당·회수)를 달성하고, 새 프로덕션 빌드에서 pareto_n5(ElasticFair·TailGuard·AutoTailGuard·WearBudget 정상 백그라운드 진척 확인 및 CLI 인자 로깅 포함), 4-FS(P99 포함), Ablation A–D(실제 3초 워밍업 제외), AppAware, SyncShield, 300 s 소크까지 단일 커밋 SHA로 JSON 통합을 마칩니다.

3. 3일 차 (원고 완전 동기화 및 12쪽 이내 압축): 통합 JSON에서 LaTeX 수치 매크로·표·TikZ 도식을 자동 주입해 19건의 자가모순(특히 초록 파레토 주장, Fig 4/5/6/8(c), Table 2/4/8/9)을 0건으로 소거하고, 중복된 구버전 문단을 정리해 Section 7(Conclusion)까지 정확히 12.0쪽 이내로 확정합니다.

이 3일간의 로컬 정비를 완료하면 로컬 P0 블로커가 0건이 되어 SOSP '27 Weak Accept~Accept 문턱에 안정적으로 도달하며, 이후 CloudLab NVMe와 12시간 소크 결과를 합류시키면 Accept~Strong Accept를 노릴 수 있는 완성도를 갖추게 됩니다.




Gemini가 보고서에 사용한 소스
  

  io_uring/cancel.c - Linux v7.4-rc7 - /

  Linux Filesystems API — The Linux Kernel documentation

  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  6.12.115 - The Linux Kernel Archives

  [PATCH v5 13/16] mm: Allow VM_FAULT_RETRY for multiple times




Gemini가 읽었지만 사용하지 않은 소스
  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  Re: [PATCH v8 03/10] fs: Initial atomic write support

  [PATCH RFC 00/11] mm/filemap: split out folio wait and VFS code

  io_uring/io_uring.c - kernel/common - Git at Google

  cancel.c source code [linux/io_uring/cancel.c] - Codebrowser

  io_uring.c - Linux - GitLab - BayLibre

  Diff - platform/packages/modules/Virtualization - Git at Google

  [PATCH 00/17] io_uring passthru over nvme - public-inbox listing

  fs/btrfs/extent-io-tree.h - Linux v7.4-rc4

  io_uring/openclose.c - Linux v7.4-rc4

  io_uring/fs.c - kernel/common - Git at Google - Android GoogleSource

  io_uring/fs.c - pub/scm/linux/kernel/git/torvalds/linux - Git at Google

  io_uring/fs.c · sm8150/7.0-wip - Linux - GitLab

  io_uring: for requests that require async, force it - drm-tip

  [PATCH] io_uring/openclose: allow an empty path with

  io_uring/rw.c - pub/scm/linux/kernel/git/torvalds/linux - Git at Google

  mm/memory.c - pub/scm/linux/kernel/git/torvalds/linux

  Index — The Linux Kernel documentation

  Diff - kernel/prebuilts/mainline/arm64 - Git at Google

  Index — The Linux Kernel documentation

  Index — The Linux Kernel documentation

  Diff - device/linaro/hikey-kernel - Git at Google

  kernel-core-4.18.0-553.16.1.el8_10.x86_64.rpm

  Memorizer - Fierce Lab

  索引— Linux 内核文档

  RPM CentOS 7 kernel 3.10.0 x86_64 rpm - RPM Search

  fs/namei.c - kernel/common - Git at Google

  linux/fs/namei.c at master - torvalds - GitHub

  Linux-Kernel Archive: [RFC][PATCH v3 08/55] lookup_open(): saner

  [PATCH 04/12] fs/namei.c: lookup_open ... - Linux-Kernel Archive

  fs/namei.c - kernel/common - Git at Google - Android GoogleSource

  [v3,06/38] vfs: break parent dir delegations in open ... - Patchwork

  [PATCH 20/34] vfs: add lookup_open() - Linux-Kernel Archive

  [PATCH v3 2/2] Protected O_CREAT open in sticky directories

  [RFC 1/2] fanotify: new event FAN_MODIFY_DIR

  Linux File System - 郑瀚- 博客园

  fs/ext4/super.c - kernel/common - Git at Google

  linux/fs/ext4/super.c at master · torvalds/linux - GitHub

  [syzbot] [ext4?] WARNING in ext4_xattr_block_set (2) - Google Groups

  CVE-2026-99796 - CVE Record

  CVE-2026-99796: Undefined Security Weakness - Rapid7

  Linux Distros Unpatched Vulnerability : CVE-2026-99796 | Tenable®

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  ChangeLog-6.18.60 - The Linux Kernel Archives

  MMU & TLB - 리눅스 커널 정리 /with MINZKN

  linux/mm/memory.c at master · torvalds/linux - GitHub

  memory.c source code [linux/mm/memory.c] - Codebrowser

  Diff - kernel/common - Git at Google - Android GoogleSource

  [原创]Linux 内核攻击:Punch hole (2025 Backdoor skernel 复现)

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  Linux Memory Manager Overview | PDF - Scribd

  of 1429772

  arch/arm64/mm/fault.c - kernel/common - Git at Google

  arch/arm64/mm/fault.c - kernel/msm - Git at Google

  arch/arm64/mm/fault.c - kernel/msm - Git at Google

  mm: allow VM_FAULT_RETRY for multiple times - drm-misc

  [v1] mm: Avoid unnecessary page fault retires on shared memory types

  [PATCH RFC v2 2/4] mm: userfault: return ... - Linux-Kernel Archive

  [PATCH v3] mm: Avoid unnecessary page fault retires on shared

  mm: remove redundant check about FAULT_FLAG_ALLOW_RETRY

  Linux内存管理vma/malloc/mmap 原创 - CSDN博客

  mount：从应用软件到内核函数执行的过程 - CSDN博客

  fs/jbd2/journal.c - kernel/common - Git at Google

  linux/fs/jbd2/journal.c at master · torvalds/linux - GitHub

  fs/jbd2/journal.c · v2.6.31.1 · cip-project / cip-kernel / linux-cip - GitLab

  drm-misc - Kernel DRM miscellaneous fixes and cross-tree changes

  [v6.1] KASAN: use-after-free Read in ax25_find_cb - Google Groups

  of 1301307

  Android ARMv7 Debug Log Analysis | PDF - Scribd

  fs/jbd2/transaction.c - kernel/common - Git at Google

  linux/include/linux/jbd2.h at master · torvalds/linux - GitHub

  Merge tag 'ext4_for_linus-6.5-rc3' of git://git.kernel.org/pub/scm/linux

  commit.c « jbd2 « fs - drm-misc - Kernel DRM miscellaneous fixes

  https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.2.3

  patch-5.4.102-rt53.patch - OSADL

  File: cancel.c | Debian Sources

  fs/btrfs/delayed-ref.h - pub/scm/linux/kernel/git/namhyung/linux-perf

  fs/btrfs/delayed-ref.c · v4.19 · CPU_SOFT / linux-kernel / kernel

  fs/btrfs/delayed-ref.c - kernel/msm.git - Android GoogleSource

  mm/memory.c - kernel/common - Git at Google

  mm/memory: convert wp_page_shared() to use folios - linux-rng

  https://cdn.kernel.org/pub/linux/kernel/v7.x/ChangeLog-7.3.8

  ChangeLog-6.6.165 - The Linux Kernel Archives

  Memory Management | What is the Utopian World! - Kernel

  linux/mm/gup.c at master · torvalds/linux - GitHub

  mm/gup.c - kernel/common - Git at Google

  mm/gup.c - pub/scm/linux/kernel/git/perf/perf-tools - Git at Google

  mm/gup.c - linux/kernel/git/paulmck/linux-rcu - Git at Google

  mm/gup.c · v4.19.197-rt84 · cip-project / cip-kernel / linux-cip - GitLab

  【CVE.0x00】CVE-2016-5195 “脏牛”漏洞分析及利用 - arttnba3's blog

  gup.c source code [linux/mm/gup.c] - Codebrowser

  mm/gup.c · v3.18-rc7 · DENX / amp / linux - GitLab

  mm/hmm: Add mmap lock-drop support for userfaultfd-backed

  Diff - pub/scm/linux/kernel/git/netdev/net-next

  Btrfs: don't wait as long for more batches during SSD log commit




생각
