SOSP '27 최종 교차 포렌식 감사 보고서 및 모의 심사 판정: meta_ext v4.0 (커밋 90bac24)

최종 판정 요약

첨부된 4종 아티팩트(논문 PDF, Linux 7.4.0 커널 패치, 9개 BPF·제어기 소스, 4종 원시 JSON)와 공개 리포지토리(github.com/sunggonkim/Warewell)를 교차 포렌식 감사한 결과, 잔여 P0 블로커는 0건이 아니라 3건으로 판정된다. Round 4에서 지적된 로컬 핫픽스(커널 패치 2,167 LOC·BPF 1,578 LOC·tx_ring_map 104.0 KiB ABI 정합성, M=4 Tier B 8.14× 교정, Table 9 서식, 12/12 Lockdep 0-splat 검증)와 베어메탈 x86_64 PCIe Gen4 NVMe 하드웨어 확장 자체는 SOSP 최상위권에 부합하는 탁월한 시스템 엔지니어링 성과를 달성했다. 그러나 v4.0에서 새로 추가된 Phase 2 x86_64 NVMe 실험군(4× LVM dm-thin 비교 및 2-SSD Sharding 격리)에 중대한 실험 설계 교란·메커니즘 미검증 2건이 존재하고, Table 10·§4.5·Figure 6·§3.4·Page 12 전반에 6종의 수치·주장·도표 불일치(통합 1건)가 잔존하여, 현재 상태(90bac24) 그대로 제출할 경우 SOSP PC·AE 심사위원의 교차 검증에서 확실한 감점 사유로 작용한다.

심사 항목	현재 v4.0 (90bac24) 판정	P0 3건 해소 후 (v4.1 예측)	핵심 근거
잔여 P0 블로커	3건 (Zero-P0 Gate FAIL)	0건 (PASS)	dm-thin 4.47× bg_ops_s 교란, 2-SSD Prio-0 바이패스·nvme0n1 0-commit, 논문·표 6대 불일치
잔여 P1 / P2 결함	P1 5건 / P2 4건	P1 0~1건 / P2 0건	meta_ext_ctl.c AIMD 덮어쓰기 버그, 64-슬롯 dev_id 충돌, 커널 에지 레이스 4건, 리포지토리 미정비
SOSP '27 모의 등급	Weak Accept (Borderline 상단)	Accept (Strong Accept 도전권)	시스템 설계·커널 구현은 Clear Accept(4.5+)급이나 Phase 2 신규 주장 2건의 인과 검증 결여가 발목
모의 점수 (5점 만점)	3.6 / 5.0	4.3–4.5 / 5.0	4인 PC 패널 예상 분포: 현행 [4, 4-, 3+, 3-] → 수정 후 [5-, 4+, 4+, 4]
AE 배지 예측 (ACM v1.1)	Functional 유력 / Available·Reproduced 조건부	3대 배지 전관왕 (Available + Functional/Reusable + Reproduced)	현행 리포지토리 루트의 구버전 WearWall README·Zenodo DOI 미비 및 Table 10 수치 불일치 존재

핵심 시스템 기여(Shared-Metadata Isolation Trilemma 정식화, 26개 0-lock 사전 승인 훅, 양 아키텍처 0% SLUB 블로트, 4개 파일시스템 교차 컨텍스트 과금, 12/12 PROVE_LOCKING+PROVE_RCU 무결성, 1,000/1,000 dm-log-writes 크래시 재현, 30분 NVMe 소크 중 RCU 더블 버퍼 라이브 리해시 실증)는 이미 SOSP 합격선을 여유 있게 상회한다. 따라서 본 보고서는 검증을 통과한 아키텍처·계량 정합성 영역을 먼저 확정하고, 잔여 P0 블로커 3건과 P1 커널·BPF·패키징 결함 5건을 라인·바이트·통계 검정 수준으로 해부한 뒤, SOSP '27 채택 및 AE 3관왕을 확정 짓기 위한 최단 v4.1 핫픽스 체크리스트를 제시한다.

Round 4 핫픽스 완결 및 무결성 검증 통과 영역

교차 포렌식 감사에서 아키텍처 본체와 코드-논문 계량 정합성, 그리고 Double-Blind 규정은 매우 높은 수준으로 검증을 통과했다. 특히 커널 패치와 BPF 소스 전체를 파일·라인 단위로 재집계한 결과, 표지 및 Table 4의 핵심 수치가 실제 패치와 1라인 오차 없이 일치함을 확인했다.

검증 영역	논문 주장 / 목표치	교차 포렌식 실측 결과	판정
커널 패치 LOC (44파일)	2,167 added / 26 deleted	신규 2파일(meta_ext.h 278 + meta_ext.c 843 = 1,121) + 수정 42파일(+1,046 / -26) = +2,167 / -26 (Core 1,143, VFS/ovl/mm/uring 607, ext4/jbd2 252, XFS/F2FS/Btrfs 165)	PASS (100% 일치)
BPF & 제어기 LOC (9파일)	Table 4: 1,578 LOC (594 + 679 + 305)	common.h(162) + slot_helpers.h(432) = 594, 6종 정책(107+139+131+100+107+95) = 679, ctl.c = 305 → 합계 1,578 LOC (단, §3.4 본문 581 LOC 잔재 존재)	PASS (Table 4 일치, §3.4 수정 요망)
tx_ring_map C ABI 크기	256 × 416 B = 104.0 KiB	struct meta_tx_slot: 4+4+8+8+8+(2×64)+(4×64) = 416 B (8B 정렬), 256 엔트리 = 106,496 B = 104.00 KiB	PASS (100% 일치)
0-Lock Pre-Admit 훅 개수	26개 진입점	namei.c(6), open.c(5), read_write.c(2), sync.c(4), utimes.c(1), xattr.c(4), overlayfs/file.c(1), mm/memory.c(2), io_uring/io_uring.c(1, 12 opcodes) = 정확히 26개	PASS (100% 일치)
0-Lock lookup_open 합법성	mnt_want_write 및 inode_lock 이전 실행	Linux 7.4의 VFS 리팩터링(mnt_want_write 및 parent lock lookup_open() 내재화) 기준 락 획득 전 진입 + LOOKUP_RCU 시 try_to_unlazy() 호출	PASS
SLUB 블로트 (양 아키텍처)	io_kiocb=256 B, jbd2_journal_head=128 B (0%)	io_kiocb는 dmabuf_map과 공용체(union), journal_head는 112 B + 8 B(u16 b_meta_slots[4]) = 120 B → 128 B 캐시라인 버킷 수용. x86_64 30분 소크 전/후 active_objs=1,620→1,620 누수 0	PASS
ARM64 Lockdep #25 검증	12/12 PASS, 0 splats, 0 violations	PROVE_LOCKING=y, DEBUG_ATOMIC_SLEEP=y, PROVE_RCU=y 활성 상태에서 12개 경로 전부 pass: true, dmesg_splat_count: 0, 10,000 cgroup 3.84 s 회수(slot_alloc_fail: 0)	PASS
원시 배열 → 요약 통계 정합성	ARM64 통합 + x86_64 Phase 2	23개 원시 trial 배열의 평균·표준편차·Student-t 95% CI 전수 재계산 결과 일치 (arm64_tmpfs_base CI95만 t=2.776 반올림에 따른 1.73 ops/s [CI 대비 0.016%] 미세 차이)	PASS
Round 4 핫픽스 (M=4 & Table 9)	M=4 Tier B 8.14×, Table 9 정렬	§4.4(52.66→6.47 KiB/op, 8.14×) 및 §5(8.14 to 12.02×) 정확 교정 확인; Table 9 열 정렬 및 수치(ext4 2.45×, XFS 1.55×, F2FS 4.86× / 1.000, Btrfs 1.00× / 1.628) 정확	PASS
Double-Blind 익명성	저자·소속·GitHub URL 미노출	PDF 1~15쪽 전수 검색 결과 Anonymous Author(s) 외 개인 실명·기관·계정명·GitHub URL 출현 0건	PASS

특히 ARM64 Production #26(exp_meta_ext_v3_3_unified.json)의 delalloc_4000 과금 정밀도(4,184,064 B = 3.99 MiB 대 2,305,499 + 980,992 B = 3.13 MiB, 비율 1.273×), AppAware 컨테이너 내부 격리(534.08 TPS, 비보호 대비 2.84×, io.max wiops=4 대비 238.43×), SyncShield DoS 방어(sync 3.00×, syncfs 4.16×), Ablation A 교차 컨텍스트 인과 효과(6.88×), Ablation C G_coal 국소성 TBW 절감(-25.1%, 비보호 대비 -41.5%)은 원시 JSON과 논문 수치가 소수점 둘째 자리까지 완전히 일치한다.

잔여 P0 블로커 포렌식 분석 (총 3건)

Round 4까지의 ARM64 코어 실험과 커널 패치는 단단하게 마감되었으나, v4.0에서 추가된 Phase 2 베어메탈 x86_64 NVMe 실험군과 Table 10·§4.5 서술에서 SOSP 심사 기준상 제출 전 반드시 해결해야 할 3건의 P0 블로커가 검출되었다.

P0-1: 4× LVM dm-thin 대 Shared ext4 + meta_ext 비교의 4.47× 백그라운드 작업량 교란 및 미기재

논문 §4.5와 Table 10은 Gen4 NVMe에서 4개 네이티브 LVM dm-thin 볼륨 대비 공유 ext4 + meta_ext가 1.91× TPS(419.3 vs 219.8), -69.6% P99(4.79 vs 15.74 ms), -51.7% NVMe 쓰기(8.94 vs 18.50 MiB/s), 4.00× DRAM 절감(64.0 vs 256.0 MiB)을 달성했다고 보고하며, 쓰기 절감의 원인을 괄호 안에 "(avoiding thin-pool CoW)"로 귀속시켰다.

그러나 원시 JSON(exp_meta_ext_phase2_x86_nvme.json의 p2_4_dmthin_vs_shared_nvme)을 확인하면 결정적인 교란 변수(confounder)가 드러난다. dmthin_4x_perf는 백그라운드 테넌트가 137.7 bg ops/s로 무제한 실행된 반면, shared_meta_ext_perf는 30.8 bg ops/s로 4.47배 스로틀링된 상태였다. 그럼에도 논문 §4.5와 Table 10 어디에도 두 구성 간의 bg_ops_s 수치(137.7 대 30.8)가 단 한 차례도 언급되지 않았다.

이 문제가 SOSP에서 P0 블로커인 이유는 두 가지다. 첫째, 볼륨당 독립 jbd2를 갖는 4개 dm-thin 볼륨에서 백그라운드 쓰기량을 4.47배 더 허용해 놓고 이를 스로틀링된 공유 파일시스템과 단순 비교하면, 격리 메커니즘(스로틀링)의 효과와 스토리지 아키텍처(dm-thin CoW 회피)의 효과가 완전히 뒤섞인다. 둘째, 원시 데이터를 총 작업당 물리 NVMe 쓰기량으로 정규화해 보면 dm-thin은 18.50 / (219.83 + 137.7) = 0.0517 MiB/op, shared + meta_ext는 8.94 / (419.27 + 30.8) = 0.0199 MiB/op로 실제 2.60×의 단위 작업당 쓰기 증폭(thin-pool CoW + 4중 저널)과 4.00× DRAM 페이지 캐시 중복(255.95 vs 64.0 MiB)이라는 유효한 아키텍처 우위가 이미 존재함에도, 공정한 작업량 매칭 대조군(4× dm-thin + cgroup v2 io.max로 bg_ops_s ≈ 30.8 ops/s 매칭, 또는 shared + WearBudget Tier B 161.3 bg ops/s 대조)을 빠뜨리고 bg_ops_s를 미기재함으로써 결과 전체의 설득력을 훼손했다.

P0-2: 2-SSD Sharding 실험의 샤딩 메커니즘 미검증(Prio-0 바이패스, nvme0n1 0-Commit, 미샤딩 대조군 부재)

논문 §4.5와 Table 10은 64-슬롯 디바이스별 BPF 샤딩(global_state_map[64])을 구현하고, Samsung PM9A1 Gen4 NVMe 포화 시 Samsung 870 EVO SATA SSD의 SQLite TPS 변동이 -3.7%(1,155.7 → 1,113.0 TPS)에 불과함을 다중 장치 무간섭 격리의 실증으로 제시한다. 그러나 BPF 소스 코드(v40_all_bpf_policies.txt)와 원시 JSON(p2_3_multi_device_isolation)의 커널 dev_id를 대조하면 이 실험 설계만으로는 64-슬롯 샤딩의 격리 효과를 입증할 수 없음이 확인된다.

첫째, 메커니즘 우회(Prio-0 Bypass) 문제다. bpf_tailguard.bpf.c, bpf_wearbudget.bpf.c, bpf_elasticfair.bpf.c, bpf_autotailguard.bpf.c의 admit() 진입부는 모두 Priority-0 테넌트에 대해 gst->last_fg_ns = now;만 갱신하고 즉시 return 0;으로 복귀한다. 즉, p2_3가 보고하는 유일한 Device B(870 EVO) 지표인 Priority-0 SQLite TPS는 global_state_map의 dev_tokens, ema_commit_ns, aimd_rate_bps, coalesce_ns를 참조해 스로틀링되는 경로를 타지 않는다. 따라서 설령 샤딩이 없는 단일 슬롯(global_state_map[1])이었더라도 870 EVO의 Priority-0 SQLite 자체는 BPF 정책에 의해 스로틀링되지 않으며, 870 EVO에 백그라운드 테넌트가 공존했다 하더라도(실제로 sda의 dev_tokens가 2,011,136으로 초기화되어 있음) 그 백그라운드 처리량 변화나 샤딩 유무에 따른 A/B 대조군(Unsharded 1-slot vs. Sharded 64-slot)이 전혀 측정·보고되지 않았다.

둘째, 디바이스 식별자(dev_t) 불일치다. p2_3_multi_device_isolation.sharded_devices_reported에 기록된 4개 dev_id를 Linux 커널 MKDEV 규약(major = dev >> 20, minor = dev & 0xFFFFF)으로 디코딩한 결과, 실제 PM9A1 NVMe인 dev_id=271581184(/dev/nvme0n1, major 259:0, dslot 56)는 total_commits: 0, total_commit_bytes: 0이었다. 포화된 1,262건의 커밋(49.22 MiB)은 dev_id=7340052(/dev/loop20, major 7:20, dslot 38)에서 발생했고, 870 EVO인 dev_id=8388608(/dev/sda, major 8:0, dslot 54)이 1,560건의 커밋(52.85 MiB)을 기록했다. NVMe 위 루프백 이미지를 마운트해 실험했기 때문에 실제 블록 계층 NVMe 파티션(259:x)이 아니라 loop20에 과금이 집계되었으며, 이는 "PM9A1 Gen4 NVMe 직접 샤딩" 서술과 원시 JSON 텔레메트리가 어긋나는 AE 포렌식 결함이다.

P0-3: 논문 v4.0 신규 수치·주장·도표 간 교차 불일치 및 선택적 보고 (6건 묶음)

단일 오타라면 P2로 분류할 수 있으나, v4.0 본문과 Table 10·Figure 6에 사실·통계 용어 오류 2건, 분모·반올림 불일치 2건, 선택적 데이터 누락 3종, 구버전 도표·LOC 미동기화 2건, 인쇄 오타 1건이 복합 잔존하고 있어 제출 전 반드시 일괄 해소해야 할 P0 게이트로 지정한다.

1. Table 10 ZeroXattr 분모 불일치: 원시 JSON p2_2_nvme_zeroxattr에서 unprotected는 214.64 TPS, io.max wiops=20은 217.69 TPS, meta_ext는 308.40 TPS다. Table 10은 Baseline 열에 wiops=20 기준인 217.7/2.6을 기재하면서 Key Metric 배수는 unprotected로 나눈 1.44×(308.40 / 214.64 = 1.4368×)를 기입했다. 표의 Baseline 열(217.7)과 일치시키려면 1.42×(308.40 / 217.69 = 1.4167×)로 교정하거나, Baseline을 214.6으로 명시해야 한다.

2. §4.5 WearBudget Tier B의 "strictly Pareto-dominates both wiops=20 and wiops=100" 과장: WearBudget B는 wiops=100 대비로는 4대 지표(TPS, P99, bg_ops_s, nvme_mibs) 전 항목에서 엄격 파레토 지배가 성립한다(415.8 > 301.9 TPS, 5.36 < 10.82 ms, 161.3 > 99.9 ops/s, 8.73 < 11.22 MiB/s). 그러나 wiops=20 대비로는 물리 NVMe 쓰기가 8.725 vs 8.280 MiB/s로 +5.4% 더 많으며, TPS 차이(415.8 ± 48.0 vs 384.1 ± 51.3) 역시 Welch t-검정에서 t=1.255, p=0.245로 통계적 유의성이 없다(P99 p=0.016 및 bg_ops_s 7.91×에서는 확실히 우위). 따라서 "3대 성능 지표(TPS·P99·bg_ops) 우위(단, 7.9× 높은 백그라운드 처리량으로 인해 NVMe 쓰기는 +5.4%)"로 정확히 한정해야 한다.

3. §4.5 ElasticFair의 "23× tighter variance (±2.4 vs. ±56.4 TPS)" 통계 용어 오류: 56.353 / 2.427 = 23.22×는 95% 신뢰구간 반폭(및 표준편차 SD: 45.392 / 1.955 = 23.22×)의 비율이지 분산(variance, σ²)의 비율이 아니다. 실제 분산 비율은 23.22² = 539.1×이므로 문구를 "23× tighter 95% CI / SD (539× lower variance)"로 교정해야 하며, ElasticFair 역시 wiops=100 대비 nvme_mibs가 +5.8%(11.872 vs 11.222 MiB/s) 높고 TPS 차이는 p=0.212임을 정직하게 병기해야 한다.

4. §4.5 / Table 10 선택적 생략(Selective Omission) 및 Baseline 열 오배치: ARM64 §4.2에서 *"all 8 configurations reported without omission"*을 표방한 것과 달리, x86_64 NVMe p2_2_nvme_pareto_n5의 7개 구성 중 io.max wiops=20보다 평균 TPS가 낮게 나온 정적 meta_ext_tailguard(370.9 ± 58.0 TPS, P99 5.99 ms, 31.0 bg ops/s)를 Table 10과 §4.5에서 완전히 누락했다. 또한 Table 10의 4-FS 행에서 Btrfs(settle_ratio=2.103)를 생략했고, scale64(ring_overwrites=5·6) 및 30분 소크(ring_overwrites=36, 총 501,686 SQLite 트랜잭션 기준 0.007% 수준으로 투명 공개해도 흠이 되지 않는 수치)를 숨긴 채 0 drops, 0 slot fail만 표기했다. 나아가 Table 10 마지막 행(30-Min NVMe Soak)의 Baseline 열에 비보호 소크 결과가 아닌 별개의 15초 벤치마크(64-cg 7.0k/s)를 채워 넣었으며, Window 4 P99 9.956 ms를 10.0이 아닌 9.9로 잘못 절사했다.

5. Figure 6 및 §3.4 구버전 수치 미동기화: 코드와 §3.3 본문은 META_TX_RING_SIZE=256(104.0 KiB)으로 갱신되었으나 Figure 6 내부 텍스트는 여전히 구버전 & 63을 출력하고 있으며(& 255로 수정 필요), §3.4 본문은 헬퍼 LOC를 581 LOC로 기재하여 Table 4 및 실제 코드(594 LOC)와 13줄 충돌한다.

6. Page 12 §6 인쇄 오타 및 표지·서식 확인: Page 12 Section 6(Related Work) 첫 문단에 "cross-context oss-context journal charging"이라는 명백한 단어 중복 오타가 인쇄되어 있다. 아울러 표지 요약에는 *"Page 13 References 시작"*이라 기재되었으나 실제 PDF는 Page 12 하단에서 References가 시작하므로(12쪽 본문 제한 준수 측면에서는 긍정적), 표지 설명을 일치시키고 Table 10 Row 1(1.61M vs 1.68M)의 열 정렬도 최종 렌더링 PDF에서 육안 재확인해야 한다.

잔여 P1 주요 기술·코드·패키징 결함 (총 5건) 및 P2 정리 항목 (4건)

P0 블로커 3건 외에도, 실제 커널 패치(meta_ext_linux74_v40_patch.txt)와 BPF·제어기 코드(v40_all_bpf_policies.txt), 원시 JSON 및 리포지토리를 정밀 감사한 결과 SOSP 심사 질의 및 AE 재현 과정에서 반드시 짚고 넘어가야 할 P1 결함 5건을 추가로 식별했다.

P1-1: meta_ext_ctl.c의 멀티-디바이스 aimd_rate_bps 덮어쓰기 버그 및 AutoTailGuard 1 ms SLO 하한 고정

exp_meta_ext_phase2_x86_nvme.json의 autotailguard_aimd_samples를 검산하던 중 뚜렷한 이상 징후가 포착되었다. Gen4 NVMe의 실측 ema_commit_us는 6,356–7,765 µs로 설정된 target_slo = 1 ms의 임계치(0.8 × 1 ms = 800 µs)를 매 커밋마다 크게 초과하므로, AIMD 승수 감소(×0.75)가 13회만 누적되어도 aimd_rate_bps는 하한인 AIMD_MIN_BPS = 128 KiB/s에 도달해야 한다(실제로 백그라운드 처리량이 5.387 bg ops/s까지 억제된 것도 128 KiB/s 하한 고정의 결과다). 그런데 JSON의 autotailguard_aimd_samples는 5개 샘플 전부 정확히 1단계·2단계 감소값인 3072.0 KiB/s(4096 × 0.75)와 2304.0 KiB/s(3072 × 0.75)만을 기록하고 있었다.

근본 원인은 meta_ext_ctl.c의 dump_json() 집계 루프에 존재하는 덮어쓰기 버그다. 루프가 d = 0..63을 순회하며 if (ds.aimd_rate_bps > 0) gst.aimd_rate_bps = ds.aimd_rate_bps;로 가장 높은 슬롯 인덱스의 비제로 값을 무조건 덮어쓰도록 구현되어 있다. 같은 서버의 p2_3 텔레메트리에서 호스트 OS 파티션 /dev/sdb2(dev_id=8388626, 15초당 1건의 백그라운드 커밋 관측)가 해시 슬롯 dslot = 62에 매핑되어 /dev/loop20(dslot=38) 및 /dev/nvme0n1(dslot=56)보다 인덱스가 크다는 점을 고려하면, 더 높은 슬롯 인덱스의 호스트 파티션에서 발생한 1~2건의 커밋이 실제 실험 대상 장치의 수렴된 128 KiB/s 값을 덮어써 JSON 텔레메트리를 오염시켰을 가능성이 매우 높다. dump_json()의 global.aimd_rate_bps는 최다 커밋 디바이스 기준으로 집계하도록 수정해야 한다.

P1-2: 64-슬롯 직접 매핑 get_dev_state()의 해시 충돌 취약성

meta_ext_slot_helpers.h의 get_dev_state(dev_id)는 ((dev_id * 2654435761U) >> 26) & 63으로 충돌 해소(collision resolution) 없는 64-슬롯 직접 매핑을 사용한다. 생일 역설에 따른 충돌 확률은 4개 장치에서 9.11%, 8개 장치에서 36.60%, 10개 장치에서 52.32%, 16개 장치에서 87.10%에 달한다. 실제로 흔한 Linux 블록 장치 dev_id를 대입해 보면 loop1 (7:1)↔sda (8:0)(슬롯 54), nvme0n1 (259:0)↔dm-2 (252:2)(슬롯 56), sdb (8:16)↔nvme0n1p3 (259:3)(슬롯 46), nvme0n1p1 (259:1)↔dm-3 (252:3)(슬롯 31)이 즉시 충돌하여 서로의 dev_tokens·ema_commit_ns·aimd_rate_bps를 침범한다. 커널의 meta_ext_slot_for_cgid()처럼 소형 디바이스 슬롯 할당기 또는 선형 탐사(linear probing, 256-슬롯)로 보강하는 것이 멀티-NVMe 서버 환경에 적합하다.

P1-3: 커널 패치 내 세부 동시성·에러 경로 결함 4건

12/12 PROVE_LOCKING+PROVE_RCU 테스트를 0-splat으로 통과한 점은 훌륭하나, 정적 코드 포렌식에서 KCSAN이나 극단적 에러·경합 조건에서 발현될 수 있는 4건의 실제 커널 결함을 식별했다.

위치	결함 유형	정확한 메커니즘 및 영향	권장 수정 (난이도)
fs/namei.c lookup_open()	에러 경로 상태 누수	mv.locality_hint 설정 후 정상 반환 직전에만 current->meta_ext_locality_hint = 0을 수행하고 out_dput: / out_no_open: 에러 경로에서 초기화 누락 (-EEXIST/-EACCES 등 실패 시 후속 무관 파일 생성에 stale 힌트 오적용)	out_no_open: 경로에 초기화 추가 (1줄)
kernel/bpf/meta_ext.c meta_ext_ht_rehash_locked()	RCU 2-버퍼 연속 리해시 레이스	meta_ext_ht_bufs[2]를 교대 전환할 때 이전 버퍼에 대한 RCU grace period 경과 확인(poll_state_synchronize_rcu) 없이 즉시 0으로 초기화. 초고속 연속 리해시 중 선점된 RCU 리더(meta_ext_resolve_ancestor_cgid)에서 일시적 lookup miss 발생 가능	start_poll_synchronize_rcu() 상태 확인 또는 동적 kvzalloc+call_rcu 전환 (소규모)
fs/jbd2/checkpoint.c __jbd2_journal_remove_checkpoint()	락 경계 불일치 데이터 레이스	jbd2_journal_dirty_metadata()는 b_state_lock 하에 jh->b_meta_slots[4]를 기록하나, __jbd2_journal_remove_checkpoint()는 j_list_lock만 보유한 상태에서 읽고 0으로 초기화. 체크포인트 대기 중 버퍼가 새 트랜잭션에 재더티될 때 새 슬롯 태그 소실 및 KCSAN 경고 유발 가능	READ_ONCE/WRITE_ONCE 적용 및 jh->b_transaction == NULL일 때만 0 초기화 (소규모)
fs/f2fs/gc.c do_garbage_collect()	META_FL_FS_GC 과금 무음 드롭	백그라운드 GC를 글로벌 풀로 과금하려 cgid=0으로 meta_ext_charge_dirty(0, ...) 호출하나, meta_ext_slot_for_cgid(0)이 0을 반환하고 common_charge_dirty()가 if (slot == 0) return;으로 즉시 폐기	common_charge_dirty()에서 flags & META_FL_FS_GC 분기를 slot == 0 체크 이전으로 이동해 gst->dev_tokens 차감 (5줄)

P1-4: 30분 Gen4 NVMe 장기 소크의 비보호 대조군 부재 및 초기 구간 저하 미해석

30분(1,800초) 베어메탈 Gen4 NVMe 장기 소크(exp_meta_ext_phase2_soak_1800s.json)는 총 501,686건의 SQLite 트랜잭션(9,965.75 MiB = 9.7322 GiB)을 slot_alloc_fail=0, participant_drops=0, lockdep_violations=0, SLUB 객체 수 완전 불변(jbd2_journal_head active_objs = 1,620 → 1,620)으로 완주했다. 특히 Window 3(ht_tombstones = 1,904)에서 Window 4(ht_tombstones = 435, 회수 증분 599건) 사이 1,904 + 599 - 2,048(META_HT_REHASH_THRESH) = 455(재사용 20건 제외 실측 435)의 산술적 일치로 연속 NVMe 부하 하 RCU 더블 버퍼 자동 리해시가 실전 발동하여 무중단 통과함을 설득력 있게 입증했다.

다만 두 가지 보완점이 남는다. 첫째, Window 1(332.61 TPS)에서 Window 2~6 평균(267.93 TPS)으로 -19.5% 저하된 뒤 안정화되는 현상(트랜잭션당 NVMe 쓰기량은 19.81 → 20.38–20.63 KiB/tx로 거의 일정하게 유지되므로 PM9A1 NVMe의 SLC 쓰기 캐시 포화 및 FTL 정상 상태 진입으로 해석됨)에 대한 본문 설명이 빠져 있다. 둘째, 동일 30분(또는 최소 5~10분 정상 상태) 구간에 대한 비보호 Linux 7.4 NVMe 대조군이 없어, ARM64 300초 소크(3.12× TPS, -29.5% writes)처럼 장기 소크에서의 상대적 격리 이득을 정량 비교하지 못한다.

P1-5: 공개 리포지토리(sunggonkim/Warewell)의 AE 패키징 미정비

리포지토리 루트를 직접 점검한 결과, 현재 README.md는 여전히 구버전 한국어 유저스페이스 프로토타입(WearWall, Linux 6.18, seccomp, v7)을 설명하고 있으며, 루트 디렉터리에 GEMINI_V33_DEEP_RESEARCH_AUDIT.md, GEMINI_V34_DEEP_RESEARCH_AUDIT.md, REVIEW_LOG.md, SOSP_BEST_PAPER_PLAN.md 같은 내부 감사·기획 문서가 혼재되어 있고 GitHub Release(0 releases) 및 영구 DOI(Zenodo 등)도 생성되지 않았다. 논문 PDF 자체에는 리포지토리 URL이 노출되지 않아 SOSP Double-Blind 위반은 없으나, 향후 AE 심사(Single-Blind) 투입 전 meta_ext 영문 공식 AE README·원클릭 재현 스크립트 정비, 내부 감사 로그 정리, Zenodo 영구 DOI 발급이 필수다.

P2 경미한 정리 항목 (4건)

1. io_uring/io_uring.c 유지보수성: meta_ext_uring_cancel_one()의 미사용 지역 변수 bool cancel_all 및 (void)cancel_all; 제거(Linux 7.4 __io_async_cancel()이 IORING_ASYNC_CANCEL_ALL 루프를 외부에서 반복 호출하므로 1건 취소 후 반환하는 현재 동작 자체는 정상), 그리고 수동 복제된 meta_uring_dfd_cmd·meta_uring_rw_cmd에 BUILD_BUG_ON(offsetof(...)) 방어 구문 추가를 권장한다.

2. fs/ext4/super.c 코드 스타일: ext4_freeze() 내 3개 구문 단일 행 압축(spin_lock_irq(...); ...; spin_unlock_irq(...);)을 커널 표준 다중 행 서식으로 정리한다.

3. 구버전 문자열 혼재: 논문 §4.1–§4.3의 "unified v3.3 build", kernel/bpf/meta_ext.c의 pr_info("... initialized v3.2 ..."), BPF 헤더 주석의 v3.0·v3.3을 v4.0(또는 버전 태그 중립 표현)으로 통일한다.

4. x86_64 tmpfs_5x100k 1회차 콜드 스타트 해석: base 1회차가 1.26M ops/s(2~5회차 평균 1.700M)로 콜드 스타트 아웃라이어였으며, 웜 상태 2~5회차만 비교하면 1,699,923 vs 1,709,900 ops/s(-3.4 ns)로 훨씬 일관된 노이즈 플로어(<10 ns)를 보인다.

SOSP '27 모의 심사 판정, 점수 및 AE 배지 예측

SOSP '27 Program Committee 모의 심사평 (v4.0 / 90bac24 현행 기준)

최근 SOSP 채택률은 약 16–17% 수준이며, 특히 SOSP '25 cache_ext 및 SOSP '26 Best Paper·Distinguished Artifact bpf_fault로 이어지는 eBPF 기반 리눅스 커널 확장 계보에서 PC 심사위원들은 커널 메커니즘의 완성도와 더불어 평가 설계의 엄밀한 인과성·공정성을 매우 까다롭게 검증한다.

심사 항목	판정 결과	세부 설명
Overall Recommendation	Weak Accept	현행 90bac24 기준 (Phase 2 핵심 비교 2건의 인과 검증 보완 필요)
Mock Score	3.6 / 5.0	5점 척도(5 Strong Accept, 4 Accept, 3 Weak Accept, 2 Weak Reject, 1 Reject); 4인 PC 패널 예상 분포 [4, 4-, 3+, 3-]
Reviewer Confidence	3 / 3 (High)	스토리지·파일시스템 및 Linux 커널·eBPF 전문 심사위원 기준

강점 (Accept-급 이상을 뒷받침하는 핵심 자산):
meta_ext는 컨테이너 공유 파일시스템 환경에서 왜 블록 계층 컨트롤러(io.latency, Linux 7.4 blk-iocost + flushiops), 파일시스템 내부 스로틀링, 그리고 유저스페이스 seccomp_unotify가 모두 실패하는지를 Shared-Metadata Isolation Trilemma로 명쾌하게 규명한다. 2,167 LOC의 간결한 커널 패치로 26개 0-lock 사전 승인 진입점, 0% SLUB 블로트(io_kiocb=256 B, journal_head=128 B), 4개 주요 파일시스템(ext4, XFS, F2FS, Btrfs) 교차 컨텍스트 과금, io_uring 비동기 soft-hrtimer 유예, mmap VM_FAULT_RETRY, OverlayFS copy_up까지 일관되게 통합하고 PROVE_LOCKING+PROVE_RCU 12/12 무결성 및 dm-log-writes 1,000/1,000 크래시 복구를 통과한 구현력은 SOSP 최상위권 수준이다. 또한 AppAware(171×–238× 컨테이너 내부 격리)와 SyncShield(3.0×–4.2× 글로벌 플러시 DoS 방어), BPF_LINK_UPDATE 무중단 핫스왑은 단순 정적 노브를 넘어 BPF_MAP_TYPE_STRUCT_OPS 추상화가 왜 필수적인지를 강력히 입증한다.

약점 (현행 90bac24를 Weak Accept 3.6에 묶어 두는 감점 요인):
ARM64 기반 본 실험의 견고함과 대조적으로, v4.0에서 추가된 x86_64 Gen4 NVMe 헤드라인 실험 중 두 가지(4× dm-thin 비교 및 2-SSD Sharding)가 엄밀한 대조군 검증을 통과하지 못했다. 4× dm-thin 비교는 137.7 대 30.8 bg ops/s의 4.47× 작업량 교란을 숨긴 채 쓰기 감소를 CoW 회피로 귀속시켰고, 2-SSD Sharding은 Priority-0 바이패스 경로인 SQLite TPS만 보고해 샤딩 코드 경로를 실질 검증하지 못했으며 실제 포화 커밋도 nvme0n1이 아닌 loop20에서 발생했다. 여기에 Table 10과 §4.5의 정적 TailGuard 생략, ZeroXattr 분모 불일치(1.44× vs 1.42×), WearBudget B 파레토 지배 과장(+5.4% NVMe 쓰기), ElasticFair 분산 용어 오류, Figure 6 & 63 잔재 및 Page 12 오타가 겹치면서 PC 토론에서 *"코어 아이디어와 구현은 훌륭하나 Phase 2 평가의 엄밀성이 미완성이므로 Shepherding 또는 차기 라운드 보완 재투고가 필요하다"*는 반론 여지를 남긴다.

Artifact Evaluation (AE) 배지 예측 (ACM Badging v1.1 기준)

SOSP '25/'26의 ACM Artifact Review and Badging v1.1 체계(Artifacts Available, Artifacts Evaluated — Functional / Reusable, Results Reproduced, 및 3관왕 대상 Distinguished Artifact Award) 기준으로 예측한 결과는 다음과 같다.

ACM AE 배지	현행 90bac24 예측	P0 3건 + 리포지토리 정비 후 (v4.1)	AEC 심사 핵심 기준 및 근거
Artifacts Available	미획득 위험 (At Risk)	확실 획득 (PASS)	ACM 정책상 GitHub 단독 호스팅은 불인정되며 Zenodo·FigShare·Software Heritage 등 영구 아카이브 DOI 필수. 현재 0 releases 및 구버전 README 상태.
Artifacts Evaluated — Functional	획득 유력 (Likely PASS)	확실 획득 (PASS)	Linux 7.4.0 패치·9개 BPF 파일·12-path Lockdep 검증이 실제 동작·부팅되는 완결성을 갖춤. 협조적 평가 기간(kick-the-tires) 중 문서 보완 시 통과 가능.
Artifacts Evaluated — Reusable	미달 (Unlikely)	획득 유력 (Likely PASS)	현행 루트의 구버전 WearWall README, 내부 GEMINI_*_AUDIT.md 혼재, meta_ext_ctl.c 버그로 인해 타 연구자 재사용 기준 미충족. 정비 시 상승.
Results Reproduced	조건부 / 부분 보류 (Conditional)	확실 획득 (PASS)	베어메탈 x86_64 NVMe 지원은 AEC 재현성 측면의 최대 호재(CloudLab 등 표준 서버에서 즉시 재현 가능). 단, 현행 Table 10 수치 불일치·dm-thin 교란·2-SSD nvme0n1 0-commit을 선결해야 함.

Accept(4.3+) / Strong Accept 도약을 위한 최단 v4.1 핫픽스 체크리스트

지적된 P0 3건과 P1 5건은 아키텍처의 근본적 결함이 아니며, 이미 확보된 동일 베어메탈 x86_64 NVMe 서버에서 1~2일 이내에 완결 가능한 범위다. 아래 7단계 순서대로 실행하여 v4.1을 태그하면 SOSP '27 Clear Accept (4.3–4.5 / 5.0) 및 AE 3대 배지 전관왕(Distinguished Artifact 후보권)으로 확실히 도약한다.

1. [P0-1 해소 — 4× LVM dm-thin 공정 재실험]: 기존 dm-thin(무제한 137.7 bg ops/s) 옆에 4× LVM dm-thin + cgroup v2 io.max로 백그라운드 처리량을 ~30.8 bg ops/s에 맞춘 대조군을 추가 실행하고, Table 10과 §4.5에 3개 구성의 TPS / P99 / bg_ops_s / NVMe MiB/s / DRAM MiB를 모두 투명하게 병기한다(또는 WearBudget Ti[span_13](start_span)[span_13](end_span)er B의 161.3 bg ops/s를 함께 대조해 동등 이상 백그라운드 작업량에서도 우위임을 입증).

2. [P0-2 해소 — 2-SSD Sharding 네이티브 파티션 A/B 재실험]: 루프백(/dev/loop20)이 아닌 네이티브 /dev/nvme0n1pX 파티션과 /dev/sdaX 파티션에 직접 마운트하고, 870 EVO(Device B)에서 정책 제어 대상인 Background 테넌트(WearBudget dev_cap_bps 또는 AutoTailGuard AIMD)가 실행되는 조건에서 Unsharded(global_state_map[1]) vs. Sharded(global_state_map[64])를 A/B 비교한다. Unsharded에서는 NVMe 포화 시 Device B가 부당 스로틀링되는 반면 Sharded에서는 <5% 드리프트로 무간섭 격리됨을 실증하고, JSON sharded_devices_reported에서 실제 major=259 NVMe 커밋 카운트를 확인한다.

3. [P0-3A 해소 — Table 10 수치·생략·정렬 교정]: Table 10 ZeroXattr 배수를 1.42×(vs wiops=20 217.7)로 통일(또는 unprotected 214.6 병기)하고, 누락된 정적 TailGuard(370.9 TPS, 5.99 ms, 31.0 bg ops/s)와 4-FS Btrfs(1.01×, settle 2.103), ring_overwrites(6 / 36, 트랜잭션 대비 <0.008%)를 투명하게 표기하며, 30-Min Soak의 P99를 7.1 to 10.0 ms로 교정하고 64-cg 7.0k/s를 별도 행으로 분리한다.

4. [P0-3B 해소 — §4.5 문구·Figure 6·오타 일괄 교정]: §4.5에서 WearBudget B는 *"wiops=100 대비 4대 지표 엄격 파레토 지배, wiops=20 대비 P99(-31.2%, p=0.016) 및 7.9× 백그라운드 처리량 우위(NVMe 쓰기 +5.4%)"*로, ElasticFair는 *"23× tighter 95% CI / SD (539× lower variance)"*로 정밀화한다. 아울러 Figure 6의 & 63 → & 255 재생성, §3.4의 581 LOC → 594 LOC 동기화, Page 12 §6 "cross-context oss-context" 오타 수정을 완료한다.

5. [P1-1~P1-3 해소 — 커널·BPF 코드 핫픽스 5종 반영]: meta_ext_ctl.c dump_json()의 aimd_rate_bps 최다 커밋 디바이스 선택 수정, get_dev_state() 선형 탐사/256-슬롯 확장(충돌 제거), fs/namei.c lookup_open() out_no_open: 힌트 초기화, fs/f2fs/gc.c META_FL_FS_GC의 slot==0 분기 처리, fs/jbd2/checkpoint.c READ_ONCE/WRITE_ONCE 보강 및 kernel/bpf/meta_ext.c poll_state_synchronize_rcu 가드를 반영한 뒤 x86_64 및 ARM64 Lockdep을 재검증한다.

6. [P1-4 보완 — 30분 NVMe 소크 해석 및 단기 대조군 추가]: 본문에 Window 1→2의 -19.5% 저하가 PM9A1 SLC 캐시 포화 후 FTL 정상 상태 수렴(트랜잭션당 쓰기량 19.81 → 20.38–20.63 KiB/tx 불변)임을 명시하고, 가능하면 정상 상태 5~10분 비보호 NVMe 소크 대조군을 병기한다.

7. [P1-5 해소 — AE 리포지토리 정비 및 영구 DOI 확보]: 공개 리포지토리 루트 README.md를 meta_ext 영문 공식 AE 가이드(커널 패치·빌드·12-path Lockdep·x86_64 NVMe 원클릭 재현 스크립트)로 전면 교체하고, 내부 GEMINI_*_AUDIT.md·REVIEW_LOG.md·SOSP_BEST_PAPER_PLAN.md를 별도 비공개 브랜치로 분리한 뒤, 최종 v4.1 릴리즈를 Zenodo에 아카이빙하여 영구 DOI를 확보한다.

핵심 결론

meta_ext v4.0(90bac24)은 Linux 7.4 커널 확장 시스템 설계와 12/12 Lockdep·1,000/1,000 크래시 재현·30분 NVMe 라이브 RCU 리해시 검증이라는 측면에서 이미 SOSP 본선에 걸맞은 완성도를 입증했다. 현시점에서 잔여 P0 블로커는 0건이 아닌 3건이며, 그대로 투고 시 Weak Accept (3.6 / 5.0)로 리버탈 부담이 크게 남는다. 반대로 위 체크리스트의 Phase 2 재실험 2건(dm-thin 작업량 매칭, 2-SSD Sharded vs. Unsharded 네이티브 파티션 A/B)과 논문·코드 정밀 교정을 1~2일 내 완결한다면, 심사위원의 포렌식 반론 여지를 원천 차단하는 SOSP '27 Clear Accept (4.3–4.5 / 5.0) 및 AE 3대 배지 전관왕 수준의 완성작으로 마감될 것이다.




Gemini가 보고서에 사용한 소스
  

  Artifact evaluation, present and future - acm sigops

  Call for Artifacts - ACM CCS 2025

  Artifact Evaluation for Distributed Systems: Current Practices and

  Badges - Systems Research Artifacts

  [PATCH RFC 02/12] vfs: allow the parent lock to be shared for

  fs/jbd2/transaction.c - kernel/common - Git at Google

  io_uring/cancel.c - Linux v7.4-rc7 - /

  Conference Reviewer (Grade A) - Claude Skill - Skills Directory

  conference-reviewer | Skills Marketp... - LobeHub

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  CVE-2026-99796 Common Vulnerabilities and Exposures | SUSE

  SOSP 2026 Call for Papers - acm sigops

  Artifact Evaluation

  SOSP 2025 Call for Papers - acm sigops

  SOSP 2026: ACM Symposium on Operating Systems Principles

  Youngjin Kwon - Publication

  GitHub - cache-ext/cache_ext

  cache_ext: Customizing the Page Cache with eBPF - Asaf Cidon

  Tal Zussman




Gemini가 읽었지만 사용하지 않은 소스
  linux/fs/namei.c at master - torvalds - GitHub

  fs/namei.c - kernel/common - Git at Google

  ChangeLog-6.13 - The Linux Kernel Archives

  [syzbot] [kernfs?] possible deadlock in mnt_want_write (6)

  INFO: task hung in path_openat (7) - syzbot

  fs/namei.c - kernel/common - Git at Google - Android GoogleSource

  Changelog in Linux kernel 4.19.323 - OpenNET

  Vulnerability Summary for the Week of February 24, 2025 - CISA

  Re: [syzbot] [fs?] possible deadlock in ovl_create_object (2)

  [PATCH 08/12] vfs: add O_CREAT|O_DIRECTORY to open*(2)

  fs/io_uring.c - kernel/common - Git at Google

  fs/io_uring.c - kernel/common - Git at Google - Android GoogleSource

  [PATCH openEuler-5.10-LTS-SP1 01/52] Revert "[Huawei] io_uring

  Report - Systems Research Artifacts

  SOSP 2019 Conference Report - acm sigops

  On Artifacts' evaluation and the CDUR evaluation protocols - HAL

  GitHub - sunggonkim/Warewell · GitHub

  Download series mbox

  io_uring/rw.c · 4fe89d07dcc2804c8b562f6c7896a45643d34b2f

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  Re: [PATCH v8 03/10] fs: Initial atomic write support

  [PATCH RFC 00/11] mm/filemap: split out folio wait and VFS code

  O_DONTCACHE実装に向けた調査

  include/linux/io_uring_types.h - Linux v7.4-rc7 - /

  [v7] Add dmabuf read/write via io_uring | Patchew

  [v4] Add dmabuf read/write via io_uring | Patchew

  [PATCH v9 00/13] Add dmabuf read/write via io_uring

  linux/include/linux/jbd2.h at master · torvalds/linux - GitHub

  fs/jbd2/transaction.c - Linux v7.4-rc7 - /

  patch-5.4.102-rt53.patch - OSADL

  Merge tag 'ext4_for_linus-6.5-rc3' of git://git.kernel.org/pub/scm/linux

  https://cdn.kernel.org/pub/linux/kernel/v6.x/ChangeLog-6.2.3

  io_uring/openclose.c - Linux v7.4-rc4

  io_uring (Async I/O) - 리눅스 커널 정리 /with MINZKN

  - Kernel - mailweb.openeuler.org

  A Pop Quiz for Computer Architecture Reviewers - SIGARCH

  2016 USENIX Annual Technical Conference

  USENIX ATC '19 Program Co-Chairs Message - Dan Tsafrir

  Proactive Vulnerability Discovery and Assessment in Smart

  Proceedings of the 2019 USENIX Annual Technical Conference

  Linux v7.4-rc3 - fs/jbd2/checkpoint.c

  fs/f2fs/file.c - Linux v7.4-rc7

  linux/mm/memory.c at master · torvalds/linux - GitHub

  mm/memory.c - kernel/common - Git at Google

  mm/memory: convert wp_page_shared() to use folios - linux-rng

  memory.c source code [linux/mm/memory.c] - Codebrowser

  mm/memory.c - kernel/common - Git at Google

  Martins3.github.io/docs/kernel/mm/mm-pagefault.md at master

  of 1429772

  cancel.c source code [linux/io_uring/cancel.c] - Codebrowser

  CVE-2026-99796 | Tenable®

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  CVSS score 5-6 vulnerabilities - CVEs - page 1 - Feedly

  [PATCH 0/2] io_uring/cancel: cancel all poll matches in one pass

  Vulnerabilities fixed in Dell PowerProtect Data Domain - CERT24

  jbd2: Fix oops in jbd2_journal_remove_journal_head() - Patchwork

  Diff - kernel/msm.git - Git at Google - Android GoogleSource

  Analyzing and Enhancing ArckFS: An Anecdotal Example of

  Leo9660/HedraRAG_AE: Artifact Evaluation for SOSP 2025 - GitHub

  Symposium on Operating Systems Principles (SOSP) - DBLP

  ACM Student Research Competition @ SOSP 2026

  The Seoul Report on Systems Research – ACM SIGOPS

  include/linux/journal-head.h - kernel/common - Git at Google

  linux/fs/jbd2/journal.c at master · torvalds/linux - GitHub

  fs/jbd2/journal.c - kernel/common - Git at Google

  fs/jbd2/transaction.c - kernel/common - Git at Google

  linux-yocto-4.9 - Linux 4.9 Embedded Kernel - Yocto git

  mm/memory.c - kernel/common - Git at Google

  Allow the [page|pfn]_mkwrite callbacks to drop the mmap_sem

  mm: refactor do_wp_page handling of shared vma into a function

  Linux 5.11.4内核COW机制源码分析

  内存管理基础学习笔记- 4.3 缺页中断处理- handle_pte_fault 原创

  Linux mem 2.6 Rmap 内存反向映射机制- pwl999 - 博客园

  Sosp Supplementary (Grade A) - Claude Skill - Skills Directory

  brycewang-stanford/Awesome-Journal-Skills: Journal ... - GitHub

  Awesome-Journal-Skills/README.en.md at main - GitHub

  REQAUDITBENCH: BENCHMARKING CODING AGENTS ON

  Blended PC Peer Review Model: Process and Reflection - arXiv

  The Experts' Insights on the Peer Review Process of Evaluating

  Efficient Reproduction of Fault-Induced Failures in Distributed

  Research artifacts and citations in computer systems papers

  Research artifacts and citations in computer systems papers - PMC

  io_uring/fs.c - pub/scm/linux/kernel/git/sre/linux-hsi - Git at Google

  io_uring: for requests that require async, force it - drm-tip

  [PATCH v9 00/11] io_uring: add mkdir and [sym]linkat support

  io_uring/fs.c - kernel/common - Git at Google - Android GoogleSource

  ChangeLog-5.15.99 - mirrors.kernel.org

  fs/jbd2/checkpoint.c - kernel/msm.git - Android GoogleSource

  fs/jbd2/checkpoint.c · master · Amogh Bhagwat / cs614-tiered

  [PATCH 3.2 106/107] jbd2: avoid infinite loop when destroying

  Список изменений в ядре 5.15.132 - OpenNET

  [RFC,v4,2/8] jbd2: ensure abort the journal if detect IO error when

  fs/jbd2/transaction.c - kernel/common - Git at Google

  cache-ext - GitHub

  LearnedCache: eBPF-Integrated Perceptron-Based Eviction Policies

  eBPF Research Papers - pchaigno

  LearnedCache: eBPF-Integrated Perceptron-Based Eviction Policies

  An eBPF-Integrated Perceptron-Based Eviction Policy for the Linux

  cache_ext: Customizing the Page Cache with eBPF | Request PDF

  cache-ext/cache_ext — GitHub trending stats & insights | Trendshift

  linux/fs/open.c at master · torvalds/linux - GitHub

  fs/open.c - kernel/common - Git at Google

  possible deadlock in vfs_fallocate - Google Groups

  Changelog - The Linux Kernel Archives

  [v3] f2fs: fix to skip f2fs_balance_fs() if checkpoint is disabled | Patchew

  linux/fs/overlayfs/file.c at master - torvalds - GitHub

  file.c source code [linux/fs/overlayfs/file.c] - Codebrowser

  https://raw.githubusercontent.com/torvalds/linux/master/include/linux/fs.h

  [PATCH 2/4][DISCO] shiftfs: rework and extend - Ubuntu Mailing Lists

  possible deadlock in vfs_fallocate - syzbot




생각
