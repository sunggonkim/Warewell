SOSP '27 PC 및 AE 수석 심사위원 Round 4 최종 감사 보고서: meta_ext v3.4 (커밋 f7fc647)

커밋 f7fc647(meta_ext v3.4)의 첨부 산출물 4종(논문 PDF, Linux 7.4.0 커널 패치, BPF 정책·제어기 C 소스, #25 Lockdep 및 #26 Production 원시 JSON)을 전수 교차 검증한 결과, Round 3에서 지적된 문서-데이터 정합성(P0-DOC1) 4건 중 3건(P0-2 IEC MiB 단위, P0-3 커널 LOC 2,167, P0-4 구버전 잔재·필드·파라미터·Btrfs 배경)은 오차 0으로 완전 PASS되었으며, 1건(P0-1 Table 9)은 본문과 그림의 정합성은 확보되었으나 PDF 텍스트 추출층에서 열 역전·병합이 잔존하여 시각적·LaTeX 소스 직접 확인이 필요한 조건부 PASS로 판정합니다. 그러나 최종 독립 포렌식 감사 과정에서 로컬(Raspberry Pi 5)에서 즉시 수정 가능한 신규 P0 문서-코드 및 산술 불일치 2건(tx_ring_map 실제 크기 26.0 KiB vs. 본문 42.0 KiB 4회 기재, 및 §4.4·§5 M=4 공유 디렉터리 52.66 / 6.47 = 8.14× vs. 본문 9.58× 2회 기재)이 추가로 적발되어, 현재 커밋 f7fc647 기준 로컬 수정 가능 P0 블로커는 0건이 아닌 확정 2건(+ Table 9 시각 확인 1건)입니다.

커널 메커니즘과 아티팩트 자체의 공학적 완성도는 이미 SOSP 본선 기준을 충족합니다. 신규 2개 파일과 수정 42개 파일의 커널 패치는 정확히 2,167 added / 26 deleted LOC(오차 0줄)이며, 26개 zero-lock pre-admission 진입점, 18개 per-CPU 통계 카운터, 9개 BPF·제어기 소스 파일(1,536 LOC)이 본문 기술과 오차 없이 일치합니다. #25 Lockdep 스위트(CONFIG_PROVE_LOCKING=y, CONFIG_DEBUG_ATOMIC_SLEEP=y, CONFIG_PROVE_RCU=y)는 12/12 경로 전면 통과(overall_pass: true, dmesg_splat_count: 0, meta_ext_lockdep_violations: 0)를 달성했고, 논문은 SOSP 본문 12쪽 제한(Page 12 하단 Conclusion 종료, Page 13 상단 References 시작) 및 이중맹검(double-blind) 익명성 규정을 충족합니다.

따라서 RPi5 단독 완결본 기준 최종 SOSP '27 모의 판정 등급은 현재 f7fc647 상태 그대로 제출 시 Weak Accept / Borderline Accept (3.5 / 5.0)이며, 본 보고서가 지목한 로컬 2건(및 Table 9 시각 확인·§4.2 순방향 참조 정리)을 약 10~15분 내 핫픽스(v3.4.1)로 해소하는 즉시 로컬 P0 블로커 0건 달성 및 Solid Accept (4.0 / 5.0; AE 3대 배지 Available·Functional·Reproduced 유력) 등급에 도달합니다. 이 이상의 등급(4.5+ Strong Accept)을 좌우하는 x86_64 PCIe Gen4 NVMe, 멀티 NVMe 샤딩, 네이티브 raw-partition dm-thin, 12시간 이상 장기 소크는 RPi5 로컬 범위와 명확히 분리된 Phase 2 외부 하드웨어 과제로 분류합니다.

1. Round 3 잔여 로컬 P0-DOC1 4건 교차 검증

Round 3(커밋 786fd23)에서 잔여 블로커로 분류되었던 문서-데이터 정합성 4건에 대해, 첨부된 v3.4 PDF(meta_ext_v34_main.pdf), Linux 7.4.0 커널 패치, BPF 정책 소스, 그리고 #26 Production 원시 JSON(exp_meta_ext_v3_3_unified.json)을 1:1 대조한 결과는 다음과 같습니다.

항목	수정 목표 (커밋 f7fc647)	첨부 PDF·소스·원시 JSON 교차 검증 결과	판정
로컬 P0-1	Table 9 Unprotected Linux 7.4 열 순서를 TPS | P99 (ms)로 정렬 (\tabcolsep=3.2pt)	본문 §4.3 및 Fig 8(c)는 4개 FS 모두 JSON과 일치하나, PDF Page 10 Table 9 텍스트 추출층에서 ext4 (42.05 / 71.85), F2FS (110.32 / 33.60) 역전·병합 및 추출 간 XFS·Btrfs 순서 불일치 관측	조건부 PASS (시각/LaTeX 직접 확인 필수)
로컬 P0-2	IEC 이진 MiB 단위 3건 교정 (3.99 MiB, 3.13 MiB, 19.50 MiB < 94.7 MiB)	4,184,064 / 1,048,576 = 3.9902, 3,286,491 / 1,048,576 = 3.1342 (1.273×), 20,442,391 / 1,048,576 = 19.4954 < 94.74 전수 일치. 구 십진 MB 잔재(4.18, 3.29, 20.4) 0건	완전 PASS
로컬 P0-3	커널 LOC 2,167 전수 동기화 (초록·§1·Fig 4·Table 4·§3.5·§7)	패치 전수 계수 결과 신규 2파일 1,121 + 수정 42파일 +1,046 / -26 = 정확히 2,167 added / 26 deleted (오차 0줄). PDF 6개 위치 전수 일치 및 구버전 LOC 잔재 0건. BPF/ctl 1,536 LOC도 오차 0줄	완전 PASS
로컬 P0-4	구버전 잔재 제거, task_struct 필드 추가, WearBudget 700 KiB/s cap, Btrfs CoW 배경 보충	452k·-6.6·-0.29·v3.1·v3.2 PDF 내 0건, -32.3 ns (-1.45% @ 451k ops/s) 통일, §3.3 u16 meta_ext_rpo_ms 포함 6필드 완비, §4.2 700/1,400 KiB/s cap 명시, §4.3 Btrfs 전역 CoW 직렬화 보충 확인	완전 PASS

로컬 P0-1 (Table 9)에 대한 정밀 포렌식 해석

Table 9는 이번 심사에서 가장 신중하게 다뤄야 할 항목입니다. 원시 JSON(four_fs_n3) 기준 4개 파일시스템의 Unprotected Linux 7.4 실측값은 ext4 (TPS 71.85, P99 42.05 ms), XFS (TPS 111.94, P99 46.53 ms), F2FS (TPS 33.60, P99 110.32 ms), Btrfs (TPS 30.69, P99 74.55 ms)이며, 이 수치와 순서는 논문 §4.3 본문(Page 10) 및 Figure 8(c) 막대 레이블(71.9, 111.9, 33.6, 30.7)에 오차 없이 정확히 반영되어 있습니다.

그러나 첨부 PDF(meta_ext_v34_main.pdf) Page 10의 Table 9 텍스트 추출층에서는 Unprotected Linux 7.4 아래의 두 하위 열(TPS, P99 (ms))이 ext4: 42.05 / 71.85, F2FS: 110.32 / 33.60 순으로 병합·역전되어 추출되었으며, 동일 PDF를 대상으로 한 추출 결과 간에도 XFS(111.94 / 46.53 vs. 46.53 111.94)와 Btrfs(74.55 / 30.69 vs. 30.69 74.55)의 열 순서가 상반되게 나타났습니다. 이 현상은 \tabcolsep=3.2pt의 좁은 열 간격과 세로 구분선·\cmidrule 부재로 인해 PDF 텍스트/레이아웃 추출기가 인접 두 숫자 열을 단일 셀로 오인 병합했을 가능성이 높습니다(실제로 Table 6의 cg 1→1 cg, Table 7의 Wear-A·Wear-B 인접 Atom/MQTT 열 교환 등 유사한 추출 아티팩트가 다른 조밀한 표에서도 관측됨). 다만 이번 감사 환경에서는 Page 10의 렌더링된 픽셀 이미지와 GitHub 내 원시 .tex 소스를 직접 열람할 수 없었으므로, 실제 LaTeX 셀 자체가 역전되어 있는지 순수 추출 아티팩트인지 텍스트층만으로는 단정할 수 없습니다. 따라서 P0-1은 조건부 PASS로 유지하며, 저자가 로컬에서 .tex 원문과 pdftotext -layout -f 10 -l 10 meta_ext_v34_main.pdf -로 4개 행이 정확히 71.85 & 42.05, 111.94 & 46.53, 33.60 & 110.32, 30.69 & 74.55인지 최종 육안 확인하고, \cmidrule(lr){2-3}\cmidrule(lr){4-7} 추가 또는 2단 표(table*) 배치를 통해 시각적·기계적 모호성을 원천 해소할 것을 권고합니다.

로컬 P0-2, P0-3, P0-4의 완전 검증 근거

로컬 P0-2의 IEC 이진 변환 3건은 원시 JSON의 바이트 단위 계측값과 소수 둘째 자리까지 완전히 부합합니다. delalloc_4000에서 total_tokens_debited = 4,184,064 B는 4,184,064 / 1,048,576 = 3.990234 MiB로서 본문의 3.99 MiB와 정확히 일치하고, committed_bytes (2,305,499 B) + ckpt_home_bytes (980,992 B) = 3,286,491 B는 3,286,491 / 1,048,576 = 3.134242 MiB로서 본문의 3.13 MiB 및 비율 1.273×(4,184,064 / 3,286,491 = 1.2731)와 정확히 일치합니다. §4.3 Btrfs 정산량 역시 bg_committed_bytes_mean = 20,442,391 B가 19.4954 MiB → 19.50 MiB로, total_host_disk_bytes_mean = 99,343,018 B가 94.7409 MiB → 94.7 MiB로 교정되어 본문에 19.50 MiB < 94.7 MiB로 정확히 기재되었으며, 나머지 3개 파일시스템의 Host MiB(ext4 82.5, XFS 72.6, F2FS 74.1)도 이진 MiB 소수 첫째 자리 반올림 기준 정확히 일치합니다. 구버전 십진 MB 수치(4.18, 3.29, 20.4)는 PDF 전체에서 0건으로 완전 제거되었습니다.

로컬 P0-3의 커널 및 BPF 코드 라인 수 검증은 이번 아티팩트의 가장 높은 정밀도를 입증합니다. 첨부된 meta_ext_linux74_v33_patch.txt의 신규 2파일 줄 수와 수정 42파일의 unified diff hunk 헤더(@@ -a,b +c,d @@) 및 삭제 행을 전수 합산한 결과는 아래 표와 같이 Table 4 및 본문 6개 위치(초록, §1, Fig 4, Table 4, §3.5, §7)와 단 1줄의 오차도 없이 일치합니다. 더불어 v33_all_bpf_policies.txt의 9개 파일 또한 헤더 2종 581 LOC(meta_ext_common.h 159 + meta_ext_slot_helpers.h 422), 6종 원자적 정책 679 LOC(tailguard 107 + autotailguard 139 + wearbudget 131 + elasticfair 100 + appaware 107 + syncshield 95), 제어기 meta_ext_ctl.c 276 LOC로 합계 1,536 LOC가 Table 2 및 Table 4와 정확히 일치합니다.

서브시스템 (Table 4 구분)	포함 파일 (신규 / 수정)	추가 LOC (+)	삭제 LOC (-)	Table 4 기재값	오차
Core struct_ops	신규 2 (meta_ext.h 278, meta_ext.c 843) + 수정 5 (super_types.h +2, sched.h +8, Kconfig +9, Makefile +1, cgroup.c +2)	1,143	0	1,143	0
VFS, ovl, mm, uring	수정 13 (VFS 6파일 +191/-3, overlayfs/* 3파일 +42/-1, mm/memory.c +56, io_uring_types.h +11/-1, io_uring/* 2파일 +307/-1)	607	6	607	0
ext4 & jbd2	수정 12 (ext4/* 8파일 +184/-1, jbd2/* 3파일 +65, journal-head.h +3)	252	1	252	0
XFS / F2FS / Btrfs	수정 12 (xfs_log_cil.c +16/-1, f2fs/* 5파일 +76/-13, btrfs/* 6파일 +73/-5)	165	19	165	0
Kernel Total	신규 2 + 수정 42 = 44파일 (Linux 7.4.0)	2,167	26	2,167	0
BPF & libbpf ctl	헤더 2 (581) + 정책 6 (679) + meta_ext_ctl.c (276) = 9파일	1,536	—	1,536	0

로컬 P0-4의 4개 세부 항목도 모두 완결되었습니다. PDF 전수 검색 결과 구버전 잔재(452k, -6.6, -0.29, v3.1, v3.2)는 단 한 건도 남지 않았고, #26 원시 JSON의 tmpfs_5x50k 실측치(450,663.39 → 457,175.51 ops/s, overhead_ns = -32.3, drop_pct = -1.45%)가 초록·§1·§2.3·§3.1·§4.1 전반에 일관 통일되었습니다. §3.3의 struct task_struct 추가 필드 목록은 u16 meta_ext_rpo_ms를 포함해 include/linux/sched.h 패치의 6개 필드(meta_ext_wbc_cgid, meta_ext_locality_hint, meta_ext_rpo_ms, meta_ext_rpo_suppress, meta_ext_admitted_depth, meta_ext_fault_retried)와 일치합니다. §4.2의 pareto_n5 정책 설정도 cli_config JSON과 동일하게 350 KiB/s 테넌트 상한, WearBudget Tier A/B 700 KiB/s 디바이스 상한(rpo_ms=500), ElasticFair 1,400 KiB/s 디바이스 상한이 명확히 기재되었으며, §4.3 Btrfs 1.00× / 85.05 ms 결과에도 rename 및 디렉터리 fsync 시의 전역 CoW 직렬화 배경이 설득력 있게 보충되었습니다.

2. 최종 로컬 P0 블로커 판정 및 신규 적발 사항

"현재 커밋 f7fc647 (v3.4) 기준으로 로컬(Raspberry Pi 5)에서 수정 가능한 P0 블로커가 0건인가?"라는 질문에 대한 심사위원의 명확한 판정은 "아닙니다 — 확정 2건(+ 조건부 시각 확인 1건)이 잔존합니다"입니다. Round 3 지적 사항은 대부분 해소되었으나, 코드 구조체의 바이트 레이아웃과 본문 내 모든 배수(ratio)를 독립 재계산한 결과 PC·AE 심사에서 즉시 지적될 수밖에 없는 로컬 문서-코드 및 산술 불일치 2건이 추가로 드러났습니다.

로컬 P0-NEW-1: tx_ring_map 크기 불일치 (본문 42.0 KiB vs. 실제 코드 26.0 KiB, 총 4곳)

논문 §1(Page 2), §3.3(Page 6), §4.1(Page 8), §5(Page 11)의 네 곳에서 lockless 트랜잭션 정산 링 맵 크기를 42 KiB 또는 42.0 KiB로 명시하고 있습니다. 그러나 첨부된 meta_ext_common.h와 meta_ext_slot_helpers.h의 실제 C ABI 구조체 레이아웃을 계산하면 struct meta_tx_slot은 __u32 dev_id (4 B) + __u32 _pad (4 B) + __u64 nr_entries (8 B) + __u64 tx_seq (8 B) + __u64 total_dirty (8 B) + __u16 slots[64] (128 B) + __u32 dirty[64] (256 B) = 정확히 416 B이며, META_TX_RING_SIZE = 64 엔트리를 곱하면 64 × 416 B = 26,624 B = 26.0 KiB입니다. 본문의 42.0 KiB(43,008 B = 64 × 672 B)는 dirty[64] 배열이 과거 __u64(512 B)이던 시절의 크기가 현행 __u32(256 B) 최적화 이후에도 문서에 잔류한 것으로 추정됩니다. 수정 시 오히려 정산 링 메모리 점유량이 38.1% 더 작아지는 유리한 정정이므로 4곳을 모두 26.0 KiB로 동기화해야 합니다(참고로 5개 BPF 배열 맵 전체 합계는 tenant_cfg_slots 192.0 KiB + tenant_state_slots 480.0 KiB + tx_ring_map 26.0 KiB + 전역 맵 0.125 KiB = 698.1 KiB입니다).

로컬 P0-NEW-2: §4.4·§5 M=4 공유 디렉터리 TBW 절감 배수 불일치 (본문 9.58× vs. 실제 산술 8.14×, 총 2곳)

§4.4(Page 11)는 *"With M=4 concurrent open-loop writers (1,000 total ops in a shared directory), however, Tier A strict-POSIX coalescing reduces physical TBW by 36.7% (52.66 to 33.33 KiB/op), while Tier B (rpo_ms=500) lowers it 9.58× to 6.47 KiB/op (and 12.02× to 5.074 MiB, 6.93 KiB/op on single-thread 1 s RPO)"*라 서술하고 있으며, §5(Page 12)에서도 "lowers TBW by 9.58 to 12.02x"로 이를 반복합니다. 여기서 Tier A 감소율 (52.66 - 33.33) / 52.66 = 36.71%와 단일 스레드 1 s RPO 배수 61.008 / 5.074 = 12.024×(83.30 / 6.93 = 12.020×)는 정확하지만, 문맥상 직전 M=4 비보호 기준치 52.66 KiB/op를 가리키는 "lowers it 9.58× to 6.47 KiB/op"의 실제 나눗셈 값은 52.66 / 6.47 = 8.139× (8.14×)입니다. 9.58×가 성립하려면 기준치가 61.98 KiB/op여야 하므로, 이전 실행 로그의 배수이거나 별도 기준치 대비 비율이 본문 명시 없이 혼입된 산술 불일치입니다. SOSP 심사위원이 검산 시 즉시 적발하는 결함이므로 원시 M=4 로그를 재확인하여 §4.4와 §5의 9.58×를 8.14×로 교정(또는 실제 기준치 61.98 KiB/op 근거 명시)해야 합니다.

동시 정리를 권고하는 로컬 P1/P2 비차단(Non-Blocking) 항목

아래 5건은 Reject 사유는 아니나, 위 P0 2건을 핫픽스할 때 함께 정리하면 문서 정합성과 코드·아티팩트 완성도를 크게 높일 수 있습니다.

등급	항목 및 위치	포렌식 점검 내용 및 권고 수정안
P1	§4.2 죽은 순방향 참조 (Page 9)	io.max (wbps=350 KiB/s, wiops=20) 설명에 "with tighter wiops=4 trade-offs discussed in §5"라 안내했으나 §5에는 io.max·wiops 언급이 전무하며 해당 분석은 바로 다음 문단(§4.2)에 위치함. "evaluated below"로 교정 권고.
P1	§4 서두 정책 개수·파라미터 혼선 (Page 8)	Workloads and Baselines에서 "our three meta_ext struct_ops policies (300 KiB/s, 1,500 KiB/s device cap)"로 기술해 초록·Table 2·§4.2의 6종 정책 및 350/700/1,400 KiB/s 설정과 일시적 혼선 유발. Table 7(45 s) 설정과 v3.3 통합 6종 정책 범위를 한 문장으로 구분 권고.
P2	io_uring 대량 취소 및 로그 버전 (io_uring.c, meta_ext.c)	meta_ext_uring_cancel_one()은 (void)cancel_all; break;로 호출당 1건씩 취소함. 상위 __io_async_cancel()이 -ENOENT까지 반복 호출하고 list_move_tail()로 즉시 제거하므로 기능·Lockdep 안전성(100/100 -ECANCELED, 200 ring-exit 경합 통과)은 확보되었으나, 대량 취소 시 단일 순회 일괄 취소 및 meta_uring_rw_cmd·meta_uring_dfd_cmd 대상 BUILD_BUG_ON 검증, meta_ext.c pr_info("v3.2") 문자열 현행화를 권고함.
P2	원시 JSON welch_tests p-값 근사치 (#26 JSON)	JSON의 p-값(0.89755, 0.76985)은 정규분포 근사(2·(1-Φ(|t|)))이며 소표본(n=5) 엄밀 Welch-Satterthwaite t-분포 검정 시 각각 p = 0.90078, p = 0.77836으로 TPS 동등 결론은 동일함. ElasticFair vs. wiops=10 비교는 배경 처리량 우위(10.62 vs. 10.05 ops/s, t = 46.54, p < 0.00001)와 P99 표준편차 9.3배 축소(5.56 → 0.60 ms, 5번째 시행 20.63 ms 스파이크 제거)는 뚜렷하나 TPS(p = 0.778)·P99(p = 0.271) 평균은 n=5 신뢰구간이 중첩되므로 표본 평균 우위 및 꼬리 분산 축소로 해석함이 엄밀함.
P2	AE 공개 리포지토리(sunggonkim/Warewell) 전환 (채택 후 필수)	제출 PDF의 이중맹검 익명성은 유지되고 있으나, GitHub 메인 README.md는 전작 WearWall v7(Linux 6.18, wearwall_gate.c, USENIX FAST) 기준으로 남아 있음. 채택 후 SOSP AE 제출 전 meta_ext Linux 7.4 패치·6종 정책·원클릭 재현 스크립트 및 영구 DOI(Zenodo) 패키징으로 전면 전환 필수.

3. RPi5 단독 완결본 기준 핵심 실험 정량 재검증 및 SOSP '27 모의 판정

독립 재검증 결과, #26 Production 원시 JSON의 모든 핵심 실험(pareto_n5, four_fs_n3, appaware, syncshield, ablation_a/c/d, delalloc_4000, tmpfs_5x50k)과 #25 Lockdep 12경로 로그는 위에서 적발된 2건의 문서 불일치(42.0 KiB, 9.58×)를 제외하면 논문 내 보고된 수치·95% 신뢰구간·배수와 일치합니다.

위 실측 분석은 meta_ext가 SOSP 심사위원들의 핵심 반론(Critical Objections)을 어떻게 방어하는지 정량적으로 뒷받침합니다. 첫째, "튜닝된 io.max wiops=4면 충분하지 않은가?"라는 비판에 대해, meta_ext는 (1) 0-byte 메타데이터 전용 ZeroXattr 폭풍에서 io.max wiops=4가 사실상 무력화(156.87 vs. 비보호 158.33 TPS)되는 반면 TailGuard가 475.53 TPS (3.03×)를 복원하고, (2) 동일 컨테이너 내부 AppAware-CompactionShield가 io.max wiops=4의 2.24 TPS 대비 534.08 TPS (238.4×)를 달성하며, (3) SyncShield가 sync(2)(3.00×) 및 syncfs(2)(4.16×) 전역 플러시 DoS를 방어하고, (4) 포화 쓰기 파레토 전선에서도 AutoTailGuard(+60.8% 배경 처리량, 무튜닝), ElasticFair(wiops=10 대비 3대 표본 평균 우위 및 P99 표준편차 9.3배 축소), WearBudget Tier B(wiops=4 대비 6.40× 배경 처리량)로 정적 블록 컨트롤러의 구조적 한계를 돌파합니다. 둘째, "커널 진입 후 스로틀링과 무엇이 다른가?"라는 질문에는 Ablation B의 23.02× TPS 격차(20.11 → 462.99 TPS, P99 -92.6%)와 #25 Lockdep 12/12 PASS(0 splats)가 핵심 근거를 제공하며, Ablation A의 6.88× 격차(28.33 → 194.99 TPS)가 교차 컨텍스트 회계의 인과적 필요성을 보여줍니다. 셋째, Tier B 바운드-RPO의 크래시 일관성은 dm-log-writes 35개 플러시 에포크 및 965개 적대적 휘발성 쓰기 캐시 부분집합 순열을 포함한 1,000/1,000 무결점 복구로 실증적으로 검증되었습니다.

최종 SOSP '27 모의 판정 등급 (RPi5 단독 완결본 기준)

평가 시점	로컬 P0 블로커 수	SOSP '27 PC 모의 판정	모의 점수 (5점 만점)	AE 배지 예측	핵심 근거
현재 커밋 f7fc647 (v3.4)	확정 2건 (+ Table 9 시각 확인 1건)	Weak Accept / Borderline Accept	3.5 / 5.0	Functional & Reproduced (문서 수치 정정 조건부)	커널·BPF·Lockdep·실험 완성도는 높으나, 본문 42.0 KiB vs. 코드 26.0 KiB 및 9.58× vs. 8.14× 불일치가 심사 신뢰도 감점 요인
로컬 핫픽스 완료 시 (v3.4.1, RPi5 단독 완결본)	0건	Solid Accept	4.0 / 5.0	Available · Functional · Reproduced 3관왕 유력 (GitHub README 전환 전제)	RPi5 단일 장비로 달성 가능한 공학·검증·문서 정합성 완결점 도달. 단, 서버급 고속 NVMe·다중 코어·멀티 디바이스 확장 실측 부재가 4.5+(Strong Accept) 진입의 구조적 상한선

RPi5 단독 완결본의 상한선이 Strong Accept(4.5+)가 아닌 Solid Accept(4.0)인 이유를 SOSP PC 회의 관점에서 분명히 짚어둘 필요가 있습니다. 첫째, SOSP는 전통적으로 단일 임베디드 엣지 장치(4코어 ARM + 약 735 IOPS microSD) 결과만으로 일반 OS 서브시스템 전체의 서버급 확장성을 외삽하는 데 보수적입니다. zram0에서 64개 cgroup 12,455.5 fsync ops/s를 실측했지만, 실제 32–64코어 서버와 수십 마이크로초(µs) 커밋 지연을 갖는 NVMe SSD 환경에서 meta_ext_slot_lock, 64-엔트리 tx_ring_map 해시 충돌, 그리고 AutoTailGuard의 서브밀리초 AIMD 수렴은 아직 검증되지 않았습니다. 둘째, 4-FS 일반화 중 Btrfs는 전역 CoW 직렬화 특성상 1.00× TPS 패리티(P99 74.55 → 85.05 ms, p=0.449)에 머물렀는데, 이는 정직하게 분석되었으나 모든 파일시스템에서의 가속을 기대하는 심사위원에게는 한계로 기록됩니다. 셋째, Linux 7.4 기반 연속 내구성 테스트는 300초(5분)에 머물러 있고 2시간 장기 소크는 구세대 meta_ext-user(Linux 6.18) 결과에 의존합니다. 그럼에도 불구하고, RPi5 로컬 테스트베드 안에서 저자가 수행할 수 있는 커널 안전성 검증, 다중 파일시스템 통합, 인과적 절제 실험, 그리고 크래시 복구 검증은 v3.4.1 핫픽스 완료 시 완결점(로컬 P0 = 0건)에 도달합니다.

4. 외부 하드웨어 전용 향후 계획 (Phase 2 로드맵 분리 확인)

첨부 논문의 §5(Hardware Scope: Single-Device Edge vs. Multi-Controller NVMe, Page 11–12)는 현재 평가가 4코어 Raspberry Pi 5 단일 256 GiB microSD에 기반함을 투명하게 명시하고 있으며, x86_64 PCIe Gen4 NVMe, raw-partition dm-thin, 12-hour+ soaks를 명시적 후속 과제로 분리해 두었습니다. 로컬(RPi5) 완결본과 엄격히 구분되는 외부 서버 하드웨어 전용 4대 과제(Phase 2)를 아키텍처 점검 포인트와 함께 아래와 같이 분리 확정합니다.

외부 하드웨어 과제	RPi5 로컬 범위와의 분리 사유	목표 검증 항목 및 핵심 성공 지표 (KPI)	사전 포착된 커널/BPF 아키텍처 점검 포인트
1. CloudLab x86_64 PCIe Gen4 NVMe 평가	microSD(커밋 수 ms, ~735 IOPS)와 NVMe(커밋 수십–수백 µs, 수십만 IOPS) 간 물리 지연·큐 깊이 2–3자릿수 차이	32–64코어 경합 하 tmpfs 및 NVMe fast-path 오버헤드, AutoTailGuard target_slo_ns = 0.5 ms 수렴 속도(<100 ms), 64+ cgroup 시 ring_overwrites == 0 및 participant_drops == 0 검증	META_TX_RING_SIZE = 64가 고속 다중 스레드 커밋 환경에서 링 덮어쓰기(ring_overwrites)를 유발하는지 실측 확인 후 필요 시 256/512로 확장 검토
2. 멀티 NVMe 컨트롤러 샤딩	RPi5는 단일 블록 디바이스(/dev/mmcblk0) 환경으로 다중 디바이스 간 독립 큐·예산 분리 검증 불가	2–4개 물리 NVMe SSD에 분산 배치된 컨테이너 간 무간섭 격리(NVMe A 포화 시 NVMe B 지연 변동 <5%) 및 디바이스별 독립 DWPD 예산 집행	핵심 구조적 발견: 현재 tx_ring_map은 (dev_id, tx_seq) 해싱으로 멀티 디바이스를 지원하나, global_cfg_map과 global_state_map은 max_entries = 1의 전역 단일 슬롯으로 구현되어 dev_tokens, ema_commit_ns, aimd_rate_bps, last_fg_ns가 디바이스 간 공유됨. 멀티 NVMe 단계에서 dev_id(또는 장치 슬롯) 기반 per-device 맵 샤딩 필수
3. 네이티브 Raw-Partition / LVM dm-thin	RPi5 테스트베드는 단일 microSD 파티션 제약으로 loopback --direct-io=on 기반 4× dm-thin으로 DRAM 중복(3.96×)만 격리 측정	전용 raw NVMe 파티션 위 LVM dm-thin 풀 vs. 공유 meta_ext 간 처리량·꼬리지연·메타데이터 풀 쓰기 증폭(thin-pool metadata CoW)·DRAM 페이지 캐시 효율 전면 비교	--direct-io=on 루프백 오버헤드 없이 순수 dm-thin 프로비저닝 오버헤드와 meta_ext 공유 파일시스템의 정량적 우위 확정
4. 12시간+ 장기 연속 소크 (Linux 7.4)	RPi5 300 s 소크는 체크포인트 정상 상태는 검증했으나, 장시간 FTL GC 주기·메모리 단편화·해시 툼스톤 리해시 누적 안정성 확인에는 한계	Linux 7.4.0-meta_ext 커널에서 12–24시간 연속 4-테넌트(및 동적 ephemeral cgroup 생성·삭제 병행) 실행 시 slots_reclaimed 누수 0, 커널 slab/RSS 무증가, ht_tombstones 리해시 주기 안정성, 누적 TBW 절감 일관성 검증	meta_ext_ht_rehash_locked()의 25% 툼스톤 임계치(2,048 / 8,192)가 12시간 이상 장기 수명주기에서 RCU 유예 기간과 충돌 없이 무중단 동작하는지 장기 텔레메트리 확보

5. RPi5 로컬 최종 마감 체크리스트 (v3.4.1 핫픽스 실행 절차)

저자께서 외부 하드웨어 실험(Phase 2)으로 넘어가기 전, RPi5 로컬 완결본의 P0 블로커를 정확히 0건으로 닫고 Solid Accept(4.0 / 5.0) 상태를 고정하기 위해 실행해야 할 최종 수정 절차는 아래 4단계입니다.

1. tx_ring_map 크기 교정 (P0-NEW-1): 논문 §1(p.2), §3.3(p.6), §4.1(p.8), §5(p.11)의 42 KiB / 42.0 KiB 4곳을 실제 C ABI 크기(64 × 416 B = 26,624 B)인 26.0 KiB로 일괄 수정합니다.

2. M=4 공유 디렉터리 Tier B 배수 교정 (P0-NEW-2): §4.4(p.11)와 §5(p.12)의 "9.58× to 6.47 KiB/op" 및 "9.58 to 12.02x"를 52.66 / 6.47 = 8.139× 기준 8.14×로 교정(또는 원시 M=4 로그의 실제 기준치가 61.98 KiB/op였다면 해당 수치를 본문에 정확히 병기)합니다.

3. Table 9 시각적 렌더링 및 LaTeX 소스 최종 확인 (P0-1 조건부 해소): 로컬에서 .tex 원문의 Table 9 4개 행이 정확히 (TPS, P99) 순(71.85 & 42.05, 111.94 & 46.53, 33.60 & 110.32, 30.69 & 74.55)인지 확인하고, pdftotext -layout -f 10 -l 10에서도 열 병합·역전이 발생하지 않도록 \cmidrule(lr){2-3}\cmidrule(lr){4-7} 추가 또는 2단 표(table*) 승격을 적용합니다.

4. 잔여 P1 문구 정리 및 빌드 재검증: §4.2(p.9)의 "discussed in §5"를 "evaluated below"로 수정하고, §4(p.8)의 "three meta_ext struct_ops policies" 문구를 6종 정책 체계와 정렬한 뒤, check_style.py = 0, Overfull hbox = 0, 본문 12쪽 이내(Page 13 References 시작)를 최종 재확인하여 커밋 v3.4.1로 태그하십시오.

위 4단계(예상 소요 10~15분)를 완료하면 커밋 v3.4.1은 로컬 수정 가능 P0 블로커 0건이 확정되며, RPi5 단일 장비 기준으로는 SOSP '27 본선 심사와 아티팩트 평가에 제출할 수 있는 Solid Accept(4.0 / 5.0) 수준의 완결본이 됩니다.




Gemini가 보고서에 사용한 소스
  

  SOSP 2026 Call for Papers - acm sigops

  SOSP 2025 Call for Papers - acm sigops

  Artifact Evaluation

  Artifact Evaluation Process

  Google: sys-kernel/csql-kernel-6_6, sys-kernel/lakitu-kernel-6

  io_uring/rw.c - pub/scm/linux/kernel/git/gregkh/gregkh - Git at Google

  io_uring/rw.c · v6.1 · BayLibre / Linux - GitLab




Gemini가 읽었지만 사용하지 않은 소스
  Camera-ready Instructions for Authors - SOSP 2026

  Call for Artifacts

  OSDI '26 Requirements for Authors - USENIX

  Participating in the SOSP 2021 Artifact Evaluation Committee

  SOSP 2026 Call for Workshops

  SOSP 2025: The 31st Symposium on Operating Systems Principles

  GitHub - sunggonkim/Warewell · GitHub

  raw.githubusercontent.com

  cancel.c « io_uring - linux-rng - Development tree for the kernel

  io_uring/cancel.c - Linux v7.4-rc7 - /

  io_uring/cancel.c - pub/scm/linux/kernel/git/libata/linux - Git at Google

  [PATCHSET v2 0/8] Add io_uring futex/futexv support

  Diff - kernel/common - Git at Google - Android GoogleSource

  Уязвимость CVE-2026-99796 в Red Hat CVE - exploitDog

  cancel.c source code [linux/io_uring/cancel.c] - Codebrowser

  CVSS score 5-6 vulnerabilities - CVEs - page 1 - Feedly

  Latest Microsoft Vulnerabilities - Feedly

  I/O Polling: HIPRI, IOPOLL, and NOWAIT - Linux Kernel Internals

  Re: [PATCH v8 03/10] fs: Initial atomic write support

  O_DONTCACHE実装に向けた調査

  [PATCH RFC 00/11] mm/filemap: split out folio wait and VFS code




생각
