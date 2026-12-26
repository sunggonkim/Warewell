1


---

## §11. `v2.2-FORENSIC-FIX`: 냉정 포렌식 감사 적발 5대 폭탄 및 즉시 해결 계획 (2026-12-26 23:00)

외부 포렌식 감사 및 RPi 5 현장 확인으로 다음 **5대 치명적 결함**이 100% 사실로 확인되었으며, 아래 순서대로 즉시 수정·재측정합니다:

| 폭탄 | 현장 포렌식 확인 결과 | 즉시 해결 처방 |
| :--- | :--- | :--- |
| **① `#5` vs `#8` 커널 불일치** | 현재 부팅 커널 = `#8` (`CONFIG_PROVE_LOCKING=y`), `/boot/firmware/kernel_meta_ext.img` = `#5` (`fs/read_write.c` 재진입 가드 및 `meta_ext.h` RCU 가드 미반영) | `#8` 최신 소스 + `io_kiocb` 256 B union 패치로 **`CONFIG_PROVE_LOCKING=n` 프로덕션 커널 `#9`** 재빌드·설치·부팅 후 모든 벤치마크 재측정 |
| **② `J8` `4× dm-thin` 루프백 이중 캐싱** | `run_v2_dmthin_and_etcd.py:165`가 `losetup -f --show` (buffered loop) 사용 → `268.92 MiB (7.65×)` 및 `22.60 TPS`는 이중 캐싱+3중 저널링 아티팩트! | 논문에서 `7.65×`/`22.60 TPS` 즉시 제거! `losetup --direct-io=on`으로 호스트 페이지 캐시를 배제해 `4×32 MiB ≈ 128 MiB (~4×)` 정직 검증 (단, 최종 Raw 파티션은 2차 물리 디스크 필요 명시) |
| **③ `J6` Tier A `G_coal` `-17.4%`** | `160 ops` 단기 실행 + `mballoc`/공유 부모 디렉터리 미정렬로 `-17.4%` (`≥ 40%` 미달을 PASS 표기) | `M=4 × 1,000+ ops` 공유 `G_coal` 디렉터리 + `mballoc` 재측정 후, 실측치 그대로 정직 보고 (달성 불가 시 `≥ 40%` 기준 미달로 정직 표기) |
| **④ `J3` `io_kiocb` SLUB 320 B 팽창 + `J4` `Btrfs` 0.95×** | `/proc/slabinfo`: `io_kiocb objsize = 320 B` (`256 → 320 B`, +25% 슬랩 팽창!); `Btrfs` `0.95×` TPS (`≥ 1.5×` 미달) | `union { dmabuf_map; meta_timer; }`로 **`sizeof(io_kiocb) == 256 B` (`objsize == 256 B`, 0% 팽창)** 복구 확인; `Btrfs` 퇴보는 미달(FAIL/한계)로 정직 명시 |
| **⑤ `J2`/`J3`/`J5`/`J7`/`J10` 스모크 수준 커버리지** | `J2` `copy_up=1`, `J3` 경로 opcode/SQPOLL/1,000× cancel 누락, `J5` 0.655 s microSD, `J7` 단발 20 s, `J10` etcd 25 Hz만 실행 | `#9` 프로덕션 커널 부팅 직후: `J2` 500× `copy_up` 폭주, `J3` 5종 경로 opcode + `SQPOLL` + 1,000× cancel, `J5` `zram`/`brd` RAM 블록 디바이스 `N=64` 고-IOPS(30 s) + `tmpfs` 재측정, `J7` **`n=3` 인터리빙 × 60 s (95% CI)** 파레토, `J10` `etcd 3.5.16` **5/25/50 Hz 스윕** 완수 |



# **meta\_ext (v2.1-LOCKED) 심층 평가 및 SOSP 베스트 페이퍼 도약 로드맵**

**현재 상태 판정: SOSP 베스트 페이퍼(Best Paper Award) 기준에는 명백히 미달하며, 현행 원고·커널 패치·원시 데이터 그대로 SOSP에 투고할 경우 Reject 또는 Weak Reject 위험이 높다.** 반면 연구가 정식화한 문제의식(Shared-Metadata Isolation Trilemma)과 핵심 아키텍처 원리(0-Lock 선행 입구 제어와 교차-컨텍스트 인과 과금의 분리, 그리고 BPF\_MAP\_TYPE\_STRUCT\_OPS 결합)는 **SOSP/OSDI급 원석**에 해당한다1. 특히 2026년 12월 릴리스된 메인라인 Linux 7.4의 최신 blk-iocost flushiops 패치조차 공유 저널(jbd2)의 루트 cgroup 실행 장벽을 넘지 못함을 실증하고, 데이터 BIO가 없는 ZeroXattr 폭주에서 io.max wiops=4가 사실상 무력화(156.87 vs 158.33 TPS)되는 반면 meta\_ext가 475.53 TPS(3.03×)를 회복한 결과는 문제의 실재성을 강하게 뒷받침한다1.  
그럼에도 현 버전이 SOSP 베스트 페이퍼 반열에 오르지 못하는 원인은 **세 가지 구조적 단층**에 있다. 첫째, 커널 패치와 eBPF 정책 내부에 SOSP 프로그램 위원회(PC)와 아티팩트 평가(AE) 단계에서 즉시 적발될 구현·설계 결함 8건(Critical 5, High 3)이 잠복해 있다2. 대표적으로 admit()에서 선차감한 임시(provisional) 토큰을 charge\_dirty()에서 상계·환급하지 않아 1.5×–10.9× 과다 과금이 발생하면서 표준 혼합 워크로드(J7)에서 meta\_ext 정책이 오히려 리눅스 기본 io.max에 파레토 열위(Pareto-dominated)를 당하는 결함7, F2FS 체크포인트 버전 증가 시점 오류로 bg\_committed\_bytes \= 0(정산 적중률 0%)이 된 결함2, j\_list\_lock 보유 상태에서 BPF 해시맵 락을 호출하는 락-프리 주장 위반2, 멀티코어 동시성 레이스와 다중 블록 디바이스 충돌, cgroup 슬롯 영구 누수 등이다2. 둘째, v2.0과 v2.1 빌드 실험 로그가 한 논문에 혼재되어 **논문 주장·도표·16종 원시 JSON 간 직접 모순 6건**이 존재한다1. 셋째, 학술적 천장(Best Paper Gap)이다. 단일 라즈베리파이 5 소비자용 microSD 카드에 국한된 평가(독립 서버/NVMe 검증 부재), 정적 rate\_bps 토큰 버킷에 불리언 플래그 3개만 바꾼 수준의 얕은 eBPF 정책 다양성, Btrfs의 성능 역행(0.92×–0.95×), 그리고 "교차-컨텍스트 과금이 실제로 필수인가"를 입증하는 핵심 절제 실험(ablation) 누락이 본 연구를 "잘 만든 엣지 엔지니어링 논문"에 가두고 있다1.  
본 보고서는 논문 서식이나 문체 문제는 배제하고 오직 연구의 본질적 가치에 집중하여, **SOSP 베스트 페이퍼 기준 대비 정밀 진단 → 커널·eBPF 코드 및 16종 원시 JSON 교차 포렌식 감사 → 6대 영역별 개선 방법과 정량 확인법 → 8주 상세 실행 계획**을 제시한다.

## **1\. SOSP 베스트 페이퍼 기준 대비 논문 가치 심층 진단**

최근 SOSP 및 OSDI 베스트 페이퍼 수상작들은 단순한 성능 배수(예: 3× 향상)를 넘어, **(1) OS 핵심 추상화·인터페이스의 근본적 재설계, (2) 단순 튜닝 노브로 대체 불가능한 프로그래밍 가능성(expressiveness)의 실증, (3) 프로덕션·서버급 하드웨어와 이질적 대형 앱에서의 보편성, (4) 빈틈없는 커널 안전성 검증과 완전 재현 아티팩트**라는 4대 기준을 동시에 만족한다10. 특히 meta\_ext와 직계 계보를 공유하는 eBPF 커널 확장 연구인 cache\_ext(SOSP '25 채택, ACM ToCS '26 초청) 및 bpf\_fault(SOSP '26 베스트 페이퍼·최우수 아티팩트 동시 수상)와 대조하면 meta\_ext의 현재 위치와 부족한 고리가 명확히 드러난다14.

| SOSP 베스트 페이퍼 평가 축 | 최근 수상작·선도작 기준 (bpf\_fault SOSP '26, CortenMM/Copier SOSP '25, LazyLog/OZZ SOSP '24, XRP OSDI '22, cache\_ext SOSP '25) | meta\_ext (v2.1-LOCKED) 현재 수준 | 격차 심각도 및 핵심 진단 |
| :---- | :---- | :---- | :---- |
| **문제의 근본성과 보편성** | OS 핵심 추상화 병목 해체 (bpf\_fault 커스텀 페이지 폴트, CortenMM 60년 VMA/페이지테이블 이중 추상화 통합, Copier OS 1급 비동기 메모리 복사)11 | **높음(핵심 자산)**: 공유 파일시스템 메타데이터 격리 트릴레마는 클라우드·엣지 컨테이너 모두에 실재하며 Linux 7.4 flushiops도 미해결1 | **낮음(확장 필요)**: 엣지 microSD 내구성에 좁혀진 프레이밍을 데이터센터·클라우드·엣지 범용 메타데이터 제어 평면으로 확장 필요 |
| **eBPF struct\_ops 정당성** | bpf\_fault: VM 스냅샷·동적 링커·Java GC·메모리 디버거 4개 이질적 시스템 구현14; cache\_ext: LHD·S3-FIFO·MGLRU·LFU 등 8개 상이한 정책 구현16 | **취약**: 3개 정책(TailGuard, WearBudget, ElasticFair)이 모두 동일한 정적 rate\_bps 토큰 버킷의 변형(사실상 플래그 3개 차이)2 | **치명적(최대 장벽)**: "cgroup v2 io.meta.max \+ prio \+ rpo\_ms 파일 3개면 충분하지 않은가?"라는 PC 공격에 무방비 |
| **하드웨어·스케일 보편성** | 서버급 멀티코어·NVMe·대용량 RAM 실측 (bpf\_fault·cache\_ext CloudLab c6525-25g 16코어/128GB, XRP 고속 NVMe)15 | **취약**: 4코어 RPi 5 \+ 단일 256 GiB microSD(flushiops=218) 1대만 실측. Gate J9(NVMe) 미수행, dm-thin은 loop 백킹1 | **치명적**: 저속 SD 카드 FTL 특이 현상인지, NVMe·멀티코어·다중 디스크에서도 성립하는지 실험 근거 부재 |
| **커널 무결성 및 4-FS 깊이** | CortenMM 형식 검증, OZZ 커널 동시성 버그 발굴, bpf\_fault LPC '26 메인테이너 호응 및 Distinguished Artifact11 | **결함 다수**: lockdep 검증은 긍정적이나 이중 과금, F2FS 정산 0%, Btrfs 역행, j\_list\_lock 내 해시 락, 멀티코어 레이스, syncfs/ovl\_setattr 우회 존재2 | **치명적**: 현 패치 상태로는 리눅스 업스트림 논의 및 SOSP 아티팩트 평가 통과 불가 |
| **실험 엄밀성 및 인과 입증** | 다회 반복 통계, 정교한 절제 실험, 프로덕션 트레이스 및 대형 앱(Firecracker, Chrome, OpenJDK, WiredTiger, LevelDB)15 | **미흡**: 대다수 실험 n=1 단일 실행(비보호 기준 변동폭 1.69×), v2.0/v2.1 로그 혼재, 핵심 절제 실험(교차 과금 유무, G\_coal 단독 효과) 누락2 | **높음**: 다회 반복 통계와 핵심 절제 실험 없이는 인과 메커니즘 주장 방어 곤란 |

비판에 앞서 반드시 보존·강화해야 할 본 연구의 **진짜 학술적 자산**은 세 가지다. 첫째, **트릴레마 정식화와 제어-관측 평면 분리 원리**가 매우 명쾌하다. 기존 Split-Level I/O(SOSP '15)가 ext4 내부 블록 요청에 원인 태그를 전파해 블록 스케줄러에서 제어하려 했다면1, meta\_ext는 제어 지점(actuation)을 락 획득 *이전*의 VFS·OverlayFS·io\_uring·페이지 폴트 진입부로 끌어올리고, 파일시스템 저널·체크포인트·kworker 내부에서는 오직 비차단 인과 관측(observation)만 수행하도록 분리했다1. 이는 BPF\_LSM이나 jbd2 내부 스로틀링이 초래하는 락 우선순위 역전을 구조적으로 피하는 우아한 해법이다1.  
둘째, **Linux 7.4 blk-iocost flushiops의 한계 실증**과 **0-byte ZeroXattr 반증 실험**은 시의성과 설득력이 모두 높다1. 2026년 하반기 메인라인에 도입된 flushiops는 블록 계층에서 REQ\_PREFLUSH/REQ\_FUA 비용을 계산하지만, 공유 저널(jbd2)이 루트 cgroup에서 플러시를 발행하기 때문에 실측 보정(flushiops=218)을 적용해도 SQLite가 135.79 TPS에 그친다는 데이터는 강렬하다2. 또한 ZeroXattr 폭주에서 데이터 BIO가 전혀 없어 io.max wiops=4가 사실상 무력화(156.87 vs 158.33 TPS, 195.1 vs 195.4 ops/s)되는 반면 meta\_ext가 475.53 TPS(3.03×)를 회복한 실측은 블록 계층 제어의 구조적 맹점을 선명하게 보여준다1. 셋째, dm-log-writes 기반 1,000회 적대적 휘발성 캐시 부분집합 리플레이 검증과 CONFIG\_PROVE\_LOCKING=y \+ PROVE\_RCU=y 토처에서 실제 커널 버그 2건을 포착·수정한 실증 태도 역시 SOSP 시스템 연구가 높이 평가하는 강점이다1.

## **2\. 커널·eBPF 소스 코드 및 16종 원시 JSON 교차 포렌식 감사**

논문 전문, 34개 수정 파일 커널 패치(meta\_ext\_linux74.patch), 코어 파일(meta\_ext.h, meta\_ext.c), 3종 BPF 정책 및 공용 헬퍼, 그리고 16종 원시 JSON 전체를 전수 대조한 결과, 구현·설계 결함 8건(Critical 5, High 3)과 **논문-코드-데이터 모순 6건**을 확인했다1.

### **결함 1 (Critical): 미환급 임시 차감(Double-Debiting)으로 인한 1.5×–10.9× 과다 과금과 J7 파레토 패배**

3종 BPF 정책(bpf\_tailguard.bpf.c, bpf\_wearbudget.bpf.c, bpf\_elasticfair.bpf.c)은 admit() 단계에서 calc\_provisional(mctx)로 st-\>tokens를 선차감한다(SYNC\_BARRIER 12 KiB, CREATE/UNLINK/RENAME 8 KiB, 기타 4 KiB)2. 이에 따라 AtomicJSON 1사이클(4회 admit: open, fsync(file), rename, fsync(dir))당 40 KiB가 즉시 차감된다7. 문제는 이후 common\_charge\_dirty()가 실제 더티 메타데이터(bytes)를 st-\>tokens에서 **다시 전액 차감**하고, META\_FL\_HOME\_WB 체크포인트 쓰기백도 추가 차감하며, tx\_settle\_cb()에서 share \> d 잔여분까지 차감하면서도 **선차감한 40 KiB를 단 한 번도 환급·상계하지 않는다는 점**이다2.  
그 결과 실제 물리 메타데이터 비용 대비 1.5×에서 최대 10.9×의 유령 과금이 발생한다. exp\_meta\_ext\_v2\_hardening.json의 delalloc\_4000(4,000 × 8 KiB 버퍼 쓰기, admit\_calls \= 4,000, delayed\_calls \= 3,986)을 산출해 보면, 실제 저널 커밋은 3.53 MB(홈 쓰기백 2.29 MB 포함 시 5.82 MB)에 불과한데 4,000회 open(O\_CREAT) 임시 차감(8 KiB × 4,000 \= 32.77 MB)이 상계 없이 누적되어 총 38.59 MB(저널 커밋 대비 10.93×, 홈 쓰기백 포함 대비 6.63×)가 토큰에서 차감되며 49.69초 동안 강제 슬립했다2. 이 버그의 가장 치명적인 여파는 exp\_meta\_ext\_v2\_j7\_j10.json(J7 파레토 실험, 350 KiB/s 동일 한도)에 그대로 드러난다2.  
![][image1]  
위 비교에서 확인되듯, 동일한 350 KiB/s 배경 한도 조건에서 meta\_ext\_tailguard\_350K(519.55 TPS, 5.75 bg ops/s)와 meta\_ext\_wearbudget\_A\_350K(528.55 TPS, 5.25 bg ops/s)는 io.max wiops=4(518.42 TPS, 8.10 bg ops/s)와 전경 TPS가 사실상 동등하면서도 배경 처리량은 29.0%–35.2% 적다7. 심지어 meta\_ext\_elasticfair\_350K(424.42 TPS, 18.05 bg ops/s)는 기본 io.max wiops=10(446.36 TPS, 20.15 bg ops/s)에 전경·배경 **양쪽 모두 밀리는 엄격 열위(strictly dominated)** 상태다7. 원인은 명확하다. AtomicJSON 1건의 실제 메타데이터 비용은 약 62–80 KiB인데, 미환급 임시 차감 40 KiB가 더해져 실효 122.8–155.6 KiB/op로 과잉 과금되었기 때문이다7. 반대로 ZeroXattr에서는 데이터 BIO가 없어 io.max wiops=4가 작동하지 않는 반면 meta\_ext만 3.03× 격리에 성공하므로2, **아키텍처의 본질적 필연성은 확고하지만 현재 BPF 과금 버그가 혼합 워크로드 파레토 효율을 스스로 훼손하고 있음**이 드러난다.

### **결함 2 (Critical): F2FS 교차-컨텍스트 커밋 정산 0% 실패 및 Btrfs CoW 역행**

4대 파일시스템 일반화(Table 9, exp\_meta\_ext\_g5\_4fs.json)의 원시 JSON을 해부하면 중대한 구현 결함이 포착된다. F2FS에서 meta\_ext\_tailguard는 SQLite TPS를 6.13×(35.00 → 214.64 TPS) 끌어올렸고 commits\_captured \= 4,171, bg\_dirty\_bytes \= 1,470,464 B를 기록했지만, bg\_committed\_bytes는 정확히 0이다2. 커널 패치에서 정확한 원인이 확인된다. fs/f2fs/node.c:495의 set\_node\_addr()은 체크포인트 이전 버전 V(cur\_cp\_version(F2FS\_CKPT(sbi)))로 meta\_ext\_charge\_dirty()를 기록하는 반면, fs/f2fs/checkpoint.c:2020의 f2fs\_write\_checkpoint()는 내부 do\_checkpoint()가 ckpt-\>checkpoint\_ver를 V+1로 증가시킨 **직후**에 meta\_ext\_charge\_commit()을 호출한다6. 결과적으로 BPF common\_charge\_commit()에서 slot-\>tx\_seq \!= tx\_seq(V ≠ V+1)가 100% 발생하여 **단 한 건의 F2FS 체크포인트도 테넌트에게 정산되지 않았다**2. 게다가 F2FS 어댑터는 커밋 바이트를 실제 기록량이 아닌 1개 세그먼트(blocks\_per\_seg \* blocksize)로 고정했고, fs/f2fs/gc.c:1968의 GC 과금은 원인 테넌트 대신 루트(cgid \= 1)에 하드코딩했으며, F2FS fsync 고속 경로인 롤포워드 노드 쓰기(f2fs\_fsync\_node\_pages())는 계측하지 않았다6.  
이는 논문 핵심 기여를 겨냥하는 날카로운 반론을 유발한다. **"F2FS에서 bg\_committed\_bytes \= 0인데도 6.13× 성능 향상이 나왔다면, 사실상 교차-컨텍스트 커밋 정산 없이 VFS 선행 스로틀링만으로 성능 이득의 대부분이 나온 것 아닌가?"** 이 반론을 절제 실험으로 정면 돌파하지 못하면 SOSP PC는 3-평면 교차-컨텍스트 과금의 필요성에 근본적 의문을 제기할 수밖에 없다.  
![][image2]  
Btrfs 역시 두 가지 구조적 원인으로 성능이 역행했다(exp\_meta\_ext\_g5\_4fs.json 29.79 → 27.48 TPS, P99 68.66 → 105.58 ms; j4\_btrfs 28.11 → 26.84 TPS, bg\_ops 222 → 212\)2. 첫째, btrfs\_commit\_transaction() 패치가 cur\_trans-\>delayed\_refs.num\_heads \* nodesize로 커밋 비용을 추정했으나, 이미 앞선 btrfs\_run\_delayed\_refs()가 지연 참조를 비워 num\_heads가 0이 된 뒤 호출되므로 매번 하한값인 1 × nodesize(16 KiB)만 정산되었다(bg\_dirty 6.58 MiB 대비 bg\_committed 0.35 MiB, 정산율 5.3%)6. 둘째, AtomicJSON의 rename() \+ fsync(dir)는 Btrfs의 고속 tree-log를 벗어나 전역 CoW 커밋(btrfs\_commit\_transaction, trans\_lock 직렬화)을 강제하므로, 배경 컨테이너가 20초간 212회 rename을 수행할 때마다 SQLite WAL이 직렬화 장벽에 걸린다1.

### **결함 3 (Critical): HOME\_WB의 "100% 락-프리 O(1) 배열" 주장 위반 및 4,096 슬롯 영구 누수**

논문 §3.3과 meta\_ext\_slot\_helpers.h 주석은 \_\_jbd2\_journal\_remove\_checkpoint()가 j\_list\_lock을 잡은 상태에서도 락 없는 O(1) BPF\_MAP\_TYPE\_ARRAY 인덱싱만 수행한다고 서술한다1. 그러나 실제 실행 경로(fs/jbd2/checkpoint.c:619 → meta\_ext\_slot\_helpers.h:169)는 u16 slot을 u64 cgid로 역변환한 뒤 common\_charge\_dirty()를 호출하고, 이 함수는 **즉시 resolve\_or\_alloc\_slot(cgid)를 실행해 BPF\_MAP\_TYPE\_HASH(cgid\_to\_slot\_map)를 조회하며 미등록 시 bpf\_map\_update\_elem()까지 호출**한다2. BPF 해시맵 갱신은 버킷별 raw\_spin\_lock\_irqsave를 획득하므로 j\_list\_lock → BPF hash bucket lock 중첩이 발생하며 "락-프리 O(1) 배열" 주장은 코드와 불일치한다.  
게다가 커널의 meta\_ext\_slot\_cgids\[4096\](개방 주소법 hash\_64, kernel/bpf/meta\_ext.c:37)와 BPF의 cgid\_to\_slot\_map/next\_slot(단조 증가 범프 할당자)은 서로 분리된 슬롯 ID 공간을 쓰며, **컨테이너 종료(cgroup\_rmdir) 시 슬롯 회수(reclamation) 로직이 전무**하다2. 장기 운영 컨테이너 노드에서 누적 생성 컨테이너가 약 4,024개(선형 프로빙 16회 한계 기준 시뮬레이션7)를 넘으면 신규 컨테이너는 영구히 슬롯 0을 받아 체크포인트 과금 및 정책 적용에서 조용히 이탈한다.

### **결함 4 (Critical): 멀티코어 BPF 데이터 레이스, 다중 디바이스 충돌, 계층적 cgroup v2 우회**

현 구현은 4코어 단일 디스크 환경에서만 테스트되었기에 서버급 멀티코어·다중 디바이스에서 즉각 문제를 일으키는 세 가지 동시성·모델링 결함을 안고 있다2. 첫째, meta\_ext\_slot\_helpers.h와 3종 BPF 정책에서 st-\>tokens, st-\>last\_refill\_ns, gst-\>dev\_tokens, gst-\>next\_slot, slot-\>tx\_seq, slot-\>nr\_entries가 bpf\_spin\_lock이나 원자적 CAS 없이 갱신된다2. 특히 resolve\_or\_alloc\_slot()에서 두 CPU가 동시에 신규 cgroup을 만나면 동일한 next \= gst-\>next\_slot \+ 1을 할당받아 서로 다른 두 컨테이너가 tenant\_state\_slots\[next\]를 공유·오염시키며, tx\_add\_cb()의 slot-\>nr\_entries 경쟁과 멀티스레드 컨테이너의 st-\>tokens \+= dt \* rate 중복 충전이 발생한다2.  
둘째, charge\_dirty()와 charge\_commit()은 dev\_id 인자를 받아놓고 본문에서 **한 번도 사용하지 않는다**2. 물리 디스크가 2개 이상 마운트된 서버(Gate J9 환경)에서는 각 ext4 저널의 t\_tid가 독립적으로 1, 2, 3...으로 증가하므로 tx\_ring\_map\[tx\_seq & 63\]에서 서로 다른 디바이스 트랜잭션이 정면 충돌하고 단일 global\_cfg\_map\[0\]/dev\_tokens가 오염된다. 셋째, meta\_ext\_current\_cgid()는 리프 cgroup\_id만 읽고 BPF admit()은 미등록 cgid를 즉시 return 0;으로 통과시키므로2, 컨테이너 내부나 systemd가 자식 cgroup을 하나만 생성해도 정책이 즉시 무력화된다.

### **결함 5 (Critical): io\_uring 이중 입구 제어, 개별 취소(ASYNC\_CANCEL) 미연동, 경로 우회**

io\_uring/io\_uring.c 패치(218 LOC)는 네 가지 결함을 포함한다6. 첫째, io\_issue\_sqe()가 \_\_io\_issue\_sqe() 호출 전후에 meta\_ext\_admit\_enter()/meta\_ext\_admit\_exit()를 감싸지 않았다6. 따라서 타이머 만료 후 io\_fsync()가 vfs\_fsync\_range()를 호출할 때 current-\>meta\_ext\_admitted\_depth \== 0이므로 **VFS 계층에서 한 번 더 토큰 차감과 동기 슬립이 발생해 io-wq 워커가 차단**되며6, O\_SYNC IORING\_OP\_WRITE가 ext4\_file\_write\_iter() → generic\_write\_sync() → vfs\_fsync\_range()로 진입할 경우 sb\_writers를 쥔 채 슬립하는 lockdep 위반 위험이 열린다. 둘째, 논문 §3.2는 \*"Ring teardown or ASYNC\_CANCEL synchronizes via an atomic\_cmpxchg cancel handshake"\*라 적었으나1, 패치는 링 종료(io\_ring\_ctx\_cancel)만 훅했을 뿐 io\_uring/cancel.c의 io\_try\_cancel()에는 훅이 없어 개별 IORING\_OP\_ASYNC\_CANCEL이 \-ENOENT로 실패한다6. 셋째, meta\_ext\_uring\_path\_sb()는 sqe-\>fd(dfd)나 경로를 무시하고 current-\>fs-\>pwd만 읽은 뒤 path\_put(\&pwd)로 마운트 참조까지 내려놓고 sb를 반환한다6. 프로세스가 chdir("/dev/shm")(tmpfs) 후 /var/tmp/x에 IORING\_OP\_OPENAT을 제출하면 s\_bdev \== NULL로 오판해 입구 제어를 우회할 수 있다. 넷째, 논문 §3.2는 \-EIOCBQUEUED 반환이라 기술했지만 실제 코드는 IOU\_ISSUE\_SKIP\_COMPLETE를 0으로 변환해 반환하며, meta\_uring\_timer\_cache 할당 실패 시 io-wq 비-NONBLOCK 경로에서 \_\_meta\_ext\_pre\_admit\_sleep()으로 워커 스레드를 직접 차단한다1.

### **결함 6 (High): Tier A G\_coal mballoc.c 죽은 코드(Dead Code) 및 M=4 교란 변수**

논문 §3.4는 \_\_ext4\_new\_inode()가 G\_coal을 선택하고 fs/ext4/mballoc.c가 데이터 익스텐트를 동일 그룹에 정렬한다고 설명한다1. 그러나 fs/ext4/ialloc.c:1103은 open(O\_CREAT) 도중 current-\>meta\_ext\_locality\_hint \= 0;으로 즉시 초기화하므로, 후속 write()나 kworker delalloc이 fs/ext4/mballoc.c:3016에 진입할 때 조건식은 **항상 거짓인 죽은 코드**다6. 반대로 기존 파일을 open(O\_CREAT)으로 열면 \_\_ext4\_new\_inode()가 실행되지 않아 meta\_ext\_locality\_hint가 task\_struct에 남아 무관한 후속 생성 호출로 누수된다6. 아울러 M=4 오픈루프 실험(j6\_openloop\_m4)에서는 Unprotected가 1.24초(129.0 ops/s, 62.0 KiB/op)인 반면 tierA\_m4\_gcoal은 14.96초(10.7 ops/s, 12.1× 지연, 51.23 KiB/op, \-17.4%)가 걸렸는데2, **동일 15 ms 선행 병합 페이싱 하에서 G\_coal ON vs G\_coal OFF 절제 비교가 빠져 있어** \-17.4% 절감이 G\_coal 덕분인지 단순 트랜잭션 시간 배칭 덕분인지 분리되지 않는다7.

### **결함 7 (High): Tier B Bounded-RPO 유휴 플러시 타이머 부재 및 비-ext4 무제한 우회**

Table 3은 Tier B가 ≤ rpo\_ms 롤백 상한을 보장한다고 명시한다1. 그러나 커널에 억제된 트랜잭션을 rpo\_ms 만료 시점에 커밋하는 **유휴 플러시 타이머(delayed\_work)가 없다**2. 작성자가 rpo\_ms \= 500 ms 창 안에서 마지막 fsync를 억제당한 뒤 유휴 상태가 되면, 실제 비휘발화 시점은 ext4 기본 commit=5초까지 밀려 계약 상한의 10배에 이른다. 더욱이 bpf\_wearbudget.bpf.c는 rpo\_suppress \== 1일 때 토큰 차감과 지연을 모두 생략하고 vfs\_fsync\_range()는 rpo\_suppressed 카운터를 올리지만, **XFS·F2FS·Btrfs나 ext4 data=writeback/nobarrier에서는 파일시스템이 플래그를 무시하고 전체 동기 fsync를 실행**하므로 결과적으로 지연 0·차감 0의 무제한 fsync 우회 구멍이 열린다2. ext4\_cross\_rename()(RENAME\_EXCHANGE)이 new.inode를 핀하지 않은 점과 ext4 fast\_commit 가드 누락도 보완 대상이다6.

### **결함 8 (High): VFS 및 OverlayFS 격리 우회 벡터**

비특권 컨테이너가 입구 제어를 우회해 공유 저널과 플래시를 포화시킬 수 있는 시스템 콜 경로들이 열려 있다6. 논문 참고문헌 \[6\](Houdini's Escape)을 인용하면서도 fs/sync.c의 syncfs()/sync()를 막지 않아 컨테이너 내부에서 전체 파티션 저널 플러시 DoS가 가능하다1. OverlayFS에서도 ovl\_open()만 계측하고 fs/overlayfs/inode.c의 ovl\_setattr()을 누락해, 하위 레이어 대용량 파일에 chmod/chown/utimensat만 호출해도 무제한 카피업(ovl\_copy\_up)이 발동한다6. 이 밖에도 filename\_rmdir(), file\_removexattr(), chmod\_common/chown\_common, do\_utimes()가 미계측 상태다6.

### **논문-코드-원시 JSON 간 직접 모순 6건 (아티팩트 평가 즉사 요인)**

v2.0 빌드에서 얻은 실험 결과에 v2.1 코드와 신규 J-게이트 실험을 덧붙이는 과정에서 아래 6건의 정합성 파손이 남아 있다1.

| ID | 모순 항목 | 논문 기재 내용 | 실제 코드 / 원시 JSON 진실 |
| :---- | :---- | :---- | :---- |
| **M1** | **WearBudget \> TailGuard 허위 원인** | §4.2: WearBudget이 비장벽 디렉터리 호출에 더 가벼운 임시 차감(4 KiB vs 8 KiB)을 써서 573.62 \> 495.64 TPS 달성1 | meta\_ext\_common.h: 3종 정책 모두 동일한 calc\_provisional()(DIR=8 KiB) 사용. G7 JSON은 v2.1 신규 카운터 5종이 누락된 **v2.0 빌드 로그**임2 |
| **M2** | **Btrfs 동일 논문 내 자기모순** | §4.3·Table 9(G5): 29.79 → 27.48 TPS(0.92×), P99 68.66 → 105.58 ms, \-15.6% 쓰기, *"unhooked btrfs\_sync\_log"* 때문이라 서술1 | §5·종합보고서 §3.3(J4): *"btrfs\_sync\_log 계측(796 settlements)... \-16.4% 쓰기... 0.95× TPS"* (28.11 → 26.84)로 직접 충돌1 |
| **M3** | **G1 tmpfs 13.7 ns vs FAIL(-2.00%)** | §4.1: 5회×50,000 사이클 \-0.17%, \+13.7 ns/call, 120,001+ tmpfs\_bypassed 주장1 | exp\_meta\_ext\_g1\_g2.json: 40,000 ops 단일 실행, **\-2.004%, pass: false**, \+74.2 ns/call, 120,001 \= 3×40,000 \+ 1\. 미수록 5×50k 결과와 FAIL 로그 카운터 혼용2 |
| **M4** | **G6 io\_uring 비차단 주장 불일치** | §3.2·§4.1: Detached soft-hrtimer로 io\_uring 비차단 지연 주장1 | exp\_meta\_ext\_g6\_iouring.json: delta\_io\_uring\_deferred: 0이면서 avg\_enter\_us가 751.8 → 50,552.9 µs(67×)로 블로킹됨(v2.0 로그)2 |
| **M5** | **LOC·도표·아티팩트 수량 불일치** | Fig 4 하단 798 LOC, Table 2 정책 218/241/204 LOC, Table 5 etcd (meta\_ext-user suite), J12 18 logs1 | 실제 커널 1,384 LOC, v2.1 정책 파일 116/138/115 LOC(+공용 366 LOC), J10은 Linux 7.4 실구동 etcd, 종합보고서 원시 JSON은 16종(20 Hz·mount-tuning·5×50k tmpfs 누락)2 |
| **M6** | **42.0 KiB 메모리 및 journal\_head 표기** | 본문은 42.0 KiB 맵과 120 B journal\_head를 강조1 | tx\_ring\_map은 64 × 664 B \= 41.50 KiB이며 전체 정적 배열+슬롯 테이블은 **649.5 KiB**(+해시맵 오버헤드). 코드 주석은 \== 128 B로 오기2 |

## **3\. SOSP 베스트 페이퍼 도약을 위한 6대 개선 방법 및 확인법**

단순 결함 패치만으로는 FAST/EuroSys 채택 수준에 그친다. SOSP 베스트 페이퍼를 겨냥하려면 **(1) 커널·eBPF 코어의 프로덕션 무결성 완성(v3.0 전환), (2) struct\_ops의 대체 불가능성을 실증하는 폐루프·다목적 정책군(5종) 구축, (3) 멀티코어 NVMe 서버 \+ 엣지 microSD 이종 하드웨어 및 4대 절제 실험 완비**가 동시에 이루어져야 한다. 아래 청사진은 현재 v2.1의 6대 결함 지점이 v3.0 아키텍처로 어떻게 전환되는지를 3개 커널 평면에 걸쳐 대응시킨다.  
![][image3]

### **개선 1: 미환급 이중 과금 제거 — 임시 차감 정산(Provisional Reconciliation)**

**개선 방법:** meta\_tenant\_state에 미정산 임시 차감 계좌 prov\_outstanding을 신설한다. admit()에서 임시 비용 ![][image4]를 st-\>tokens에서 선차감할 때 prov\_outstanding에 ![][image4]를 누적(상한 burst\_bytes 클램핑)하고, 후속 charge\_dirty()가 실제 더티 메타데이터 ![][image5]를 보고하면 먼저 prov\_outstanding에서 상계한 뒤 차액만 토큰에서 차감한다.  
![][image6]  
만약 admit() 이후 실제 더티가 발생하지 않는 경로(에러 반환, 캐시 히트 open, 변경 없는 fsync)에서 prov\_outstanding이 잔류하면, charge\_commit() 완료 시점 또는 경과 시간(예: 100 ms 감쇠)으로 자동 소멸·환급되도록 설계해 delalloc\_4000 같은 저-메타데이터 생성 워크로드에서의 과잉 차감을 막는다. 아울러 저널 쓰기와 홈 쓰기백(HOME\_WB)의 합산 기준을 정책별로 명문화하고, 전 실험(G7·J7·G8)을 동일 v3.0 바이너리로 재측정한다.  
**확인법 및 Pass 기준:**

> 1. delalloc\_4000(4,000 × 8 KiB, fsync=0) 실행 후 BPF 맵의 total\_tokens\_debited / (committed\_bytes \+ ckpt\_home\_bytes) 비율을 검증한다. 기존 6.63×(저널 기준 10.93×)에서 **0.95×–1.15×** 범위로 수렴해야 통과한다7.  
> 2. J7 파레토 실험(20 s 및 45 s, 350 KiB/s 동일 한도, n=5 반복)을 재실행한다. AtomicJSON 80 KiB/op·MQTTSpool 64 KiB/op 기준 모델 예측상 배경 처리량은 약 9.85 ops/s까지 회복 가능하며7, 실측에서 TailGuard·WearBudget-A가 io.max wiops=4(518.42 TPS, 8.10 ops/s) 대비 동등 이상 SQLite TPS(≥515 TPS)와 더 높은 배경 처리량(≥9.0 ops/s)을 달성하고, ElasticFair가 io.max wiops=10(446.36 TPS, 20.15 ops/s)을 두 지표 모두에서 엄격 지배(TPS ≥460, Bg ≥22 ops/s)해야 통과한다.

### **개선 2: 단일 회수형 cgroup 슬롯, 계층적 상속, 멀티코어 락-프리 집계, 다중 디바이스 격리**

**개선 방법:** 커널의 meta\_ext\_slot\_cgids\[4096\]와 BPF의 cgid\_to\_slot\_map 이중 테이블을 폐기하고, 커널 코어(kernel/bpf/meta\_ext.c)에 프리리스트 기반 단일 슬롯 관리자(meta\_ext\_slot\_alloc/free)와 css\_released()(또는 cgroup\_rmdir) 수명주기 회수 훅을 둔다30. struct meta\_admit\_ctx와 charge\_dirty() 인자에 커널이 해석한 u16 cgroup\_slot을 직접 전달하면, \_\_jbd2\_journal\_remove\_checkpoint()가 j\_list\_lock 보유 상태에서 jh-\>b\_meta\_slots\[si\]로 곧장 BPF\_MAP\_TYPE\_ARRAY를 O(1) 색인하므로 해시맵 락 중첩이 완전히 사라진다2. 계층적 cgroup v2 탈옥을 막기 위해 커널 슬롯 할당 시 또는 bpf\_cgroup\_ancestor()로 부모 체인을 1회 워킹해 정책이 설정된 조상 슬롯을 상속·캐싱한다33.  
멀티코어 동시성 안전성을 위해서는 charge\_dirty()와 HOME\_WB의 바이트 누적을 BPF\_MAP\_TYPE\_PERCPU\_ARRAY에 비잠금으로 기록한 뒤 admit()/charge\_commit()에서 지연 집계(lazy fold)하여 락 중첩과 캐시라인 바운싱을 동시에 제거하며36, 토큰 버킷 갱신과 tx\_ring\_map 엔트리 삽입은 bpf\_spin\_lock 또는 64비트 CAS(\_\_sync\_val\_compare\_and\_swap)로 보호한다. 마지막으로 tx\_ring\_map 색인을 hash(dev\_id, tx\_seq) & (RING\_SIZE \- 1)로 변경해 슬롯에 (dev\_id, tx\_seq) 쌍을 저장하고, global\_cfg\_map/global\_state\_map을 디바이스별 배열(dev\_slot\[0..15\])로 분리한다.  
**확인법 및 Pass 기준:**

> 1. 10,000회 연속 mkdir /sys/fs/cgroup/ephemeral\_i → 파일 쓰기 → rmdir 반복 후 slot \== 0 실패 카운터 0건 및 종료 시 활성 슬롯 수 원복(누수 0)을 확인한다.  
> 2. 제한된 부모 cgroup 하위에 자식 cgroup(/bg\_parent/child\_escape)을 생성해 ZeroXattr 폭주를 실행하고, 자식 트래픽이 부모 할당량 내에 100% 포획되는지 확인한다.  
> 3. 16코어 이상 서버(또는 64스레드 오버구독)에서 2개 물리 블록 디바이스에 동시 jbd2 커밋을 돌리며 CONFIG\_PROVE\_LOCKING=y \+ KCSAN=y 경고 0건, ring\_overwrites \== 0, 교차 디바이스 tx\_seq 오정산 0건을 확인한다.

### **개선 3: 4대 파일시스템 완전 정산 (F2FS, Btrfs, XFS 및 ext4 G\_coal 수정)**

**개선 방법:** F2FS(fs/f2fs/)는 f2fs\_write\_checkpoint()에서 do\_checkpoint() 호출 *이전*에 cp\_ver \= cur\_cp\_version(F2FS\_CKPT(sbi))를 캡처하고 실제 플러시된 메타·노드 블록 수를 집계해 meta\_ext\_charge\_commit(..., cp\_ver, actual\_bytes, 1, META\_COMMIT\_CHECKPOINT)로 전달한다8. 추가로 f2fs\_do\_sync\_file()의 고속 경로(f2fs\_fsync\_node\_pages) 완료 시에도 META\_COMMIT\_JOURNAL을 보고하고, fs/f2fs/gc.c에서는 cgid \= 1 대신 마이그레이션 대상 페이지의 inode\_to\_wb(inode)-\>blkcg\_css-\>cgroup으로 원인을 귀속시킨다.  
Btrfs(fs/btrfs/)는 btrfs\_commit\_transaction()에서 btrfs\_run\_delayed\_refs() 실행 *이전*의 지연 참조·더티 익스텐트 바이트를 집계하고21, btrfs\_sync\_log()의 고정 16 \* nodesize 대신 실제 기록된 로그 페이지 수를 전달한다6. 또한 Btrfs에서 배경 rename() \+ fsync(dir)가 전역 trans\_lock CoW 커밋을 강제하는 현상을 제어하기 위해, ctx-\>fs\_magic \== BTRFS\_SUPER\_MAGIC일 때 정책이 배경 META\_OP\_RENAME\_LINK와 SYNC\_BARRIER에 CoW 커밋 가중치와 선행 배칭 창을 적용하도록 개선한다. XFS(fs/xfs/)는 xfs\_iomap kworker 경로에 meta\_ext\_wbc\_cgid 전파를 추가하고 xfsaild 테일 푸시 시 META\_FL\_HOME\_WB를 보고해 ext4 체크포인트와 대칭 구조를 갖춘다. 마지막으로 ext4 G\_coal은 struct ext4\_inode\_info에 1-bit 플래그(i\_meta\_coal\_group\_pinned)를 저장해 fs/ext4/mballoc.c가 kworker delalloc 시점에도 이를 읽도록 수정하고, lookup\_open()/filename\_create() 종료 시 current-\>meta\_ext\_locality\_hint \= 0을 무조건 초기화한다6.  
**확인법 및 Pass 기준:**

> 1. ext4, XFS, F2FS, Btrfs 4종 모두에서 0.7 ≤ (bg\_committed\_bytes / bg\_dirty\_bytes) ≤ 2.5(F2FS 0% 누락 완전 해소)와 함께 4종 모두 SQLite TPS 향상(목표 ≥1.8×, Btrfs 최소 ≥1.3× \+ 호스트 쓰기 ≥25% 절감) 및 P99 ≥40% 단축을 확인한다.  
> 2. M=4 오픈루프에서 (1) Unprotected, (2) 15 ms Coalescing(G\_coal OFF), (3) 15 ms Coalescing(G\_coal ON) 3군을 분리 측정해 G\_coal 단독 TBW 절감 효과와 지연 비용을 정량 보고한다.

### **개선 4: io\_uring, Tier B 유휴 RPO 워치독, VFS·OverlayFS 우회 경로 봉쇄**

**개선 방법:** io\_uring/io\_uring.c의 io\_issue\_sqe()에서 \_\_io\_issue\_sqe() 전후를 meta\_ext\_admit\_enter()/meta\_ext\_admit\_exit()로 감싸 vfs\_fsync\_range() 이중 입구 제어와 O\_SYNC IORING\_OP\_WRITE의 sb\_writers 보유 슬립 위험을 차단한다6. io\_uring/cancel.c의 io\_try\_cancel()에 meta\_ext\_uring\_cancel\_one(ctx, cd)를 연동해 개별 IORING\_OP\_ASYNC\_CANCEL을 atomic\_cmpxchg로 정확히 취소하고24, 경로 오피코드(OPENAT/UNLINKAT/RENAMEAT/MKDIRAT)는 cwd 대신 dfd(절대 경로 시 root)의 super\_block을 마운트 참조를 유지한 상태에서 해석한다. 타이머 슬랩 할당 실패 시에는 io-wq 슬립 대신 \-EAGAIN 재시도로 전환한다.  
Tier B Bounded-RPO는 vfs\_fsync\_range() 진입 시 대상 sb가 ext4 && data=ordered && BARRIER && \!FAST\_COMMIT 조건을 만족하지 못하면 META\_FL\_RPO\_UNSUPPORTED 플래그를 BPF 정책에 넘겨 비-ext4/안전 가드 미충족 마운트에서 토큰 차감이 생략되는 구멍을 막는다. 조건을 충족하는 ext4 슈퍼블록에는 struct delayed\_work s\_meta\_rpo\_work를 추가해 억제 발생 시 rpo\_ms 뒤 jbd2\_journal\_force\_commit(journal)을 예약함으로써 작성자 유휴 시에도 엄격한 ≤ rpo\_ms 상한을 강제한다. 아울러 ext4\_cross\_rename()에서 new.inode도 동일하게 jbd2\_journal\_inode\_ranged\_write()로 바인딩하고, ksys\_syncfs()/ksys\_sync(), filename\_rmdir(), file\_removexattr(), chmod\_common()/chown\_common(), do\_utimes(), 그리고 fs/overlayfs/inode.c ovl\_setattr() 진입부(락 전, \!ovl\_dentry\_upper)에 0-lock 선행 입구 제어를 추가한다6.  
**확인법 및 Pass 기준:**

> 1. io\_uring 혼합 링 테스트에서 admit\_calls \== submitted\_fsyncs(이중 입구 제어 0건), 지연 중 단일 SQE에 대한 IORING\_OP\_ASYNC\_CANCEL 100/100 \-ECANCELED 반환 및 KASAN=y UAF 0건, chdir("/dev/shm") 후 /var/tmp IORING\_OP\_OPENAT 정상 스로틀링을 확인한다.  
> 2. Tier B 유휴 RPO 검증으로 1회 억제된 AtomicJSON 쓰기 직후 sleep(10) 상태에서 600 ms 시점에 dm-flakey 전원을 차단해 rpo\_ms \= 500 조건에서 100/100 최신 파일 복구를 확인한다.  
> 3. 적대적 컨테이너 탈옥 스위트(syncfs 루프, OverlayFS chmod 카피업 폭주, rmdir·fremovexattr 폭주) 실행 중 전경 SQLite P99 \< 10 ms 유지를 확인한다.

### **개선 5: struct\_ops 당위성을 입증하는 폐루프·다목적 eBPF 정책군(5종) 구축**

**개선 방법:** SOSP 베스트 페이퍼 수준에서 "왜 단순 cgroup 노브가 아니라 BPF\_MAP\_TYPE\_STRUCT\_OPS인가?"에 답하려면, 커널 → BPF 피드백 ABI를 폐루프 제어로 확장해야 한다. charge\_commit()에 실제 커밋·플러시 소요 시간 u64 commit\_ns(jbd2 rs\_flushing \+ rs\_logging 또는 ktime\_get\_ns() 차이39)와 대기 핸들 수 u32 nr\_waiters를 추가하고, 선택적 on\_op\_complete(ctx, lat\_ns) 콜백으로 Prio-0 테넌트의 실제 fsync 지연을 정책에 전달한다. 이 단일 ABI 위에서 서로 근본적으로 다른 5종 정책을 구현한다.

> 1. **AutoTailGuard (무설정 폐루프 SLO AIMD/PI 제어기):** 운영자가 rate\_bps를 입력하지 않고 전경 목표 지연 T\_slo(예: microSD 8 ms, NVMe 0.5 ms)만 지정한다. commit\_ns나 전경 fsync 지연이 0.8 × T\_slo를 넘으면 배경 예산을 ×0.75 곱셈 감소시키고 0.5 × T\_slo 미만이면 슬로우스타트/덧셈 증가시킨다. 제어 모델 계산상 초기값 4.0 MiB/s에서 출발해 microSD(0.35 MiB/s, 10 ms/커밋)는 9커밋(약 90 ms), SATA SSD(8 MiB/s)는 4커밋(약 8 ms), PCIe Gen4 NVMe(200 MiB/s, 0.15 ms/커밋)는 18커밋(약 2.7 ms) 내에 자동 수렴하도록 설계한다7.  
> 2. **WearBudget-Adaptive (물리 DWPD 예산 \+ 동적 Tier A/B 전환):** 호스트 일일 쓰기 예산(예: 10 GiB/day)에 따라 저널·홈 쓰기백·F2FS GC를 실시간 차감하며, 예산 여유 시 strict POSIX(Tier A)를 유지하다 예산 압박 시 opt-in 컨테이너에 한해 유휴 워치독 기반 Bounded-RPO(Tier B)로 동적 전환한다.  
> 3. **HierFair-DRF (계층적 작업 보존 공정 공유):** cgroup v2 계층 가중치를 따라 유휴 대역폭을 즉각 재분배하면서도 io.max 전 구간을 파레토 지배한다.  
> 4. **AppAware-CompactionShield (단일 DB 내부 파일·스레드 역할 분리):** mctx-\>ino와 flags를 이용해 RocksDB·PostgreSQL 같은 단일 컨테이너 내부에서도 전경 WAL fsync(무지연)와 백그라운드 Compaction/Checkpoint 메타데이터(선행 병합)를 차별 제어해 cache\_ext의 GET-SCAN 응용 인지 정책에 상응하는 범용성을 보인다16.  
> 5. **SyncShield (Sync+Sync 부채널 및 멀티테넌트 DoS 완화):** USENIX Security '24 Sync+Sync1의 공유 저널 타이밍 부채널을 완화하기 위해 저신뢰 컨테이너의 fsync/syncfs 입구 지연을 버킷화·확률적 지터로 마스킹하는 소형 보안 정책(약 40–60 LOC)을 구현한다.

**확인법 및 Pass 기준:**

> 1. 동일한 AutoTailGuard BPF 바이너리를 수동 rate\_bps 설정 없이 microSD(RPi 5), SATA SSD, PCIe Gen4 NVMe 3종 하드웨어에 투입해 모두 전경 P99 SLO 준수와 100 ms 이내 수렴을 실측한다.  
> 2. 5종 정책 교차 평가표에서 각 정책이 고유 목적 함수(제로-튜닝 SLO, 일일 DWPD, 공정성, RocksDB YCSB-A P99, Sync+Sync 채널 비트율 감소)에서 나머지 정책 및 io.max/blk-iocost를 상회함을 정량 확인한다.

### **개선 6: 서버급 NVMe 평가(Gate J9), 4대 절제 실험, 통계적 엄밀성 및 장기 소크(Gate J11)**

**개선 방법:** 현재 모든 실측 데이터는 저자들의 단일 RPi 5 microSD 실험 로그에만 의존하고 있어 서버·NVMe 일반화 근거가 비어 있다1. CloudLab 서버(예: c6525-25g 16코어 AMD Rome \+ PCIe Gen4 NVMe17)에 Linux 7.4.0-meta\_ext v3.0을 배포하여, N=4, 16, 64, 256 컨테이너 환경에서 전경 PostgreSQL(pgbench TPC-B)·RocksDB(YCSB-A sync WAL)·고빈도 etcd 3.5(500–2,000 Hz Raft)와 실세계 노이지 이웃(**Linux 커널 tarball 언팩/빌드, Docker 이미지 풀/언팩, 16스레드 ZeroXattr, io\_uring FSYNC 폭주**)을 평가한다. dm-thin 비교는 loop 파일이 아닌 전용 물리 NVMe 파티션 위에서 수행해 페이지 캐시 팽창과 thin-pool 메타데이터 경합을 공정하게 분리하고, cache\_ext의 fio CPU 오버헤드 측정 방식16에 준하여 고속 NVMe mdtest/FXMark에서 no-op 정책 기준 CPU 오버헤드(\<1.5% 목표)를 측정한다.  
이와 함께 논문 핵심 기여의 인과성을 증명할 4대 절제 실험(Ablation)을 신설한다.

> 1. **Ablation A (교차-컨텍스트 과금의 필연성):** *Provisional-Only(VFS 선행 제어만)* vs *\+Causal-Dirty(kworker 포함)* vs *\+Causal-Commit(저널 정산)* vs *\+Home-WB*를 fsync=0 대량 delalloc 버스트와 호출당 메타데이터 비용이 100배 차이 나는 이질적 테넌트(4 KiB 소형 vs fallocate/대형 익스텐트 트리 분할)에서 비교해, 단순 VFS 횟수 제한이 실패하는 지점을 실증한다.  
> 2. **Ablation B (0-Lock 선행 입구 제어의 필연성):** 동일 지연을 meta\_ext(0-lock pre-admit) vs 포스트-엔트리(BPF\_LSM/ext4 핸들 보유 후 지연)에 인가하여, Figure 2(b)에 개념도로만 제시된 락 우선순위 역전과 SQLite P99 폭증을 실측 데이터로 증명한다1.  
> 3. **Ablation C (G\_coal 단독 효과 분리):** M=4 및 M=16 오픈루프에서 Unprotected vs 15 ms Coalescing(G\_coal OFF) vs 15 ms Coalescing(G\_coal ON) vs Tier B를 비교한다.  
> 4. **Ablation D (무중단 핫스왑 시계열):** 60초 시계열에서 20초·40초 시점 BPF\_LINK\_UPDATE 전환 시 SQLite P99 스파이크와 누락 admission이 0임을 시계열 그래프로 제시한다.

마지막으로, RPi 5 microSD의 높은 변동성(기존 비보호 SQLite 기준 111.11–188.28 TPS, 1.69× 편차7)을 통제하기 위해 모든 핵심 실험을 사전 blkdiscard/포맷 초기화 \+ 무작위 실행 순서 \+ n=5 반복으로 재측정해 중앙값과 95% 신뢰구간(또는 IQR)을 보고하고, Gate J11(12시간 Linux 7.4 연속 소크)과 4-FS xfstests \-g quick 회귀 테스트를 완주한다.  
**확인법 및 Pass 기준:**

> 1. NVMe 서버에서 보정된 blk-iocost(flushiops) 대비 meta\_ext가 전경 DB P99 지연을 2×–5× 단축하고 no-op CPU 오버헤드가 1.5% 미만임을 확인한다.  
> 2. Ablation A에서 Provisional-Only 대비 Cross-Context Charging이 이질적/delalloc 워크로드에서 ≥2× 격리 우위를, Ablation B에서 0-Lock이 Post-Entry 대비 우선순위 역전 제거를 실증해야 통과한다.  
> 3. 12시간 소크에서 메모리·슬롯 누수 0건, ring\_overwrites \== 0, xfstests \-g quick 신규 실패 0건을 확인한다.

## **4\. 8주 상세 실행 계획 및 단계별 Go/No-Go 게이트**

전체 개편은 의존성 순서에 따라 5개 Phase(총 8주)로 진행한다. 각 Phase의 정량적 Go/No-Go 게이트를 통과해야 다음 단계로 이동하며, 최종 논문 수치는 오직 Phase 3–4의 단일 v3.0 Git 커밋에서 자동 생성된 JSON만을 원천으로 사용한다.

| Phase 및 기간 | 핵심 목표 | 세부 실행 작업 | 정량적 Go/No-Go 검증 게이트 |
| :---- | :---- | :---- | :---- |
| **Phase 0 (1주차)** 결함 박멸 및 v3.0 코어 ABI 확정 | v2.1 구현 결함 8건 전량 제거 및 회계·동시성 기반 재구축 | 1\. 커널 단일 회수형 u16 슬롯 \+ css\_released 회수 \+ 계층적 cgroup 상속 (kernel/bpf/meta\_ext.c) 2\. charge\_dirty(u16 slot, u32 dev\_id, ...) 전환으로 j\_list\_lock 내 해시 락 제거 3\. prov\_outstanding 정산 \+ 퍼-CPU 비잠금 집계 \+ (dev\_id, tx\_seq) 링 분리 (meta\_ext\_slot\_helpers.h) 4\. io\_uring admit\_enter/exit, io\_try\_cancel, dfd 해석, \-EAGAIN 폴백 수정 5\. syncfs, rmdir, ovl\_setattr, fremovexattr, chmod/utimes 0-lock 훅 추가 6\. Tier B delayed\_work 유휴 RPO 워치독 \+ 비-ext4 가드 \+ ext4\_cross\_rename new.inode 핀 \+ G\_coal inode 플래그 수정 | **Gate V1:** • delalloc\_4000 과금 비율 0.95×–1.15× • 10,000 cgroup 생성/삭제 슬롯 누수 0 • io\_uring 이중 admit 0, ASYNC\_CANCEL 100/100 성공 • Tier B 유휴 600 ms 전원차단 100/100 복구 • PROVE\_LOCKING \+ KASAN \+ KCSAN 32스레드 토처 0 splat |
| **Phase 1 (2주차)** 4-FS 완전 정산 및 커널 회귀 검증 | F2FS·Btrfs·XFS 어댑터를 ext4 수준으로 끌어올리고 커널 무결성 입증 | 1\. F2FS cp\_ver 사전 캡처, 실제 커밋 블록 수 집계, f2fs\_fsync\_node\_pages 훅, gc.c inode-\>wb 귀속 2\. Btrfs btrfs\_run\_delayed\_refs 이전 메타데이터 집계, btrfs\_sync\_log 실제 페이지 집계, CoW rename 배칭 튜닝 3\. XFS xfsaild HOME\_WB 및 xfs\_iomap delalloc cgroup 전파 추가 4\. 4대 FS 모두 commit\_ns 측정·전달 구현 5\. 4-FS xfstests \-g quick 실행 | **Gate V2:** • F2FS bg\_committed\_bytes / bg\_dirty\_bytes ≥ 0.7 (0% 완전 해소) • Btrfs SQLite TPS 역행 탈피 (목표 ≥1.8×, 최소 ≥1.3× \+ 호스트 쓰기 ≥25% 절감) • 4-FS xfstests \-g quick 신규 실패 0건 |
| **Phase 2 (3–4주차)** SOSP급 eBPF 정책군(5종) 완성 | struct\_ops의 대체 불가능성을 실증하는 폐루프·다목적 정책 구축 | 1\. AutoTailGuard (제로-튜닝 SLO AIMD/PI 제어기) 2\. WearBudget-Adaptive (DWPD 예산 \+ 자동 Tier A/B 전환) 3\. HierFair-DRF (계층적 가중 공정 공유) 4\. AppAware-CompactionShield (RocksDB WAL vs Compaction 분리) 5\. SyncShield (Sync+Sync 부채널 완화 \+ syncfs DoS 방어) | **Gate V3:** • J7 파레토에서 meta\_ext 전 정책이 io.max 전 구간(wiops=4, 10, 20\) 엄격 지배 • AutoTailGuard 수동 rate\_bps 없이 microSD·NVMe 양쪽 100 ms 내 자동 수렴 • AppAware RocksDB YCSB-A P99 ≥50% 단축 목표 달성 • SyncShield Sync+Sync 누출률 ≥90% 차단 목표 달성 |
| **Phase 3 (5–6주차)** 이종 하드웨어 전수 재측정 및 4대 절제 실험 | CloudLab NVMe 서버(Gate J9) \+ RPi 5 v3.0 단일 빌드 재측정(n=5) \+ 12시간 소크(Gate J11) | 1\. **CloudLab 서버(16–32코어, PCIe Gen4 NVMe):** PostgreSQL, RocksDB, 고빈도 etcd, 커널 빌드/Docker 언팩, N=4..256 스케일링, Raw 파티션 dm-thin, FXMark/mdtest CPU 오버헤드 측정 2\. **RPi 5 microSD(단일 v3.0 빌드):** G1(5×50k tmpfs), G5(4-FS), G7/J7(45 s \+ 파레토 \+ ZeroXattr), 20 Hz, Docker, etcd, dm-log-writes(1,000회 \+ 유휴 RPO), 12시간 야간 소크 전수 재측정(n=5, blkdiscard 전처리 \+ 무작위 순서) 3\. **4대 절제 실험:** Ablation A(교차 과금 단계별), B(0-Lock vs Post-Entry), C(G\_coal 단독), D(실시간 핫스왑 시계열) | **Gate V4:** • NVMe 서버 blk-iocost(flushiops) 대비 meta\_ext 2×–5× P99 개선 • no-op CPU 오버헤드 \< 1.5% • Ablation A에서 교차 과금 ≥2× 격리 우위, Ablation B에서 0-Lock 우선순위 역전 제거 실측 • 12시간 소크 누수·경고 0건 |
| **Phase 4 (7–8주차)** 논문 개편 및 아티팩트 단일 원천 자동화 | v2.0 잔재 전량 폐기, SOSP Best Paper 내러티브 재구성, Distinguished Artifact 패키징 | 1\. 단일 v3.0 커밋 JSON만으로 전 표·그림 자동 생성 파이프라인 구축 (audit\_numbers.py에 Git SHA·JSON 스키마 버전 검증 강제) 2\. 논문을 "엣지 SD 카드 도구"에서 "Linux 멀티테넌트 메타데이터 확장 평면 (sched\_ext·cache\_ext·bpf\_fault와 나란한 OS 4대 BPF 확장 축)"으로 격상 3\. bpf\_fault 스타일17 CloudLab 원클릭 재현 스크립트(run\_all.sh \+ plot.sh) 및 전체 원시 데이터 패키지 점검 | **Gate V5:** • 논문 전 수치 ↔ v3.0 단일 커밋 JSON 100% 일치(불일치 0건, 누락 로그 0건) • 클린 CloudLab 인스턴스에서 run\_all.sh 무수정 완주 |

### **최우선 착수 체크리스트 (ROI 최상위 P0 액션 5단계)**

리소스가 제한된 상황에서 즉시 논문 가치를 끌어올리기 위해 반드시 아래 순서로 착수해야 한다.

> 1. **미환급 임시 차감 버그 수정 (prov\_outstanding 정산):** 약 30줄의 BPF 수정만으로 J7에서 io.max에 패배하는 파레토 열위와 delalloc\_4000의 10.9× 과다 과금을 즉시 바로잡는다7.  
> 2. **F2FS cp\_ver 시점 오류 수정 및 Btrfs CoW 원인 해소:** bg\_committed\_bytes \= 0이라는 치명적 허점을 제거하고 4-FS 일반화 주장에 실질적 정합성을 부여한다2.  
> 3. **단일 회수형 u16 슬롯 \+ (dev\_id, tx\_seq) 링 \+ 퍼-CPU 비잠금 집계 도입:** j\_list\_lock 락 중첩, 멀티코어 데이터 레이스, 다중 디스크 충돌, 4,096 슬롯 영구 누수를 한 번의 코어 리팩터링으로 동시 해소한다2.  
> 4. **AutoTailGuard(폐루프 SLO 제어기)와 AppAware-CompactionShield(RocksDB WAL/Compaction 분리) 구현:** struct\_ops를 "옵션 3개짜리 스로틀러"에서 정적 노브로 대체 불가능한 커널 확장 평면으로 격상시킨다7.  
> 5. **CloudLab PCIe Gen4 NVMe 서버 평가 \+ 4대 절제 실험(특히 Provisional-Only vs Cross-Context Charging, 0-Lock vs Post-Entry) 수행 및 v3.0 단일 빌드 전수 재측정:** RPi 5 microSD의 하드웨어 한계와 v2.0/v2.1 혼합 모순을 완전히 청산한다2.

요약하면, meta\_ext는 이미 **SOSP급 핵심 문제와 우아한 3-평면 분리 아키텍처**를 보유하고 있다. 지금 필요한 것은 기능의 추가 나열이 아니라, 포렌식 감사에서 드러난 **8대 커널·BPF 결함과 6대 데이터 모순의 완전한 제거**, **폐루프 AutoTailGuard 및 이질적 정책 5종을 통한 struct\_ops 필연성 입증**, 그리고 **멀티코어 NVMe 서버에서의 엄밀한 절제·통계 검증**이다. 이 세 축을 Phase 0–4 계획에 따라 완수하면, 본 연구는 sched\_ext, cache\_ext, bpf\_fault의 계보를 스토리지 메타데이터 평면으로 완성하는 강력한 SOSP 베스트 페이퍼 후보로 도약할 수 있다14.
