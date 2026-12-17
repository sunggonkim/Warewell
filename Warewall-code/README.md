# 💻 Warewall-code — WearWall v2 구현 코드 및 FAST급 실측 실험 모음

> 전체 프로젝트 개요 및 인터랙티브 대시보드는 루트 [README.md](../README.md)를, 12쪽 USENIX FAST 포맷 논문 전문은 [Warewall-Paper/main.pdf](../Warewall-Paper/main.pdf)를 참고하세요.

## 구성 요소

| 경로 | 역할 | 비고 |
| :--- | :--- | :--- |
| [src/wearwall_gate.c](src/wearwall_gate.c) | Layer 2+3 비동기 슈퍼바이저 & 폐루프 인과 제어기 (1,180 LOC) | `epoll+timerfd` min-heap, `WAIT_KILLABLE_RECV`, BPF 플래그 비트마스크(`openat`/`pwritev2`/`msync`), EWMA $\lambda_i$ + 잔차 부채 차감, 탄력적 여유 차용, 6모드(`none`/`data_only_iomax`/`naive_fsync`/`global_stall`/`wearwall_open`/`wearwall`) |
| [bpf/wearwall_attrib.bpf.c](bpf/wearwall_attrib.bpf.c) | Layer 1 권한 모드(`CAP_BPF`) Linux 6.18 eBPF CO-RE 트레이서 (242 LOC) | `jbd2_*`, `ext4_sync_file_enter`, `block_rq_issue` + Linux 6.15+ `SEC("lsm/uring_sqe")` |
| [src/workloads.c](src/workloads.c) | 엣지 앱 · 우회 벡터 · 안전성 워크로드 드라이버 (940 LOC) | `atomic_json`, `mqtt_spool`, `crashloop_log`, `bypass_o_sync`, `bypass_pwritev2`, `bypass_msync`, `bypass_open_creat`, `sigurg_safety`, `multithread_hol`, `syscall_rtt`, `phased_atomic` 등 |
| [bench/sqlite_victim.py](bench/sqlite_victim.py) | Stock SQLite 3.46 WAL/DELETE 드라이버 | TPS · P50 · P95 · P99 · Max 커밋 지연 측정 |
| [experiments/](experiments/) | FAST급 v2 4대 실험 스위트 & 리포트 생성기 | `exp_v2_a` ~ `exp_v2_d` + `generate_report.py` |
| [results/REPORT.md](results/REPORT.md) | v2 4대 실험 전체 실측표 자동 생성본 | 60초 정상상태 CSV + 모든 JSON 원본 포함 |

## 빠른 실행

```bash
make
python3 experiments/exp_v2_a_attribution.py            # 비순환 물리 차분 GT OOS 귀속 (4.53 pp vs 51.70 pp)
python3 experiments/exp_v2_b_steadystate_edge.py       # 60초 정상상태 + 5회 교차 95% CI 4-컨테이너 스택
python3 experiments/exp_v2_c_workloads_wc.py           # 8종 워크로드 일반성 + 30초 탄력적 여유 차용 (+108% TPS)
python3 experiments/exp_v2_d_hardening_overhead_sens.py # 6종 우회 차단 + SIGURG + HoL + Tracee RTT + 민감도 + 16 KiB 병합
python3 experiments/generate_report.py                 # results/REPORT.md 재생성
```
