# 💻 WearWall-code — 구현 코드 및 실측 실험 모음

> 전체 프로젝트 개요 및 인터랙티브 대시보드는 루트 [README.md](../README.md)를, 논문 전문은 [Warewall-Paper/main.pdf](../Warewall-Paper/main.pdf)를 참고하세요.

## 구성 요소

| 경로 | 역할 | 비고 |
| :--- | :--- | :--- |
| [src/wearwall_gate.c](src/wearwall_gate.c) | Layer 2+3 다중 테넌트 슈퍼바이저 & 인과 제어기 | `SECCOMP_RET_USER_NOTIF`, `none`/`naive_fsync`/`global_stall`/`wearwall` 4모드 |
| [bpf/wearwall_attrib.bpf.c](bpf/wearwall_attrib.bpf.c) | Layer 1 Linux 6.18 eBPF CO-RE 트레이서 | `jbd2_*`, `ext4_sync_file_enter`, `block_rq_issue` 추적 |
| [src/workloads.c](src/workloads.c) | 14종 엣지/고부하 워크로드 드라이버 | `atomic_json`, `mqtt_spool`, `crashloop_log`, `ota_update`, `lsm_compaction` 등 |
| [bench/sqlite_victim.py](bench/sqlite_victim.py) | Stock SQLite 3.46 WAL/DELETE 드라이버 | TPS · P50 · P95 · P99 · Max 커밋 지연 측정 |
| [experiments/](experiments/) | 실험 A~E 자동화 & 리포트 생성기 | `exp_a` ~ `exp_e` + `generate_report.py` |
| [results/REPORT.md](results/REPORT.md) | 5대 실험 전체 실측표 자동 생성본 | 모든 JSON 원본 포함 |

## 빠른 실행

```bash
make
python3 experiments/exp_a_attribution.py      # 인과 모델 캘리브레이션 & MAE (2.38 pp)
python3 experiments/exp_b_workloads.py        # 7종 워크로드 일반성 & 수명 연장
python3 experiments/exp_c_isolation.py        # 극한 경합 & 4-프로세스 fork 격리
python3 experiments/exp_d_overhead_stability.py # 0.18% 오버헤드 & io_uring 차단 & 16KB 병합
python3 experiments/exp_e_realistic_edge.py   # 현실 4-컨테이너 엣지 스택 (HA/k3s/MQTT)
python3 experiments/generate_report.py        # results/REPORT.md 재생성
```
