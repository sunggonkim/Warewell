# 💻 Warewall-code — WearWall v5 구현 코드 및 FAST급 실측 실험 모음

> 전체 프로젝트 개요 및 인터랙티브 대시보드는 루트 [README.md](../README.md)를, 12.0쪽 USENIX FAST 포맷 논문 전문은 [Warewall-Paper/main.pdf](../Warewall-Paper/main.pdf)를 참고하세요.

## 구성 요소

| 경로 | 역할 | 비고 |
| :--- | :--- | :--- |
| [src/wearwall_gate.c](src/wearwall_gate.c) | Layer 1+2+3 비동기 슈퍼바이저 & Covariance-Gated MAP-RLS 제어기 (1,895 LOC, 최대 40컨테이너) | `S_meta`/`S_data` `ext4` `fdatasync` 비둘기집 트랜잭션 보존, 교차 에포크 지연 라이트백 정산(`pending_dirty_bytes`), 2단계 기상 재검증(`re_deferred_count`), 배타적 공여-차용 엄격 보존 탄력 할당($\sum Q_i^{\text{eff}} \le R_{\text{dev}}$), 3단계 소켓 면역 16 KiB 서브블록 보정(`0.25x`/`0.45x`), Covariance-Gated MAP-RLS (`[0.05, 3.5]`), OCI `--daemon-sock` |
| [src/wearwall_shim.c](src/wearwall_shim.c) | 정적 OCI 컨테이너 진입점 심 (`bin/wearwall_shim`, 145 LOC) | Docker 26.1.5 `overlay2` 컨테이너 내부에서 OCI seccomp 하단에 필터 중첩 후 Unix 소켓으로 listener FD 전송 |
| [config/oci_stackable_seccomp.json](config/oci_stackable_seccomp.json) | 중첩 가능 OCI seccomp 보안 프로파일 | 위험 커널 syscall 차단 + `seccomp()` 필터 중첩 허용 |
| [bpf/wearwall_attrib.bpf.c](bpf/wearwall_attrib.bpf.c) | (선택적 권한 확장) Linux 6.18 eBPF CO-RE 트레이서 (296 LOC) | `jbd2_*`, `ext4_sync_file_enter`, `block_rq_issue` + 메인라인 Linux 6.18 `SEC("lsm/uring_allowed")` |
| [src/workloads.c](src/workloads.c) | 엣지 앱(속도 고정 포함) · 8종 우회 · Docker `overlay2` `copy_up` 드라이버 (1,090 LOC) | 동적 `bin/workloads` + 정적 `bin/workloads_static` |
| [bench/sqlite_victim.py](bench/sqlite_victim.py) | Stock SQLite WAL/DELETE 드라이버 (1,050-frame pre-warm + `--tcp`/`--pipe` `wchar` 오염 모드) | TPS · P50 · P95 · P99 · Max 커밋 지연 + 동시 TCP/파이프 트래픽 생성 |
| [experiments/](experiments/) | v2/v3/v4/v5 전체 실측 스위트 + 수리 시뮬레이션 + Root 턴키 스크립트 | `exp_v5_{a,b,c,d}`, `sim_rls_proof.py`, `exp_v4_{a,b,c,d}`, `exp_v3_{a,b,c,d,e}`, `run_v4_root_suite.sh`, `generate_report.py` |
| [results/REPORT.md](results/REPORT.md) | 전체 실측표 자동 생성본 | 모든 v5/v4/v3/v2 JSON 및 시계열 CSV 포함 |

## 빠른 실행

```bash
make   # bin/wearwall_gate, bin/wearwall_shim, bin/workloads, bin/workloads_static (0 warnings)

# v5 핵심 검증 (독립 쿼터 · Oracle · 5종 요인 분해 · 3쌍 15초 Shapley · 엄격 보존 탄력 할당 · 1->32 스케일링)
python3 experiments/exp_v5_a_independent_quota_and_matched.py # 60s 독립 개별 애드온 검증 + Matched-Rate Oracle
python3 experiments/exp_v5_b_factorial_ablation.py            # 5종 요인 분해 Ablation (Folio / MAP-RLS / Residual)
python3 experiments/exp_v5_c_expanded_shapley.py              # 3쌍 완전 미학습 15초 양방향 Shapley (2.36 pp vs 32.21 pp)
python3 experiments/exp_v5_d_elastic_and_scale.py             # 엄격 보존 탄력 할당(sum Q<=3072) + 1->32 컨테이너 스케일링

# v4 검증 (MAP-RLS 수리 증명 · 소켓 wchar 스트레스 · O_SYNC/R_dev · Docker API io.max)
python3 experiments/sim_rls_proof.py
python3 experiments/exp_v4_a_rls_and_socket_stress.py
python3 experiments/exp_v4_b_osync_and_rdev.py
python3 experiments/exp_v4_c_docker_api_iomax.py
python3 experiments/generate_report.py                        # results/REPORT.md 재생성

# (선택) 호스트 sudo/재부팅 가능 환경용 턴키 루트 스위트 (memcg io.max, fast_commit/loopback/F2FS)
sudo bash experiments/run_v4_root_suite.sh fs
bash experiments/run_v4_root_suite.sh memcg
```
