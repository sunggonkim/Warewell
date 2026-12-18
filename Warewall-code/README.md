# 💻 Warewall-code — WearWall v6 구현 코드 및 FAST/SOSP-Hardened 실측 실험 모음

> 전체 프로젝트 개요 및 인터랙티브 대시보드는 루트 [README.md](../README.md)를, 12.0쪽 USENIX FAST 포맷 논문 전문은 [Warewall-Paper/main.pdf](../Warewall-Paper/main.pdf)를 참고하세요.

## 구성 요소

| 경로 | 역할 | 비고 |
| :--- | :--- | :--- |
| [src/wearwall_gate.c](src/wearwall_gate.c) | Layer 1+2+3 비동기 슈퍼바이저 & 폐루프 제어기 (1,980 LOC, 최대 40컨테이너) | 전역 상한 역비율 `ext4 fdatasync` 추정기, 런타임 `PAGESIZE > f_bsize` 가드, 동기 전용 즉시 차감 + 지연 라이트백 정산(`pending_dirty_bytes`), 정확한 원장 점화식 계측(`forced_release`/`total_refilled`/`terminal_tokens`/`clipped_debt`), 배타적 공여-차용 엄격 보존($\sum Q_i^{\text{eff}} \equiv R_{\text{dev}}$), OCI `--daemon-sock` |
| [src/wearwall_shim.c](src/wearwall_shim.c) | 정적 OCI 컨테이너 진입점 심 (`bin/wearwall_shim`, 145 LOC) | Docker 26.1.5 `overlay2` 컨테이너 내부에서 OCI seccomp 하단에 필터 중첩 후 Unix 소켓으로 listener FD 전송 |
| [config/oci_stackable_seccomp.json](config/oci_stackable_seccomp.json) | 중첩 가능 OCI seccomp 보안 프로파일 | 위험 커널 syscall 차단 + `seccomp()` 필터 중첩 허용 |
| [bpf/wearwall_attrib.bpf.c](bpf/wearwall_attrib.bpf.c) | (선택적 권한 확장) Linux 6.18 eBPF CO-RE 트레이서 (296 LOC) | `jbd2_*`, `ext4_sync_file_enter`, `block_rq_issue` + 메인라인 Linux 6.18 `SEC("lsm/uring_allowed")` |
| [src/workloads.c](src/workloads.c) | 엣지 앱 · 8종 우회 · 부분 공여자 · 비동기 버퍼드 · 실부하 RTT 프로브 (1,175 LOC) | 동적 `bin/workloads` + 정적 `bin/workloads_static` |
| [bench/sqlite_victim.py](bench/sqlite_victim.py) | Stock SQLite WAL/DELETE 드라이버 (1,050-frame pre-warm + `--tcp`/`--pipe` `wchar` 오염 모드) | TPS · P50 · P95 · P99 · Max 커밋 지연 + 동시 TCP/파이프 트래픽 생성 |
| [experiments/](experiments/) | v2~v6 전체 실측 스위트 + 추정기 비교 + Root 턴키 스크립트 | `exp_v6_{a,b,c,d}`, `exp_v5_{a,b,c,d}`, `exp_v4_{a,b,c,d}`, `run_v4_root_suite.sh`, `generate_report.py` |
| [results/REPORT.md](results/REPORT.md) | 전체 실측표 자동 생성본 | 모든 v6/v5/v4/v3/v2 JSON 및 시계열 CSV 포함 |

## 빠른 실행

```bash
make   # bin/wearwall_gate, bin/wearwall_shim, bin/workloads, bin/workloads_static (0 warnings)

# v6 통합 최종 검증 (300s 내구성 + Docker v6 · 5x20s 쌍대차 Oracle · 부분공여자 탄력보존 · 비동기WB · Open/Closed Shapley · N=32 부하 RTT)
python3 experiments/exp_v6_a_300s_and_docker_v6.py
python3 experiments/exp_v6_b_oracle_and_estimator.py
python3 experiments/exp_v6_c_partial_donor_and_async_wb.py
python3 experiments/exp_v6_d_shapley_open_closed_and_n32_rtt.py
python3 experiments/generate_report.py                        # results/REPORT.md 재생성

# (선택) 호스트 sudo/재부팅 가능 환경용 턴키 루트 스위트 (memcg io.max, fast_commit/loopback/F2FS)
sudo bash experiments/run_v4_root_suite.sh fs
bash experiments/run_v4_root_suite.sh memcg
```
