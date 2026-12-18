# 💻 Warewall-code — WearWall v4 구현 코드 및 FAST급 실측 실험 모음

> 전체 프로젝트 개요 및 인터랙티브 대시보드는 루트 [README.md](../README.md)를, 12.0쪽 USENIX FAST 포맷 논문 전문은 [Warewall-Paper/main.pdf](../Warewall-Paper/main.pdf)를 참고하세요.

## 구성 요소

| 경로 | 역할 | 비고 |
| :--- | :--- | :--- |
| [src/wearwall_gate.c](src/wearwall_gate.c) | Layer 1+2+3 비동기 슈퍼바이저 & Covariance-Gated MAP-RLS 제어기 (1,660 LOC) | `epoll+timerfd` min-heap, `WAIT_KILLABLE_RECV`, 3단계 소켓 면역 16 KiB 보정(`io.stat` + `net/dev` + `1.25x` 파이프 가드), Covariance-Gated MAP-RLS (`[0.05, 3.5]`, `<1.8%` 편향), `O_SYNC` 토큰 리필, OCI `--daemon-sock` (`SO_PEERCRED`+`SCM_RIGHTS`) |
| [src/wearwall_shim.c](src/wearwall_shim.c) | 정적 OCI 컨테이너 진입점 심 (`bin/wearwall_shim`, 145 LOC) | Docker 26.1.5 `overlay2` 컨테이너 내부에서 OCI seccomp 하단에 필터 중첩 후 Unix 소켓으로 listener FD 전송 |
| [config/oci_stackable_seccomp.json](config/oci_stackable_seccomp.json) | 중첩 가능 OCI seccomp 보안 프로파일 | 위험 커널 syscall 차단 + `seccomp()` 필터 중첩 허용 |
| [bpf/wearwall_attrib.bpf.c](bpf/wearwall_attrib.bpf.c) | (선택적 권한 확장) Linux 6.18 eBPF CO-RE 트레이서 (296 LOC) | `jbd2_*`, `ext4_sync_file_enter`, `block_rq_issue` + 메인라인 Linux 6.18 `SEC("lsm/uring_allowed")` |
| [src/workloads.c](src/workloads.c) | 엣지 앱 · 8종 우회 · Docker `overlay2` `copy_up` 드라이버 (1,040 LOC) | 동적 `bin/workloads` + 정적 `bin/workloads_static` |
| [bench/sqlite_victim.py](bench/sqlite_victim.py) | Stock SQLite WAL/DELETE 드라이버 (1,050-frame pre-warm + `--tcp`/`--pipe` `wchar` 오염 모드) | TPS · P50 · P95 · P99 · Max 커밋 지연 + 동시 TCP/파이프 트래픽 생성 |
| [experiments/](experiments/) | v2/v3/v4 전체 실측 스위트 + 수리 시뮬레이션 + Root 턴키 스크립트 | `sim_rls_proof.py`, `exp_v4_{a,b,c,d}`, `exp_v3_{a,b,c,d,e}`, `run_v4_root_suite.sh`, `generate_report.py` |
| [results/REPORT.md](results/REPORT.md) | 전체 실측표 자동 생성본 | 모든 v4/v3/v2 JSON 및 시계열 CSV 포함 |

## 빠른 실행

```bash
make   # bin/wearwall_gate, bin/wearwall_shim, bin/workloads, bin/workloads_static (0 warnings)

# v4 핵심 검증 (비특권 순정 RPi OS에서 즉시 실행)
python3 experiments/sim_rls_proof.py                  # Covariance-Gated MAP-RLS 수리 증명 (<1.8% 편향 vs v3 22~29%)
python3 experiments/exp_v4_a_rls_and_socket_stress.py # 대칭 타이트 쿼터 오염 방지 + 20 MiB/s TCP/Pipe wchar 스트레스
python3 experiments/exp_v4_b_osync_and_rdev.py        # 단일오픈 O_SYNC 활용률(105% 천장) + 엄격 R_dev(3.60x 수명)
python3 experiments/exp_v4_c_docker_api_iomax.py      # docker/cli #5321 + Engine API io.max(O_DIRECT vs buf) + Docker 4컨테이너
python3 experiments/exp_v4_d_60s_ci_verify.py         # v4 60초 정상상태 & 5x10초 CI (0 Logger 오탐)
python3 experiments/generate_report.py                # results/REPORT.md 재생성

# (선택) 호스트 sudo/재부팅 가능 환경용 턴키 루트 스위트 (§3.1 memcg io.max, §3.5 fast_commit/loopback/F2FS)
sudo bash experiments/run_v4_root_suite.sh fs         # 재부팅 불필요: ext4 fast_commit + 루프백 ext4 + F2FS
bash experiments/run_v4_root_suite.sh memcg           # cmdline.txt cgroup_enable=memory 재부팅 후 실커널 memcg io.max
```
