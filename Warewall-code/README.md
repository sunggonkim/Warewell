# 💻 Warewall-code — WearWall v3 구현 코드 및 FAST급 실측 실험 모음

> 전체 프로젝트 개요 및 인터랙티브 대시보드는 루트 [README.md](../README.md)를, 12.0쪽 USENIX FAST 포맷 논문 전문은 [Warewall-Paper/main.pdf](../Warewall-Paper/main.pdf)를 참고하세요.

## 구성 요소

| 경로 | 역할 | 비고 |
| :--- | :--- | :--- |
| [src/wearwall_gate.c](src/wearwall_gate.c) | Layer 2+3 비동기 슈퍼바이저 & MAP-RLS 폐루프 제어기 (1,460 LOC) | `epoll+timerfd` min-heap, `WAIT_KILLABLE_RECV`, ARM64 16 KiB folio de-inflation, Prior-Anchored MAP-RLS (`--no-rls` 비교), BPF 비트마스크(`openat`/`openat2`/`pwritev2`/`msync`/`sync_file_range`), OCI `--daemon-sock` (`SO_PEERCRED`+`SCM_RIGHTS`), 탄력적 여유 차용 |
| [src/wearwall_shim.c](src/wearwall_shim.c) | 정적 OCI 컨테이너 진입점 심 (`bin/wearwall_shim`, 145 LOC) | Docker 26.1.5 `overlay2` 컨테이너 내부에서 OCI seccomp 하단에 필터 중첩 후 Unix 소켓으로 listener FD 전송 |
| [config/oci_stackable_seccomp.json](config/oci_stackable_seccomp.json) | 중첩 가능 OCI seccomp 보안 프로파일 | 위험 커널 syscall 차단 + `seccomp()` 필터 중첩 허용 (`--security-opt seccomp=...`) |
| [bpf/wearwall_attrib.bpf.c](bpf/wearwall_attrib.bpf.c) | Layer 1 권한 모드(`CAP_BPF`) Linux 6.18 eBPF CO-RE 트레이서 (296 LOC) | `jbd2_*`, `ext4_sync_file_enter`, `block_rq_issue` + 메인라인 Linux 6.18 `SEC("lsm/uring_allowed")` |
| [src/workloads.c](src/workloads.c) | 엣지 앱 · 8종 우회 · Docker `overlay2` `copy_up` 드라이버 (1,040 LOC) | 동적 `bin/workloads` + 정적 `bin/workloads_static` (`atomic_json`, `mqtt_spool`, `overlay_copyup`, `bypass_o_sync`, `bypass_pwritev2`, `bypass_msync`, `bypass_sync_file_range`, `bypass_short_lived_fork`, `sigurg_safety`, `multithread_hol`, `syscall_rtt` 등) |
| [bench/sqlite_victim.py](bench/sqlite_victim.py) | Stock SQLite WAL/DELETE 드라이버 (1,050-frame pre-warm 지원) | TPS · P50 · P95 · P99 · Max 커밋 지연 측정 (콜드 스타트 왜곡 제거) |
| [experiments/](experiments/) | v2/v3 FAST급 전체 실측 스위트 & 리포트 생성기 | `exp_v2_{a,c,d}` + `exp_v3_{a,b,c,d,e}` + `generate_report.py` |
| [results/REPORT.md](results/REPORT.md) | 전체 실측표 자동 생성본 | 60초/300초 CSV + Docker `overlay2` + 모든 JSON 원본 포함 |

## 빠른 실행

```bash
make   # bin/wearwall_gate, bin/wearwall_shim, bin/workloads, bin/workloads_static (0 warnings)

# v3 핵심 실측 스위트
python3 experiments/exp_v3_a_rls_and_subadd.py         # MAP-RLS 대칭 타이트 쿼터 오염 방지 + 양방향 Shapley (1.83 pp)
python3 experiments/exp_v3_b_unified_steadystate.py    # 통일 Warm-WAL 60초 정상상태 + 5회 교차 10초 CI (0.97x–1.01x 일치)
python3 experiments/exp_v3_e_300s_endurance.py         # 300초(5분, 2.20 GiB) 연속 내구성 실측 (702.4 KiB/s, 2.42x SQLite)
python3 experiments/exp_v3_c_real_docker_overlay2.py   # 실구동 Docker 26.1.5 overlay2 4컨테이너 + 실제 --device-write-bps + copy_up
python3 experiments/exp_v3_d_extra_bypasses.py         # sync_file_range + 단명(<15 ms) fork + 단일오픈 O_SYNC 검증

# v2 기반 실측 (OOS 물리 차분, 8종 워크로드 & 탄력 차용, Tracee RTT & 민감도)
python3 experiments/exp_v2_a_attribution.py
python3 experiments/exp_v2_c_workloads_wc.py
python3 experiments/exp_v2_d_hardening_overhead_sens.py

python3 experiments/generate_report.py                 # results/REPORT.md 재생성
```
