# 학부생을 위한 커널 심층 해설: `meta_ext`는 리눅스 커널을 어떻게 고쳤는가?

> **대상 독자:** 운영체제 수업에서 프로세스, 락(Mutex/Spinlock), 시스템 콜, 파일시스템의 기초 개념을 배운 학부생·대학원생이라면 누구나 이해할 수 있도록, `meta_ext`가 **왜, 그리고 어떻게** 리눅스 커널 45개 파일(+2,340줄)을 수정했는지 단계별로 알기 쉽게 풀어 설명합니다.

---

## 1. 큰 그림: 왜 커널을 3개의 평면(Plane)으로 나눴을까?

리눅스에서 앱이 `rename("tmp.json", "state.json"); fsync(dir_fd);` 같은 흔한 파일 저장 코드를 실행하면, 요청은 **성격이 완전히 다른 3개의 세계**를 거칩니다.

1. **시스템 콜 진입부 (VFS / `io_uring` / `mmap`):** 커널이 *누가* 호출했는지(어느 컨테이너 `cgroup`인지) 정확히 알고 있고, 아직 **어떠한 파일시스템 락도 잡지 않은 상태**입니다. 즉, 여기서 스레드를 잠시 재워도(sleep) 100% 안전합니다!
2. **파일시스템 및 저널 내부 (`ext4/jbd2`, `XFS`, `F2FS`, `Btrfs`):** 여기서는 디렉터리 락, 아이노드 락, 저널 핸들을 이미 잡은 상태이고, 실제 디스크 쓰기는 **루트(root) cgroup으로 실행되는 공유 스레드**(`jbd2`, `kworker`)가 대신 처리합니다. 여기서 스레드를 재우면 시스템 전체가 얼어붙습니다!
3. **eBPF 정책 엔진 (`struct meta_qos_ops`):** 1번 세계(기다리는 곳)와 2번 세계(비용이 발생하는 곳)를 연결하는 프로그래밍 가능한 두뇌입니다.

```mermaid
sequenceDiagram
    participant C as 컨테이너 프로세스 (cg=20)
    participant VFS as Plane 1: 사전 진입 제어 (락 0개)
    participant BPF as Plane 3: eBPF struct_ops
    participant FS as Plane 2: ext4 / jbd2 (Root)

    C->>VFS: fsync(fd) 호출 [파일시스템 락 0개!]
    VFS->>VFS: 블록 디스크가 있는가? (tmpfs면 <10 ns 만에 즉시 우회!)
    VFS->>BPF: ops->admit(cg=20, op=FSYNC)
    BPF-->>VFS: delay = 15 ms (토큰 할당량 초과)
    Note over VFS: 비차단 데이터 사전 플러시 시작<br/>15 ms 안전 대기 (TASK_KILLABLE, 락 0개!)
    VFS->>FS: 락 획득 및 메타데이터 수정 (Dirty)
    FS->>BPF: ops->charge_dirty(cg=20, tx=1042, 12 KiB)
    Note over FS: 공유 jbd2 스레드가 40 KiB 커밋<br/>(ROOT cgroup 컨텍스트에서 실행!)
    FS->>BPF: ops->charge_commit(tx=1042, phys=40 KiB, commit_ns)
    BPF->>BPF: cg=20의 토큰 버킷에서 실제 물리 바이트 비례 차감!
```

---

## 2. Plane 1: 락 없는 사전 진입 제어 (`+660 LOC`)

### 절대 불변 원칙: **Zero-Lock Sleep Invariant**
> *슈퍼블록 쓰기 카운터(`mnt_want_write`), 디렉터리 `inode_lock`, 페이지 폴리오 락, 저널 핸들, `io_uring` 링 락 중 단 하나라도 잡은 상태에서는 절대 재우지(sleep) 않는다.*

왜 이렇게 중요할까요? 실제 제어 실험에서 시끄러운 앱을 `jbd2` 저널 핸들을 잡은 *직후에* 15 ms 재웠더니, 옆에서 돌던 SQLite 성능이 **463.0 TPS에서 20.1 TPS로 23배 폭락**했습니다! 저널 핸들을 쥔 채 잠들면 `jbd2`가 트랜잭션을 닫지 못해 데이터베이스까지 멈추기 때문입니다.

### 리눅스의 4가지 I/O 경로별 해결 방법

#### (A) 일반 POSIX 시스템 콜 (`fs/sync.c`, `fs/namei.c`, `fs/open.c`, `fs/read_write.c`)
- **초고속 우회 (`<10 ns`):** eBPF를 호출하기 전에 하드웨어 점프 라벨(`static_branch`)과 `meta_ext_backing_dev(sb)`를 먼저 검사합니다. `tmpfs`, `procfs`, 파이프처럼 디스크가 없는 마운트는 레지스터 비교만으로 즉시 빠져나갑니다.
- **지연된 RCU 해제 (Lazy `try_to_unlazy`):** 리눅스의 `open()` 경로 탐색은 멀티코어 성능을 위해 락 없는 RCU 모드(`LOOKUP_RCU`)로 동작합니다. `meta_ext`는 잠들지 않는 `ops->admit()`를 RCU 안에서 먼저 질의하고, 정말로 지연(`delay_ns > 0`)이 필요할 때만 RCU를 해제합니다.
- **재진입 방지 카운터 (`meta_ext_admitted_depth`):** `pwritev2(RWF_DSYNC)` 같은 호출은 내부적으로 `sb_writers` 락을 잡은 뒤 `vfs_fsync_range()`를 또 부릅니다. 최상위 진입 시 깊이 카운터를 증가시켜 내부 중첩 호출이 절대 다시 잠들지 않도록 보호합니다.

#### (B) 도커 컨테이너 파일시스템 (`fs/overlayfs/`)
Docker가 쓰는 `OverlayFS`는 읽기 전용 하단 레이어와 쓰기 가능한 상단 레이어를 겹쳐 놓은 구조라 두 가지 함정이 있습니다.
1. **`ovl_sb->s_bdev`가 항상 `NULL`입니다!** 그대로 두면 `meta_ext`가 Docker 컨테이너를 `tmpfs`로 착각하고 무시해 버립니다. 이를 해결하기 위해 `super_operations::meta_backing_dev()` 콜백을 추가해 상단 레이어의 실제 디스크를 안전하게 찾아냅니다(읽기 전용 오버레이에서도 NULL 역참조 크래시 없음).
2. **`copy_up` 폭풍 차단:** 하단 이미지 파일의 권한(`chmod`)이나 1바이트만 고쳐도 파일 전체를 상단으로 복사하는 `copy_up`이 발생합니다. `meta_ext`는 `ovl_inode_lock`을 잡기 전인 `ovl_open()`과 VFS `setattr` 진입점에서 이를 미리 제어해 복사 폭풍을 **96.9%** 줄입니다.

#### (C) 비동기 고성능 인터페이스 `io_uring` (`io_uring/io_uring.c`)
`io_uring` 링 하나에는 느린 `FSYNC` 64개와 빠른 `READ` 64개가 섞여 들어올 수 있습니다. 여기서 스레드를 재우면 빠른 `READ`까지 전부 막혀 버립니다!
- **메모리 증가 0% 분리형 소프트 타이머:** `struct io_kiocb` 내부의 기존 `union` 공간을 재활용해 `meta_timer` 포인터를 넣었습니다. 따라서 `io_kiocb` 크기가 **256바이트 그대로(슬랩 증가 0%)** 유지됩니다.
- 지연이 필요한 SQE만 별도 슬랩 캐시에서 소프트 `hrtimer`를 할당해 걸어두고 `IOU_ISSUE_SKIP_COMPLETE`를 반환합니다. 링은 즉시 다음 `READ`를 처리(**29.6 µs P99**)하며, 타이머가 만료되면 `task_work`로 깔끔하게 재실행합니다. `ASYNC_CANCEL`이나 링 종료 경합도 `atomic_cmpxchg` 핸드셰이크로 완벽히 방지합니다.

#### (D) 메모리 매핑 쓰기 `mmap` (`mm/memory.c`)
`write(2)`를 안 쓰고 파일을 `MAP_SHARED`로 메모리에 매핑해 수정하는 우회 경로도 막아야 합니다.
- `wp_page_shared()`와 `do_shared_fault()`에서 **폴리오 락을 푼 직후**, 페이지를 쓰기 가능하게 만들기 전에 가로챕니다.
- 지연이 필요하면 `folio_put()`과 `release_fault_lock(vmf)`로 VMA/`mmap` 락을 모두 내려놓은 뒤 0-락 구역에서 잠들고 `VM_FAULT_RETRY`를 반환해 정확히 한 번만 재시도합니다.

---

## 3. Plane 2: 4대 파일시스템 교차 컨텍스트 원인 과금 (`+448 LOC`)

### 핵심 난제: *다른 커널 스레드(`jbd2`, `kworker`)가 쓴 디스크 바이트를 어떻게 원래 컨테이너에 청구할까?*

```mermaid
flowchart TD
    S["동기 시스템 콜 (테넌트 A)<br/>메타데이터 12 KiB 수정"] --> T["journal_head에 슬롯 태깅<br/>b_meta_slots[4] (u16 × 4 = 8 B)<br/>슬랩 증가 0% (128 B 유지!)"]
    K["kworker 지연 할당 (delalloc)<br/>wbc->wb->blkcg에서 테넌트 A 복원<br/>메타데이터 4 KiB 수정"] --> T
    T --> R["락 없는 BPF 트랜잭션 링<br/>Tx #1042: A=16 KiB, B=16 KiB"]
    J["jbd2 커밋 (Root cgroup)<br/>실제 40 KiB 기록 (+8 KiB 헤더)"] --> R
    R --> P["비례 정산 (bpf_loop)<br/>테넌트 A: 20 KiB | 테넌트 B: 20 KiB<br/>차액 4 KiB씩 토큰 버킷 추가 차감"]
    C["체크포인트 홈 쓰기<br/>__jbd2_journal_remove_checkpoint"] -->|"b_meta_slots[4]에 균등 분할 과금"| P
```

1. **재활용 가능한 `u16` cgroup 슬롯 테이블:** 저널 락 안에서 무거운 해시맵 탐색을 피하기 위해, 활성 컨테이너마다 2바이트 `u16` 슬롯 번호를 부여합니다. 컨테이너가 사라지면 FIFO-RCU로 안전하게 회수되며(**10,000개 단명 cgroup 3.98초 내 100% 회수, 누수 0건**), 하위 cgroup은 부모의 할당량을 자동 상속받습니다(**자식 탈출 97.0% 차단**).
2. **슬랩 증가 0% `journal_head` 태그 (`128 B`):** `struct journal_head` 안에 `u16 b_meta_slots[4]`(8바이트)를 배치해 기존 128바이트 캐시라인 크기를 1바이트도 늘리지 않았습니다. 최대 4개 컨테이너가 비트맵·아이노드 블록을 공유해도 체크포인트 홈 쓰기 비용을 정확히 나눠 청구합니다.
3. **`kworker` 지연 할당(`delalloc`) 복원:** 백그라운드 플러셔가 `ext4_do_writepages()`, `ext4_iomap_writepages()`, `ext4_end_io_rsv_work()`를 실행하기 전에 `current->meta_ext_wbc_cgid`에 원래 컨테이너 ID를 복사해 두어, 비동기 메타데이터 쓰기도 0% 누락 없이 추적합니다.
4. **4개 파일시스템 공통 어댑터:** 동일한 2개 콜백(`charge_dirty`, `charge_commit`)을 **`ext4/jbd2`**, **`XFS`**(CIL), **`F2FS`**(노드·롤포워드·체크포인트·GC 분리), **`Btrfs`**(지연 참조·트리로그·Ordered IO·다중디스크 `.meta_backing_dev`)에 모두 적용했습니다.

---

## 4. Plane 3: eBPF `struct_ops` 인터페이스 및 2단계 플래시 마모(TBW) 절감

### 단 4개의 콜백으로 구성된 깔끔한 커널-eBPF 계약 (`include/linux/meta_ext.h`)

```c
struct meta_qos_ops {
    /* Plane 1: 락 0개 상태에서 호출. (지연시간 | 블록그룹 힌트 | RPO 플래그) 반환 */
    u64  (*admit)(const struct meta_admit_ctx *ctx);

    /* Plane 2: 절대 멈추지 않는 O(1) RCU 훅으로 Dirty 및 실제 Commit 비용 보고 */
    void (*charge_dirty)(u64 cgid, u32 dev_id, u64 tx_seq, u64 bytes, u32 flags);
    void (*charge_commit)(u32 dev_id, u64 tx_seq, u64 phys_bytes, u32 flushes, u64 commit_ns);

    /* 수명주기: 컨테이너 종료 후 RCU 안전 시점에 슬롯 상태 정리 */
    void (*slot_release)(u16 slot);
};
```

### 오픈루프 플래시 마모(TBW)를 실제로 줄이는 2가지 기법

1. **Strict-POSIX 모드 (`meta_ext`, 데이터 손실 0):**
   - 모든 `fsync()`의 영속성 보장을 100% 유지합니다.
   - 여러 백그라운드 컨테이너(`M=4`)가 서로 다른 디렉터리에 파일을 만들면 `ext4`는 블록 그룹을 사방으로 흩뿌려 비트맵·아이노드 쓰기를 4배로 키웁니다.
   - `meta_ext`는 `ialloc.c`와 `mballoc.c`에 지역성 힌트($G_{\text{coal}}$)를 전달해 백그라운드 할당을 하나의 공유 블록 그룹으로 모아, POSIX 규격을 깨지 않고도 물리 플래시 쓰기를 **34.6%~41.5%** 줄입니다!
2. **옵트인 Bounded-RPO 모드 (`meta_ext-RPO`):**
   - 센서 로그나 캐시 앱은 정전 시 최근 500 ms의 최신 기록이 롤백되는 것은 괜찮지만, 파일이 **0바이트로 깨지거나 반만 써지는 것(비원자성)**은 절대 안 됩니다.
   - `data=ordered` + `BARRIER` 마운트에서 옵트인된 컨테이너에 한해 `rpo_ms` 이내의 중복 `REQ_PREFLUSH` 배리어를 병합하되, `ext4_rename()` 시점에 바뀔 파일의 전체 데이터 범위를 `jbd2_journal_inode_ranged_write()`로 트랜잭션에 고정(pinning)합니다.
   - 그 결과 **물리 플래시 마모를 6.62~12.02배 줄이면서도**, 휘발성 디스크 캐시 순서 뒤섞기까지 포함한 **1,000/1,000회 `dm-log-writes` 크래시 리플레이에서 단 1건의 손상도 없이 통과**했습니다!

---

## 5. 직접 눈으로 보고 만져보기

[`docs/index.html`](index.html)을 브라우저에서 열어 **실시간 트릴레마 시뮬레이터**, **클릭형 커널 계층 탐색기**, **실측 벤치마크 대시보드**를 직접 체험해 보세요!
