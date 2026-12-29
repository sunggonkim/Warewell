# `meta_ext` 커널 구현 심층 명세 (`v10.0`, Linux 7.4.0, 48개 파일, `+2,448 / -27 LOC`)

> **대상 독자:** 운영체제·파일시스템·리눅스 커널 및 eBPF 내부 구조에 익숙한 석사 과정 및 시스템 연구자. 본 문서는 동결 빌드 `#34` 기준 `meta_ext` 패치의 알고리즘(Alg. 1–2), 구조체 메모리 레이아웃, 4대 I/O 경로의 0-락 경계, `io_uring` 3-상태 CAS 상태 머신, 4-FS 락 컨텍스트 매트릭스, v10.0 커널·eBPF 동시성 경화 7건, 그리고 14-Path `CONFIG_PROVE_LOCKING=y` 검증 명세를 소스 코드 기준으로 기술한다.

---

## 1. 커널 패치 매니페스트 및 권한·계약 모델 (Table 4)

| 서브시스템 | 파일 수 | 추가 LOC | 핵심 책임 및 커널 수정 파일 |
| :--- | :---: | :---: | :--- |
| **Core `struct_ops` & Slot Engine** | 신규 2 + 수정 5 | `+1,235` | `include/linux/meta_ext.h`, `kernel/bpf/meta_ext.c`, `kernel/cgroup/cgroup.c`, `bpf_struct_ops` 등록/핫스왑(`.update`), FIFO-RCU generation-tagged `u16` 슬롯 테이블(`4,096` slots), 18개 per-CPU `sysfs` 진단 카운터 |
| **Plane 1: Zero-Lock Pre-Admission** | 15 (VFS 6, OVL 3, `mm` 1, `io_uring` 5) | `+700` | 28개 VFS 진입점(`fs/sync.c`, `namei.c`, `open.c`, `read_write.c`, `utimes.c`, `xattr.c`), `fs/overlayfs/{super,file,copy_up}.c`, `mm/memory.c`, `include/linux/io_uring_types.h`, `io_uring/{io_uring,cancel,fs,rw}.c` |
| **Plane 2: `ext4` / `jbd2` Adapter + TBW** | 12 (`ext4` 8, `jbd2` 3, `jh` 1) | `+307` | `include/linux/journal-head.h`(`128 B`), `fs/jbd2/{transaction,commit,checkpoint}.c`, `fs/ext4/{ext4.h,fsync,namei,ialloc,mballoc,inode,page-io,super}.c` |
| **Plane 2: `XFS` / `F2FS` / `Btrfs` Adapters** | 13 (`XFS` 1, `F2FS` 5, `Btrfs` 7) | `+186` | `xlog_cil_insert_items`, `f2fs` node/file/CP/GC, `btrfs` delayed-ref/`tree-log`/`ordered-data`/`.meta_backing_dev` |
| **커널 합계** | **48개 파일 (신규 2 + 수정 46)** | **`+2,448 / -27`** | **SLUB 증가 0% (`journal_head == 128 B`, `io_kiocb == 256 B`)**, 온-디스크 포맷 변경 0 |
| **eBPF & `libbpf` CLI** | 10개 파일 | **`1,755`** | 공유 ABI/헬퍼(`710`: `common.h` 165 + `slot_helpers.h` 545), 6종 정책(`713`), `meta_ext_ctl.c` (`332`) |

---

## 2. Plane 1 상세: 4대 I/O 경로의 0-락 경계 및 v10.0 동시성 경화 (`+700 LOC`)

```mermaid
flowchart LR
    subgraph Z0["0-Lock Safe Sleep Zone (lockdep_depth == 0, in_atomic == 0)"]
        direction TB
        V1["POSIX VFS (28 entry points)<br/>static_branch -> meta_backing_dev(sb)<br/>open_last_lookups: RCU admit -> lazy try_to_unlazy()<br/>filemap_fdatawrite_range() + TASK_KILLABLE sleep"]
        O1["OverlayFS (ovl_open / VFS setattr·rename·unlink)<br/>ovl_dentry_upper == NULL -> META_FL_OVL_COPYUP<br/>++current->meta_ext_admitted_depth"]
        U1["io_uring Detached Soft-Timer<br/>meta_uring_timer_cache (0B io_kiocb bloat)<br/>IO_WQ_WORK_CANCEL re-check under lock<br/>hrtimer expiry -> REQ_F_META_ADMITTED -> task_work"]
        M1["mmap MAP_SHARED Write Fault<br/>folio_put() + release_fault_lock() (VMA/mmap_lock)<br/>TASK_KILLABLE sleep -> return VM_FAULT_RETRY<br/>handle_mm_fault() unconditional retry-flag clear"]
    end

    subgraph L1["Lock-Held FS / Ring / MM Zone (NO SLEEP ALLOWED)"]
        direction TB
        V2["mnt_want_write(sb_writers) -> inode_lock / lock_rename<br/>-> ext4/XFS/F2FS/Btrfs journal handle"]
        O2["ovl_copy_up_one() [mnt_want_write + ovl_inode_lock]<br/>nested vfs_* bypassed via admitted_depth > 0"]
        U2["io_issue_sqe() [uring_lock / SQPOLL|ATTACH_WQ]<br/>admit() -> !(REQ_F_DMABUF) -> arm timer & SKIP_COMPLETE"]
        M2["wp_page_shared / do_shared_fault<br/>folio_unlock() -> admit() before do_page_mkwrite()"]
    end

    V1 -->|"0 locks held"| V2
    O1 -->|"0 locks held"| O2
    U2 -->|"non-blocking deferral"| U1
    U1 -->|"re-issue (REQ_F_META_ADMITTED)"| U2
    M2 -->|"drop folio & fault lock"| M1
    M1 -->|"VM_FAULT_RETRY (single-retry guard)"| M2
```

### `io_uring` 핵심 동시성 계약 및 v10.0 경화 (`io_uring/io_uring.c`, `fs.c`, `rw.c`, `cancel.c`)
1. **`SYMLINKAT` `new_dfd` 전용 레이아웃 + 컴파일 타임 `BUILD_BUG_ON`:** `struct io_symlink`은 `dfd`가 아니라 `new_dfd`를 오프셋에 두므로 `struct meta_uring_symlink_cmd`를 분리하고, `io_uring/fs.c`와 `io_uring/rw.c`에 `BUILD_BUG_ON(offsetof(...))` 9건을 배치해 업스트림 구조체 변경 시 컴파일 단계에서 즉시 탐지한다.
2. **Arm-vs-Cancel 레이스 원천 차단 (`IO_WQ_WORK_CANCEL`):** `meta_timer_lock` 획득 직후 `atomic_read(&req->work.flags) & IO_WQ_WORK_CANCEL`를 재검사하여 `list_add_tail()` 및 `hrtimer_start()` 이전 취소 요청이 누락되지 않도록 보장하고, `cancel_one()`/`cancel_all()` 내 무락 `req->flags` 변이를 제거했다.
3. **`IOSQE_IO_LINK` 게이팅 복원 & `ATTACH_WQ` 전파 & 슬랩 OOM 폴백:** `REQ_F_DMABUF` 공용체 가드만 유지하고 `REQ_F_LINK`/`HARDLINK` 조기 우회를 제거해 링크 체인 우회(`32.36×` 페이싱)를 차단했으며, `IORING_SETUP_SQPOLL | IORING_SETUP_ATTACH_WQ` 모두 `ctx->meta_cgid`를 전파하고 `kmem_cache_alloc()` 실패 시 `0`을 반환해 VFS 0-락 경로로 안전 폴백한다.

### `mmap` 단일 재시도 가드 누수 차단 (`mm/memory.c`)
- `wp_page_shared()`와 `do_shared_fault()`는 `folio_unlock()` → `folio_put()` → `release_fault_lock(vmf)` 후 0-락 수면하고 `VM_FAULT_RETRY`를 반환한다.
- 재시도 도중 타 스레드가 PTE를 이미 쓰기 가능으로 전환해 `wp_page_shared`에 재진입하지 않는 경우에도 `meta_ext_fault_retried`가 남지 않도록 `handle_mm_fault()` `out:`에서 `!(ret & VM_FAULT_RETRY)` 조건으로 무조건 `0` 클리어한다.

---

## 3. Plane 2 상세: 4-FS 락 컨텍스트 매트릭스 및 eBPF 락프리 정산 (`836 KiB`)

### BPF 맵 메모리 레이아웃 (`meta_ext_common.h` + `meta_ext_slot_helpers.h`)
- `tenant_cfg_slots`: `4,096 × 48 B = 192 KiB`
- `tenant_state_slots`: `4,096 × 120 B = 480 KiB`
- `global_state_map`: `256 × 112 B = 28 KiB` (`dev_slot_overflows` 텔레메트리 포함, 8-probe 선형 탐색 + `60 s` 유휴 슬롯 sentinel-CAS 회수)
- `tx_ring_map`: `256 × 544 B = 136 KiB` (`256 active tx × 64 atomic-CAS participants`)
- **총 BPF 맵 메모리:** **`836 KiB`** (해시맵 0건, `j_list_lock`/`xc_cil_lock` 하에서 완전 $O(1)$ 락프리)

### v10.0 eBPF 동시성 경화 4건 (`meta_ext_bpf/`)
1. **단일 스냅샷 `st->tokens` 판독 & 오버플로 가드:** 6개 전 정책에서 `__s64 tok = *(volatile __s64 *)&st->tokens;` 단일 판독 후 `if (tok < 0)` 및 `deficit > (256ULL << 20)` 클램프를 적용해 멀티스레드 TOCTOU 부호 언더플로 원천 제거.
2. **ARM64 BPF JIT 합법 원자 배리어:** `__sync_synchronize()`를 제거하고 읽기 경로 `__sync_fetch_and_add(&gst->dev_id, 0)` (ARM64 `ldaddal`), 게시 경로 `__sync_val_compare_and_swap(&gst->dev_id, 0xFFFFFFFFU, dev_id)` (ARM64 `casal`)로 정합화.
3. **대칭 4-iter CAS `credit_tokens_bounded()`:** `debit_tokens_bounded()`와 동일한 4회 언롤 CAS 루프로 상한 클램프 정밀도 확보.
4. **FS-독립 CoW 메타 플래그 (`META_FL_COW_META`):** `fs/btrfs` 어댑터가 플래그를 설정하도록 변경해 eBPF 정책 내부의 `BTRFS_SUPER_MAGIC` 하드코딩을 완전 제거.

---

## 4. Opt-In RPO 메모리 순서 및 에러 안전성 (`fs/ext4/fsync.c`, `namei.c`, `super.c`, `fs/sync.c`)

1. **`fs/ext4/fsync.c`:** `EXT4_MOUNT_ORDERED_DATA && BARRIER && !FAST_COMMIT && s_journal` 4중 가드; 스핀락 이전에 `ext4_inode_attach_jinode()` 선할당(GFP_NOFS 수면 안전), 락 내부에서 `smp_store_release(&ei->i_meta_rpo_pending, 1)` 게시.
2. **`fs/ext4/namei.c` (`ext4_rename` & `ext4_cross_rename`):** `smp_load_acquire(&ei->i_meta_rpo_pending)` → `smp_load_acquire(&ei->jinode)` 순서로 로드한 뒤 **`retval = jbd2_journal_inode_ranged_write(handle, ji, 0, LLONG_MAX); if (unlikely(retval)) goto end_rename;`**로 오류를 전파하고, `retval == 0` 성공 확정 직전에만 `WRITE_ONCE(ei->i_meta_rpo_pending, 0)`를 수행한다(`-ENOTEMPTY` 등으로 리네임이 실패해도 다음 재시도에서 피닝이 유지됨).
3. **`fs/ext4/super.c` (`ext4_meta_rpo_work_fn`, `ext4_freeze`, `ext4_unfreeze`, `ext4_reconfigure`):** `s_meta_rpo_lock` 하에서 `s_meta_rpo_frozen` 설정 및 `cancel_delayed_work_sync(&sbi->s_meta_rpo_work)`로 동결/RO 리마운트 시 워치독을 안전하게 정지한다.

---

## 5. 14-Path `CONFIG_PROVE_LOCKING=y` 검증 스위트

프로덕션 빌드(`#34`, `CONFIG_LOCKDEP=n`)와 동일한 커널 커밋을 `CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y`로 빌드(`#34-lockdep`)해 **14개 동시성 경로 전수**를 검증한다 (`14/14 PASS`, `0` lockdep 위반, `0` dmesg splat):
- Paths 1–12: 32-스레드 VFS, `120/120 ovl_setattr`, `io_uring` `ASYNC_CANCEL` + `200` 링 종료 경합, `sync`/`syncfs`/`xattr`/`linkat`, `F2FS` roll-forward, `rpo_ms=300` 워치독, 6종 BPF 정책, 20회 `BPF_LINK_UPDATE`, 16-스레드 30 s `MAP_SHARED` `FOLL_NOWAIT`, `10k` cgroup 회수, `50× fsfreeze`/RO 리마운트, `XFS`/`Btrfs`/`ovl_open`.
- **Path 13 (v10.0 신규):** `IOSQE_IO_LINK` + `IORING_OP_SYMLINKAT` + `IO_WQ_WORK_CANCEL` 동시 취소 경합.
- **Path 14 (v10.0 신규):** `ext4_rename` `-ENOTEMPTY` 실패 후 재시도 시 `i_meta_rpo_pending` 피닝 유지 검증.
