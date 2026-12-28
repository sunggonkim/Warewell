# `meta_ext` 커널 구현 심층 명세 (Linux 7.4.0, 45개 파일, `+2,340 / -27 LOC`)

> **대상 독자:** 운영체제·파일시스템·리눅스 커널 및 eBPF 내부 구조에 익숙한 석사 과정 및 시스템 연구자. 본 문서는 `meta_ext` 패치의 알고리즘(Alg. 1–2), 자료구조 메모리 레이아웃, 4대 I/O 경로의 0-락 경계, `io_uring` 3-상태 CAS 상태 머신, 4-FS 락 컨텍스트 매트릭스, 12-Path `CONFIG_PROVE_LOCKING=y` 검증에서 실제 적발된 4개의 커널 버그, 그리고 `bpf_autotailguard.bpf.c`의 정확한 AIMD 제어 방정식을 소스 코드 기준으로 기술한다.

---

## 1. 커널 패치 매니페스트 및 권한·계약 모델 (Table 4)

| 서브시스템 | 파일 수 | 추가 LOC | 핵심 책임 및 커널 수정 파일 |
| :--- | :---: | :---: | :--- |
| **Core `struct_ops` & Slot Engine** | 신규 2 + 수정 6 | `+1,232` | `include/linux/meta_ext.h`, `kernel/bpf/meta_ext.c`, `bpf_struct_ops` 등록/핫스왑(`.update`), FIFO-RCU generation-tagged `u16` 슬롯 테이블(`4,096` slots), 18개 per-CPU `sysfs` 진단 카운터(`/sys/kernel/meta_ext/stats`) |
| **Plane 1: Zero-Lock Pre-Admission** | 13 (VFS 6, OVL 3, `mm` 1, `io_uring` 3) | `+660` | 28개 VFS 진입점(`fs/sync.c`, `namei.c`, `open.c`, `read_write.c`, `attr.c`, `xattr.c`), `fs/overlayfs/{super,file,copy_up}.c`, `mm/memory.c`, `include/linux/io_uring_types.h`, `io_uring/{io_uring,cancel}.c` |
| **Plane 2: `ext4` / `jbd2` Adapter + TBW** | 11 (`ext4` 8, `jbd2` 3) | `+262` | `include/linux/journal-head.h`(`128 B`), `fs/jbd2/{transaction,commit,checkpoint}.c`, `fs/ext4/{fsync,namei,ialloc,mballoc,inode,page-io,super}.c` |
| **Plane 2: `XFS` / `F2FS` / `Btrfs` Adapters** | 13 (`XFS` 1, `F2FS` 5, `Btrfs` 7) | `+186` | `xlog_cil_insert_items`/`xfsaild_push`, `f2fs` node/data/CP/GC, `btrfs` delayed-ref/`tree-log`/`ordered_io`/`.meta_backing_dev` |
| **합계** | **45개 파일** | **`+2,340 / -27`** | **SLUB 증가 0% (`journal_head == 128 B`, `io_kiocb == 256 B`)**, 온-디스크 포맷 변경 0 |

### ABI 구조체 및 권한 모델 (`include/linux/meta_ext.h`)
- **권한 모델:** `struct_ops` 프로그램 부착 및 `BPF_LINK_UPDATE` 교체는 `CAP_BPF` 또는 위임된 `BPF_TOKEN`을 요구하며, 비특권 컨테이너에서의 호출은 `-EPERM`으로 거부된다.
- **6-튜플 입력 컨텍스트 (`struct meta_admit_ctx`, 읽기 전용):**
  ```c
  struct meta_admit_ctx {
      __u64 cgroup_id;    /* cg(r): resolved ancestor/self cgroup v2 id */
      __u32 dev_id;       /* dev(sb): backing block dev_t (0 -> fast bypass) */
      __u32 fs_type;      /* fs(sb): EXT4 / XFS / F2FS / BTRFS */
      __u32 op_class;     /* op(r): SYNC_BARRIER / META_WRITE / OVL_COPYUP / MMAP_MKWRITE */
      __u32 flags;        /* META_FL_OVL_COPYUP, META_FL_SYNC_GLOBAL, etc. */
      __u64 ino;          /* ino(r): target inode (used by AppAware for WAL bypass) */
      __u64 size_hint;    /* hint: write/copy_up byte hint */
      __u16 cgroup_slot;  /* generation-tagged u16 slot_id (1..4095) */
      __u16 slot_gen;     /* RCU reclamation generation counter */
  };
  ```
- **Packed 64-bit Verdict 반환값 (`(Δt, g_loc, rpo)`):**
  ```c
  /* bits [0..31]: delay_ns (clamped by kernel to <= 200,000,000 ns)
   * bits [32..47]: g_loc (G_coal block-group steering hint; 0 = none)
   * bits [48..63]: rpo_ms (opt-in bounded-RPO window; 0 = strict POSIX) */
  static __always_inline __u64 meta_pack_v(__u32 delay_ns, __u16 g_loc, __u16 rpo_ms);
  ```

---

## 2. Plane 1 상세: 4대 I/O 경로의 0-락 경계 및 Algorithm 1 (`+660 LOC`)

### 다이어그램 A: 4대 I/O 경로 커널 호출 스택 및 0-락 경계(Lock Boundary) 맵

```mermaid
flowchart LR
    subgraph Z0["0-Lock Safe Sleep Zone (lockdep_depth == 0, in_atomic == 0)"]
        direction TB
        V1["POSIX VFS (28 entry points)<br/>static_branch -> meta_backing_dev(sb)<br/>open_last_lookups: RCU admit -> lazy try_to_unlazy()<br/>filemap_fdatawrite_range() + TASK_KILLABLE sleep"]
        O1["OverlayFS (ovl_open / VFS setattr·rename·unlink)<br/>ovl_dentry_upper == NULL -> META_FL_OVL_COPYUP<br/>++current->meta_ext_admitted_depth"]
        U1["io_uring Detached Soft-Timer<br/>meta_uring_timer_cache (0B io_kiocb bloat)<br/>hrtimer expiry -> REQ_F_META_ADMITTED -> task_work"]
        M1["mmap MAP_SHARED Write Fault<br/>folio_put() + release_fault_lock() (VMA/mmap_lock)<br/>TASK_KILLABLE sleep -> return VM_FAULT_RETRY"]
    end

    subgraph L1["Lock-Held FS / Ring / MM Zone (NO SLEEP ALLOWED)"]
        direction TB
        V2["mnt_want_write(sb_writers) -> inode_lock / lock_rename<br/>-> ext4/XFS/F2FS/Btrfs journal handle"]
        O2["ovl_copy_up_one() [mnt_want_write + ovl_inode_lock]<br/>nested vfs_* bypassed via admitted_depth > 0"]
        U2["io_issue_sqe() [uring_lock / SQPOLL ctx->meta_cgid]<br/>admit() -> !(REQ_F_DMABUF) -> arm timer & SKIP_COMPLETE"]
        M2["wp_page_shared / do_shared_fault<br/>folio_unlock() -> admit() before do_page_mkwrite()"]
    end

    V1 -->|"0 locks held"| V2
    O1 -->|"0 locks held"| O2
    U2 -->|"non-blocking deferral"| U1
    U1 -->|"re-issue (REQ_F_META_ADMITTED)"| U2
    M2 -->|"drop folio & fault lock"| M1
    M1 -->|"VM_FAULT_RETRY (single-retry guard)"| M2
```

### Algorithm 1: Zero-Lock Pre-Admission 의사코드

```text
Algorithm 1: Zero-Lock Pre-Admission at Top-Level Entry r (Lock Depth = 0)
Input:  super_block sb, op_class op, inode ino, size_hint hint
1:  if !static_branch_unlikely(&meta_ext_enabled) then return 0
2:  dev <- meta_ext_backing_dev(sb)                 // <10 ns bypass for tmpfs/procfs/pipe
3:  if dev == 0 or current->meta_ext_admitted_depth > 0 then return 0
4:  (slot, gen) <- rcu_resolve_cgroup_slot(current) // ancestor inheritance walk
5:  (delay_ns, g_loc, rpo_ms) <- rcu_call(ops->admit(cg, dev, fs, op, ino, hint, slot, gen))
6:  delay_ns <- min(delay_ns, 200ms)                // kernel-enforced upper bound
7:  if delay_ns > 0 then
8:      if in LOOKUP_RCU then
9:          if !try_to_unlazy(nd) then return -ECHILD  // retry cleanly in ref-walk
10:     if op == SYNC_BARRIER then
11:         filemap_fdatawrite_range(file->f_mapping, ...) // non-blocking pre-flush
12:     WARN_ON_ONCE(in_atomic() || rcu_preempt_depth() > 0)
13:     schedule_hrtimeout_range(delay_ns, TASK_KILLABLE)  // 0 locks held
14: apply g_loc hint to current->meta_ext_g_coal; return rpo_ms
```

- **일반 버퍼드 `write(2)` 비지연:** 버퍼드 `write(2)`는 Algorithm 1을 호출하지 않고 페이지 캐시에 즉시 기록한다. 후속 `kworker` `delalloc` writeback이 Plane 2에서 토큰을 차감하므로, 다음 메타데이터/동기화 진입 시 누적 비용이 반영된다.
- **`OverlayFS` NULL-안전 백엔드 해석 (`fs/overlayfs/super.c`):**
  ```c
  static dev_t ovl_meta_backing_dev(struct super_block *sb)
  {
      struct ovl_fs *ofs = OVL_FS(sb);
      struct vfsmount *upper = ovl_upper_mnt(ofs);

      if (!upper || !upper->mnt_sb->s_bdev)
          return 0; /* read-only lower-only overlayfs: safe 0 return */
      return upper->mnt_sb->s_bdev->bd_dev;
  }
  ```

### 다이어그램 B: `io_uring` 3-상태 원자적 CAS 취소 및 링 종료 핸드셰이크

```mermaid
stateDiagram-v2
    [*] --> META_TMR_ARMED: delay_ns > 0 & !(REQ_F_DMABUF)<br/>alloc meta_uring_timer<br/>list_add(ctx->meta_timer_list)<br/>hrtimer_start() -> SKIP_COMPLETE

    META_TMR_ARMED --> META_TMR_FIRED: hardirq cb wins<br/>cmpxchg(ARMED -> FIRED)<br/>set REQ_F_META_ADMITTED<br/>io_req_task_work_add()
    META_TMR_FIRED --> [*]: meta_ext_uring_resume_tw()<br/>hrtimer_cancel() + kmem_cache_free(mt)

    META_TMR_ARMED --> META_TMR_CANCELING: ASYNC_CANCEL or cancel_all wins<br/>cmpxchg(ARMED -> CANCELING)<br/>under ctx->meta_timer_lock:<br/>list_del_init()
    META_TMR_CANCELING --> [*]: spin_unlock(meta_timer_lock)<br/>hrtimer_cancel() [sync wait, 0 deadlock]<br/>kmem_cache_free(mt) + -ECANCELED
```

- **`io_kiocb` 공용체 상호 배타성 가드 (`io_uring/io_uring.c:1694`):** `include/linux/io_uring_types.h`에서 `meta_timer`를 `dmabuf_map`과 공용체로 배치해 `sizeof(struct io_kiocb) == 256 B`를 유지하며, 지연 진입 전 `if (unlikely(req->flags & REQ_F_DMABUF))` 검사로 등록된 dmabuf 요청과의 충돌을 원천 차단한다.
- **`mmap(MAP_SHARED)` 단일 재시도 가드 (`mm/memory.c` `wp_page_shared` & `do_shared_fault`):** `folio_unlock(folio)` 이후 `FAULT_FLAG_USER && FAULT_FLAG_ALLOW_RETRY && !(flags & (FAULT_FLAG_RETRY_NOWAIT | FAULT_FLAG_TRIED))`를 검사해 `folio_put(folio)` → `release_fault_lock(vmf)` → `__meta_ext_pre_admit_sleep()` → `VM_FAULT_RETRY`를 반환한다.

---

## 3. Plane 2 상세: 4-FS 락 컨텍스트 매트릭스 및 Algorithm 2 (`+448 LOC`)

### 다이어그램 C: Plane 2 4-FS 락 컨텍스트 및 교차 컨텍스트 정산 파이프라인

```mermaid
flowchart TB
    subgraph SRC["Dirtying Contexts (Tenant cgroup / kworker wbc_cgid)"]
        E_D["ext4: jbd2_journal_stop (batched)<br/>iomap/do_writepages + end_io_rsv_work"]
        X_D["XFS: xlog_cil_insert_items (li_meta_cgid)<br/>xfs_vm_writepages"]
        F_D["F2FS: f2fs_write_node/data_pages<br/>roll-forward fsync"]
        B_D["Btrfs: btrfs_add_delayed_tree_ref<br/>btrfs_sync_log / finish_ordered_io"]
    end

    subgraph RING["Lockless Per-Device eBPF Ring (136 KiB = 256 tx x 64 CAS slots, Total Maps 834 KiB)"]
        CD["charge_dirty() [O(1), RCU, NO SLEEP, 0 Hash Maps]<br/>slot = u16(1..4095) + gen tag + ancestor inherit<br/>1) E[hash(dev,tx)] += d_i (CAS)<br/>2) Non-refundable provisional debit d_i (I2)"]
        CC["charge_commit() [Root kthread: jbd2 / xlog_cil / f2fs_cp / btrfs-tx]<br/>if E.tag != (dev,tx) or D_tx == 0: return<br/>bpf_loop(k<=64): share_i = floor(P * d_i / D_tx) (I1)<br/>debit max(0, share_i - d_i) -> update dev_state[dev]"]
    end

    subgraph WB["Disjoint Home-WB & GC Counters (I3)"]
        JH["ext4 __jbd2_journal_remove_checkpoint<br/>journal_head::b_meta_slots[4] (128B, 0% bloat)<br/>XFS xfsaild_push -> META_FL_HOME_WB"]
        GC["F2FS do_garbage_collect -> META_FL_FS_GC"]
    end

    E_D & X_D & F_D & B_D --> CD
    CD -->|"tx_seq committed"| CC
    E_D -.->|"tag u16[4]"| JH
    JH & GC -->|"disjoint telemetry (no double count)"| RING
```

### Algorithm 2: Lock-Free Cross-Context Causal Charging 의사코드

```text
Algorithm 2: O(1) Non-Sleeping Dirty Recording & Proportional Commit Settlement
// Active tx_ring: 256 entries x 64 CAS participants (136 KiB), BPF_MAP_TYPE_ARRAY (0 Hash Maps)

procedure CHARGE_DIRTY(cgid, dev, tx_seq, bytes, flags):
1:  if flags & (META_FL_HOME_WB | META_FL_FS_GC) then
2:      atomic_add(tenant_slots[slot].disjoint_counter[flags], bytes); return   // (I3)
3:  E <- &tx_ring[hash(dev, tx_seq) & 255]
4:  if E->tag != (dev, tx_seq) then CAS_reset(E, (dev, tx_seq))
5:  atomic_add(E->participant[slot].d_i, bytes)                                 // up to 64 slots
6:  atomic_add(E->D_tx, bytes)
7:  debit_non_refundable(tenant_slots[slot], bytes)                             // (I2)

procedure CHARGE_COMMIT(dev, tx_seq, phys_bytes, flushes, commit_ns):
1:  E <- &tx_ring[hash(dev, tx_seq) & 255]
2:  if E->tag != (dev, tx_seq) or E->D_tx == 0 then return                      // housekeeping/overwrite guard
3:  D_tx <- E->D_tx
4:  bpf_loop(k_E <= 64):                                                        // verifier-bounded O(k_E)
5:      share_i <- floor(phys_bytes * d_i / D_tx)                               // (I1) <= 64B rounding
6:      delta_i <- max(0, share_i - d_i)                                        // (I2) non-refundable!
7:      if delta_i > 0 then atomic_sub(tenant_slots[slot_i].tokens, delta_i)
8:  update_dev_state(dev, phys_bytes, flushes, commit_ns)                       // 256-slot linear-probed
```

### 4-FS 훅별 락 컨텍스트 매트릭스

| 파일시스템 | 훅 함수 | 진입 시 보유 커널 락 | 수면·해시맵 금지 사유 | 교차 컨텍스트 신원 복원 소스 |
| :--- | :--- | :--- | :--- | :--- |
| **`ext4/jbd2`** | `jbd2_journal_stop()` | `j_state_lock` / 트랜잭션 핸들 | 저널 커밋 진행 차단 방지 | `current` 또는 `current->meta_ext_wbc_cgid` |
| **`ext4/jbd2`** | `jbd2_journal_commit_transaction()` | `j_list_lock` (spinlock) | 원자적 스핀락 컨텍스트 + lockdep 위반 방지 | `tx_ring[hash(dev, tx)]` (`u16` 슬롯) |
| **`ext4/jbd2`** | `__jbd2_journal_remove_checkpoint()` | `j_list_lock` (spinlock) | 스핀락 내부 | `journal_head::b_meta_slots[4]` (`128 B` 유지) |
| **`ext4`** | `ext4_do_writepages()`, `ext4_iomap_writepages()`, `ext4_end_io_rsv_work()` | writeback / `io_end` workqueue | 비동기 `kworker` 컨텍스트 | `wbc->wb->blkcg_css` / `io_end->meta_cgid` |
| **`XFS`** | `xlog_cil_insert_items()`, `xlog_cil_push_work()`, `xfsaild_push()` | `xc_cil_lock`, `ailp->ail_lock` | 스핀락 + CIL 커밋 직렬화 | `xfs_log_item::li_meta_cgid` |
| **`F2FS`** | `f2fs_write_node_pages()`, `f2fs_write_checkpoint()`, `do_garbage_collect()` | `cp_global_sem`, `gc_lock` | 전역 체크포인트 락 보호 + roll-forward 분리 | `wbc->wb->blkcg_css`, GC는 `META_FL_FS_GC` 분리 |
| **`Btrfs`** | `btrfs_add_delayed_tree_ref()`, `btrfs_sync_log()`, `btrfs_finish_ordered_io()` | tree-log / delayed-ref / ordered lock | 다중 스레드 CoW 락 중첩 방지 | `ordered_extent->meta_cgid`, `.meta_backing_dev` |

---

## 4. `meta_ext-Auto` AIMD 방정식, 디바이스 샤딩, 오픈루프 TBW 구현

### 4.1 `bpf_autotailguard.bpf.c` 정확한 AIMD 제어 방정식 및 상수
- **상수:** `AIMD_INIT_BPS = 4 MiB/s` (`4,194,304 B/s`), `AIMD_MIN_BPS = 256 KiB/s` (`262,144 B/s` 기아 방지 하한), `AIMD_MAX_BPS = 16 MiB/s` (`16,777,216 B/s` 상한), `AIMD_ADD_STEP_BPS = 131,072 B/s` (`+128 KiB/s`), 제어 에포크 `ΔT_epoch = 50 ms`.
- **갱신 규칙 (`charge_commit` 내 디바이스별 실행):**
  - `max(commit_ns, ema_commit_ns) > 0.75 * target_slo_ns` → `aimd_rate_bps = max(AIMD_MIN_BPS, aimd_rate_bps >> 1)` (승법 감소 `×0.5`)
  - `max(commit_ns, ema_commit_ns) < 0.60 * target_slo_ns` → `aimd_rate_bps = min(AIMD_MAX_BPS, aimd_rate_bps + AIMD_ADD_STEP_BPS)` (가법 증가 `+128 KiB/s`)
- **256-Slot Linear-Probed 디바이스 샤딩 & Sentinel-CAS 회수 (`meta_ext_slot_helpers.h`):** 최대 8-probe 선형 탐색으로 독립 블록 디바이스 간 상태 격리. `60 s` 이상 유휴 슬롯 회수 시 `__sync_bool_compare_and_swap(&gst->dev_id, old_dev, 0xFFFFFFFFU)` 센티넬로 배타적 소유권을 확보한 뒤 통계 필드를 0으로 초기화하고 `__sync_synchronize()` 후 새 `dev_id`를 게시해 동시 진입자의 dirty-read 레이스를 원천 차단한다.

### 4.2 Strict-POSIX $G_{\text{coal}}$ (`64-group scan`) 및 Opt-In RPO `ext4_rename()` 피닝
- **Strict-POSIX $G_{\text{coal}}$ (`fs/ext4/ialloc.c`, `mballoc.c`):** 일반 파일 할당 경로인 `find_group_other()` 직전과 `ext4_mb_regular_allocator()`에 64-group free-space scan으로 선택된 $G_{\text{coal}}$ 블록 그룹 힌트를 적용한다(Priority-0 DB 및 `> 64 KiB` 파일 제외).
- **Opt-In RPO 안전성 (`fs/ext4/fsync.c`, `fs/ext4/namei.c`):**
  1. `fs/ext4/fsync.c`: `EXT4_MOUNT_ORDERED_DATA && BARRIER && !EXT4_MF_FAST_COMMIT && s_journal` 4중 검증; `s_meta_rpo_lock` 하 `s_meta_rpo_frozen` 감지 시 `ext4_fsync_journal()` 동기 커밋으로 즉시 폴백.
  2. `fs/ext4/namei.c`: `ext4_rename()` 및 `ext4_cross_rename()`에서 **`ext4_journal_start()` 직전 `ext4_inode_attach_jinode()`를 사전 보장**하고, 트랜잭션 내부에서 `if (!WARN_ON_ONCE(!jinode)) jbd2_journal_inode_ranged_write(handle, jinode, 0, LLONG_MAX);`를 호출해 휘발성 쓰기 캐시 재정렬 하에서도 `data-before-rename` 순서를 보장한다.

---

## 5. 12-Path `CONFIG_PROVE_LOCKING=y` 검증 및 실제 적발된 4개의 커널 버그

프로덕션 커널(`CONFIG_LOCKDEP=n`)에서는 정상 통과하며 마스킹되었던 **4개의 실제 동시성 버그**를 `CONFIG_PROVE_LOCKING=y + CONFIG_DEBUG_ATOMIC_SLEEP=y + CONFIG_PROVE_RCU=y` 12-path 스트레스 스위트에서 적발해 전량 수정했다(`12/12 PASS`, `0 splats`):

1. **동기 쓰기 내부 재진입 `sync` (`pwritev2(RWF_DSYNC)`):** `do_iter_write()`가 `sb_writers` 락을 잡은 뒤 내부 `vfs_fsync_range()`를 호출하면서 2차 수면 시도 → 최상위 VFS 함수 전체 스코프에 `current->meta_ext_admitted_depth` 가드를 적용해 해결.
2. **`OverlayFS copy_up` 내부 재진입 `sync`:** `ovl_copy_up_one()`이 `ovl_inode_lock`과 `mnt_want_write`를 보유한 상태에서 lower-FS `vfs_create`/`vfs_fsync`를 호출할 때 수면 시도 → `ovl_open()`/`setattr` 최상위 0-락 진입부로 제어 이동 + `admitted_depth` 가드로 해결.
3. **비-RCU 컨텍스트 cgroup 포인터 읽기:** `PROVE_RCU`가 `rcu_read_lock()` 보호 없는 cgroup 계층 포인터 역참조를 적발 → 모든 슬롯 해석 및 ancestor 탐색에 명시적 `rcu_read_lock()` / `rcu_dereference()` 적용.
4. **스핀락 보유 상태에서의 `static_branch` 변경:** 정책 부착/해제 시 스핀락 내부에서 `static_branch_enable/disable()` 호출(내부적으로 `cpus_read_lock()` 뮤텍스 획득) → `static_branch` 전환을 스핀락 바깥 뮤텍스 컨텍스트로 이동해 해결.
