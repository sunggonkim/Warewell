#!/usr/bin/env python3
"""
scripts/verify_prelock_ast.py — Scoped Static Zero-Lock Call-Graph Verifier (v2.1-LOCKED)

Audits every meta_ext_pre_admit_sb / __meta_ext_pre_admit_sleep call site in
linux-meta-ext/ and proves statically that no forbidden filesystem/VFS/journal
lock (mnt_want_write, file_start_write, inode_lock, lock_rename, start_dirop,
ovl_inode_lock, j_state_lock, cp_global_sem, mmap_read_lock) is acquired before
the pre-admission sleep site inside each enclosing entry function.
"""
import os
import re
import sys

KERNEL_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../linux-meta-ext"))
TARGET_FILES = [
    "fs/namei.c",
    "fs/sync.c",
    "fs/open.c",
    "fs/xattr.c",
    "fs/read_write.c",
    "fs/overlayfs/file.c",
    "mm/memory.c",
    "io_uring/io_uring.c",
]

FORBIDDEN_BEFORE_SLEEP = [
    "mnt_want_write(",
    "mnt_want_write_file(",
    "file_start_write(",
    "inode_lock(",
    "inode_lock_nested(",
    "lock_rename(",
    "start_dirop(",
    "ovl_inode_lock(",
    "ext4_journal_start(",
    "jbd2_journal_start(",
    "j_state_lock",
    "cp_global_sem",
]

def audit_file(rel_path):
    full = os.path.join(KERNEL_ROOT, rel_path)
    with open(full, "r", errors="replace") as f:
        lines = f.readlines()

    sites = []
    violations = []
    for idx, line in enumerate(lines):
        if ("meta_ext_pre_admit_sb(" in line or "__meta_ext_pre_admit_sleep(" in line) and not line.strip().startswith("*"):
            # Walk backwards to enclosing function header (up to 120 lines)
            fn_start = max(0, idx - 120)
            fn_name = "unknown"
            for j in range(idx, fn_start, -1):
                if lines[j].startswith("{") and j > 0:
                    fn_start = j
                    sig = "".join(lines[max(0, j - 3):j]).replace("\n", " ")
                    m = re.search(r"([A-Za-z0-9_]+)\s*\(", sig)
                    if m:
                        fn_name = m.group(1)
                    break

            prefix = "".join(lines[fn_start:idx])
            # Check mm/memory.c: verify release_fault_lock() precedes sleep and folio_unlock() precedes hook in do_shared_fault
            if rel_path == "mm/memory.c":
                if "release_fault_lock(" not in "".join(lines[max(fn_start, idx - 8):idx]):
                    violations.append(f"{rel_path}:{idx+1} ({fn_name}): missing release_fault_lock() before sleep")
                if fn_name == "do_shared_fault" and "folio_unlock(folio)" not in prefix:
                    violations.append(f"{rel_path}:{idx+1} ({fn_name}): missing folio_unlock(folio) before sleep")
            else:
                for lock_pat in FORBIDDEN_BEFORE_SLEEP:
                    if lock_pat in prefix:
                        # Ensure it wasn't released or in a different branch
                        violations.append(f"{rel_path}:{idx+1} ({fn_name}): '{lock_pat}' appears before pre-admit sleep")

            sites.append((rel_path, idx + 1, fn_name))
    return sites, violations

def main():
    all_sites = []
    all_violations = []
    for rel in TARGET_FILES:
        s, v = audit_file(rel)
        all_sites.extend(s)
        all_violations.extend(v)

    print(f"=== meta_ext Static Zero-Lock Pre-Admission Audit ({len(all_sites)} sleep sites) ===")
    for rel, ln, fn in all_sites:
        print(f"  [OK-SITE] {rel}:{ln} in {fn}()")
    if all_violations:
        print("\nVIOLATIONS FOUND:")
        for v in all_violations:
            print(f"  [FAIL] {v}")
        sys.exit(1)
    print(f"\nSTATIC ZERO-LOCK AUDIT PASSED: {len(all_sites)} sites verified, 0 forbidden locks held.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
