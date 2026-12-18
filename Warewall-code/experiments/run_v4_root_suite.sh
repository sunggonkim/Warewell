#!/usr/bin/env bash
# Turnkey Root/Reboot Suite for WearWall FAST Long Paper §3.1 & §3.5
# Usage:
#   Phase 1 (NO reboot required):  sudo bash experiments/run_v4_root_suite.sh fs
#   Phase 2 (After adding `cgroup_enable=memory cgroup_memory=1` to /boot/firmware/cmdline.txt + reboot):
#                                  bash experiments/run_v4_root_suite.sh memcg
set -euo pipefail
cd "$(dirname "$0")/.."

MODE="${1:-help}"
case "$MODE" in
  fs)
    echo "[Phase 1] Running ext4 fast_commit + per-container loopback ext4 + F2FS baselines..."
    sudo python3 experiments/exp_v4_root_fs_baselines.py
    ;;
  memcg)
    echo "[Phase 2] Checking memory cgroup controller and running real memcg+blkcg Docker io.max..."
    python3 experiments/exp_v4_root_memcg_iomax.py
    ;;
  *)
    echo "Usage:"
    echo "  sudo bash experiments/run_v4_root_suite.sh fs      # ext4 fast_commit + loopback ext4 + F2FS (no reboot)"
    echo "  bash experiments/run_v4_root_suite.sh memcg        # real memcg+blkcg Docker io.max (after cmdline.txt reboot)"
    ;;
esac
