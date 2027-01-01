#!/usr/bin/env python3
"""
Generate STATOR / SOSP Best-Paper publication-grade vector PDF graphs and
standalone shared legends for meta_ext (Figs. 1, 3, 8, 9, 10, 11).

Design principles derived from STATOR (OSDI'27), HITO (VLDB'27), BCF (SOSP'25
Best Paper), Belfast (OSDI'25), and Memstrata (OSDI'24):
  - Exact 1:1 physical inches (ZERO LaTeX downscaling!) so fonts render at true
    8.5 pt axis labels, 7.5 pt tick labels, 8.0 pt legends, 6.8-7.2 pt callouts.
  - Liberation Sans TrueType embedded (pdf.fonttype = 42), matching STATOR.
  - Identical panel heights and exact fixed axes rectangles across every row so
    LaTeX \\subfloat panels align horizontally to 0.00 mm.
  - Distinct, colorblind-aware hue + hatch grammar (no muddy same-hue blues)
    with signature vivid orange (#E6550D) for strict-POSIX meta_ext and deep
    crimson (#B91C1C) for opt-in meta_ext-RPO.
  - Standalone centered shared legend PDFs above multi-panel rows, zero baked-in
    (a)/(b) titles, crisp 4-sided frames, subtle dashed y-grids, generous headroom.
"""
import os
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from matplotlib.lines import Line2D

os.environ["TZ"] = "UTC"

FIG_DIR = Path("/home/bigdatalab/skim/Test/Warewall-Paper/Figures")

# Unified publication style (exact 1:1 pt sizing)
plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Liberation Sans", "DejaVu Sans"],
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "axes.linewidth": 0.75,
    "axes.edgecolor": "#262626",
    "axes.labelcolor": "#111111",
    "axes.labelsize": 8.3,
    "axes.labelpad": 2.5,
    "xtick.color": "#111111",
    "ytick.color": "#111111",
    "xtick.labelsize": 7.4,
    "ytick.labelsize": 7.4,
    "xtick.major.size": 2.6,
    "ytick.major.size": 2.6,
    "xtick.minor.size": 1.5,
    "ytick.minor.size": 1.5,
    "xtick.major.width": 0.65,
    "ytick.major.width": 0.65,
    "xtick.direction": "in",
    "ytick.direction": "in",
    "hatch.linewidth": 0.55,
    "hatch.color": "#1F2937",
    "grid.color": "#CBD5E1",
    "grid.linestyle": "--",
    "grid.linewidth": 0.55,
    "errorbar.capsize": 2.0,
})

# Cohesive, clearly separated palette + hatch grammar across ALL figures
STYLES = {
    "linux":     dict(color="#334155", hatch="",     edge="#111827", label="Linux"),
    "iolat":     dict(color="#CBD5E1", hatch="///",  edge="#1F2937", label="io.latency"),
    "iocost":    dict(color="#60A5FA", hatch="\\\\\\", edge="#1E3A8A", label="blk-iocost"),
    "iomax":     dict(color="#14B8A6", hatch="...",  edge="#115E59", label="io.max"),
    "meta":      dict(color="#E6550D", hatch="",     edge="#111827", label="meta_ext (POSIX)"),
    "meta_s":    dict(color="#E6550D", hatch="",     edge="#111827", label="meta_ext"),
    "wear":      dict(color="#FBBF24", hatch="---",  edge="#78350F", label="WearBudget"),
    "rpo":       dict(color="#B91C1C", hatch="///",  edge="#450A0A", label="meta_ext-RPO"),
    "elast":     dict(color="#7C3AED", hatch="xxx",  edge="#2E1065", label="ElasticFair"),
    "user_base": dict(color="#C4B5FD", hatch="///",  edge="#4C1D95", label="Userspace"),
    "user_path": dict(color="#7C3AED", hatch="",     edge="#2E1065", label="Userspace (+path)"),
    "mnt_wb":    dict(color="#CBD5E1", hatch="///",  edge="#1F2937", label="writeback"),
    "mnt_fc":    dict(color="#60A5FA", hatch="\\\\\\", edge="#1E3A8A", label="FastCommit"),
    "mnt_b15":   dict(color="#14B8A6", hatch="...",  edge="#115E59", label="Batch 15 ms"),
}

C_META = "#E6550D"
C_RPO  = "#B91C1C"
C_BG   = "#1D4ED8"
C_TEAL = "#0F766E"
C_IDLE = "#D1FAE5"

METADATA = {"Creator": "", "Producer": "", "Title": "", "Author": ""}


def save_pdf(fig, name):
    out = FIG_DIR / f"{name}.pdf"
    fig.savefig(out, format="pdf", metadata=METADATA)
    plt.close(fig)
    print(f"Wrote {out.name}")


def make_legend_pdf(name, handles, ncol, fig_w, fig_h=0.22, fontsize=7.8,
                    colspacing=1.0, handlelen=1.45, handlepad=0.4):
    fig = plt.figure(figsize=(fig_w, fig_h))
    fig.legend(
        handles=handles,
        loc="center",
        ncol=ncol,
        frameon=False,
        fontsize=fontsize,
        columnspacing=colspacing,
        handlelength=handlelen,
        handleheight=0.82,
        handletextpad=handlepad,
        borderaxespad=0.0,
        borderpad=0.0,
        labelspacing=0.28,
    )
    save_pdf(fig, name)


def style_bar_axes(ax, yticks, ylim, ylabel, xticks=None, xticklabels=None):
    ax.set_ylim(*ylim)
    ax.set_yticks(yticks)
    ax.set_ylabel(ylabel)
    ax.yaxis.grid(True, zorder=0)
    ax.set_axisbelow(True)
    ax.tick_params(axis="x", length=0 if xticklabels is None else 2.2, pad=2.5)
    ax.tick_params(axis="y", pad=2.2)
    if xticks is not None:
        ax.set_xticks(xticks)
    if xticklabels is not None:
        ax.set_xticklabels(xticklabels, linespacing=0.92)
    else:
        ax.set_xticklabels([])


def patch_for(key, label=None):
    s = STYLES[key]
    return Patch(
        facecolor=s["color"],
        edgecolor=s["edge"],
        hatch=s["hatch"],
        linewidth=0.65,
        label=label if label is not None else s["label"],
    )


def draw_bars(ax, xs, vals, keys, width=0.62, yerr=None):
    for i, (x, v, k) in enumerate(zip(xs, vals, keys)):
        s = STYLES[k]
        kw = dict(
            width=width,
            color=s["color"],
            edgecolor=s["edge"],
            linewidth=0.70,
            zorder=3,
        )
        if s["hatch"]:
            kw["hatch"] = s["hatch"]
        if yerr is not None and yerr[i] > 0:
            kw["yerr"] = yerr[i]
            kw["error_kw"] = dict(ecolor="#111827", elinewidth=0.75, capsize=2.1, capthick=0.7, zorder=4)
        ax.bar(x, v, **kw)


# ============================================================================
# FIGURE 1: Introduction Teaser (Single-Column, 2 subfloats + shared legend)
# Exact width: 2 x 1.62 in + gap = 3.33 in (\columnwidth)
# ============================================================================
def round_half_up(v, decimals=0):
    p = 10 ** decimals
    return np.floor(v * p + 0.5 + 1e-12) / p


def build_fig1():
    handles = [
        patch_for("linux"),
        patch_for("iolat"),
        patch_for("iocost"),
        patch_for("iomax"),
        patch_for("meta", "meta_ext (POSIX)"),
    ]
    make_legend_pdf("fig1_legend", handles, ncol=3, fig_w=3.26, fig_h=0.35,
                    fontsize=7.6, colspacing=1.0, handlelen=1.35)

    W, H = 1.62, 1.15
    RECT = [0.28, 0.08, 0.69, 0.87]

    # (a) Saturated DB Throughput (n=3 x 30s interleaved, +-95% CI)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    xs = np.arange(5)
    vals = [157.4, 154.7, 155.7, 335.1, 489.3]
    errs = [15.1, 15.3, 20.0, 49.1, 35.1]
    keys = ["linux", "iolat", "iocost", "iomax", "meta"]
    draw_bars(ax, xs, vals, keys, width=0.66, yerr=errs)
    style_bar_axes(ax, [0, 200, 400, 600], (0, 660), "SQLite TPS")
    ax.set_xlim(-0.62, 4.62)
    for x, v, e, k in zip(xs, vals, errs, keys):
        is_m = (k == "meta")
        ax.text(x, v + e + 16, f"{int(round_half_up(v, 0))}", ha="center", va="bottom",
                fontsize=6.7 if is_m else 6.2,
                fontweight="bold" if is_m else "normal",
                color=C_META if is_m else "#1F2937")
    save_pdf(fig, "fig1a")

    # (b) 20 Hz Host Flash Writes (n=3, +-95% CI)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    xs = np.arange(4)
    vals = [8.14, 7.92, 3.07, 0.98]
    errs = [0.56, 0.85, 0.05, 0.01]
    keys = ["linux", "iocost", "iomax", "meta"]
    draw_bars(ax, xs, vals, keys, width=0.62, yerr=errs)
    style_bar_axes(ax, [0, 3, 6, 9], (0, 11.2), "Host Writes (MiB/s)")
    ax.set_xlim(-0.62, 3.62)
    for x, v, e, k in zip(xs, vals, errs, keys):
        is_m = (k == "meta")
        ax.text(x, v + e + 0.30, f"{v:.2f}", ha="center", va="bottom",
                fontsize=6.8 if is_m else 6.4,
                fontweight="bold" if is_m else "normal",
                color=C_META if is_m else "#1F2937")
    save_pdf(fig, "fig1b")


# ============================================================================
# FIGURE 3: Background Motivation (Single-Column, 2 subfloats, no legend needed)
# ============================================================================
def build_fig3():
    W, H = 1.62, 1.28
    RECT = [0.29, 0.25, 0.68, 0.70]

    # (a) Same-Arch Same-Syscall Fast-Path Overhead (ARM64 tmpfs fdatasync, log ns)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    xs = np.arange(3)
    vals = [4278, 5889, 2.31]
    keys = ["user_base", "user_path", "meta"]
    draw_bars(ax, xs, vals, keys, width=0.56)
    ax.set_yscale("log")
    style_bar_axes(
        ax,
        yticks=[1, 10, 100, 1000, 10000],
        ylim=(0.8, 42000),
        ylabel="Latency (ns, log)",
        xticks=xs,
        xticklabels=["User\n(base)", "User\n(+path)", "meta_ext"],
    )
    ax.set_xlim(-0.58, 2.58)
    ax.minorticks_off()
    ax.tick_params(axis="x", labelsize=6.9)
    ax.get_xticklabels()[2].set_fontweight("bold")
    ax.get_xticklabels()[2].set_color(C_META)
    ax.text(0, 4278 * 1.28, "4,278", ha="center", va="bottom", fontsize=6.5, color="#1F2937")
    ax.text(1, 5889 * 1.28, "5,889", ha="center", va="bottom", fontsize=6.5, color="#1F2937")
    ax.text(2, 2.31 * 1.55, "+2.3 ns\n(net)", ha="center", va="bottom",
            fontsize=6.5, fontweight="bold", color=C_META, linespacing=0.92)
    save_pdf(fig, "fig3a")

    # (b) ext4 Mount Tuning P99 (n=3 x 20s interleaved bare-metal RPi 5 microSD)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    xs = np.arange(4)
    vals = [60.84, 76.96, 70.26, 62.11]
    raw_trials = [
        [72.99, 32.91, 76.62],
        [77.51, 74.60, 78.77],
        [71.31, 70.35, 69.13],
        [31.20, 76.97, 78.16],
    ]
    keys = ["linux", "mnt_wb", "mnt_fc", "mnt_b15"]
    draw_bars(ax, xs, vals, keys, width=0.58)
    for x, pts in zip(xs, raw_trials):
        jitter = [-0.11, 0.0, 0.11]
        ax.scatter([x + j for j in jitter], pts, s=9, color="#FFFFFF",
                   edgecolor="#111827", linewidth=0.65, zorder=5)
    style_bar_axes(
        ax,
        yticks=[0, 25, 50, 75, 100],
        ylim=(0, 104),
        ylabel="SQLite P99 (ms)",
        xticks=xs,
        xticklabels=["Def.\n(ord)", "Write-\nback", "Fast-\nCmt", "Batch\n15ms"],
    )
    ax.set_xlim(-0.62, 3.62)
    ax.tick_params(axis="x", labelsize=6.7)
    ax.axhline(6.77, color="#0F766E", linestyle="--", linewidth=0.85, zorder=4)
    ax.text(3.52, 9.8, "Solo FG: 6.8", ha="right", va="bottom",
            fontsize=5.8, fontweight="bold", color="#0F766E",
            bbox=dict(facecolor="white", edgecolor="#0F766E", linewidth=0.45, pad=0.9, alpha=0.95),
            zorder=6)
    for x, v, pts in zip(xs, vals, raw_trials):
        top = max(v, max(pts))
        ax.text(x, top + 3.2, f"{v:.1f}", ha="center", va="bottom",
                fontsize=6.5, fontweight="bold", color="#B91C1C")
    save_pdf(fig, "fig3b")


# ============================================================================
# FIGURE 8: Saturated 4-Tenant Isolation & Matched-Rate Pareto (Full-Width)
# ============================================================================
def build_fig8():
    handles = [
        patch_for("linux"),
        patch_for("iolat"),
        patch_for("iocost"),
        patch_for("iomax"),
        patch_for("meta_s", "meta_ext"),
        patch_for("wear"),
        patch_for("rpo"),
        patch_for("elast"),
    ]
    make_legend_pdf("fig8_legend", handles, ncol=8, fig_w=6.85, fig_h=0.22,
                    fontsize=7.6, colspacing=0.85, handlelen=1.25, handlepad=0.35)

    W, H = 2.26, 1.34
    RECT = [0.22, 0.23, 0.74, 0.72]

    keys8 = ["linux", "iolat", "iocost", "iomax", "meta_s", "wear", "rpo", "elast"]
    xs8 = np.arange(8)

    # (a) Saturated SQLite TPS (n=3 x 30 s interleaved, +-95% CI)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    vals = [157.4, 154.7, 155.7, 335.1, 489.3, 473.5, 466.5, 387.8]
    errs = [15.1, 15.3, 20.0, 49.1, 35.1, 40.5, 19.9, 14.2]
    draw_bars(ax, xs8, vals, keys8, width=0.70, yerr=errs)
    style_bar_axes(ax, [0, 200, 400, 600], (0, 670), "SQLite TPS")
    ax.set_xlim(-0.65, 7.65)
    y_offs = [12, 42, 12, 14, 14, 48, 14, 14]
    for x, v, e, dy, k in zip(xs8, vals, errs, y_offs, keys8):
        col = C_META if k == "meta_s" else (C_RPO if k == "rpo" else "#1F2937")
        wt = "bold" if k in ("meta_s", "rpo") else "normal"
        ax.text(x, v + e + dy, f"{int(round_half_up(v, 0))}", ha="center", va="bottom",
                fontsize=6.1, fontweight=wt, color=col)
    ax.set_xlabel("Policy (Saturated, n=3)", labelpad=3.5)
    save_pdf(fig, "fig8a")

    # (b) Saturated SQLite P99 (n=3 x 30 s interleaved, +-95% CI)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    vals = [41.11, 48.41, 47.99, 14.56, 7.05, 7.56, 7.15, 10.91]
    errs = [37.88, 40.09, 42.87, 8.40, 0.36, 1.17, 0.79, 2.62]
    draw_bars(ax, xs8, vals, keys8, width=0.70, yerr=errs)
    style_bar_axes(ax, [0, 25, 50, 75, 100], (0, 118), "SQLite P99 (ms)")
    ax.set_xlim(-0.65, 7.65)
    y_offs = [2.2, 3.0, 2.2, 2.2, 2.0, 11.0, 2.0, 3.0]
    for x, v, e, dy, k in zip(xs8, vals, errs, y_offs, keys8):
        col = C_META if k == "meta_s" else (C_RPO if k == "rpo" else "#1F2937")
        wt = "bold" if k in ("meta_s", "rpo") else "normal"
        ax.text(x, v + e + dy, f"{v:.1f}", ha="center", va="bottom",
                fontsize=6.1, fontweight=wt, color=col)
    ax.set_xlabel("Policy (Saturated, n=3)", labelpad=3.5)
    save_pdf(fig, "fig8b")

    # (c) n=5 Matched-Rate Pareto (+-95% CI)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    ax.set_xscale("log")
    ax.set_xlim(1.75, 85)
    ax.set_ylim(0, 38)
    ax.set_xticks([2, 5, 10, 25, 60])
    ax.set_xticklabels(["2", "5", "10", "25", "60"])
    ax.minorticks_off()
    ax.set_yticks([0, 10, 20, 30])
    ax.set_xlabel("Background Rate (ops/s, log)")
    ax.set_ylabel("SQLite P99 (ms)")
    ax.grid(True, linestyle="--", linewidth=0.5, color="#CBD5E1", zorder=0)
    ax.set_axisbelow(True)

    # Solo FG reference line (cleanly labeled in open bottom-right space, left of Linux CI)
    ax.axhline(6.77, color="#475569", linestyle="--", linewidth=0.85, zorder=2)
    ax.annotate("Solo FG (6.77)", xy=(40, 6.77), xytext=(53, 1.3),
                ha="right", va="bottom", fontsize=6.1, color="#334155",
                arrowprops=dict(arrowstyle="-", color="#64748B", lw=0.55))

    # io.max line (w4, w10)
    ax.errorbar([4.07, 10.07], [7.57, 8.60], yerr=[1.18, 1.73],
                fmt="-s", color=C_TEAL, markersize=3.8, linewidth=1.05,
                markeredgecolor="#111827", markeredgewidth=0.5,
                elinewidth=0.85, capsize=2.2, zorder=4)
    ax.text(4.0, 11.4, "w4", ha="center", va="bottom", fontsize=6.6, color=C_TEAL, fontweight="bold")
    ax.text(10.1, 12.6, "w10", ha="center", va="bottom", fontsize=6.6, color=C_TEAL, fontweight="bold")

    # Linux (clipped upper CI at 38)
    ax.errorbar([58.36], [28.31], yerr=[[23.96], [9.5]],
                fmt="^", color="#334155", markersize=4.6,
                markeredgecolor="#111827", markeredgewidth=0.5,
                elinewidth=0.85, capsize=2.2, zorder=4)
    ax.text(46.0, 28.5, "Linux", ha="right", va="center", fontsize=6.8, color="#334155", fontweight="bold")

    # Strict-POSIX meta_ext family (WearBudget, Auto, ElasticFair)
    ax.errorbar([2.83, 3.85, 11.27], [6.89, 7.29, 7.63], yerr=[0.18, 0.35, 0.41],
                fmt="-o", color=C_META, markersize=4.0, linewidth=1.15,
                markeredgecolor="#111827", markeredgewidth=0.5,
                elinewidth=0.85, capsize=2.0, zorder=5)
    ax.annotate("Wear/TailG", xy=(2.83, 6.4), xytext=(1.95, 1.4),
                fontsize=6.2, fontweight="bold", color=C_META,
                arrowprops=dict(arrowstyle="-", color=C_META, lw=0.6))
    ax.annotate("Auto", xy=(3.85, 8.1), xytext=(2.40, 23.0),
                ha="center", fontsize=6.5, fontweight="bold", color=C_META,
                arrowprops=dict(arrowstyle="-", color=C_META, lw=0.65))
    ax.text(9.6, 4.9, "Elast", ha="center", va="top", fontsize=6.3, fontweight="bold", color="#7C3AED")

    # Opt-in RPO diamond
    ax.errorbar([26.41], [7.03], yerr=[0.34],
                fmt="D", color=C_RPO, markersize=4.5,
                markeredgecolor="#111827", markeredgewidth=0.5,
                elinewidth=0.85, capsize=2.0, zorder=6)
    ax.text(26.41, 9.6, "RPO\n(6.5\u00d7 bg)", ha="center", va="bottom",
            fontsize=6.4, fontweight="bold", color=C_RPO, linespacing=0.92)

    save_pdf(fig, "fig8c")


# ============================================================================
# FIGURE 9: Intermittent 20 Hz Duty Cycle & 4-FS Generalization (Full-Width)
# ============================================================================
def build_fig9():
    handles = [
        patch_for("linux"),
        patch_for("iocost"),
        patch_for("iomax"),
        patch_for("meta", "meta_ext (POSIX)"),
        patch_for("rpo"),
    ]
    make_legend_pdf("fig9_legend", handles, ncol=5, fig_w=6.20, fig_h=0.22,
                    fontsize=7.8, colspacing=1.15, handlelen=1.45, handlepad=0.4)

    W, H = 2.26, 1.30
    RECT = [0.22, 0.22, 0.74, 0.73]

    xs5 = np.arange(5)
    keys5 = ["linux", "iocost", "iomax", "meta", "rpo"]
    xlabels5 = ["Linux", "blk-\niocost", "io.max", "meta\nPOSIX", "meta\nRPO"]

    # (a) 20 Hz Host Writes
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    vals = [8.14, 7.92, 3.07, 0.98, 1.00]
    errs = [0.56, 0.85, 0.05, 0.01, 0.03]
    draw_bars(ax, xs5, vals, keys5, width=0.60, yerr=errs)
    style_bar_axes(ax, [0, 3, 6, 9], (0, 11.4), "Host Writes (MiB/s)", xs5, xlabels5)
    ax.set_xlim(-0.62, 4.62)
    ax.tick_params(axis="x", labelsize=6.8)
    for x, v, e, k in zip(xs5, vals, errs, keys5):
        col = C_META if k == "meta" else (C_RPO if k == "rpo" else "#1F2937")
        wt = "bold" if k in ("meta", "rpo") else "normal"
        ax.text(x, v + e + 0.30, f"{v:.2f}", ha="center", va="bottom",
                fontsize=6.7, fontweight=wt, color=col)
    save_pdf(fig, "fig9a")

    # (b) 20 Hz SQLite P50
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    vals = [11.35, 11.01, 6.99, 4.77, 4.81]
    errs = [2.19, 2.03, 0.40, 0.16, 0.32]
    draw_bars(ax, xs5, vals, keys5, width=0.60, yerr=errs)
    style_bar_axes(ax, [0, 5, 10, 15], (0, 18.6), "SQLite P50 (ms)", xs5, xlabels5)
    ax.set_xlim(-0.62, 4.62)
    ax.tick_params(axis="x", labelsize=6.8)
    for x, v, e, k in zip(xs5, vals, errs, keys5):
        col = C_META if k == "meta" else (C_RPO if k == "rpo" else "#1F2937")
        wt = "bold" if k in ("meta", "rpo") else "normal"
        ax.text(x, v + e + 0.45, f"{round_half_up(v, 1):.1f}", ha="center", va="bottom",
                fontsize=6.7, fontweight=wt, color=col)
    save_pdf(fig, "fig9b")

    # (c) 4-FS Generalization (grouped Linux vs meta_ext)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    fs = ["ext4", "XFS", "F2FS", "Btrfs"]
    lin_v = [67.4, 117.7, 33.0, 31.9]
    lin_e = [22.0, 29.3, 3.0, 3.3]
    met_v = [173.3, 167.2, 164.1, 43.8]
    met_e = [23.4, 31.0, 24.6, 3.9]
    gains = ["2.57\u00d7", "1.42\u00d7", "4.97\u00d7", "1.37\u00d7"]
    x = np.arange(4)
    bw = 0.34
    sL, sM = STYLES["linux"], STYLES["meta"]
    ax.bar(x - bw/2, lin_v, width=bw, color=sL["color"], edgecolor=sL["edge"],
           linewidth=0.70, yerr=lin_e,
           error_kw=dict(ecolor="#111827", elinewidth=0.72, capsize=2.0, capthick=0.68), zorder=3)
    ax.bar(x + bw/2, met_v, width=bw, color=sM["color"], edgecolor=sM["edge"],
           linewidth=0.70, yerr=met_e,
           error_kw=dict(ecolor="#111827", elinewidth=0.72, capsize=2.0, capthick=0.68), zorder=3)
    style_bar_axes(ax, [0, 80, 160, 240], (0, 265), "SQLite TPS", x, fs)
    ax.set_xlim(-0.55, 3.55)
    for i in range(4):
        top = max(lin_v[i] + lin_e[i], met_v[i] + met_e[i])
        ax.text(x[i] + bw/2, met_v[i] + met_e[i] + 7, gains[i],
                ha="center", va="bottom", fontsize=6.8, fontweight="bold", color=C_META)
    save_pdf(fig, "fig9c")


# ============================================================================
# FIGURE 10: Open-Loop TBW & 300 s Continuous Soak (Full-Width)
# ============================================================================
def build_fig10():
    handles = [
        patch_for("linux"),
        patch_for("meta", r"meta_ext (Strict POSIX / $G_{\mathrm{coal}}$)"),
        patch_for("rpo", "meta_ext-RPO (Bounded-RPO)"),
    ]
    make_legend_pdf("fig10_legend", handles, ncol=3, fig_w=6.00, fig_h=0.22,
                    fontsize=7.8, colspacing=1.35, handlelen=1.45, handlepad=0.4)

    W, H = 2.26, 1.30
    RECT = [0.22, 0.21, 0.74, 0.74]

    # (a) Open-Loop 100% Completion Writes (grouped 1T vs M=4)
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    groups = np.array([0.0, 1.38])
    bw = 0.31
    v_lin = [80.35, 45.36]
    v_pos = [87.17, 31.85]
    v_rpo = [10.79, 7.75]
    for off, vals, key in [(-bw, v_lin, "linux"), (0.0, v_pos, "meta"), (bw, v_rpo, "rpo")]:
        s = STYLES[key]
        kw = dict(width=bw * 0.80, color=s["color"], edgecolor=s["edge"], linewidth=0.70, zorder=3)
        if s["hatch"]:
            kw["hatch"] = s["hatch"]
        ax.bar(groups + off, vals, **kw)
    style_bar_axes(ax, [0, 30, 60, 90], (0, 114), "Writes (KiB/op)",
                   groups, ["Single Writer\n(1T, 25 Hz)", "Multi-Writer\n(M=4, $G_{\\mathrm{coal}}$)"])
    ax.set_xlim(-0.58, 1.98)
    ax.text(groups[0] - bw - 0.02, 80.35 + 2.5, "80.4", ha="center", va="bottom", fontsize=6.4, color="#1F2937")
    ax.text(groups[0] + 0.02,      87.17 + 2.5, "87.2", ha="center", va="bottom", fontsize=6.4, color=C_META, fontweight="bold")
    ax.text(groups[0] + bw + 0.06, 10.79 + 2.5, "10.8\n(7.5\u00d7)", ha="center", va="bottom",
            fontsize=6.1, color=C_RPO, fontweight="bold", linespacing=0.95)
    ax.text(groups[1] - bw - 0.02, 45.36 + 2.5, "45.4", ha="center", va="bottom", fontsize=6.4, color="#1F2937")
    ax.text(groups[1] + 0.03,      31.85 + 2.5, "31.9\n(\u221230%)", ha="center", va="bottom",
            fontsize=6.0, color=C_META, fontweight="bold", linespacing=0.95)
    ax.text(groups[1] + bw + 0.06, 7.75 + 2.5,  "7.8\n(5.9\u00d7)", ha="center", va="bottom",
            fontsize=6.1, color=C_RPO, fontweight="bold", linespacing=0.95)
    save_pdf(fig, "fig10a")

    # (b) 300 s Soak SQLite TPS
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    xs = np.arange(3)
    vals = [177.37, 521.35, 481.69]
    keys = ["linux", "meta", "rpo"]
    draw_bars(ax, xs, vals, keys, width=0.54)
    style_bar_axes(ax, [0, 200, 400, 600], (0, 695), "SQLite TPS",
                   xs, ["Linux", "POSIX", "RPO"])
    ax.set_xlim(-0.58, 2.58)
    ax.text(0, 177.4 + 16, "177.4", ha="center", va="bottom", fontsize=6.8, color="#1F2937")
    ax.text(1, 521.4 + 16, "521.4\n(2.94\u00d7)", ha="center", va="bottom",
            fontsize=6.7, fontweight="bold", color=C_META, linespacing=0.95)
    ax.text(2, 481.7 + 16, "481.7\n(2.72\u00d7)", ha="center", va="bottom",
            fontsize=6.7, fontweight="bold", color=C_RPO, linespacing=0.95)
    save_pdf(fig, "fig10b")

    # (c) 300 s Soak Cumulative Host Writes
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes(RECT)
    vals = [2.298, 2.001, 1.913]
    draw_bars(ax, xs, vals, keys, width=0.54)
    style_bar_axes(ax, [0, 0.8, 1.6, 2.4], (0, 3.30), "Host Writes (GiB)",
                   xs, ["Linux", "POSIX", "RPO"])
    ax.set_xlim(-0.58, 2.58)
    ax.text(0, 2.30 + 0.09, "2.30", ha="center", va="bottom", fontsize=6.8, color="#1F2937")
    ax.text(1, 2.00 + 0.09, "2.00\n(\u221212.9%)", ha="center", va="bottom",
            fontsize=6.6, fontweight="bold", color=C_META, linespacing=0.95)
    ax.text(2, 1.91 + 0.09, "1.91\n(\u221216.8%)", ha="center", va="bottom",
            fontsize=6.6, fontweight="bold", color=C_RPO, linespacing=0.95)
    save_pdf(fig, "fig10c")


# ============================================================================
# FIGURE 11: SLO-Guided meta_ext-Auto Trace & Target SLO Sweep (Full-Width)
# ============================================================================
def build_fig11():
    handles = [
        Line2D([0], [0], color=C_META, lw=1.4, marker="o", ms=3.5,
               markeredgecolor="#111827", markeredgewidth=0.4, label="SQLite Foreground (TPS / P99)"),
        Line2D([0], [0], color=C_BG, lw=1.3, ls="--", marker="s", ms=3.2,
               markeredgecolor="#111827", markeredgewidth=0.4, label="Background Add-on (ops/s)"),
        Patch(facecolor=C_IDLE, edgecolor="#059669", lw=0.6, label="FG Idle Window"),
    ]
    make_legend_pdf("fig11_legend", handles, ncol=3, fig_w=6.20, fig_h=0.22,
                    fontsize=7.8, colspacing=1.25, handlelen=1.7, handlepad=0.45)

    H = 1.34
    # EXACT same vertical bottom & height across ALL 3 panels!
    BOT, HT = 0.24, 0.71

    # (a) 1 Hz Trace (wider: 2.74 in)
    fig = plt.figure(figsize=(2.74, H))
    ax = fig.add_axes([0.19, BOT, 0.63, HT])
    t = np.arange(1, 37)
    fg = [156,112,89,86,89,89,91,92,97,174,409,574,
          0,0,0,0,0,0,0,0,0,0,0,0,
          228,293,360,550,423,437,505,591,567,570,616,600]
    bg = [49,76,89,87,90,91,93,94,100,89,40,10,
          9,22,48,77,103,117,136,135,129,138,138,135,
          85,78,63,20,39,43,25,4,5,3,3,3]

    ax.axvspan(12, 24, color=C_IDLE, alpha=0.70, zorder=0)
    ax.axvline(12, color="#64748B", ls="--", lw=0.65, zorder=1)
    ax.axvline(24, color="#64748B", ls="--", lw=0.65, zorder=1)
    ax.plot(t, fg, color=C_META, lw=1.30, marker="o", ms=2.1, zorder=4)
    ax.set_xlim(0, 36.5)
    ax.set_ylim(0, 845)
    ax.set_xticks([0, 6, 12, 18, 24, 30, 36])
    ax.set_yticks([0, 200, 400, 600])
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("SQLite TPS", color=C_META)
    ax.tick_params(axis="y", colors=C_META)
    ax.yaxis.grid(True, zorder=0)
    ax.set_axisbelow(True)

    ax.text(6.0,  740, "Burst 1",      ha="center", va="center", fontsize=6.6, fontweight="bold", color="#1F2937")
    ax.text(18.0, 740, "FG Idle",      ha="center", va="center", fontsize=6.6, fontweight="bold", color="#065F46")
    ax.text(30.2, 740, "Burst 2 (3 s)", ha="center", va="center", fontsize=6.6, fontweight="bold", color="#1F2937")

    ax2 = ax.twinx()
    ax2.plot(t, bg, color=C_BG, lw=1.15, ls="--", marker="s", ms=1.8, zorder=3)
    ax2.set_ylim(0, 205)
    ax2.set_yticks([0, 50, 100, 150])
    ax2.set_ylabel("BG ops/s", color=C_BG)
    ax2.tick_params(axis="y", colors=C_BG, direction="in", length=2.5, labelsize=7.4)
    ax2.spines["right"].set_color(C_BG)
    ax2.spines["top"].set_visible(False)
    ax2.spines["left"].set_visible(False)
    ax2.spines["bottom"].set_visible(False)
    save_pdf(fig, "fig11a")

    # (b) BG Rate across SLOs (n=5 steady-state, width 1.98 in)
    fig = plt.figure(figsize=(1.98, H))
    ax = fig.add_axes([0.26, BOT, 0.70, HT])
    xs = np.arange(3)
    vals = [4.7, 26.0, 34.0]
    errs = [1.1, 16.1, 15.8]
    ax.bar(xs, vals, width=0.52, color=C_BG, edgecolor="#111827", linewidth=0.70,
           yerr=errs, error_kw=dict(ecolor="#111827", elinewidth=0.75, capsize=2.2, capthick=0.7), zorder=3)
    style_bar_axes(ax, [0, 20, 40, 60], (0, 68), "BG Rate (ops/s)", xs, ["8 ms", "15 ms", "30 ms"])
    ax.set_xlabel("Target SLO")
    ax.set_xlim(-0.58, 2.58)
    ax.yaxis.label.set_color(C_BG)
    for x, v, e in zip(xs, vals, errs):
        ax.text(x, v + e + 2.2, f"{v:.1f}", ha="center", va="bottom",
                fontsize=6.9, fontweight="bold", color=C_BG)
    save_pdf(fig, "fig11b")

    # (c) SQLite P99 across SLOs (n=5 steady-state, width 1.98 in)
    fig = plt.figure(figsize=(1.98, H))
    ax = fig.add_axes([0.26, BOT, 0.70, HT])
    vals = [6.72, 7.63, 7.74]
    errs = [0.11, 0.86, 0.63]
    ax.bar(xs, vals, width=0.52, color=C_META, edgecolor="#111827", linewidth=0.70,
           yerr=errs, error_kw=dict(ecolor="#111827", elinewidth=0.75, capsize=2.2, capthick=0.7), zorder=3)
    style_bar_axes(ax, [0, 3, 6, 9, 12], (0, 13.0), "SQLite P99 (ms)", xs, ["8 ms", "15 ms", "30 ms"])
    ax.set_xlabel("Target SLO")
    ax.set_xlim(-0.58, 2.58)
    ax.yaxis.label.set_color(C_META)
    for x, v, e in zip(xs, vals, errs):
        ax.text(x, v + e + 0.35, f"{v:.2f}", ha="center", va="bottom",
                fontsize=6.7, fontweight="bold", color=C_META)
    save_pdf(fig, "fig11c")


if __name__ == "__main__":
    build_fig1()
    build_fig3()
    build_fig8()
    build_fig9()
    build_fig10()
    build_fig11()
    print("ALL_MPL_GRAPHS_DONE")
