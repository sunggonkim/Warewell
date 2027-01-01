#!/usr/bin/env python3
"""
Generate true visual STATOR / HITO / SOSP Best-Paper TikZ kernel diagrams
for meta_ext (Figs. 2a/2b/2c, 4, 5, 6, 7a/7b).
Pixel-audited at 220 DPI for zero text/border collisions.
"""
import os
import subprocess
from pathlib import Path

FIG_DIR = Path("/home/bigdatalab/skim/Test/Warewall-Paper/Figures")

PREAMBLE = r"""\documentclass[tikz,border=1.5pt]{standalone}
\usepackage{mathptmx}
\usepackage[T1]{fontenc}
\usepackage{amsmath}
\usepackage{amssymb}
\usepackage{pifont}
\usepackage{tikz}
\usetikzlibrary{arrows.meta,positioning,patterns,calc,decorations.pathreplacing}
\pdfsuppressptexinfo=15

\definecolor{bandbg}{HTML}{F4F5F7}
\definecolor{bandbd}{HTML}{6B7280}
\definecolor{cellgray}{HTML}{E5E7EB}
\definecolor{darktxt}{HTML}{111827}
\definecolor{mutetxt}{HTML}{4B5563}

\definecolor{oraStrong}{HTML}{C84B11}
\definecolor{oraFill}{HTML}{F49D6E}
\definecolor{oraPale}{HTML}{FDECE2}

\definecolor{bluStrong}{HTML}{1E3A8A}
\definecolor{bluFill}{HTML}{C8DCF4}
\definecolor{bluPale}{HTML}{EDF4FC}

\definecolor{telStrong}{HTML}{0F766E}
\definecolor{telFill}{HTML}{BFE6DC}
\definecolor{telPale}{HTML}{EBF8F4}

\definecolor{redStrong}{HTML}{B91C1C}
\definecolor{redFill}{HTML}{F8C9C9}
\definecolor{redPale}{HTML}{FEF2F2}

\newcommand{\stepb}[1]{\ding{\numexpr181+#1\relax}}
\newcommand{\stepo}[1]{\textcolor{oraStrong}{\ding{\numexpr181+#1\relax}}}
\newcommand{\badx}{\textcolor{redStrong}{\textbf{\ding{55}}}}
\newcommand{\fsz}[2]{\fontsize{#1}{#2}\selectfont}

\begin{document}
\begin{tikzpicture}[
  font=\footnotesize,
  band/.style={draw=bandbd, fill=bandbg, line width=0.5pt},
  cell/.style={draw=black!75, line width=0.45pt},
  arr/.style={-{Stealth[length=3.6pt,width=2.6pt]}, line width=0.7pt, draw=black!85},
  oarr/.style={-{Stealth[length=4.0pt,width=3.0pt]}, line width=1.05pt, draw=oraStrong},
  barr/.style={-{Stealth[length=4.0pt,width=3.0pt]}, line width=1.0pt, draw=bluStrong},
  rarr/.style={-{Stealth[length=3.6pt,width=2.6pt]}, line width=0.85pt, draw=redStrong},
  tarr/.style={-{Stealth[length=3.6pt,width=2.6pt]}, line width=0.85pt, draw=telStrong},
  brace/.style={decorate, decoration={brace, amplitude=2.8pt}, line width=0.55pt, draw=black!75},
]
"""

FOOTER = r"""
\end{tikzpicture}
\end{document}
"""

DIAGRAMS = {}

# ============================================================================
# FIGURE 2 (3 genuine \subfloat visual mechanism panels, exact 5.65 x 3.70 cm)
# ============================================================================
DIAGRAMS["fig2a_erasure"] = r"""
\useasboundingbox (0,0) rectangle (5.65, 3.70);

\draw[band] (0.04, 2.52) rectangle (5.61, 3.66);
\node[anchor=north west, font=\scriptsize\bfseries] at (0.12, 3.63) {Containers};

% DB container (cg A)
\draw[fill=white, draw=black!65, line width=0.45pt] (0.18, 2.60) rectangle (2.42, 3.22);
\node[font=\fsz{6.5}{7.5}, anchor=north] at (1.30, 3.20) {\textbf{DB} (\texttt{cg A}, Prio~0)};
\draw[cell, fill=bluFill] (0.34, 2.67) rectangle (1.16, 2.90);
\node[font=\tiny] at (0.75, 2.785) {WAL};
\draw[cell, fill=white] (1.16, 2.67) rectangle (2.26, 2.90);
\node[font=\tiny, text=mutetxt] at (1.71, 2.785) {4~KiB};

% Add-on container (cg B)
\draw[fill=white, draw=black!65, line width=0.45pt] (2.66, 2.60) rectangle (5.48, 3.22);
\node[font=\fsz{6.5}{7.5}, anchor=north] at (4.07, 3.20) {\textbf{Add-on} (\texttt{cg B}, Capped)};
\foreach \x in {2.80, 3.44, 4.08, 4.72} {
  \draw[cell, fill=oraFill] (\x, 2.67) rectangle (\x+0.58, 2.90);
  \node[font=\tiny] at (\x+0.29, 2.785) {meta};
}

\draw[barr] (1.30, 2.60) -- (1.30, 2.02);
\draw[oarr] (4.07, 2.60) -- (4.07, 2.02);
\node[font=\tiny, text=bluStrong, anchor=east] at (1.24, 2.31) {\texttt{cg A}};
\node[font=\tiny, text=oraStrong, anchor=west] at (4.13, 2.31) {\texttt{cg B} \textit{dirty}};

% Shared jbd2 Journal Transaction Strip
\draw[band, fill=redPale!70, draw=redStrong!65] (0.04, 1.04) rectangle (5.61, 2.02);
\node[anchor=north west, font=\scriptsize\bfseries] at (0.12, 1.99) {Shared \texttt{jbd2} Thread};
\node[anchor=north east, font=\scriptsize, text=redStrong] at (5.52, 1.99) {\stepb{1}\;\badx\;\textit{Root Cgroup}};

\draw[cell, fill=cellgray] (0.20, 1.16) rectangle (0.92, 1.56);
\node[font=\tiny] at (0.56, 1.36) {Desc};
\draw[cell, fill=bluFill] (0.92, 1.16) rectangle (1.68, 1.56);
\node[font=\tiny] at (1.30, 1.36) {WAL};
\foreach \x in {1.68, 2.38, 3.08, 3.78} {
  \draw[cell, fill=oraFill] (\x, 1.16) rectangle (\x+0.70, 1.56);
  \node[font=\tiny] at (\x+0.35, 1.36) {meta};
}
\draw[cell, fill=redFill] (4.48, 1.16) rectangle (5.44, 1.56);
\node[font=\tiny\bfseries, text=redStrong] at (4.96, 1.36) {FLUSH};

\draw[rarr] (2.82, 1.04) -- (2.82, 0.66);
\node[font=\scriptsize, text=redStrong, anchor=west] at (2.90, 0.85) {\texttt{bio->bi\_blkg = root}};

\draw[band, fill=white] (0.04, 0.04) rectangle (5.61, 0.66);
\node[align=center, font=\scriptsize] at (2.825, 0.35)
  {\texttt{blk-iocost} / \texttt{io.latency} / \texttt{BFQ}\\[-1pt]
   \textcolor{redStrong}{\textbf{Blind:}} 8.1~MiB/s root leaks bypass quotas};
"""

DIAGRAMS["fig2b_inversion"] = r"""
\useasboundingbox (0,0) rectangle (5.65, 3.70);

\draw[band] (0.04, 0.04) rectangle (5.61, 3.66);
\node[anchor=north west, font=\scriptsize\bfseries] at (0.12, 3.61) {Inside Filesystem (Post-Entry)};
\node[anchor=north east, font=\scriptsize, text=redStrong] at (5.52, 3.61) {\stepb{2}\;\textit{Lock Inversion}};

% Clean time axis with generous gap below header
\draw[-{Stealth[length=3.2pt]}, line width=0.55pt, draw=mutetxt] (1.18, 3.04) -- (5.05, 3.04);
\node[font=\tiny\itshape, text=mutetxt, anchor=west] at (5.08, 3.04) {time};

% Row 1: Add-on
\node[anchor=east, align=right, font=\scriptsize\bfseries] at (1.12, 2.50) {Add-on\\[-2pt]\normalfont\tiny\texttt{rename}};
\draw[cell, fill=oraFill] (1.18, 2.26) rectangle (2.34, 2.72);
\node[font=\tiny, align=center] at (1.76, 2.49) {Lock Dir\\[-2pt]+ Tx Open};
\draw[cell, fill=redFill, postaction={pattern=north east lines, pattern color=redStrong!55}] (2.34, 2.26) rectangle (4.62, 2.72);
\node[font=\fsz{6.5}{7.5}\bfseries, text=redStrong, fill=white, inner sep=1pt] at (3.48, 2.49) {\badx\;Delayed (Sleep)};
\draw[cell, fill=oraFill] (4.62, 2.26) rectangle (5.42, 2.72);
\node[font=\tiny] at (5.02, 2.49) {Unlock};

% Row 2: jbd2 commit
\node[anchor=east, align=right, font=\scriptsize\bfseries] at (1.12, 1.66) {\texttt{jbd2}\\[-2pt]\normalfont\tiny commit};
\draw[cell, fill=cellgray] (1.18, 1.44) rectangle (2.34, 1.88);
\node[font=\tiny] at (1.76, 1.66) {Tx Active};
\draw[cell, fill=white, postaction={pattern=crosshatch, pattern color=bandbd!45}] (2.34, 1.44) rectangle (4.62, 1.88);
\node[font=\tiny\bfseries, text=darktxt, fill=white, inner sep=1pt] at (3.48, 1.66) {Waiting for handle close};
\draw[cell, fill=telFill] (4.62, 1.44) rectangle (5.42, 1.88);
\node[font=\tiny] at (5.02, 1.66) {Commit};

% Row 3: DB fdatasync
\node[anchor=east, align=right, font=\scriptsize\bfseries, text=bluStrong] at (1.12, 0.82) {DB\\[-2pt]\normalfont\tiny\texttt{fdatasync}};
\draw[cell, fill=bluFill] (1.18, 0.60) rectangle (1.94, 1.04);
\node[font=\tiny] at (1.56, 0.82) {WAL};
\draw[cell, fill=redPale, draw=redStrong] (1.94, 0.60) rectangle (4.62, 1.04);
\node[font=\fsz{6.5}{7.5}\bfseries, text=redStrong] at (3.28, 0.82) {STALLED (4.0$\times$ slower)};
\draw[cell, fill=bluFill] (4.62, 0.60) rectangle (5.42, 1.04);
\node[font=\tiny] at (5.02, 0.82) {Done};

\draw[redStrong, dashed, line width=0.55pt] (2.34, 2.26) -- (2.34, 0.60);
\draw[redStrong, dashed, line width=0.55pt] (4.62, 2.26) -- (4.62, 0.60);

\node[font=\tiny, text=mutetxt] at (3.30, 0.27) {Open journal handle blocks commit barrier for all tenants};
"""

DIAGRAMS["fig2c_userspace"] = r"""
\useasboundingbox (0,0) rectangle (5.65, 3.70);

\draw[band, fill=white] (0.04, 2.52) rectangle (5.61, 3.66);
\draw[band] (0.04, 0.86) rectangle (5.61, 2.52);
\draw[band, fill=cellgray!55] (0.04, 0.04) rectangle (5.61, 0.86);

\node[anchor=north west, font=\scriptsize\bfseries, text=mutetxt] at (0.10, 3.62) {User};
\node[anchor=north west, font=\scriptsize\bfseries, text=mutetxt] at (0.10, 2.48) {Kernel};
\node[anchor=north west, font=\scriptsize\bfseries, text=mutetxt] at (0.10, 0.82) {Flash};

% Userspace supervisor
\draw[cell, fill=redPale, draw=redStrong] (1.02, 2.88) rectangle (2.82, 3.48);
\node[align=center, font=\scriptsize] at (1.92, 3.18) {\textbf{Supervisor}\\[-1pt]\tiny \stepb{3}\;\badx\;4.3--5.9~$\mu$s IPC};

% tmpfs path cleanly clear of "Kernel" label!
\draw[cell, fill=bluFill] (1.08, 1.66) rectangle (2.76, 2.18);
\node[align=center, font=\scriptsize] at (1.92, 1.92) {\texttt{tmpfs} (91k/s)\\[-1pt]\tiny \texttt{seccomp\_unotify}};
\draw[rarr] (1.58, 2.18) -- (1.58, 2.88);
\draw[rarr] (2.26, 2.88) -- (2.26, 2.18);

% io_uring ring buffer
\draw[cell, fill=oraPale, draw=oraStrong] (3.04, 2.88) rectangle (4.30, 3.48);
\node[font=\tiny\bfseries, anchor=north] at (3.67, 3.46) {\texttt{io\_uring} SQ};
\foreach \x in {3.13, 3.40, 3.67, 3.94} {
  \draw[cell, fill=oraFill] (\x, 2.96) rectangle (\x+0.23, 3.18);
}
\draw[rarr] (3.67, 2.88) -- (3.67, 1.56);
\node[font=\tiny\bfseries, text=redStrong, fill=bandbg, inner sep=0.8pt] at (3.67, 2.20) {\badx\;No Trap};

% kworker
\draw[cell, fill=telFill] (4.46, 1.66) rectangle (5.50, 2.28);
\node[align=center, font=\tiny] at (4.98, 1.97) {\textbf{\texttt{kworker}}\\[-1pt]\texttt{delalloc}\\[-1pt]\badx\;Unseen};
\draw[rarr] (4.98, 1.66) -- (4.98, 0.86);

% Shared FS Commit Engine
\draw[cell, fill=white] (2.98, 0.98) rectangle (4.34, 1.56);
\node[align=center, font=\tiny] at (3.66, 1.27) {Shared FS\\[-1pt]Commit Engine};
\draw[rarr] (3.66, 0.98) -- (3.66, 0.86);

% Bottom flash strip
\foreach \x in {1.06, 1.44, 1.82, 2.20} {
  \draw[cell, fill=oraFill] (\x, 0.20) rectangle (\x+0.34, 0.46);
}
\node[font=\scriptsize, anchor=west] at (2.64, 0.39) {\textcolor{redStrong}{\textbf{No Wear Cut:}} 80.4~KiB/op};
\node[font=\tiny, text=mutetxt, anchor=west] at (2.64, 0.18) {Open-loop flushes still hit flash};
"""

# ============================================================================
# FIGURE 4: Overall Architecture of meta_ext (Full-Width 16.90 cm, pixel-clean!)
# ============================================================================
DIAGRAMS["fig4_overall_arch"] = r"""
\useasboundingbox (0, -0.46) rectangle (16.90, 7.62);

% ===== Band 1: Container Tenants (y: 6.16..7.58) =====
\draw[band] (0, 6.16) rectangle (16.90, 7.58);
\node[anchor=north west, font=\footnotesize\bfseries] at (0.16, 7.53) {Container Tenants (\texttt{cgroup v2})};

% T0: Priority-0 DB
\draw[fill=white, draw=black!65, line width=0.5pt] (0.20, 6.26) rectangle (3.95, 7.16);
\node[anchor=north west, font=\scriptsize\bfseries, text=bluStrong] at (0.30, 7.13) {Priority-0 DB (\textit{SQLite})};
\draw[cell, fill=bluFill] (0.32, 6.36) rectangle (1.34, 6.66);
\node[font=\tiny] at (0.83, 6.51) {4~KiB WAL};
\node[font=\scriptsize, anchor=west, text=bluStrong] at (1.46, 6.51) {$\to$ \textbf{0 delay}};

% T1: Noisy Background Add-on
\draw[fill=white, draw=black!65, line width=0.5pt] (4.25, 6.26) rectangle (8.45, 7.16);
\node[anchor=north west, font=\scriptsize\bfseries, text=oraStrong] at (4.35, 7.13) {Background Add-on (Capped)};
\draw[cell, fill=oraFill] (4.38, 6.36) rectangle (5.16, 6.66);
\node[font=\tiny] at (4.77, 6.51) {1~KiB};
\node[font=\scriptsize] at (5.42, 6.51) {$\Rightarrow$};
\foreach \x in {5.68, 6.08, 6.48, 6.88} {
  \draw[cell, fill=oraFill] (\x, 6.36) rectangle (\x+0.36, 6.66);
}
\draw[cell, fill=redFill] (7.28, 6.36) rectangle (8.32, 6.66);
\node[font=\tiny\bfseries, text=redStrong] at (7.80, 6.51) {40~KiB JBD};

% T2: Async io_uring / mmap
\draw[fill=white, draw=black!65, line width=0.5pt] (8.75, 6.26) rectangle (12.60, 7.16);
\node[anchor=north west, font=\scriptsize\bfseries] at (8.85, 7.13) {\texttt{io\_uring} / \texttt{MAP\_SHARED}};
\foreach \x in {8.88, 9.22, 9.56, 9.90} {
  \draw[cell, fill=oraPale, draw=oraStrong] (\x, 6.36) rectangle (\x+0.30, 6.66);
}
\node[font=\tiny, anchor=west] at (10.30, 6.51) {SQEs / Faults};

% T3: Pseudo-FS
\draw[fill=white, draw=black!65, line width=0.5pt] (12.90, 6.26) rectangle (16.70, 7.16);
\node[anchor=north west, font=\scriptsize\bfseries, text=mutetxt] at (13.00, 7.13) {Pseudo-FS Calls};
\draw[cell, fill=cellgray] (13.02, 6.36) rectangle (14.12, 6.66);
\node[font=\tiny] at (13.57, 6.51) {\texttt{tmpfs}};
\draw[cell, fill=cellgray] (14.18, 6.36) rectangle (15.26, 6.66);
\node[font=\tiny] at (14.72, 6.51) {\texttt{procfs}};
\draw[cell, fill=cellgray] (15.32, 6.36) rectangle (16.56, 6.66);
\node[font=\tiny] at (15.94, 6.51) {pipes/sock};

% ===== Band 2: Plane 1 (Pre-Lock Admission + Fast Bypass) (y: 4.66..5.74) =====
\draw[band, fill=telPale!75, draw=telStrong!75] (0, 4.66) rectangle (12.60, 5.74);
\node[anchor=north west, font=\footnotesize\bfseries, text=telStrong] at (0.16, 5.70)
  {Plane 1: Zero-Lock Pre-Admission \normalfont\scriptsize\textcolor{darktxt}{(36 Hooks Strictly Before FS/Journal Locks)}};

\draw[fill=white, draw=black!65, line width=0.45pt] (0.20, 4.76) rectangle (4.35, 5.32);
\node[align=center, font=\scriptsize] at (2.275, 5.04) {\textbf{VFS / \texttt{OverlayFS}} (33 hooks)\\[-1pt]\fsz{6.1}{7.0} Killable sleep $\cdot$ 64~KiB \texttt{delalloc} $\cdot$ Clock};

\draw[fill=white, draw=black!65, line width=0.45pt] (4.55, 4.76) rectangle (8.55, 5.32);
\node[align=center, font=\scriptsize] at (6.55, 5.04) {\textbf{\texttt{io\_uring}} (0~B \texttt{io\_kiocb} bloat)\\[-1pt]\fsz{6.1}{7.0} Detached soft-\texttt{hrtimer} $\to$ Task-Work};

\draw[fill=white, draw=black!65, line width=0.45pt] (8.75, 4.76) rectangle (12.42, 5.32);
\node[align=center, font=\scriptsize] at (10.585, 5.04) {\textbf{\texttt{mmap}} Write Faults (2 hooks)\\[-1pt]\fsz{6.1}{7.0} Drop folio/VMA lock $\to$ \texttt{FaultRetry}};

\draw[band, fill=bluPale, draw=bluStrong!75] (12.90, 4.66) rectangle (16.90, 5.74);
\node[align=center, font=\scriptsize] at (14.90, 5.20)
  {\textbf{\textcolor{bluStrong}{In-Register Fast Bypass}}\\[1pt]
   \texttt{static\_branch} + no block dev\\[-1pt]
   \textbf{$+$1.41~ns} (zero BPF call)};

% ===== Band 3: Plane 3 (eBPF struct_ops Policy Engine) (y: 2.52..4.02 — roomy 1.50 cm!) =====
\draw[band, fill=oraPale!80, draw=oraStrong, line width=0.85pt] (0, 2.52) rectangle (16.90, 4.02);
\node[anchor=north west, font=\footnotesize\bfseries, text=oraStrong] at (0.16, 3.97)
  {Plane 3: Verifier-Checked eBPF \texttt{struct\_ops} Policy Engine \normalfont\scriptsize\textcolor{darktxt}{(4-Callback ABI, Atomic \texttt{BPF\_LINK\_UPDATE} Hot-Swap)}};

% Left: Per-Slot Token Buckets (generous vertical clearance below heading!)
\draw[fill=white, draw=black!65, line width=0.45pt] (0.20, 2.64) rectangle (4.55, 3.58);
\node[anchor=north west, font=\scriptsize\bfseries] at (0.30, 3.54) {Per-Slot Token Buckets};
\node[font=\tiny, anchor=west] at (0.30, 3.12) {Prio-0:};
\draw[cell, fill=bluFill] (1.14, 3.03) rectangle (2.64, 3.21);
\node[font=\tiny, text=bluStrong, anchor=west] at (2.72, 3.12) {unlimited};
\node[font=\tiny, anchor=west] at (0.30, 2.82) {Add-on:};
\draw[cell, fill=oraFill] (1.14, 2.73) rectangle (1.74, 2.91);
\draw[cell, fill=white]   (1.74, 2.73) rectangle (2.64, 2.91);
\node[font=\tiny, text=oraStrong, anchor=west] at (2.72, 2.82) {deficit $\to \Delta t$};

% Center: Lockless Per-Device Tx Ring
\draw[fill=white, draw=black!65, line width=0.45pt] (4.80, 2.64) rectangle (10.30, 3.58);
\node[anchor=north west, font=\scriptsize\bfseries] at (4.90, 3.54) {Lockless Per-Device Tx Ring (136~KiB)};
\foreach \x in {4.95, 5.48, 6.01, 6.54, 7.07, 7.60, 8.13, 8.66} {
  \draw[cell, fill=white] (\x, 2.78) rectangle (\x+0.48, 3.12);
}
\draw[cell, fill=oraFill] (6.01, 2.78) rectangle (6.49, 3.12);
\node[font=\tiny\bfseries] at (6.25, 2.95) {tx};
\draw[cell, fill=bluFill] (7.60, 2.78) rectangle (8.08, 3.12);
\node[font=\tiny\bfseries] at (7.84, 2.95) {tx};
\node[font=\tiny, anchor=west, text=mutetxt] at (9.22, 2.95) {256$\times$64};

% Right: 6 Hot-Swappable Policies (clean clearance below heading!)
\draw[fill=white, draw=black!65, line width=0.45pt] (10.55, 2.64) rectangle (16.70, 3.58);
\node[anchor=north west, font=\scriptsize\bfseries] at (10.65, 3.54) {6 Hot-Swappable Policies};
\node[cell, fill=oraPale, draw=oraStrong, minimum width=1.88cm, inner sep=1.1pt, font=\tiny\bfseries] at (11.62, 3.06) {\texttt{meta\_ext} (POSIX)};
\node[cell, fill=oraPale, draw=oraStrong, minimum width=1.88cm, inner sep=1.1pt, font=\tiny\bfseries] at (13.62, 3.06) {\texttt{meta\_ext-Auto}};
\node[cell, fill=redPale, draw=redStrong, minimum width=1.88cm, inner sep=1.1pt, font=\tiny\bfseries] at (15.62, 3.06) {\texttt{meta\_ext-RPO}};
\node[cell, fill=bluPale, draw=bluStrong!75, minimum width=1.88cm, inner sep=1.1pt, font=\tiny] at (11.62, 2.77) {\texttt{ElasticFair}};
\node[cell, fill=bluPale, draw=bluStrong!75, minimum width=1.88cm, inner sep=1.1pt, font=\tiny] at (13.62, 2.77) {\texttt{AppAware}};
\node[cell, fill=bluPale, draw=bluStrong!75, minimum width=1.88cm, inner sep=1.1pt, font=\tiny] at (15.62, 2.77) {\texttt{SyncShield}};

% ===== Band 4: Plane 2 (4-FS Cross-Context Causal Charging) (y: 0.72..1.88) =====
\draw[band] (0, 0.72) rectangle (16.90, 1.88);
\node[anchor=north west, font=\footnotesize\bfseries] at (0.16, 1.84)
  {Plane 2: Cross-Context Causal Charging \normalfont\scriptsize\textcolor{mutetxt}{(Non-Blocking $O(1)$ RCU Hooks Across Four Filesystems)}};

% ext4/jbd2 card widened cleanly so left text and right 4-slot tag never touch!
\draw[fill=white, draw=black!65, line width=0.45pt] (0.20, 0.82) rectangle (5.75, 1.44);
\node[anchor=west, font=\scriptsize\bfseries] at (0.30, 1.26) {\texttt{ext4/jbd2}};
\node[anchor=west, font=\fsz{6.0}{6.8}, text=mutetxt] at (0.30, 0.99) {Sync, \texttt{kworker}, Home-WB};
\foreach \x/\lbl/\fc in {3.42/sA/bluFill, 3.92/sB/oraFill, 4.42/0/white, 4.92/0/white} {
  \draw[cell, fill=\fc] (\x, 1.14) rectangle (\x+0.48, 1.38);
  \node[font=\fsz{6.0}{6.8}] at (\x+0.24, 1.26) {\lbl};
}
\node[font=\fsz{5.8}{6.6}, text=mutetxt] at (4.42, 0.96) {\texttt{b\_meta\_slots[4]} (0~B bloat)};

\draw[fill=white, draw=black!65, line width=0.45pt] (5.96, 0.82) rectangle (9.40, 1.44);
\node[align=center, font=\scriptsize] at (7.68, 1.13) {\textbf{\texttt{XFS}}\\[-1pt]\fsz{6.0}{6.8} CIL, Log, \texttt{kworker} WB};

\draw[fill=white, draw=black!65, line width=0.45pt] (9.62, 0.82) rectangle (13.06, 1.44);
\node[align=center, font=\scriptsize] at (11.34, 1.13) {\textbf{\texttt{F2FS}}\\[-1pt]\fsz{6.0}{6.8} Node, CP, GC, \texttt{kworker}};

\draw[fill=white, draw=black!65, line width=0.45pt] (13.28, 0.82) rectangle (16.70, 1.44);
\node[align=center, font=\scriptsize] at (14.99, 1.13) {\textbf{\texttt{Btrfs}}\\[-1pt]\fsz{6.0}{6.8} Refs, Ordered WB, CoW};

% ===== Band 5: Shared Flash Storage (y: 0.00..0.42) =====
\draw[band, fill=cellgray!70] (0, 0.00) rectangle (16.90, 0.42);
\node[font=\scriptsize, text=darktxt] at (8.45, 0.21)
  {\textbf{Shared Flash Storage} \;---\; ARM64 microSD \;\textbar\; \texttt{x86\_64} Bare-Metal Native Zero-Loop SATA SSD \& PCIe Gen4 NVMe SSD};

% ===== THICK STATOR-STYLE COLOR-CODED FLOW ARROWS IN OPEN GUTTERS =====
\draw[barr] (2.08, 6.16) -- (2.08, 5.74);
\draw[oarr] (6.35, 6.16) -- (6.35, 5.74);
\draw[oarr] (10.68, 6.16) -- (10.68, 5.74);
\draw[arr, dashed] (14.80, 6.16) -- (14.80, 5.74);

\draw[oarr] (2.38, 4.66) -- (2.38, 4.02);
\node[anchor=west, font=\scriptsize] at (2.48, 4.34) {\stepb{1}\;\texttt{admit(ctx)} Query};

\draw[oarr] (7.20, 4.02) -- (7.20, 4.66);
\node[anchor=west, font=\scriptsize] at (7.30, 4.34) {\stepb{2}\;Verdict ($\Delta t{\le}200$~ms, $g_{\text{loc}}$, RPO)};

\draw[oarr] (2.68, 1.88) -- (2.68, 2.52);
\node[anchor=west, font=\scriptsize] at (2.78, 2.20) {\stepb{3}\;\texttt{charge\_dirty()} (Sync + \texttt{kworker})};

\draw[barr] (9.10, 1.88) -- (9.10, 2.52);
\node[anchor=west, font=\scriptsize] at (9.20, 2.20) {\stepb{4}\;\texttt{charge\_commit()} \& Checkpoint Home-WB};

\draw[arr] (2.98, 0.72) -- (2.98, 0.42);
\draw[arr] (7.68, 0.72) -- (7.68, 0.42);
\draw[arr] (11.34, 0.72) -- (11.34, 0.42);
\draw[arr] (14.99, 0.72) -- (14.99, 0.42);

% Clean centered bottom legend (fits strictly inside 0..16.90!)
\draw[oarr] (0.28, -0.24) -- (0.80, -0.24);
\node[anchor=west, font=\scriptsize] at (0.85, -0.24) {Admission / Dirty};
\draw[barr] (3.42, -0.24) -- (3.94, -0.24);
\node[anchor=west, font=\scriptsize] at (3.99, -0.24) {Prio-0 / Settlement};
\node[anchor=west, font=\scriptsize] at (7.05, -0.24)
  {\stepb{1}~Policy Query \hspace{8pt} \stepb{2}~Zero-Lock Deferral \hspace{8pt} \stepb{3}~Dirty Charge \hspace{8pt} \stepb{4}~Commit Settlement};
"""

# ============================================================================
# FIGURE 5: Zero-Lock Pre-Admission Execution Timelines (Single-Col, 8.40 cm)
# Generous padding, crisp font fit inside every timeline bar!
# ============================================================================
DIAGRAMS["fig5_preadmit_walkthrough"] = r"""
\useasboundingbox (-0.22, 0) rectangle (8.40, 4.46);

% Top Swatch Legend (ample vertical clearance above zone headers!)
\draw[cell, fill=bluFill] (0.12, 4.18) rectangle (0.34, 4.36);
\node[anchor=west, font=\scriptsize] at (0.38, 4.27) {0-Lock Check};
\draw[cell, fill=oraFill] (2.15, 4.18) rectangle (2.37, 4.36);
\node[anchor=west, font=\scriptsize] at (2.41, 4.27) {0-Lock Sleep / Timer};
\draw[cell, fill=redFill] (5.05, 4.18) rectangle (5.27, 4.36);
\node[anchor=west, font=\scriptsize] at (5.31, 4.27) {FS / Ring / VMA Lock Held};

% Safe Zone (left) | Vertical Lock Boundary | Lock-Held Zone (right)
\fill[telPale!65] (1.34, 0.34) rectangle (5.08, 3.66);
\fill[redPale!55] (5.08, 0.34) rectangle (8.36, 3.66);
\draw[bandbd, line width=0.5pt] (1.34, 0.34) rectangle (8.36, 3.66);
\draw[redStrong, dashed, line width=0.95pt] (5.08, 0.34) -- (5.08, 3.74);
\node[anchor=south, font=\scriptsize\bfseries, text=telStrong] at (3.21, 3.70) {0-Lock Safe Sleep Zone};
\node[anchor=south, font=\scriptsize\bfseries, text=redStrong] at (6.72, 3.70) {Lock-Held Zone (No Sleep)};

\draw[bandbd!40, dotted, line width=0.45pt] (0.04, 2.54) -- (8.36, 2.54);
\draw[bandbd!40, dotted, line width=0.45pt] (0.04, 1.44) -- (8.36, 1.44);

% Row 1: VFS / OverlayFS
\node[anchor=east, align=right, font=\scriptsize\bfseries] at (1.26, 3.10) {VFS \&\\[-1pt]\texttt{OverlayFS}};
\draw[cell, fill=bluFill] (1.46, 2.84) rectangle (2.68, 3.36);
\node[align=center, font=\fsz{6.2}{7.2}] at (2.07, 3.10) {Ref-Walk\\Has Dev?};
\draw[cell, fill=oraFill] (2.90, 2.84) rectangle (4.94, 3.36);
\node[align=center, font=\fsz{6.4}{7.4}] at (3.92, 3.10) {\stepb{1}\;Pre-Flush +\\Killable Sleep};
\draw[cell, fill=redFill] (5.26, 2.84) rectangle (8.22, 3.36);
\node[align=center, font=\fsz{6.4}{7.4}] at (6.74, 3.10) {SB Write / Dir Mutex\\+ \texttt{jbd2} Handle};
\draw[arr]  (2.68, 3.10) -- (2.90, 3.10);
\draw[oarr] (4.94, 3.10) -- (5.26, 3.10);

% Row 2: io_uring Async Ring
\node[anchor=east, align=right, font=\scriptsize\bfseries] at (1.26, 1.99) {\texttt{io\_uring}\\[-1pt]Async Ring};
\draw[cell, fill=redFill] (5.26, 2.02) rectangle (8.22, 2.38);
\node[font=\fsz{6.3}{7.2}] at (6.74, 2.20) {\stepb{2}\;Ring Lock: \texttt{admit} $\to$ \texttt{Skip}};
\draw[cell, fill=oraFill] (1.48, 1.56) rectangle (4.94, 1.98);
\node[font=\fsz{6.3}{7.2}] at (3.21, 1.77) {Detached Soft-\texttt{hrtimer} (0 Locks)};
\draw[cell, fill=bluFill] (6.80, 1.56) rectangle (8.22, 1.92);
\node[font=\fsz{6.3}{7.2}] at (7.51, 1.74) {\texttt{task\_work}};
\draw[oarr] (5.26, 2.20) -| (4.20, 1.98);
\draw[barr] (4.94, 1.74) -- (6.80, 1.74);

% Row 3: mmap Write Fault
\node[anchor=east, align=right, font=\scriptsize\bfseries] at (1.26, 0.89) {\texttt{mmap}\\[-1pt]Write Fault};
\draw[cell, fill=redFill] (5.26, 0.94) rectangle (8.22, 1.30);
\node[font=\fsz{6.1}{7.0}] at (6.74, 1.12) {Fault: Unlock Folio \& VMA Lock};
\draw[cell, fill=oraFill] (1.48, 0.46) rectangle (4.94, 0.88);
\node[font=\fsz{6.3}{7.2}] at (3.21, 0.67) {\stepb{3}\;Sleep (0 Locks) $\to$ \texttt{FaultRetry}};
\draw[oarr] (5.26, 1.12) -| (4.20, 0.88);
\draw[barr, dashed] (4.94, 0.64) -- (6.74, 0.64) -- (6.74, 0.94);
\node[font=\tiny, text=bluStrong, anchor=west] at (6.82, 0.68) {re-enter};

\node[font=\tiny\itshape, text=mutetxt] at (4.85, 0.14) {Invariant: every sleep/timer bar stays strictly left of the dashed Lock Boundary};
"""

# ============================================================================
# FIGURE 6: Cross-Context Causal Charging Data Layout (Single-Col, 8.40 cm)
# Generous vertical clearance inside every band + brace strictly inside Band 1!
# ============================================================================
DIAGRAMS["fig6_causal_lifecycle"] = r"""
\useasboundingbox (0, 0) rectangle (8.40, 5.66);

% Top Swatch Legend
\draw[cell, fill=bluFill]  (0.10, 5.40) rectangle (0.30, 5.58);
\node[anchor=west, font=\scriptsize] at (0.33, 5.49) {Tenant~A (Sync)};
\draw[cell, fill=telFill]  (2.40, 5.40) rectangle (2.60, 5.58);
\node[anchor=west, font=\scriptsize] at (2.63, 5.49) {A (\texttt{kworker})};
\draw[cell, fill=oraFill]  (4.45, 5.40) rectangle (4.65, 5.58);
\node[anchor=west, font=\scriptsize] at (4.68, 5.49) {Tenant~B};
\draw[cell, fill=cellgray] (6.15, 5.40) rectangle (6.35, 5.58);
\node[anchor=west, font=\scriptsize] at (6.38, 5.49) {JBD Hdr};

% ===== Band 1: Dirtying Contexts + 128 B journal_head (y: 3.60..5.24) =====
\draw[band] (0.04, 3.60) rectangle (8.36, 5.24);
\node[anchor=north west, font=\scriptsize\bfseries] at (0.14, 5.20) {Dirtying Contexts \& Zero-Bloat Buffer Tag};

% Visual 4 KiB blocks (well below title!)
\node[anchor=west, font=\tiny\bfseries] at (0.16, 4.72) {\stepb{1}~Tenant~A:};
\foreach \x in {1.50, 1.84, 2.18} {
  \draw[cell, fill=bluFill] (\x, 4.60) rectangle (\x+0.32, 4.84);
}
\node[font=\tiny, text=bluStrong, anchor=west] at (2.54, 4.72) {12~KiB};

\node[anchor=west, font=\tiny\bfseries] at (3.44, 4.72) {\stepb{2}~\texttt{kworker}:};
\draw[cell, fill=telFill] (4.76, 4.60) rectangle (5.08, 4.84);
\node[font=\tiny, text=telStrong, anchor=west] at (5.12, 4.72) {4~KiB};

\node[anchor=west, font=\tiny\bfseries] at (5.88, 4.72) {B:};
\foreach \x in {6.24, 6.58, 6.92, 7.26} {
  \draw[cell, fill=oraFill] (\x, 4.60) rectangle (\x+0.32, 4.84);
}
\node[font=\tiny, text=oraStrong, anchor=west] at (7.62, 4.72) {16~KiB};

% 128 B journal_head byte layout + brace strictly inside Band 1!
\node[anchor=west, font=\tiny] at (0.16, 4.14) {\texttt{journal\_head} (128~B):};
\draw[cell, fill=white]   (2.68, 3.98) rectangle (5.38, 4.30);
\node[font=\tiny, text=mutetxt] at (4.03, 4.14) {existing kernel fields (120~B)};
\draw[cell, fill=bluFill] (5.38, 3.98) rectangle (6.08, 4.30);
\node[font=\tiny\bfseries] at (5.73, 4.14) {\texttt{sA}};
\draw[cell, fill=oraFill] (6.08, 3.98) rectangle (6.78, 4.30);
\node[font=\tiny\bfseries] at (6.43, 4.14) {\texttt{sB}};
\draw[cell, fill=white]   (6.78, 3.98) rectangle (7.48, 4.30);
\node[font=\tiny, text=mutetxt] at (7.13, 4.14) {0};
\draw[cell, fill=white]   (7.48, 3.98) rectangle (8.18, 4.30);
\node[font=\tiny, text=mutetxt] at (7.83, 4.14) {0};
\draw[brace] (8.18, 3.94) -- (5.38, 3.94)
  node[midway, below=1.5pt, font=\tiny, text=mutetxt] {\texttt{u16 b\_meta\_slots[4]} (8~B, 0~B bloat)};

% ===== Band 2: Lockless BPF Tx Ring & Settlement (y: 1.66..3.18) =====
\draw[band, fill=oraPale!65, draw=oraStrong!80] (0.04, 1.66) rectangle (8.36, 3.18);
\node[anchor=north west, font=\scriptsize\bfseries, text=oraStrong] at (0.14, 3.14)
  {Lockless BPF Tx Ring (136~KiB) \& Proportional Settlement};

\node[anchor=west, font=\fsz{6.5}{7.5}\bfseries] at (0.18, 2.66) {Tx \#1042 ($D_{\text{tx}}{=}32$~KiB):};
\draw[cell, fill=bluFill] (0.20, 2.12) rectangle (1.35, 2.44);
\node[font=\tiny] at (0.775, 2.28) {A: 12K};
\draw[cell, fill=telFill] (1.35, 2.12) rectangle (1.74, 2.44);
\node[font=\tiny] at (1.545, 2.28) {4K};
\draw[cell, fill=oraFill] (1.74, 2.12) rectangle (3.28, 2.44);
\node[font=\tiny] at (2.51, 2.28) {B: 16~KiB};
\node[font=\tiny, text=mutetxt] at (1.74, 1.88) {50\% A \;\textbar\; 50\% B};

\draw[oarr] (3.38, 2.28) -- (4.06, 2.28);

\node[anchor=west, font=\fsz{6.5}{7.5}\bfseries] at (4.16, 2.66) {Settle 40~KiB ($\tfrac{16}{32} \to 20$~KiB ea.):};
\draw[cell, fill=bluFill]  (4.18, 2.18) rectangle (5.74, 2.44);
\node[font=\tiny] at (4.96, 2.31) {A paid 16K};
\draw[cell, fill=cellgray] (5.74, 2.18) rectangle (6.24, 2.44);
\node[font=\tiny\bfseries, text=oraStrong] at (5.99, 2.31) {+4K};
\node[font=\tiny, anchor=west] at (6.30, 2.31) {= 20~KiB};

\draw[cell, fill=oraFill]  (4.18, 1.82) rectangle (5.74, 2.08);
\node[font=\tiny] at (4.96, 1.95) {B paid 16K};
\draw[cell, fill=cellgray] (5.74, 1.82) rectangle (6.24, 2.08);
\node[font=\tiny\bfseries, text=oraStrong] at (5.99, 1.95) {+4K};
\node[font=\tiny, anchor=west] at (6.30, 1.95) {= 20~KiB};

% ===== Band 3: Root-Cgroup jbd2 Commit & Checkpoint Home-WB (y: 0.04..1.24) =====
\draw[band, fill=telPale!55, draw=telStrong!75] (0.04, 0.04) rectangle (8.36, 1.24);
\node[anchor=north west, font=\scriptsize\bfseries, text=telStrong] at (0.14, 1.20)
  {Root-Cgroup Commit \& Checkpoint Workers};

\node[anchor=west, font=\tiny\bfseries] at (0.16, 0.78) {\stepb{3}~Commit (40~KiB):};
\draw[cell, fill=bluFill]  (0.20, 0.20) rectangle (1.36, 0.54);
\node[font=\tiny] at (0.78, 0.37) {A 12K};
\draw[cell, fill=telFill]  (1.36, 0.20) rectangle (1.74, 0.54);
\node[font=\tiny] at (1.55, 0.37) {4K};
\draw[cell, fill=oraFill]  (1.74, 0.20) rectangle (3.24, 0.54);
\node[font=\tiny] at (2.49, 0.37) {B 16K};
\draw[cell, fill=cellgray] (3.24, 0.20) rectangle (4.04, 0.54);
\node[font=\tiny] at (3.64, 0.37) {8K Hdr};

\node[anchor=west, font=\tiny\bfseries] at (4.55, 0.78) {\stepb{4}~Checkpoint Home-WB:};
\draw[cell, fill=bluFill] (4.58, 0.20) rectangle (5.68, 0.54);
\node[font=\tiny] at (5.13, 0.37) {\texttt{sA}: 2~KiB};
\draw[cell, fill=oraFill] (5.68, 0.20) rectangle (6.78, 0.54);
\node[font=\tiny] at (6.23, 0.37) {\texttt{sB}: 2~KiB};
\node[font=\tiny, text=telStrong, anchor=west] at (6.86, 0.37) {0 locks};

% Clean arrows in open white gutters
\draw[oarr] (2.10, 3.60) -- (2.10, 3.18);
\node[anchor=west, font=\scriptsize, text=oraStrong] at (2.20, 3.39) {\texttt{charge\_dirty()}};

\draw[oarr] (2.10, 1.24) -- (2.10, 1.66);
\node[anchor=west, font=\scriptsize, text=oraStrong] at (2.20, 1.45) {\texttt{charge\_commit()}};

\draw[tarr] (6.10, 1.24) -- (6.10, 1.66);
\node[anchor=west, font=\scriptsize, text=telStrong] at (6.20, 1.45) {Home-WB split};
"""

# ============================================================================
# FIGURE 7 (2 genuine \subfloat visual mechanism panels, exact 8.35 x 2.10 cm)
# ============================================================================
DIAGRAMS["fig7a_gcoal"] = r"""
\useasboundingbox (0, 0) rectangle (8.35, 2.10);
\draw[band] (0.04, 0.04) rectangle (8.31, 2.06);

\node[anchor=north west, font=\scriptsize\bfseries] at (0.14, 2.02) {Default \texttt{ext4} (49.0~KiB/op)};
\foreach \row/\y/\bg/\fc in {1/1.38/BG~1/bluFill, 2/1.03/BG~7/oraFill, 3/0.68/BG~19/telFill, 4/0.33/BG~31/redFill} {
  \node[anchor=west, font=\tiny, text=mutetxt] at (0.14, \y+0.12) {\bg};
  \draw[cell, fill=cellgray] (0.98, \y) rectangle (1.58, \y+0.24);
  \node[font=\tiny] at (1.28, \y+0.12) {Bmp};
  \draw[cell, fill=cellgray] (1.58, \y) rectangle (2.18, \y+0.24);
  \node[font=\tiny] at (1.88, \y+0.12) {Ino};
  \draw[cell, fill=\fc] (2.18, \y) rectangle (2.90, \y+0.24);
  \node[font=\tiny] at (2.54, \y+0.12) {W\row};
}
\node[font=\tiny, text=redStrong] at (1.60, 0.16) {4$\times$ bitmap + inode blocks};

\draw[oarr] (3.08, 1.00) -- (4.30, 1.00);
\node[align=center, font=\scriptsize\bfseries, text=oraStrong, anchor=south] at (3.69, 1.06) {$g_{\text{loc}}$ hint};
\node[align=center, font=\tiny, text=mutetxt, anchor=north] at (3.69, 0.94) {$K$-group pool\\[-1pt]($K{\le}4$)};

\node[anchor=north west, font=\scriptsize\bfseries, text=telStrong] at (4.48, 2.02) {\texttt{meta\_ext} $G_{\text{coal}}$ (0-RPO)};

\draw[fill=telPale, draw=telStrong, line width=0.6pt] (4.50, 0.62) rectangle (8.16, 1.60);
\node[anchor=north west, font=\tiny\bfseries, text=telStrong] at (4.58, 1.57) {Shared Coalesce Group ($G_{\text{coal}}$)};

\draw[cell, fill=cellgray] (4.62, 0.78) rectangle (5.26, 1.24);
\node[align=center, font=\tiny\bfseries] at (4.94, 1.01) {1$\times$\\[-2pt]Bmp};
\draw[cell, fill=cellgray] (5.26, 0.78) rectangle (5.90, 1.24);
\node[align=center, font=\tiny\bfseries] at (5.58, 1.01) {1$\times$\\[-2pt]Ino};
\draw[cell, fill=bluFill] (5.96, 0.78) rectangle (6.48, 1.24);
\node[font=\tiny] at (6.22, 1.01) {W1};
\draw[cell, fill=oraFill] (6.48, 0.78) rectangle (7.00, 1.24);
\node[font=\tiny] at (6.74, 1.01) {W2};
\draw[cell, fill=telFill] (7.00, 0.78) rectangle (7.52, 1.24);
\node[font=\tiny] at (7.26, 1.01) {W3};
\draw[cell, fill=redFill] (7.52, 0.78) rectangle (8.04, 1.24);
\node[font=\tiny] at (7.78, 1.01) {W4};

\node[font=\scriptsize\bfseries, text=telStrong] at (6.33, 0.30) {$-$29.8\% to $-$40.5\% TBW \normalfont\tiny\textcolor{darktxt}{(full \texttt{fsync})}};
"""

DIAGRAMS["fig7b_rpo"] = r"""
\useasboundingbox (0, 0) rectangle (8.35, 2.02);
\draw[band] (0.04, 0.04) rectangle (8.31, 1.98);

\node[anchor=west, font=\scriptsize\bfseries] at (0.14, 1.72) {Strict POSIX};
\node[anchor=east, font=\tiny, text=mutetxt] at (8.20, 1.72) {10 barriers / window};

\foreach \x in {0.20, 1.48, 2.76, 4.04} {
  \draw[cell, fill=bluFill] (\x, 1.26) rectangle (\x+0.70, 1.54);
  \node[font=\tiny] at (\x+0.35, 1.40) {W+ren};
  \draw[cell, fill=redFill, draw=redStrong] (\x+0.72, 1.26) rectangle (\x+1.16, 1.54);
  \node[font=\tiny\bfseries, text=redStrong] at (\x+0.94, 1.40) {F};
}
\node[font=\footnotesize, text=mutetxt] at (5.64, 1.40) {$\cdots$};
\draw[cell, fill=bluFill] (6.00, 1.26) rectangle (6.70, 1.54);
\node[font=\tiny] at (6.35, 1.40) {W+ren};
\draw[cell, fill=redFill, draw=redStrong] (6.72, 1.26) rectangle (7.22, 1.54);
\node[font=\tiny\bfseries, text=redStrong] at (6.97, 1.40) {F};
\node[font=\tiny, text=redStrong, anchor=west] at (7.28, 1.40) {80.4~K/op};

\draw[bandbd!45, dotted, line width=0.5pt] (0.14, 1.12) -- (8.20, 1.12);

\node[anchor=west, font=\scriptsize\bfseries, text=redStrong] at (0.14, 0.92) {Opt-In \texttt{meta\_ext-RPO}};
\node[anchor=east, font=\tiny\bfseries, text=redStrong] at (8.20, 0.92) {5.85--7.45$\times$ TBW Cut $\cdot$ 1,300/1,300 PASS};

\foreach \x in {0.20, 1.48, 2.76, 4.04} {
  \draw[cell, fill=oraFill] (\x, 0.44) rectangle (\x+0.74, 0.72);
  \node[font=\tiny] at (\x+0.37, 0.58) {W+pin};
  \draw[cell, fill=white, draw=bandbd!60, dashed] (\x+0.78, 0.44) rectangle (\x+1.16, 0.72);
  \node[font=\scriptsize] at (\x+0.97, 0.58) {\badx};
}
\node[font=\footnotesize, text=mutetxt] at (5.64, 0.58) {$\cdots$};
\draw[cell, fill=oraFill] (6.00, 0.44) rectangle (6.74, 0.72);
\node[font=\tiny] at (6.37, 0.58) {W+pin};
\draw[cell, fill=telFill, draw=telStrong, line width=0.7pt] (6.78, 0.44) rectangle (8.18, 0.72);
\node[font=\tiny\bfseries, text=telStrong] at (7.48, 0.58) {1 Watchdog F};

\draw[brace] (6.74, 0.39) -- (0.20, 0.39)
  node[midway, below=1.2pt, font=\tiny, text=darktxt] {\texttt{rpo\_ms} window (9 redundant flushes elided; fallback on non-dir \texttt{i\_nlink!=1} / cross-dir)};
"""


def main():
    env = {**os.environ, "TZ": "UTC"}
    for name, body in DIAGRAMS.items():
        tex_path = FIG_DIR / f"{name}.tex"
        tex_path.write_text(PREAMBLE + body + FOOTER)
        subprocess.run(
            ["pdflatex", "-interaction=nonstopmode", f"{name}.tex"],
            cwd=str(FIG_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            check=True,
        )
        for ext in (".aux", ".log"):
            p = FIG_DIR / f"{name}{ext}"
            if p.exists():
                p.unlink()
        print(f"Compiled {name}.pdf")
    print("ALL_VISUAL_DIAGRAMS_DONE")


if __name__ == "__main__":
    main()
