#!/usr/bin/env python3
"""
Generate 1:1 scale standalone TikZ/pgfplots subfigure panels for Figs. 8, 9, 10, 11.
Target included width = 0.325\textwidth (~5.75 cm), so authoring each panel at ~5.7 cm
means ZERO downscaling: every tick/value is true 8 pt (\footnotesize) and every axis
label/legend is true 9 pt (\small)!
"""
import subprocess
from pathlib import Path

FIG_DIR = Path("/home/bigdatalab/skim/Test/Warewall-Paper/Figures")

HEADER = r"""\documentclass[tikz,border=2pt]{standalone}
\usepackage{helvet}
\renewcommand{\familydefault}{\sfdefault}
\usepackage{amsmath}
\usepackage{pgfplots}
\usetikzlibrary{patterns}
\pgfplotsset{compat=1.18}

\definecolor{cLinux}{HTML}{334155}
\definecolor{cIolat}{HTML}{93C5FD}
\definecolor{cIocost}{HTML}{3B82F6}
\definecolor{cIomax}{HTML}{1E3A8A}
\definecolor{cMeta}{HTML}{E05A1E}
\definecolor{cMetaP}{HTML}{F59E0B}
\definecolor{cMetaRPO}{HTML}{B83A08}
\definecolor{cElast}{HTML}{0D9488}
\definecolor{cFG}{HTML}{E05A1E}
\definecolor{cBG}{HTML}{1E3A8A}
\definecolor{cIdle}{HTML}{ECFDF5}

\begin{document}
\begin{tikzpicture}
"""

FOOTER = r"""
\end{tikzpicture}
\end{document}
"""

PANELS = {}

# ===================== FIG 8 =====================
PANELS["fig8_legend"] = r"""
\node[anchor=center, font=\footnotesize] at (0,0) {%
  \tikz{\draw[fill=cLinux,draw=black!80] (0,0) rectangle (0.24,0.16);}~\texttt{Linux}\hspace{7pt}%
  \tikz{\draw[fill=cIolat,postaction={pattern=dots},draw=black!80] (0,0) rectangle (0.24,0.16);}~\texttt{io.latency}\hspace{7pt}%
  \tikz{\draw[fill=cIocost,postaction={pattern=north east lines},draw=black!80] (0,0) rectangle (0.24,0.16);}~\texttt{blk-iocost}\hspace{7pt}%
  \tikz{\draw[fill=cIomax,draw=black!80] (0,0) rectangle (0.24,0.16);}~\texttt{io.max}\hspace{7pt}%
  \tikz{\draw[fill=cMeta,draw=black!80] (0,0) rectangle (0.24,0.16);}~\textbf{\texttt{meta\_ext}}\hspace{7pt}%
  \tikz{\draw[fill=cMetaP,draw=black!80] (0,0) rectangle (0.24,0.16);}~\texttt{Wear}\hspace{7pt}%
  \tikz{\draw[fill=cMetaRPO,draw=black!80] (0,0) rectangle (0.24,0.16);}~\textbf{\texttt{RPO}}\hspace{7pt}%
  \tikz{\draw[fill=cElast,draw=black!80] (0,0) rectangle (0.24,0.16);}~\texttt{ElasticFair}%
};
"""

PANELS["fig8a"] = r"""
\begin{axis}[
    width=5.6cm, height=3.35cm,
    ybar=0pt,
    bar width=8.5pt,
    ymin=0, ymax=680,
    ytick={0,200,400,600},
    ylabel={SQLite TPS ($\uparrow$)},
    ylabel style={font=\small, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xtick={1,2,3,4,5,6,7,8},
    xticklabels={{},{},{},{},{},{},{},{}},
    tick style={draw=none},
    enlarge x limits=0.10,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[ybar, bar shift=0pt, fill=cLinux, draw=black!85] coordinates {(1,166.8)};
\addplot[ybar, bar shift=0pt, fill=cIolat, postaction={pattern=dots}, draw=black!85] coordinates {(2,168.1)};
\addplot[ybar, bar shift=0pt, fill=cIocost, postaction={pattern=north east lines}, draw=black!85] coordinates {(3,170.3)};
\addplot[ybar, bar shift=0pt, fill=cIomax, draw=black!85] coordinates {(4,363.1)};
\addplot[ybar, bar shift=0pt, fill=cMeta, draw=black!85] coordinates {(5,512.5)};
\addplot[ybar, bar shift=0pt, fill=cMetaP, draw=black!85] coordinates {(6,494.3)};
\addplot[ybar, bar shift=0pt, fill=cMetaRPO, draw=black!85] coordinates {(7,461.5)};
\addplot[ybar, bar shift=0pt, fill=cElast, draw=black!85] coordinates {(8,415.7)};

\node[font=\scriptsize, anchor=south] at (axis cs:1,175) {167};
\node[font=\scriptsize, anchor=south] at (axis cs:2,176) {168};
\node[font=\scriptsize, anchor=south] at (axis cs:3,178) {170};
\node[font=\scriptsize, anchor=south] at (axis cs:4,375) {363};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south, xshift=-2pt] at (axis cs:5,525) {513};
\node[font=\scriptsize, anchor=south, xshift=3pt] at (axis cs:6,506) {494};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:7,472) {462};
\node[font=\scriptsize, anchor=south] at (axis cs:8,426) {416};
\end{axis}
"""

PANELS["fig8b"] = r"""
\begin{axis}[
    width=5.6cm, height=3.35cm,
    ybar=0pt,
    bar width=8.5pt,
    ymin=0, ymax=44,
    ytick={0,10,20,30,40},
    ylabel={SQLite P99 (ms, $\downarrow$)},
    ylabel style={font=\small, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xtick={1,2,3,4,5,6,7,8},
    xticklabels={{},{},{},{},{},{},{},{}},
    tick style={draw=none},
    enlarge x limits=0.10,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[ybar, bar shift=0pt, fill=cLinux, draw=black!85] coordinates {(1,29.79)};
\addplot[ybar, bar shift=0pt, fill=cIolat, postaction={pattern=dots}, draw=black!85] coordinates {(2,31.44)};
\addplot[ybar, bar shift=0pt, fill=cIocost, postaction={pattern=north east lines}, draw=black!85] coordinates {(3,25.86)};
\addplot[ybar, bar shift=0pt, fill=cIomax, draw=black!85] coordinates {(4,10.46)};
\addplot[ybar, bar shift=0pt, fill=cMeta, draw=black!85] coordinates {(5,6.71)};
\addplot[ybar, bar shift=0pt, fill=cMetaP, draw=black!85] coordinates {(6,6.75)};
\addplot[ybar, bar shift=0pt, fill=cMetaRPO, draw=black!85] coordinates {(7,7.48)};
\addplot[ybar, bar shift=0pt, fill=cElast, draw=black!85] coordinates {(8,8.71)};

\node[font=\scriptsize, anchor=south] at (axis cs:1,30.6) {29.8};
\node[font=\scriptsize, anchor=south] at (axis cs:2,32.3) {31.4};
\node[font=\scriptsize, anchor=south] at (axis cs:3,26.7) {25.9};
\node[font=\scriptsize, anchor=south] at (axis cs:4,11.3) {10.5};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south, xshift=-2pt] at (axis cs:5,7.4) {6.7};
\node[font=\scriptsize, anchor=south, xshift=2pt, yshift=6pt] at (axis cs:6,7.4) {6.8};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:7,8.2) {7.5};
\node[font=\scriptsize, anchor=south, yshift=3pt] at (axis cs:8,9.4) {8.7};
\end{axis}
"""

PANELS["fig8c"] = r"""
\begin{axis}[
    width=5.6cm, height=3.35cm,
    xmode=log,
    log basis x=10,
    xmin=1.7, xmax=80,
    ymin=-2, ymax=38,
    xtick={2,5,10,25,60},
    xticklabels={2,5,10,25,60},
    ytick={0,10,20,30},
    xlabel={App Bg ops/s ($\uparrow$)},
    ylabel={SQLite P99 (ms, $\downarrow$)},
    xlabel style={font=\footnotesize, yshift=2pt},
    ylabel style={font=\small, yshift=-3pt},
    tick label style={font=\footnotesize},
    ymajorgrids=true,
    xmajorgrids=true,
    grid style={dashed, gray!35},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[dashed, black!70, line width=0.8pt, domain=1.9:76] {6.77};
\node[font=\scriptsize, text=black!75, anchor=north east] at (axis cs:75,6.0) {FG-only 6.77};

\addplot[color=cIomax, line width=1.0pt, mark=square*, mark size=2.3pt, error bars/.cd, y dir=both, y explicit]
  coordinates {(4.07,7.57) +- (0,1.18) (10.07,8.60) +- (0,1.73)};
\node[font=\scriptsize, text=cIomax, anchor=south west] at (axis cs:4.1,11.0) {w4};
\node[font=\scriptsize, text=cIomax, anchor=south] at (axis cs:10.5,11.8) {w10};

\addplot[only marks, mark=triangle*, mark size=2.8pt, color=cLinux, error bars/.cd, y dir=both, y explicit]
  coordinates {(58.36,28.31) +- (0,23.96)};
\node[font=\scriptsize, text=cLinux, anchor=east] at (axis cs:48,28.5) {Linux};

\addplot[color=cMeta, line width=1.1pt, mark=*, mark size=2.4pt, error bars/.cd, y dir=both, y explicit]
  coordinates {(2.83,6.89) +- (0,0.18) (3.85,7.29) +- (0,0.35) (11.27,7.63) +- (0,0.41)};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=north west] at (axis cs:1.8,5.6) {TailG/Wear};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south] at (axis cs:2.5,21.0) {Auto};
\draw[cMeta!80, line width=0.55pt] (axis cs:2.75,20.5) -- (axis cs:3.75,8.2);
\node[font=\scriptsize\bfseries, text=cElast, anchor=north] at (axis cs:12.5,5.6) {Elast};

\addplot[only marks, mark=diamond*, mark size=3.0pt, color=cMetaRPO, error bars/.cd, y dir=both, y explicit]
  coordinates {(26.41,7.03) +- (0,0.34)};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:26.41,9.0) {RPO};
\end{axis}
"""

# ===================== FIG 9 =====================
PANELS["fig9a"] = r"""
\begin{axis}[
    width=5.6cm, height=3.35cm,
    ybar=0pt,
    bar width=11pt,
    ymin=0, ymax=11.8,
    ytick={0,3,6,9},
    ylabel={Host Write (MiB/s, $\downarrow$)},
    ylabel style={font=\small, yshift=-2pt},
    yticklabel style={font=\footnotesize},
    xtick={1,2,3,4,5},
    xticklabels={\texttt{Linux},\texttt{iocost},\texttt{io.max},\textbf{\texttt{meta}},\textbf{RPO}},
    xticklabel style={font=\footnotesize, rotate=32, anchor=east},
    enlarge x limits=0.16,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[ybar, bar shift=0pt, fill=cLinux, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(1,8.14) +- (0,0.56)};
\addplot[ybar, bar shift=0pt, fill=cIocost, postaction={pattern=north east lines}, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(2,7.92) +- (0,0.85)};
\addplot[ybar, bar shift=0pt, fill=cIomax, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(3,3.07) +- (0,0.05)};
\addplot[ybar, bar shift=0pt, fill=cMeta, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(4,0.98) +- (0,0.01)};
\addplot[ybar, bar shift=0pt, fill=cMetaRPO, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(5,1.00) +- (0,0.03)};

\node[font=\footnotesize, anchor=south] at (axis cs:1,8.9) {8.14};
\node[font=\footnotesize, anchor=south] at (axis cs:2,8.9) {7.92};
\node[font=\footnotesize, anchor=south] at (axis cs:3,3.3) {3.07};
\node[font=\footnotesize\bfseries, text=cMeta, anchor=south] at (axis cs:4,1.2) {0.98};
\node[font=\footnotesize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:5,1.2) {1.00};
\end{axis}
"""

PANELS["fig9b"] = r"""
\begin{axis}[
    width=5.6cm, height=3.35cm,
    ybar=0pt,
    bar width=11pt,
    ymin=0, ymax=18.5,
    ytick={0,5,10,15},
    ylabel={SQLite P50 (ms, $\downarrow$)},
    ylabel style={font=\small, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xtick={1,2,3,4,5},
    xticklabels={\texttt{Linux},\texttt{iocost},\texttt{io.max},\textbf{\texttt{meta}},\textbf{RPO}},
    xticklabel style={font=\footnotesize, rotate=32, anchor=east},
    enlarge x limits=0.16,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[ybar, bar shift=0pt, fill=cLinux, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(1,11.35) +- (0,2.19)};
\addplot[ybar, bar shift=0pt, fill=cIocost, postaction={pattern=north east lines}, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(2,11.01) +- (0,2.03)};
\addplot[ybar, bar shift=0pt, fill=cIomax, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(3,6.99) +- (0,0.40)};
\addplot[ybar, bar shift=0pt, fill=cMeta, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(4,4.77) +- (0,0.16)};
\addplot[ybar, bar shift=0pt, fill=cMetaRPO, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(5,4.81) +- (0,0.32)};

\node[font=\footnotesize, anchor=south] at (axis cs:1,13.9) {11.4};
\node[font=\footnotesize, anchor=south] at (axis cs:2,13.4) {11.0};
\node[font=\footnotesize, anchor=south] at (axis cs:3,7.7) {7.0};
\node[font=\footnotesize\bfseries, text=cMeta, anchor=south] at (axis cs:4,5.2) {4.8};
\node[font=\footnotesize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:5,5.4) {4.8};
\end{axis}
"""

PANELS["fig9c"] = r"""
\begin{axis}[
    width=5.6cm, height=3.35cm,
    ybar=3pt,
    bar width=8.5pt,
    ymin=0, ymax=280,
    ytick={0,80,160,240},
    ylabel={SQLite TPS ($\uparrow$)},
    ylabel style={font=\small, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    symbolic x coords={ext4,XFS,F2FS,Btrfs},
    xtick=data,
    xticklabel style={font=\footnotesize},
    enlarge x limits=0.18,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
    legend style={at={(0.5,1.02)}, anchor=south, legend columns=2, font=\footnotesize, draw=none, fill=none},
]
\addplot[fill=cLinux, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(ext4,67.4) +- (0,22.0) (XFS,117.7) +- (0,29.3) (F2FS,33.0) +- (0,3.0) (Btrfs,31.9) +- (0,3.3)};
\addplot[fill=cMeta, draw=black!85, error bars/.cd, y dir=both, y explicit] coordinates {(ext4,173.3) +- (0,23.4) (XFS,167.2) +- (0,31.0) (F2FS,164.1) +- (0,24.6) (Btrfs,43.8) +- (0,3.9)};
\node[font=\scriptsize, anchor=south, xshift=-7pt] at (axis cs:ext4,93) {67};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south, xshift=7pt] at (axis cs:ext4,202) {173};
\node[font=\scriptsize, anchor=south, xshift=-7pt] at (axis cs:XFS,150) {118};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south, xshift=7pt] at (axis cs:XFS,203) {167};
\node[font=\scriptsize, anchor=south, xshift=-7pt] at (axis cs:F2FS,40) {33};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south, xshift=7pt] at (axis cs:F2FS,194) {164};
\node[font=\scriptsize, anchor=south, xshift=-7pt] at (axis cs:Btrfs,39) {32};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south, xshift=7pt] at (axis cs:Btrfs,52) {44};
\legend{\texttt{Linux}, \textbf{\texttt{meta\_ext}}}
\end{axis}
"""

# ===================== FIG 10 =====================
PANELS["fig10a"] = r"""
\begin{axis}[
    width=5.8cm, height=3.20cm,
    ybar=0pt,
    bar width=9pt,
    ymin=0, ymax=118,
    ytick={0,30,60,90},
    ylabel={Writes (KiB/op, $\downarrow$)},
    ylabel style={font=\small, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xtick={1,2,3,4.2,5.2,6.2},
    xticklabels={Lin 1T,POSIX,RPO 1s,Lin M4,$G_{\text{coal}}$,RPO M4},
    xticklabel style={font=\scriptsize, rotate=28, anchor=east},
    enlarge x limits=0.14,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[ybar, bar shift=0pt, fill=cLinux, draw=black!85] coordinates {(1,80.35)(4.2,45.36)};
\addplot[ybar, bar shift=0pt, fill=cMeta!75, postaction={pattern=north east lines}, draw=black!85] coordinates {(2,87.17)(5.2,31.85)};
\addplot[ybar, bar shift=0pt, fill=cMetaRPO, draw=black!85] coordinates {(3,10.79)(6.2,7.75)};

\node[font=\scriptsize, anchor=south] at (axis cs:1,82.5) {80.4};
\node[font=\scriptsize, anchor=south] at (axis cs:2,89.5) {87.2};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:3,13) {10.8};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:3,30) {(7.5$\times$)};
\node[font=\scriptsize, anchor=south] at (axis cs:4.2,47.5) {45.4};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south] at (axis cs:5.2,34) {31.9};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south] at (axis cs:5.2,51) {(-30\%)};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:6.2,10) {7.8};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:6.2,27) {(5.9$\times$)};
\end{axis}
"""

PANELS["fig10b"] = r"""
\begin{axis}[
    width=5.4cm, height=3.20cm,
    ybar=0pt,
    bar width=16pt,
    ymin=0, ymax=880,
    ytick={0,200,400,600},
    ylabel={SQLite TPS ($\uparrow$)},
    ylabel style={font=\small, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xtick={1,2,3},
    xticklabels={\texttt{Linux},POSIX,RPO},
    xticklabel style={font=\footnotesize},
    enlarge x limits=0.30,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[ybar, bar shift=0pt, fill=cLinux, draw=black!85] coordinates {(1,177.37)};
\addplot[ybar, bar shift=0pt, fill=cMeta, draw=black!85] coordinates {(2,521.35)};
\addplot[ybar, bar shift=0pt, fill=cMetaRPO, draw=black!85] coordinates {(3,481.69)};

\node[font=\footnotesize, anchor=south] at (axis cs:1,190) {177.4};
\node[font=\footnotesize\bfseries, text=cMeta, anchor=south] at (axis cs:2,535) {521.4};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south] at (axis cs:2,665) {(2.94$\times$)};
\node[font=\footnotesize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:3,495) {481.7};
\end{axis}
"""

PANELS["fig10c"] = r"""
\begin{axis}[
    width=5.4cm, height=3.20cm,
    ybar=0pt,
    bar width=16pt,
    ymin=0, ymax=3.45,
    ytick={0,0.8,1.6,2.4},
    ylabel={Host Writes (GiB, $\downarrow$)},
    ylabel style={font=\small, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xtick={1,2,3},
    xticklabels={\texttt{Linux},POSIX,RPO},
    xticklabel style={font=\footnotesize},
    enlarge x limits=0.30,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[ybar, bar shift=0pt, fill=cLinux, draw=black!85] coordinates {(1,2.298)};
\addplot[ybar, bar shift=0pt, fill=cMeta, draw=black!85] coordinates {(2,2.001)};
\addplot[ybar, bar shift=0pt, fill=cMetaRPO, draw=black!85] coordinates {(3,1.913)};

\node[font=\footnotesize, anchor=south] at (axis cs:1,2.35) {2.30};
\node[font=\footnotesize\bfseries, text=cMeta, anchor=south] at (axis cs:2,2.06) {2.00};
\node[font=\scriptsize\bfseries, text=cMeta, anchor=south] at (axis cs:2,2.60) {(-12.9\%)};
\node[font=\footnotesize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:3,1.97) {1.91};
\node[font=\scriptsize\bfseries, text=cMetaRPO, anchor=south] at (axis cs:3,2.50) {(-16.8\%)};
\end{axis}
"""

# ===================== FIG 11 =====================
PANELS["fig11a"] = r"""
\begin{axis}[
    name=t1,
    width=6.4cm, height=3.15cm,
    xmin=0, xmax=36,
    ymin=0, ymax=860,
    xtick={0,6,12,18,24,30,36},
    ytick={0,200,400,600},
    xlabel={Time (s)},
    ylabel={SQLite TPS ($\uparrow$)},
    xlabel style={font=\footnotesize, yshift=2pt},
    ylabel style={font=\small, text=cFG, yshift=-3pt},
    tick label style={font=\footnotesize},
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
    clip=false,
]
\fill[cIdle, opacity=0.85] (axis cs:12,0) rectangle (axis cs:24,860);
\node[font=\scriptsize\bfseries, text=black!75] at (axis cs:6.0,760) {Burst 1};
\node[font=\scriptsize\bfseries, text=black!75] at (axis cs:18.0,760) {FG Idle};
\node[font=\scriptsize\bfseries, text=black!75] at (axis cs:30.0,760) {Burst 2 (3s)};
\draw[dashed, gray!70, line width=0.55pt] (axis cs:12,0) -- (axis cs:12,860);
\draw[dashed, gray!70, line width=0.55pt] (axis cs:24,0) -- (axis cs:24,860);

\addplot[color=cFG, line width=1.25pt, mark=*, mark size=1.1pt] coordinates {
  (1,156)(2,112)(3,89)(4,86)(5,89)(6,89)(7,91)(8,92)(9,97)(10,174)(11,409)(12,574)(13,0)(14,0)(15,0)(16,0)(17,0)(18,0)(19,0)(20,0)(21,0)(22,0)(23,0)(24,0)(25,228)(26,293)(27,360)(28,550)(29,423)(30,437)(31,505)(32,591)(33,567)(34,570)(35,616)(36,600)
};
\end{axis}
\begin{axis}[
    at={(t1.south west)}, anchor=south west,
    width=6.4cm, height=3.15cm,
    xmin=0, xmax=36,
    ymin=0, ymax=200,
    axis y line*=right,
    axis x line=none,
    ytick={0,50,100,150,200},
    ylabel={BG ops/s},
    ylabel style={font=\small, text=cBG, yshift=-5pt},
    yticklabel style={font=\footnotesize, text=cBG},
    axis line style={draw=cBG!75, line width=0.7pt},
]
\addplot[color=cBG, densely dashed, line width=1.1pt, mark=square*, mark size=1.0pt] coordinates {
  (1,49)(2,76)(3,89)(4,87)(5,90)(6,91)(7,93)(8,94)(9,100)(10,89)(11,40)(12,10)(13,9)(14,22)(15,48)(16,77)(17,103)(18,117)(19,136)(20,135)(21,129)(22,138)(23,138)(24,135)(25,85)(26,78)(27,63)(28,20)(29,39)(30,43)(31,25)(32,4)(33,5)(34,3)(35,3)(36,3)
};
\end{axis}
"""

PANELS["fig11b"] = r"""
\begin{axis}[
    width=4.8cm, height=3.15cm,
    ybar,
    bar width=14pt,
    ymin=0, ymax=220,
    ytick={0,50,100,150},
    symbolic x coords={8 ms,15 ms,30 ms},
    xtick=data,
    xlabel={Target SLO},
    ylabel={BG ops/s ($\uparrow$)},
    xlabel style={font=\footnotesize, yshift=1pt},
    ylabel style={font=\small, text=cBG, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xticklabel style={font=\footnotesize},
    enlarge x limits=0.30,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[fill=cBG, draw=black!80, error bars/.cd, y dir=both, y explicit] coordinates {
  (8 ms, 7.11) +- (0, 6.22)
  (15 ms, 45.11) +- (0, 40.63)
  (30 ms, 68.44) +- (0, 77.52)
};
\node[font=\footnotesize\bfseries, text=cBG, anchor=south] at (axis cs:8 ms,18) {7.1};
\node[font=\footnotesize\bfseries, text=cBG, anchor=south] at (axis cs:15 ms,91) {45.1};
\node[font=\footnotesize\bfseries, text=cBG, anchor=south] at (axis cs:30 ms,152) {68.4};
\end{axis}
"""

PANELS["fig11c"] = r"""
\begin{axis}[
    width=4.8cm, height=3.15cm,
    ybar,
    bar width=14pt,
    ymin=0, ymax=28,
    ytick={0,5,10,15,20},
    symbolic x coords={8 ms,15 ms,30 ms},
    xtick=data,
    xlabel={Target SLO},
    ylabel={SQLite P99 (ms, $\downarrow$)},
    xlabel style={font=\footnotesize, yshift=1pt},
    ylabel style={font=\small, text=cFG, yshift=-3pt},
    yticklabel style={font=\footnotesize},
    xticklabel style={font=\footnotesize},
    enlarge x limits=0.30,
    ymajorgrids=true,
    grid style={dashed, gray!40},
    axis line style={draw=black!70, line width=0.7pt},
]
\addplot[fill=cFG, draw=black!80, error bars/.cd, y dir=both, y explicit] coordinates {
  (8 ms, 8.05) +- (0, 1.11)
  (15 ms, 10.28) +- (0, 5.68)
  (30 ms, 13.22) +- (0, 6.02)
};
\node[font=\footnotesize\bfseries, text=cFG, anchor=south] at (axis cs:8 ms,9.8) {8.1};
\node[font=\footnotesize\bfseries, text=cFG, anchor=south] at (axis cs:15 ms,16.8) {10.3};
\node[font=\footnotesize\bfseries, text=cFG, anchor=south] at (axis cs:30 ms,20.2) {13.2};
\end{axis}
"""

for name, body in PANELS.items():
    tex = FIG_DIR / f"{name}.tex"
    tex.write_text(HEADER + body + FOOTER)
    subprocess.run(
        ["pdflatex", "-interaction=nonstopmode", f"{name}.tex"],
        cwd=str(FIG_DIR),
        env={**subprocess.os.environ, "TZ": "UTC"},
        stdout=subprocess.DEVNULL,
        check=True,
    )
    print(f"Compiled {name}.pdf")
print("ALL_13_PANELS_OK")
