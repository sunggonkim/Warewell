.PHONY: all figs check stats clean

all: main.pdf

figs:
	cd Figures && python3 gen_tikz_diagrams.py && python3 gen_mpl_graphs.py

main.pdf: main.tex 1.Introduction.tex 2.Background.tex 3.Design.tex 4.Evaluation.tex 7.Discussion.tex 5.RelatedWorks.tex 6.Conclusion.tex paper.bib
	TZ=UTC pdflatex -interaction=nonstopmode -halt-on-error main.tex
	bibtex main
	TZ=UTC pdflatex -interaction=nonstopmode -halt-on-error main.tex
	TZ=UTC pdflatex -interaction=nonstopmode -halt-on-error main.tex

check:
	python3 scripts/check_style.py

stats:
	python3 scripts/paragraph_stats.py 1.Introduction.tex 2.Background.tex 3.Design.tex 4.Evaluation.tex 7.Discussion.tex 5.RelatedWorks.tex 6.Conclusion.tex

clean:
	rm -f *.aux *.bbl *.blg *.log *.out Figures/*.aux Figures/*.log
