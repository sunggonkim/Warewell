.PHONY: all figs check stats clean

FIGS = fig1_teaser fig2_trilemma fig3_motivation fig4_overall_arch \
       fig5_preadmit_walkthrough fig6_causal_lifecycle fig7_g7_policies \
       fig8_intermittent_4fs fig9_tbw_soak

all: main.pdf

figs:
	cd Figures/src && for f in $(FIGS); do \
		pdflatex -interaction=nonstopmode -halt-on-error $$f.tex >/dev/null && cp $$f.pdf ../$$f.pdf; \
	done

main.pdf: main.tex 1.Introduction.tex 2.Background.tex 3.Design.tex 4.Evaluation.tex 7.Discussion.tex 5.RelatedWorks.tex 6.Conclusion.tex paper.bib
	pdflatex -interaction=nonstopmode -halt-on-error main.tex
	bibtex main
	pdflatex -interaction=nonstopmode -halt-on-error main.tex
	pdflatex -interaction=nonstopmode -halt-on-error main.tex

check:
	python3 scripts/check_style.py

stats:
	python3 scripts/paragraph_stats.py 1.Introduction.tex 2.Background.tex 3.Design.tex 4.Evaluation.tex 7.Discussion.tex 5.RelatedWorks.tex 6.Conclusion.tex

clean:
	rm -f *.aux *.bbl *.blg *.log *.out Figures/src/*.aux Figures/src/*.log
