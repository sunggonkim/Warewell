#!/usr/bin/env python3
"""Checks the sentence rules of the paper on the section files (portable copy of the STATOR checker, 2026-10-22).

  check_style.py [FILE.tex ...]     (default: the numbered section files)

Rules:
  1. "Thus" and "Therefore" open a sentence; they never stand inside one.
  2. They are used sparingly: the count per file is printed.
  3. The last sentence of a paragraph concludes it and does not open with a
     figure reference (reported otherwise). Its form varies: at most a third
     of the paragraphs of a file close with a sentence that opens with "By".
     "This is because" and "This is possible because" link at most one
     paragraph in four of a file; other links take another form.
  4. No word of the list of flourish and colloquial wording, and no "do",
     "does" or "did" that stands for a verb ("as X does", "does so").
  5. No semicolon, dash, or colon that joins sentences or clauses, captions
     included.
  6. "Whereas" does not open a sentence, and a paragraph has at most one
     "whereas" (user, 2026-10-21); a contrast that does not fit a clause is a
     new sentence that opens with "In contrast,". The count per file is printed.
The default files are the section files that main.tex inputs.
Captions, tables and figure environments are not paragraphs. In the related
works a topic is two paragraphs, the survey and the paragraph that positions
our study after it; rule 3 applies to the second one.
"""
import glob
import os
import re
import sys

# Flourish and colloquial wording that the user rejected in earlier papers (general list).
FLOURISH = (
    "simply", "just", "very", "really", "quite", "dramatically", "drastically", "robust", "robustness",   # robust: user, 2026-11-13
    "precede", "precedes", "preceding",   # user, 2026-11-16
    "draw", "draws", "drew", "drawn", "drawing",   # user, 2026-11-21
    "seamless", "seamlessly", "elegant", "elegantly", "powerful", "novel",
    "obviously", "clearly", "of course", "a lot", "lots of", "huge", "tiny",
    "amazing", "remarkably", "remarkable", "nice", "basically", "actually",
    "in fact", "kind of", "sort of", "pretty", "massive",
    "cutting-edge", "game-changing", "significantly", "greatly", "easily",
    "straightforward", "trivial", "trivially", "crucial", "vital", "key insight",
    "thanks to", "give", "gives", "given", "gave", "giving", "let us", "let's", "don't", "can't", "won't", "isn't", "doesn't",
    "lets", "let", "letting", "stay", "stays", "stayed", "staying",
    "pays", "pay", "paid", "paying", "absorb", "absorbs", "loses", "turns into", "turn into",
    "hands", "handed", "walks", "walk", "walked", "lives",
    "frozen", "freeze", "freezes", "in this way", "in the same way", "instead", "unlike",
    "keep", "keeps", "kept", "keeping",
    "hold", "holds", "held", "held-out", "hold out", "runner", "attainable", "operating point", "pooled", "marginal", "exchangeable",
    "prices", "charges", "serves", "offers", "deliver", "delivers", "lies", "falls", "cuts", "weighs", "underrates", "deficit",
    "gives up", "give up", "calls for", "falls behind", "carries over", "draws from", "as such",
    # hedges (user, 2026-10-29): state what the data shows, never what "may" happen
    "may", "might", "could", "perhaps", "possibly", "may now",
    # decorative adverbs (user, 2026-10-29): an adverb appears only when it carries information
    "increasingly", "highly", "extremely", "notably", "fundamentally", "inherently",
    # vague pointers (user, 2026-10-29): name the place or the hardware instead of "there"
    "there",
    # figurative verbs (user, 2026-10-29): systems vocabulary only (transfer, achieve, provide, store, contain, use)
    "carry", "carries", "carried", "carrying", "reach", "reaches", "reached", "tied", "binds", "exposes", "admits",
    "survive", "survives", "strains", "waits", "waiting", "retreat", "retreats", "promises",
    # banned by the user on 2026-10-30 to 2026-11-03: "CPU work", "neither", "alike", "plots", "deployment",
    # "observe", "heterogeneous hardware", and figurative verbs (FORCE INDEX stays, so only "forces")
    "work", "works", "neither", "alike", "likewise", "similarly", "plot", "plots", "plotted",
    "deployment", "deployments", "observe", "observes", "observed", "observing", "heterogeneous",
    "span", "spans", "spanning", "reveal", "reveals", "revealed", "inform", "informs", "forces", "tie", "ties",
) + (
    # Project terms: names the user replaced in one paper (one name per concept). Edit per project.
    # STATOR examples: "unmodified" (one baseline name), "panel" (refer to subfigures by letter),
    # "budget" (memory limit), "seal" (immutable), "follows the host page tables" (uses).
    "unmodified", "panel", "panels", "budget",
)


def unmark(text):
    """The text without the revision marks \\kcj{...}, which wrap whole sentences."""
    out, i, key = [], 0, "\\kcj{"
    while True:
        j = text.find(key, i)
        if j < 0:
            return "".join(out) + text[i:]
        depth, k = 1, j + len(key)
        while depth and k < len(text):
            if text[k] == "\\":
                k += 2
                continue
            depth += (text[k] == "{") - (text[k] == "}")
            k += 1
        out += [text[i:j], text[j + len(key):k - 1]]
        i = k


def paragraphs(text):
    text = unmark(text)
    text = re.sub(r"(?<!\\)%.*", "", text)
    text = re.sub(r"\\begin\{(figure\*?|table\*?)\}.*?\\end\{\1\}", "", text, flags=re.S)
    for block in re.split(r"\n\s*\n", text):
        block = " ".join(block.split())
        block = re.sub(r"^\\(sub)*section\{[^}]*\}(\\label\{[^}]*\})?\s*", "", block)
        block = re.sub(r"^\\(sub)*section\{[^}]*\}(\\label\{[^}]*\})?\s*", "", block)
        if len(block) > 200:
            yield block


def sentences(block):
    plain = re.sub(r"~?\\cite\{[^}]*\}", "", block)
    plain = re.sub(r"\\noindent\\textbf\{[^}]*\}\s*", "", plain)
    plain = re.sub(r"(et al|e\.g|i\.e|vs|Fig|Sec)\.", r"\1", plain)
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z\\$])", plain) if s.strip()]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    root = here if glob.glob(os.path.join(here, "[1-9].*.tex")) else os.path.dirname(here)
    main_tex = os.path.join(root, "main.tex")
    inputs = re.findall(r"^\\input\{([1-9][^}]*)\}", open(main_tex).read(), re.M) if os.path.exists(main_tex) else []
    default = [os.path.join(root, name if name.endswith(".tex") else name + ".tex") for name in inputs]
    files = sys.argv[1:] or default or sorted(glob.glob(os.path.join(root, "[1-9].*.tex")))
    problems = 0
    for path in files:
        text = open(path).read()
        name = os.path.basename(path)
        openers = 0
        whereas_count = 0
        closers = 0
        by_closers = 0
        blocks = list(paragraphs(text))
        for number, block in enumerate(blocks, 1):
            parts = sentences(block)
            survey = (name.startswith("5.") and block.startswith("\\noindent\\textbf{")
                      and number < len(blocks)
                      and not blocks[number].startswith("\\noindent\\textbf{"))
            for sentence in parts:
                openers += bool(re.match(r"(Thus|Therefore),", sentence))
                for match in re.finditer(r"(?<!^)\b([Tt]hus|[Tt]herefore)\b", sentence):
                    if match.start() > 0:
                        problems += 1
                        print(f"{name} p{number}: '{match.group(1)}' inside a sentence: ...{sentence[max(0, match.start() - 40):match.end() + 20]}...")
                # "do" and "does" that stand for a verb read as speech: "as X does", "does so"
                for match in re.finditer(r"\b(do|does|did)(?=[.,;]|\s+so\b|\s*$)", sentence):
                    problems += 1
                    print(f"{name} p{number}: '{match.group(1)}' in place of a verb: ...{sentence[max(0, match.start() - 50):match.end() + 10]}...")
                if sentence.startswith("Whereas"):
                    problems += 1
                    print(f"{name} p{number}: a sentence opens with 'Whereas' (use 'In contrast,'): {sentence[:90]}...")
            if sum(len(re.findall(r"\b[Ww]hereas\b", x)) for x in parts) > 1:
                problems += 1
                print(f"{name} p{number}: more than one 'whereas' in a paragraph (use 'In contrast,' for one): {block[:80]}...")
            for sentence in parts:
                whereas_count += len(re.findall(r"\b[Ww]hereas\b", sentence))
                low = " " + sentence.lower() + " "
                for word in FLOURISH:
                    if re.search(r"[^a-z]" + re.escape(word) + r"[^a-z]", low):
                        problems += 1
                        print(f"{name} p{number}: wording '{word}': {sentence[:90]}...")
            last = parts[-1]
            closers += 1
            by_closers += last.startswith("By ")
            if not survey and re.match(r"(Figure|Figures|Table)~", last):
                problems += 1
                print(f"{name} p{number}: paragraph closes with a figure reference: ...{last[:110]}")
        if closers >= 3 and by_closers * 3 > closers:
            problems += 1
            print(f"{name}: {by_closers} of {closers} paragraphs close with a sentence that opens with 'By'")
        # Sentences and clauses are not joined by a semicolon, a dash, or a colon,
        # in captions as well (user rule); a list or a URL after "at:" is fine.
        for line_number, line in enumerate(text.split("\n"), 1):
            line = re.sub(r"(?<!\\)%.*", "", line)
            if line.lstrip().startswith("\\title"):
                continue   # the colon after the system name in the title
            # an italic name (a component or a system such as MySQL) takes no article or determiner (user, 2026-10-29)
            for match in re.finditer(r"\b(the|The|a|A|an|An|its|their|this|each)\s+\\textit\{", line):
                problems += 1
                print(f"{name}:{line_number}: article before an italic name: ...{line[max(0, match.start() - 30):match.end() + 30]}...")
            for match in re.finditer(r";|---|--|\u2014|\u2013|[a-z}]: (?!\\kcj\{URL)[a-z\\]", line):
                problems += 1
                print(f"{name}:{line_number}: joined by '{match.group(0)[:3]}': ...{line[max(0, match.start() - 50):match.end() + 30]}...")
        because = len(re.findall(r"This is (possible )?because", text))
        if because >= 2 and because * 4 > closers:
            problems += 1
            print(f"{name}: 'This is (possible) because' {because} times in {closers} paragraphs")
        such = len(re.findall(r"\b[Ss]uch\b", re.sub(r"(?<!\\)%.*", "", text)))
        print(f"{name}: 'such' {such} times (user, 2026-11-05: keep it rare)")
        print(f"{name}: {openers} sentence(s) open with Thus/Therefore, "
              f"{by_closers} of {closers} paragraphs close with 'By ...', "
              f"'This is (possible) because' {because} times, 'whereas' {whereas_count} times")
    print(f"{problems} finding(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
