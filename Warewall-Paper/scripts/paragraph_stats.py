#!/usr/bin/env python3
"""Per paragraph of LaTeX section files: words, measured values, and the first and last sentence (2026-10-22).

Finds in one pass what drifts while a paper grows: paragraphs far from about 150 words (cascade_fast: mean 149,
longest 265), paragraphs with about 20 or more numbers, subsections without a lead paragraph, and the opening and
closing sentences that should chain to the paragraphs around them.

    paragraph_stats.py FILE.tex [...]        (--all prints every paragraph, otherwise only flagged ones)
"""
import re
import sys


def unmark(text):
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


def blocks(text):
    text = unmark(text)
    text = re.sub(r"(?<!\\)%.*", "", text)
    text = re.sub(r"\\begin\{(figure\*?|table\*?)\}.*?\\end\{\1\}", "", text, flags=re.S)
    heading = None
    for block in re.split(r"\n\s*\n", text):
        block = " ".join(block.split())
        m = re.match(r"^\\(sub)*section\{([^}]*)\}(\\label\{[^}]*\})?\s*", block)
        if m:
            heading = m.group(2)
            block = block[m.end():]
            if not block:
                yield heading, None
                continue
            yield heading, ("lead", block)
            continue
        if len(block) > 80:
            kind = "titled" if block.startswith("\\noindent\\textbf{") else "lead"
            yield heading, (kind, block)


def plain(block):
    block = re.sub(r"~?\\cite\{[^}]*\}", "", block)
    block = re.sub(r"\\noindent\\textbf\{([^}]*)\}\s*", r"[\1] ", block)
    block = re.sub(r"\\(textit|texttt|textbf)\{([^}]*)\}", r"\2", block)
    block = re.sub(r"~", " ", block)
    return block


def main():
    show_all = "--all" in sys.argv
    for path in [a for a in sys.argv[1:] if not a.startswith("--")]:
        last_heading, saw_lead = None, True
        for heading, item in blocks(open(path).read()):
            if heading != last_heading:
                if not saw_lead and last_heading is not None:
                    print(f"{path}: subsection '{last_heading}' has no lead paragraph before its first titled paragraph")
                last_heading, saw_lead = heading, False
            if item is None:
                continue
            kind, block = item
            saw_lead = saw_lead or kind == "lead"
            text = plain(block)
            words = len(text.split())
            numbers = len(re.findall(r"\d[\d,.]*", re.sub(r"\\ref\{[^}]*\}|Section \S+|Figure \S+|Table \S+", "", text)))
            sentences = [s for s in re.split(r"(?<=[.!?])\s+(?=[A-Z\[\\$])", text) if s.strip()]
            flags = []
            if kind == "titled" and not 90 <= words <= 220:
                flags.append(f"{words} words")
            if numbers >= 20:
                flags.append(f"{numbers} numbers")
            if show_all or flags:
                print(f"{path} [{heading}] {kind} {words}w {numbers}n {' '.join(flags)}")
                print(f"   first: {sentences[0][:150]}")
                print(f"   last:  {sentences[-1][:150]}")


if __name__ == "__main__":
    main()
