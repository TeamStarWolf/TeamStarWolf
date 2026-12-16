#!/usr/bin/env python3
"""Fail when a GFM table's header row sits directly under a text line.

docsify 4.13.1 (the site's renderer, via its bundled marked) only parses a
pipe table when its header row begins a block: a blank line, a heading, a
blockquote or an HTML line must come first. When the header row instead
follows a line of ordinary prose with no blank line between, marked folds the
whole table into that paragraph and the live page shows a run of raw pipes
("| a | b |") instead of a table.

Detection rule (outside fenced code blocks): a line whose stripped form starts
with "|", whose next line is a table delimiter row, and whose previous line is
non-empty and does not start with "|", "#", ">" or "<". The previous-line
exclusions mean a table directly under a heading, a blockquote or an HTML line
is NOT flagged; those begin a block and render. Reading is done through
repo_files.read_text, which normalises CRLF to LF, so CRLF and LF inputs give
the same verdict.

Usage:
  python scripts/check_table_blank_line.py              # fail with file:line on each offender
  python scripts/check_table_blank_line.py --scan       # report every category, no failure
  python scripts/check_table_blank_line.py --fix        # insert one blank line before each offender
  python scripts/check_table_blank_line.py --self-test  # planted cases, no repo scan
  python scripts/check_table_blank_line.py FILE.md ...  # restrict to these files
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from repo_files import ROOT, read_bytes, read_text, tracked_files  # noqa: E402

FENCE_CHARS = ("```", "~~~")

# A predecessor that begins its own block lets marked still parse the table:
# a blank line, a heading (#), a blockquote (>), an HTML line (<), another pipe
# row (|), or a list item. The renderer confirms this (CHRONICLE_2021.md:142,
# a table under "- EO 14028 ...", renders as a <table>), so these are not bugs.
_LIST_RE = re.compile(r"^(?:[-*+]|\d+[.)])\s")


def _prev_starts_block(prev: str) -> bool:
    """True when the previous line begins a block, so the table still renders.
    A blank line, a heading (#), a blockquote (>), an HTML line (<), another pipe
    row (|), a code fence (``` or ~~~), or a list item all begin a block. The
    fence case covers a table placed directly under a closing code fence (the
    fenced block is a block boundary); find_offenders also guards this via the
    fence mask, and this keeps the predecessor test correct on its own."""
    if not prev:
        return True      # blank: correctly separated
    if prev[0] in "|#><":
        return True
    if prev.startswith("```") or prev.startswith("~~~"):
        return True
    return bool(_LIST_RE.match(prev))


def _fence_info(line: str):
    """If the line is a fenced-code fence, return (char, run_length, info_string);
    otherwise None. A fence is up to 3 spaces of indent then a run of >= 3 of the
    same fence character (backtick or tilde)."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return None
    for ch in ("`", "~"):
        if stripped.startswith(ch * 3):
            run = len(stripped) - len(stripped.lstrip(ch))
            return ch, run, stripped[run:]
    return None


def _fence_mask(lines: list[str]) -> list[bool]:
    """True for every line that is a fence line or sits inside a fenced block.
    Follows CommonMark: a block opened by a run of N of one fence character is
    closed only by a later line that is a run of >= N of the same character with
    no trailing info string. This keeps a ~~~ line inside a ``` block, or a
    shorter fence inside a longer one, from closing it."""
    mask = [False] * len(lines)
    open_char = None
    open_len = 0
    for i, line in enumerate(lines):
        info = _fence_info(line)
        if open_char is None:
            if info is not None:
                open_char, open_len, _ = info
                mask[i] = True
        else:
            mask[i] = True
            if info is not None:
                ch, run, tail = info
                if ch == open_char and run >= open_len and tail.strip() == "":
                    open_char = None
                    open_len = 0
    return mask


def _is_delimiter_row(line: str) -> bool:
    """A GFM table delimiter row: cells of only -, : and spaces, pipe-separated,
    at least one dash, and no other characters."""
    s = line.strip()
    if "-" not in s or s.startswith("<"):
        return False
    core = s.strip("|")
    if not core.strip():
        return False
    for cell in core.split("|"):
        c = cell.strip()
        if not c:
            return False
        if any(ch not in "-:" for ch in c):
            return False
        if "-" not in c:
            return False
    return True


def _indent_cols(line: str) -> int:
    """Leading-whitespace width in columns, tabs expanded to 4."""
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip(" "))


def find_offenders(text: str) -> list[int]:
    """Return 1-based line numbers of header rows that render as raw pipes."""
    lines = text.split("\n")
    mask = _fence_mask(lines)
    offenders: list[int] = []
    for i, line in enumerate(lines):
        if mask[i]:
            continue
        if not line.lstrip().startswith("|"):
            continue
        if _indent_cols(line) >= 4:
            continue        # indented >= 4 cols is an indented code block, not a table
        if i + 1 >= len(lines) or mask[i + 1] or not _is_delimiter_row(lines[i + 1]):
            continue
        if i == 0:
            continue
        if mask[i - 1]:
            continue        # table right after a fenced block; the fence is a block boundary
        prev = lines[i - 1].strip()
        if _prev_starts_block(prev):
            continue
        offenders.append(i + 1)      # 1-based
    return offenders


def categorize(text: str) -> dict:
    """Counts by predecessor kind, for the --scan report."""
    lines = text.split("\n")
    cats = {"text": [], "heading": [], "html": [], "blockquote": [], "pipe": [],
            "list": [], "fence": [], "start": []}
    mask = _fence_mask(lines)
    for i, line in enumerate(lines):
        if mask[i]:
            continue
        if not line.lstrip().startswith("|"):
            continue
        if _indent_cols(line) >= 4:
            continue        # indented code block, not a table
        if i + 1 >= len(lines) or mask[i + 1] or not _is_delimiter_row(lines[i + 1]):
            continue
        if i == 0:
            cats["start"].append(i + 1)
            continue
        if mask[i - 1]:
            cats["fence"].append(i + 1)     # after a fenced block: a block boundary
            continue
        prev = lines[i - 1].strip()
        if not prev:
            continue            # correctly separated; not a table-start-after-text
        if _LIST_RE.match(prev):
            kind = "list"
        else:
            kind = {"|": "pipe", "#": "heading", ">": "blockquote",
                    "<": "html"}.get(prev[0], "text")
        cats[kind].append(i + 1)
    return cats


def apply_fix(rel: str) -> int:
    """Insert one blank line before each offender, preserving the file's EOL and
    trailing newline. Returns the number of blank lines inserted."""
    raw = read_bytes(rel)
    if raw is None:
        return 0
    data = raw.decode("utf-8")
    bom = data.startswith("﻿")
    if bom:
        data = data[1:]
    eol = "\r\n" if "\r\n" in data else "\n"
    norm = data.replace("\r\n", "\n")
    offenders = set(find_offenders(norm))
    if not offenders:
        return 0
    lines = norm.split("\n")
    out: list[str] = []
    for i, line in enumerate(lines):
        if (i + 1) in offenders:
            out.append("")       # the blank line
        out.append(line)
    new = ("﻿" if bom else "") + eol.join(out)
    with open(os.path.join(ROOT, rel), "wb") as f:
        f.write(new.encode("utf-8"))
    return len(offenders)


def _targets(argv: list[str]) -> list[str]:
    files = [a for a in argv if not a.startswith("-")]
    if files:
        return [f.replace("\\", "/") for f in files]
    return [f for f in tracked_files() if f.endswith(".md")]


SELF_TEST_CASES = [
    # (markdown, expected offender line numbers)
    ("Intro text.\n| a | b |\n| - | - |\n| 1 | 2 |\n", [2]),            # text above: FAIL
    ("Intro text.\n\n| a | b |\n| - | - |\n", []),                      # blank above: ok
    ("## Heading\n| a | b |\n| - | - |\n", []),                         # heading above: ok
    ("> quote\n| a | b |\n| - | - |\n", []),                           # blockquote above: ok
    ("<summary>x</summary>\n| a | b |\n| - | - |\n", []),               # html above: ok
    ("- a list item\n| a | b |\n| - | - |\n", []),                      # list above: ok (renders)
    ("1. ordered item\n| a | b |\n| - | - |\n", []),                    # ordered list above: ok
    ("```\nIntro.\n| a | b |\n| - | - |\n```\n", []),                   # inside fence: ok
    ("```\nprose\n~~~\nIntro.\n| a | b |\n| - | - |\n```\n", []),        # ~~~ does not close a ``` block
    ("````\n```\nIntro.\n| a | b |\n| - | - |\n````\n", []),            # shorter fence does not close a longer one
    ("```\ncode\n```\nIntro.\n| a | b |\n| - | - |\n", [5]),             # real offender after a closed fence
    ("```\ncode\n```\n| a | b |\n| - | - |\n", []),                      # table right after a closing fence: block boundary, ok
    ("Intro.\n    | a | b |\n    | - | - |\n", []),                      # indented >= 4 cols: an indented code block, not a table
    ("| a | b |\n| - | - |\n", []),                                     # table at file start: ok
    ("Intro.\r\n| a | b |\r\n| - | - |\r\n", [2]),                      # CRLF, text above: FAIL
    ("Not a table line.\n| just | pipes |\nmore prose\n", []),          # no delimiter row: ok
]


def self_test() -> int:
    bad = 0
    for md, expected in SELF_TEST_CASES:
        got = find_offenders(md.replace("\r\n", "\n"))
        status = "ok" if got == expected else "FAIL"
        if got != expected:
            bad += 1
        print(f"[{status}] expected {expected} got {got}  :: {md!r}")
    if bad:
        print(f"self-test: {bad} case(s) failed")
        return 1
    print(f"self-test: all {len(SELF_TEST_CASES)} cases passed")
    return 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    targets = _targets(argv)

    if "--fix" in argv:
        total = 0
        for rel in targets:
            n = apply_fix(rel)
            if n:
                print(f"fixed {rel}: inserted {n} blank line(s)")
                total += n
        print(f"--fix: inserted {total} blank line(s) across {len(targets)} file(s)")
        return 0

    if "--scan" in argv:
        grand = {k: 0 for k in ("text", "heading", "html", "blockquote", "pipe",
                                "list", "fence", "start")}
        per_file_text = []
        for rel in targets:
            text = read_text(rel)
            if text is None:
                continue
            cats = categorize(text)
            for k in grand:
                grand[k] += len(cats[k])
            if cats["text"]:
                per_file_text.append((rel, cats["text"]))
        print("=== tables whose header sits directly under a TEXT line (the bug) ===")
        for rel, lines in sorted(per_file_text):
            print(f"{rel}: {len(lines)} -> lines {lines}")
        print(f"\nFiles with the bug: {len(per_file_text)}; "
              f"offending tables: {grand['text']}")
        print(f"Other categories (not flagged): heading={grand['heading']}, "
              f"html={grand['html']}, blockquote={grand['blockquote']}, "
              f"list-item={grand['list']}, after-fence={grand['fence']}, "
              f"pipe-continuation={grand['pipe']}, file-start={grand['start']}")
        return 0

    # default: fail on offenders
    offenders = []
    for rel in targets:
        text = read_text(rel)
        if text is None:
            continue
        for ln in find_offenders(text):
            offenders.append((rel, ln))
    if offenders:
        print("Tables whose header row sits directly under a text line (add a blank "
              "line before the table so docsify renders it):")
        for rel, ln in offenders:
            print(f"  {rel}:{ln}")
        print(f"\n{len(offenders)} offending table(s) in "
              f"{len({r for r, _ in offenders})} file(s).")
        return 1
    print("OK: no table header sits directly under a text line")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
