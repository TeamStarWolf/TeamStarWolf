#!/usr/bin/env python3
"""Fail when a fenced code block inside a list will render as prose on the site.

docsify 4.13.1 (the site's renderer, via its bundled marked) ends a list when a
blank line breaks the item's content in one of two ways, and the rest of the
fenced code block below then renders as a paragraph of prose - identifiers such
as ``__name__`` show as bold ``name``, and a following step's text can land in a
code block with a visible ```` ```lang ```` marker. Each shape and each "fine"
counter-case below was checked against the renderer's window.marked.

Shape 1 - two blank lines inside an indented fence in a list item. A fenced
block whose opening fence is indented and sits inside a list item (its indent
reaches the item's content column) renders as prose from the point where it
holds two TRULY EMPTY lines (length zero) in a row. One blank line is fine; so
is a run of two where either line holds any space (one space is enough), and so
is any number of lines each carrying the item's indent. An indented fence that
is not in a list, and a column-0 fence, are fine however many blank lines they
hold. Fix: give each of the two blank lines the item's indent, or leave only one
blank line. (PR 522 was this shape.)

Shape 2 - a column-0 fence directly under a list item line. A fence opened at
column 0 on the line immediately below a list item marker (no blank line
between) is a lazy continuation of that item; it renders as prose from the point
where its body holds a blank line followed by a column-0 (unindented) content
line. It is fine when the block holds no blank line, or when every blank line is
followed by an indented line. Fix: put a blank line between the list item and
the opening fence. (PR 521 was this shape.)

Both shapes break identically under a numbered item ("1." / "1)") and a bullet
item ("-", "*", "+"), and with a ``` or a ~~~ fence.

LIMITS (not detected; none occurs in the repo): a fence whose opening line is
indented four or more columns is read by marked as an indented code block, not a
fence, so a fence nested that deep inside a list (a sub-list item whose content
column is >= 4) is outside _fence_info's reach and is not inspected; and the
related split - step text, two blank lines, then an indented paragraph (no
fence), which marked also renders as two lists with a paragraph between - is not
checked here (zero occurrences measured on the repo; add a shape if one appears).

Reading is via repo_files.read_text (strips a BOM, normalises CRLF to LF, skips
an unreadable file). The default run fails with file:line and the one-line fix on
each offender; --scan reports without failing; --self-test runs planted cases
with no repo scan.

Usage:
  python scripts/check_list_fence_prose.py              # fail with file:line on each offender
  python scripts/check_list_fence_prose.py --scan       # report both shapes, no failure
  python scripts/check_list_fence_prose.py --self-test   # planted cases, no repo scan
  python scripts/check_list_fence_prose.py FILE.md ...  # restrict to these files
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from repo_files import read_text, tracked_files  # noqa: E402
# Reuse the renderer-matched fence primitives so this check and the raw-pipe
# check agree on what a fence line is.
from check_table_blank_line import _fence_info, _indent_cols  # noqa: E402

_LIST_MARKER = re.compile(r"^(\s*)([-*+]|\d+[.)])(\s)")  # bullet or ordered item
# A thematic break (horizontal rule): three or more -, * or _ with only spaces
# between, indented <= 3. "- - -" and "* * *" also satisfy _LIST_MARKER, but the
# renderer makes them an <hr>, not a list item, so they are not list markers.
_THEMATIC_BREAK = re.compile(r"^ {0,3}([-*_])(?: *\1){2,} *$")


def _is_list_marker(line: str):
    """The _LIST_MARKER match for a real list item: a marker indented <= 3
    columns that is not a thematic break. Returns the match, or None."""
    if _THEMATIC_BREAK.match(line):
        return None
    m = _LIST_MARKER.match(line)
    if m is None or len(m.group(1)) > 3:
        return None
    return m


def _fenced_blocks(lines: list[str]):
    """Yield (open_index, close_index, open_indent) for every fenced block.
    close_index is the closing fence's line, or len(lines) if the block is never
    closed. Closing follows CommonMark: a run of >= the opening length of the
    same fence character with no info string. An opening fence indented >3 is not
    a fence (_fence_info returns None) - see the module LIMITS."""
    open_char = None
    open_len = 0
    open_idx = 0
    open_indent = 0
    for i, line in enumerate(lines):
        info = _fence_info(line)
        if open_char is None:
            if info is not None:
                open_char, open_len, _ = info
                open_idx = i
                open_indent = _indent_cols(line)
        else:
            if info is not None and info[0] == open_char and info[1] >= open_len \
                    and info[2].strip() == "":
                yield open_idx, i, open_indent
                open_char = None
    if open_char is not None:
        yield open_idx, len(lines), open_indent


def _fence_in_list(lines: list[str], open_idx: int, fence_indent: int) -> bool:
    """True when the fence opened at open_idx sits inside a list item: walking up
    over blank lines and the item's own more-indented content, the first line at
    an indent below the fence is a list marker whose content column the fence
    reaches. A fence not under any marker (indented or at column 0) is not in a
    list and renders fine however it is spaced. Two consecutive blank lines in
    the walk end the list (the fence below them is a standalone block, not a
    continuation), and a marker indented >= 4 columns is an indented code line,
    not a list marker."""
    j = open_idx - 1
    blanks = 0
    while j >= 0:
        line = lines[j]
        if line.strip() == "":
            blanks += 1
            if blanks >= 2:
                return False    # two blank lines end the list before the fence
            j -= 1
            continue
        blanks = 0
        indent = _indent_cols(line)
        if indent >= fence_indent:
            j -= 1              # the item's own continuation content; keep walking
            continue
        m = _is_list_marker(line)
        if m:
            content_col = len(m.group(1)) + len(m.group(2)) + len(m.group(3))
            return fence_indent >= content_col
        return False            # prose, thematic break, or indented code: not a list
    return False


def find_indented_fence_blank(text: str) -> list[int]:
    """Shape 1: 1-based opening-fence line of every indented, in-list fenced block
    that holds two or more consecutive truly-empty (length-zero) lines."""
    lines = text.split("\n")
    out = []
    for open_idx, close_idx, indent in _fenced_blocks(lines):
        if not _fence_in_list(lines, open_idx, indent):
            continue
        j = open_idx + 1
        while j < close_idx:
            if lines[j] == "":
                k = j
                while k < close_idx and lines[k] == "":
                    k += 1
                if k - j >= 2:
                    out.append(open_idx + 1)
                    break
                j = k
            else:
                j += 1
    return out


def find_col0_fence_split(text: str) -> list[int]:
    """Shape 2: 1-based opening-fence line of every column-0 fenced block opened
    directly under a list marker (no blank line between) whose body holds a
    truly-empty line immediately followed by a column-0 (unindented) content
    line. The line above must be a real list marker: a thematic break ("- - -")
    or a "marker" indented >= 4 columns (indented code) is not one, so the fence
    below it is a standalone block that renders as code."""
    lines = text.split("\n")
    out = []
    for open_idx, close_idx, indent in _fenced_blocks(lines):
        if indent != 0 or open_idx == 0:
            continue
        if _is_list_marker(lines[open_idx - 1]) is None:
            continue
        for j in range(open_idx + 1, close_idx - 1):
            if lines[j] == "" and lines[j + 1] != "" and _indent_cols(lines[j + 1]) == 0:
                out.append(open_idx + 1)
                break
    return out


# (markdown, expected Shape-1 lines) -- expected == docsify 4.13.1's verdict.
# Each case fails under the mutation named beside it.
SELF_TEST_SHAPE1 = [
    ("1. S\n\n   ```python\n   a = 1\n\n\n   b = 2\n   ```\n\n2. N\n", [3]),   # numbered item: breaks
    ("- S\n\n  ```python\n  a = 1\n\n\n  b = 2\n  ```\n\n- N\n", [3]),         # bullet item: breaks
    ("1. S\n\n   ~~~python\n   a = 1\n\n\n   b = 2\n   ~~~\n\n2. N\n", [3]),   # ~~~ fence: breaks
    ("1. S\n\n   ```python\n   a = 1\n\n   b = 2\n   ```\n\n2. N\n", []),      # one blank line: fine (mut: threshold 1 not 2 -> flags)
    ("1. S\n\n   ```python\n   a = 1\n   \n\n   b = 2\n   ```\n\n2. N\n", []), # empty + whitespace-only: fine (mut: count whitespace as blank -> flags)
    ("1. S\n\n   ```python\n   a = 1\n \n \n   b = 2\n   ```\n\n2. N\n", []),  # two one-space lines: fine (mut: count whitespace as blank -> flags)
    ("   ```python\n   a = 1\n\n\n   b = 2\n   ```\n", []),                     # indented fence, not in a list: fine (mut: drop list check -> flags)
    ("Text\n\n   ```python\n   a = 1\n\n\n   b = 2\n   ```\n", []),            # indented fence under prose: fine (mut: drop list check -> flags)
    ("```python\na = 1\n\n\nb = 2\n```\n", []),                                # column-0 fence, not in a list: fine
    ("1. S\n\n\n   ```python\n   a = 1\n\n\n   b = 2\n   ```\n", []),           # two blank lines before the fence end the list: standalone code, fine (mut: skip any number of blanks to the marker -> flags)
]

# (markdown, expected Shape-2 lines) -- expected == docsify 4.13.1's verdict.
SELF_TEST_SHAPE2 = [
    ("1. Title\n```python\nq = 1\n\nr = 2\n```\n", [2]),                       # col-0 fence under a numbered item, empty then col-0: breaks
    ("- Title\n```python\nq = 1\n\nr = 2\n```\n", [2]),                        # under a bullet item: breaks
    ("1. Title\n```python\nq = 1\nr = 2\n```\n", []),                          # no blank line in the block: fine (mut: drop empty-line requirement -> flags)
    ("1. Title\n```python\nq = 1\n\n   r = 2\n```\n", []),                     # empty then an INDENTED line: fine (mut: flag empty-then-any -> flags)
    ("1. Title\n\n```python\nq = 1\n\nr = 2\n```\n", []),                      # blank line between marker and fence: fine (mut: drop no-blank-between -> flags)
    ("Prose line\n```python\nq = 1\n\nr = 2\n```\n", []),                      # col-0 fence under prose, not a list: fine (mut: drop marker-above -> flags)
    ("    - Title\n```python\nq = 1\n\nr = 2\n```\n", []),                      # 4-space "marker" is indented code, not a list: fine (mut: accept a marker indented >= 4 -> flags)
    ("   - Title\n```python\nq = 1\n\nr = 2\n```\n", [2]),                      # 3-space marker is still a list item: breaks (pins the <= 3 indent boundary)
    ("- - -\n```python\nq = 1\n\nr = 2\n```\n", []),                            # "- - -" is a thematic break (<hr>), not a list: fine (mut: treat a thematic break as a marker -> flags)
    ("* * *\n```python\nq = 1\n\nr = 2\n```\n", []),                            # "* * *" thematic break: fine (mut: treat a thematic break as a marker -> flags)
]


def self_test() -> int:
    bad = 0
    total = 0
    for md, expected in SELF_TEST_SHAPE1:
        got = find_indented_fence_blank(md.replace("\r\n", "\n"))
        ok = got == expected
        bad += not ok
        total += 1
        print(f"[1 {'ok' if ok else 'FAIL'}] expected {expected} got {got}  :: {md!r}")
    for md, expected in SELF_TEST_SHAPE2:
        got = find_col0_fence_split(md.replace("\r\n", "\n"))
        ok = got == expected
        bad += not ok
        total += 1
        print(f"[2 {'ok' if ok else 'FAIL'}] expected {expected} got {got}  :: {md!r}")
    if bad:
        print(f"self-test: {bad} of {total} case(s) failed")
        return 1
    print(f"self-test: all {total} cases passed")
    return 0


_FIX = {
    "indented fence, two blank lines in a list item":
        "give each blank line the list item's indent, or leave only one blank line",
    "column-0 fence under a list item, blank then column-0 line":
        "put a blank line between the list item and the opening fence",
}


def _collect(targets: list[str]) -> list[tuple]:
    offenders = []
    for rel in targets:
        text = read_text(rel)
        if text is None:
            continue
        for ln in find_indented_fence_blank(text):
            offenders.append((rel, ln, "indented fence, two blank lines in a list item"))
        for ln in find_col0_fence_split(text):
            offenders.append((rel, ln, "column-0 fence under a list item, blank then column-0 line"))
    return offenders


def _targets(argv: list[str]) -> list[str]:
    files = [a for a in argv if not a.startswith("-")]
    if files:
        return [f.replace("\\", "/") for f in files]
    return [f for f in tracked_files() if f.endswith(".md")]


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    targets = _targets(argv)
    offenders = _collect(targets)
    if "--scan" in argv:
        for rel, ln, kind in sorted(offenders):
            print(f"{rel}:{ln}  ({kind})")
        files = len({r for r, _, _ in offenders})
        print(f"\n{len(offenders)} block(s) that render as prose in {files} file(s)")
        return 0
    if offenders:
        print("Fenced code in a list renders as prose on the site:")
        for rel, ln, kind in sorted(offenders):
            print(f"  {rel}:{ln}  ({kind}) -- fix: {_FIX[kind]}")
        print(f"\n{len(offenders)} block(s) in "
              f"{len({r for r, _, _ in offenders})} file(s).")
        return 1
    print("OK: no fenced code in a list renders as prose")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
