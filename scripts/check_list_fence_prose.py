#!/usr/bin/env python3
"""Fail when a fenced code block inside a list will render as prose on the site.

docsify 4.13.1 (the site's renderer, via its bundled marked) keeps a fenced code
block as code only while the list that contains it stays open and nothing inside
the block forces the list to resume. When the list ends inside the block, or a
body line is read as a new list item, the rest of the block renders as a
paragraph of prose - identifiers such as ``__name__`` show as bold ``name``, a
following step's text lands in the block, and the visible ```` ```lang ````
marker leaks into the page. This check models that one behaviour; every planted
case below was checked against the renderer's window.marked.

THE MODEL (one rule, not per-shape)

A list is open from a marker line - a bullet ("-", "*", "+") or ordered ("1.",
"1)") item indented 0-3 columns, that is not a thematic break ("- - -") and is
not inside a fenced block - until either of these ends it:
  * two TRULY EMPTY (length-zero) lines in a row; or
  * a truly empty line followed by a line that starts at column 0 and is not a
    list marker (a new top-level block).
A whitespace-only line (spaces only) is never "empty": it is item content and
does not end the list. One blank line does not end it either. A raw HTML block -
an HTML comment (``<!--`` through ``-->``) or a ``<pre>``, ``<script>``,
``<style>`` or ``<textarea>`` block - has a raw-HTML body that is skipped, so a
list marker written inside one does not open a list. A closing fence may be
indented at most three columns beyond its opening fence; a fence-like line
indented further is literal code inside the block, not its closer.

A fenced code block that opens while a list is open (at any indent - a column-0
lazy continuation of the item, or a fence indented to or past the item) renders
as prose when, anywhere before and including its closing fence, one of these
occurs:
  (a) two truly empty lines in a row;
  (b) a truly empty line followed by a line that starts at column 0 (the closing
      fence counts);
  (c) a line that starts with a list marker at an indent below the content
      column of the item the fence belongs to (e.g. a "- name:" or "1. step"
      line in a column-0 fence under "1. Title").
A fence that is not in an open list is never reported. An unclosed fence runs to
the end of the file as code and is never reported.

Fix an (a)/(b) break by indenting the blank lines to the item's content column
(or removing one), and a (c) break by indenting the marker-like code line to the
item's content column or deeper. A column-0 fence directly under a marker is also
fixed by leaving a blank line between the item and the fence (that ends the list,
so the fence is top-level code). PR 521 and PR 522 fixed instances of this.

LIMITS (shapes deliberately left out; repo counts measured on this main):
  * The non-fence split - step text, two blank lines, then an indented paragraph,
    which marked also renders as two lists with a paragraph between - is not
    checked here (0 occurrences on this main; add a rule if one appears).
That is the only list-renders-as-prose shape this check does not cover; every
fenced-block case in the model above is handled at any fence indent.

Reading is via repo_files.read_text (strips a BOM, normalises CRLF to LF, skips
an unreadable file). The default run fails with file:line and the one-line fix on
each offender; --scan reports without failing; --self-test runs planted cases
(including a main-path case) with no repo scan.

Usage:
  python scripts/check_list_fence_prose.py              # fail with file:line on each offender
  python scripts/check_list_fence_prose.py --scan       # report, no failure
  python scripts/check_list_fence_prose.py --self-test   # planted cases, no repo scan
  python scripts/check_list_fence_prose.py FILE.md ...  # restrict to these files
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from repo_files import read_text, tracked_files  # noqa: E402
from check_table_blank_line import _indent_cols  # noqa: E402

_EXT = ".md"

_LIST_MARKER = re.compile(r"^(\s*)([-*+]|\d+[.)])(\s)")  # bullet or ordered item
# A thematic break (horizontal rule): three or more -, * or _ with only spaces
# between, indented <= 3. "- - -" and "* * *" also satisfy _LIST_MARKER, but the
# renderer makes them an <hr>, not a list item, so they are not list markers.
_THEMATIC_BREAK = re.compile(r"^ {0,3}([-*_])(?: *\1){2,} *$")
# A fence opener: >= 3 backticks or tildes, optionally indented, then an info
# string. A backtick fence's info string may not contain a backtick.
_FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})(.*)$")
# A raw HTML block (CommonMark type 1): <pre>, <script>, <style> or <textarea>
# opens it; the body is raw HTML (not markdown) until the matching close tag.
_RAWBLOCK_OPEN = re.compile(r"^ {0,3}<(pre|script|style|textarea)(\s|>|$)", re.I)
_RAWBLOCK_CLOSE = re.compile(r"</(pre|script|style|textarea)>", re.I)


def _is_list_marker(line: str):
    """The _LIST_MARKER match for a real list item: a marker indented <= 3
    columns that is not a thematic break. Returns the match, or None."""
    if _THEMATIC_BREAK.match(line):
        return None
    m = _LIST_MARKER.match(line)
    if m is None or len(m.group(1)) > 3:
        return None
    return m


def _marker_content_col(m) -> int:
    """Content column of a list item: indent + marker width + the one space."""
    return len(m.group(1)) + len(m.group(2)) + len(m.group(3))


def _fence_open(line: str):
    """(indent, char, run) if line opens a fence, else None. A backtick fence
    whose info string holds a backtick is not a valid opener."""
    m = _FENCE_RE.match(line)
    if m is None:
        return None
    indent, fence, info = m.group(1), m.group(2), m.group(3)
    if fence[0] == "`" and "`" in info:
        return None
    return len(indent), fence[0], len(fence)


def _fence_closes(line: str, char: str, run: int, open_indent: int) -> bool:
    """CommonMark closing fence: the same fence character, a run at least as long
    as the opener, only whitespace after it, and indented no more than three
    columns beyond the opening fence. A fence-like line indented further than
    that is literal code inside the block, not its closer."""
    s = line.strip()
    if not s or set(s) != {char} or len(s) < run:
        return False
    close_indent = len(line) - len(line.lstrip())
    return close_indent - open_indent <= 3


def _fence_cut(lines: list[str], open_idx: int, close_idx: int,
               closed: bool, item_cc: int) -> bool:
    """True when the fenced block that opens at open_idx renders as prose inside
    its list. close_idx is the closing-fence line (closed=True) or len(lines)
    (unclosed, runs to EOF). Body content is lines (open_idx, close_idx):
      (c) a body line that starts with a list marker at an indent below item_cc;
      (b) a truly empty line then a column-0 non-empty line - the closing fence,
          which sits at column 0, counts, so a trailing empty before it breaks;
      (a) two truly empty lines in a row WITH real content after them (an
          unclosed fence followed only by blank lines runs to EOF as code and is
          fine; the closing fence counts as content after).
    """
    n = len(lines)
    body_end = close_idx if closed else n          # exclusive: body content stops here
    for j in range(open_idx + 1, body_end):        # (c)
        mk = _is_list_marker(lines[j])
        if mk is not None and len(mk.group(1)) < item_cc:
            return True
    next_hi = close_idx if closed else n - 1       # highest index the "next" line may take
    for j in range(open_idx + 1, body_end):        # (b)
        if lines[j] == "" and j + 1 <= next_hi:
            nxt = lines[j + 1]
            if nxt != "" and _indent_cols(nxt) == 0:
                return True
    tail_end = (close_idx + 1) if closed else n    # content that renders after the cut
    for j in range(open_idx + 1, body_end - 1):    # (a)
        if lines[j] == "" and lines[j + 1] == "":
            if any(lines[k].strip() != "" for k in range(j + 2, tail_end)):
                return True
    return False


def find_broken_list_fences(text: str) -> list[int]:
    """1-based opening-fence line of every fenced block that opens inside an open
    list and renders as prose (see the module docstring for the model)."""
    lines = text.split("\n")
    n = len(lines)
    out: list[int] = []
    list_open = False
    item_cc = 0
    empty_run = 0          # consecutive truly-empty lines just seen
    prev_empty = False     # the immediately preceding line was truly empty
    raw_end = None         # inside a raw HTML block: "-->" (comment) or "tag" (block)
    i = 0
    while i < n:
        line = lines[i]
        if raw_end is not None:                # skip raw HTML body: no markdown inside it
            done = ("-->" in line) if raw_end == "-->" else bool(_RAWBLOCK_CLOSE.search(line))
            if done:
                raw_end = None
            empty_run = 0
            prev_empty = False
            i += 1
            continue
        is_comment = line.lstrip().startswith("<!--")
        if is_comment or _RAWBLOCK_OPEN.match(line):   # raw HTML: not a marker, raw body
            if list_open and prev_empty and _indent_cols(line) == 0:
                list_open = False              # a column-0 raw block after a blank ends the list
            if is_comment:
                if "-->" not in line[line.index("<!--") + 4:]:
                    raw_end = "-->"            # multi-line comment; skip to its "-->"
            elif not _RAWBLOCK_CLOSE.search(line):
                raw_end = "tag"                # multi-line block; skip to its close tag
            empty_run = 0
            prev_empty = False
            i += 1
            continue
        fo = _fence_open(line)
        if fo is not None and (fo[0] <= 3 or (list_open and fo[0] <= item_cc + 3)):
            indent, char, run = fo
            in_list_here = list_open
            if list_open and indent == 0 and prev_empty:
                list_open = False          # column-0 after a blank: list has ended
                in_list_here = False
            j = i + 1
            closed = False
            while j < n:
                if _fence_closes(lines[j], char, run, indent):
                    closed = True
                    break
                j += 1
            if in_list_here and _fence_cut(lines, i, j, closed, item_cc):
                out.append(i + 1)
            i = (j + 1) if closed else n   # fence interior does not change list state
            empty_run = 0
            prev_empty = False
            continue
        if line == "":
            empty_run += 1
            if empty_run >= 2:
                list_open = False
            prev_empty = True
            i += 1
            continue
        if line.strip() == "":             # whitespace-only: content, never "empty"
            empty_run = 0
            prev_empty = False
            i += 1
            continue
        mk = _is_list_marker(line)
        if mk is not None:
            list_open = True
            item_cc = _marker_content_col(mk)
        elif _THEMATIC_BREAK.match(line):
            list_open = False              # a horizontal rule ends the list (any time)
        elif list_open and prev_empty and _indent_cols(line) == 0:
            list_open = False              # column-0 non-marker after a blank ends it
        empty_run = 0
        prev_empty = False
        i += 1
    return out


# (markdown, expected broken-fence lines) -- expected == docsify 4.13.1's verdict
# in window.marked. Each case fails under the mutation named beside it. Grouped by
# the review section each came from.
SELF_TEST = [
    # --- basic breaks: a list fence cut by two empties / empty-then-col0 ---
    ("1. S\n\n   ```python\n   a = 1\n\n\n   b = 2\n   ```\n\n2. N\n", [3]),   # numbered, indented, two empties (a)
    ("- S\n\n  ```python\n  a = 1\n\n\n  b = 2\n  ```\n\n- N\n", [3]),         # bullet, indented, two empties (a)
    ("1. S\n\n   ~~~python\n   a = 1\n\n\n   b = 2\n   ~~~\n\n2. N\n", [3]),   # ~~~ fence: breaks
    ("1. Title\n```python\nq = 1\n\nr = 2\n```\n", [2]),                       # col-0 lazy fence, empty then col0 (b)
    ("- Title\n```python\nq = 1\n\nr = 2\n```\n", [2]),                        # bullet, col-0 fence (b)
    # --- fine: not cut, or not in a list ---
    ("1. S\n\n   ```python\n   a = 1\n\n   b = 2\n   ```\n\n2. N\n", []),      # one empty, indented next: fine (mut: cut on one empty -> flags)
    ("1. Title\n```python\nq = 1\nr = 2\n```\n", []),                          # no empty: fine (mut: cut with no empty -> flags)
    ("1. Title\n```python\nq = 1\n\n   r = 2\n```\n", []),                     # empty then INDENTED line: fine (mut: (b) ignores column -> flags)
    ("1. Title\n\n```python\nq = 1\n\nr = 2\n```\n", []),                      # blank between marker and col-0 fence: list ended, fine (mut: drop empty-then-col0 list-end -> flags)
    ("```python\na = 1\n\n\nb = 2\n```\n", []),                                # col-0 fence, no list: fine
    ("   ```python\n   a = 1\n\n\n   b = 2\n   ```\n", []),                     # indented fence, no list: fine (mut: report out of a list -> flags)
    ("Text\n\n   ```python\n   a = 1\n\n\n   b = 2\n   ```\n", []),            # indented fence under prose: fine (mut: report out of a list -> flags)
    # --- Codex round 1 ---
    ("1. S\n\n\n   ```python\n   a = 1\n\n\n   b = 2\n   ```\n", []),           # two empties before the fence: list ended, fine (mut: whitespace/any blanks don't end list -> flags)
    ("    - Title\n```python\nq = 1\n\nr = 2\n```\n", []),                      # 4-space "marker" is indented code: fine (mut: marker indent >3 opens a list -> flags)
    ("   - Title\n```python\nq = 1\n\nr = 2\n```\n", [2]),                      # 3-space marker is a list: breaks (pins the <=3 boundary)
    # --- Codex round 2: thematic breaks ---
    ("- - -\n```python\nq = 1\n\nr = 2\n```\n", []),                            # "- - -" rule, not a list: fine (mut: treat a rule as a marker -> flags)
    ("* * *\n```python\nq = 1\n\nr = 2\n```\n", []),                            # "* * *" rule: fine (mut: treat a rule as a marker -> flags)
    # --- section 1: whitespace-only lines never end a list (AI_LABS.md:502 shape) ---
    ("1. S\n   \n   \n   ```bash\n   a=1\n\n\n   b=2\n   ```\n\n2. N\n", [4]),  # 3-space lines before the fence keep the list open, two empties inside cut it (mut: whitespace counts as empty -> misses, returns [])
    ("1. S\n   \n   \n   ```bash\n   a=1\n   \n   \n   b=2\n   ```\n\n2. N\n", []),  # 3-space lines throughout: nothing truly empty, fine (mut: whitespace counts as empty -> flags)
    # --- section 2: membership wider than a content-column test ---
    ("1. S\n\n  ```python\n  a = 1\n\n\n  b = 2\n  ```\n\n2. N\n", [3]),       # fence indent 2 < content col 3: in list, breaks (mut: require fence indent >= content col -> misses)
    ("- S\n\n ```python\n a = 1\n\n\n b = 2\n ```\n\n- N\n", [3]),             # fence indent 1: in list, breaks
    ("10. S\n\n   ```python\n   a=1\n\n\n   b=2\n   ```\n\n11. N\n", [3]),     # step 10 (content col 4), 3-space fence: breaks
    ("- a\n  - b\n\n   ```python\n   x\n\n\n   y\n   ```\n", [4]),             # nested item, 3-space fence: breaks
    ("1. S\n\n  two-space para\n\n   ```python\n   a=1\n\n\n   b=2\n   ```\n\n2. N\n", [5]),  # under-indented paragraph then fence: still in list, breaks
    # --- section 2: fence indented 4 or more (still a fence inside a list) ---
    ("10. S\n\n    ```python\n    a=1\n\n\n    b=2\n    ```\n\n11. N\n", [3]),  # step 10, 4-space fence (content col 4): breaks (mut: cap fence indent at 3 -> misses)
    ("- a\n  - b\n\n    ```python\n    x\n\n\n    y\n    ```\n", [4]),         # nested, 4-space fence: breaks
    # --- section 2: column-0 fence under a non-marker line of the item ---
    ("1. Title\n   more text\n```python\nq = 1\n\nr = 2\n```\n", [3]),         # fence under indented continuation: in list, (b) breaks (mut: require the line above to be the marker -> misses)
    ("1. Title\nlazy text\n```python\nq = 1\n\nr = 2\n```\n", [3]),            # fence under a lazy col-0 continuation: breaks
    ("1. Title\n\n   Para in item.\n```python\nq = 1\n\nr = 2\n```\n", [4]),   # blank then indented para, then fence: still in list, breaks
    ("1. Title\n  ```python\n\nr = 2\n  ```\n", [2]),                          # fence indent 2 under the marker, empty then col0 (b): breaks
    # --- section 2: cut conditions the old loop missed ---
    ("1. Title\n```python\nq = 1\n\n\n  r = 2\n```\n", [2]),                   # two empties then an indented line (a): breaks (mut: only empty-then-col0 cuts -> misses)
    ("1. Title\n```python\nq = 1\n\n```\n\n2. N\n", [2]),                      # empty as last body line, closing fence at col0 (b): breaks (mut: skip the closing fence -> misses)
    # --- section 2: a code line that reads as a list marker, no blank needed (c) ---
    ("1. Title\n```yaml\n- name: x\n```\n", [2]),                              # "- name:" at col0 < content col 3 (c): breaks (mut: drop (c) -> misses)
    ("1. Title\n```diff\n+ added\n- removed\n```\n", [2]),                     # "+ added"/"- removed" at col0 (c): breaks
    ("1. Title\n```text\n1. first\n2. second\n```\n", [2]),                    # "1. first" ordered marker at col0 (c): breaks
    ("1. S\n\n   ```yaml\n   steps:\n- item\n   ```\n\n2. N\n", [3]),          # col-0 "- item" in an indented fence (c): breaks
    ("10. S\n\n   ```yaml\n   steps:\n   - name: x\n   ```\n\n11. N\n", [3]),  # step 10 (cc 4), "   - name:" at indent 3 < 4 (c): breaks
    # --- section 2: one empty then a column-0 code line in an indented fence (b) ---
    ("1. S\n\n   ```python\n   a = 1\n\nb = 2\n   ```\n\n2. N\n", [3]),        # empty then col0 "b = 2" (b): breaks
    # --- the model's "fine" cases: marker-like code at/below the content column ---
    ("1. S\n\n   ```python\n   a = 1\nb = 2\n   ```\n\n2. N\n", []),           # col0 code, no blank before it: fine (mut: (b) without the blank -> flags)
    ("1. S\n\n   ```yaml\n   steps:\n   - name: x\n   ```\n\n2. N\n", []),     # "   - name:" at indent 3 == content col 3: fine (mut: (c) uses <= not < -> flags)
    ("- S\n\n  ```yaml\n  steps:\n  - name: x\n  ```\n", []),                  # bullet, "- name:" at content col 2: fine
    ("1. Title\n```yaml\n   - name: x\n```\n", []),                            # col-0 fence, "   - name:" at indent 3 == content col 3: fine
    ("10. S\n\n    ```yaml\n    steps:\n    - name: x\n    ```\n\n11. N\n", []),  # step 10, 4-space fence, "- name:" at content col 4: fine
    ("1. Title\n```python\nq = 1\n\n b = 2\n```\n", []),                       # one empty then an indented (1-space) line: fine
    # --- the model's "fine" cases: the list ended before the fence ---
    ("1. S\n\nText.\n\n```python\nq = 1\n\nr = 2\n```\n", []),                 # col0 text ended the list, fence is top-level: fine
    ("1. S\n\nText.\n\n   ```python\n   a=1\n\n\n   b=2\n   ```\n", []),        # col0 text ended the list, indented fence is top-level code: fine (mut: a col0 non-marker after a blank does not end the list -> flags)
    ("1. S\n\n```python\nq = 1\n\n\nr = 2\n```\n", []),                        # blank then col-0 fence: list ended, fine
    ("1. S\n---\n\n   ```python\n   a=1\n\n\n   b=2\n   ```\n", []),            # a thematic break ("---") ends the list; the indented fence is standalone code: fine (mut: a thematic break mid-list does not end the list -> flags)
    ("<!--\n1. Internal note\n-->\n```python\nx = 1\n\ny = 2\n```\n", []),      # a list marker inside an HTML comment is raw HTML, not a list; the fence is standalone code: fine (mut: parse the comment body as markdown -> flags)
    ("1. S\n<!-- note -->\n```python\nq=1\n\nr=2\n```\n", [3]),                # real list, an inline comment is lazy content (list stays open), col-0 fence (b): breaks
    ("1. S\n\n<!-- note -->\n\n   ```python\n   a=1\n\n\n   b=2\n   ```\n", []),  # a column-0 comment after a blank ends the list; the indented fence is standalone code: fine
    ("<pre>\n1. Internal note\n</pre>\n```python\nx = 1\n\ny = 2\n```\n", []),   # a marker inside a <pre> raw-HTML block is not a list; the fence is standalone code: fine (mut: do not skip raw HTML blocks -> flags)
    ("<script>\n1. x\n</script>\n```js\na\n\nb\n```\n", []),                     # a <script> raw-HTML block likewise does not open a list: fine
    ("```text\n    ```\n1. S\n```\n```python\nx = 1\n\ny = 2\n```\n", [], True),  # a 4-space ```-line is literal code (a closing fence may be indented <= 3 beyond its opener), so this is two standalone code blocks and no list: fine (mut: a closing fence may be indented any amount -> the first block closes early, "1. S" opens a list, flags). renderCheck skipped: the JS harness's own fence split does not model the indent rule; verified by hand in window.marked (two <pre> blocks, zero <li>)
    # --- section 3: reported-but-fine must stay unreported ---
    ("* * *\n\n   ```python\n   a=1\n\n\n   b=2\n   ```\n", []),               # indented fence under a rule, no list: fine
    ("1. S\n\n   ```python\n   a = 1\n\n\n", []),                              # unclosed in-list fence then only blank lines to EOF: runs as code, fine (mut: (a) ignores the content-after check -> flags)
    ("1. S\n\n   ```python\n   a = 1\n\n\n   b = 2\n", [3]),                   # unclosed in-list fence, two empties then content: list ends, "b = 2" is prose (a): breaks (mut: skip unclosed fences -> misses)
]


def self_test() -> int:
    bad = 0
    total = 0
    for case in SELF_TEST:
        md, expected = case[0], case[1]
        got = find_broken_list_fences(md.replace("\r\n", "\n"))
        ok = got == expected
        bad += not ok
        total += 1
        print(f"[{'ok' if ok else 'FAIL'}] expected {expected} got {got}  :: {md!r}")
    mp = _main_path_self_test()
    for msg in mp:
        bad += 1
        total += 1
        print(f"[FAIL main-path] {msg}")
    if not mp:
        total += 1
        print("[ok main-path] exit code, scope, and both fence kinds")
    if bad:
        print(f"self-test: {bad} of {total} case(s) failed")
        return 1
    print(f"self-test: all {total} cases passed")
    return 0


def _exit_code(offenders: list) -> int:
    return 1 if offenders else 0


def _main_path_self_test() -> list[str]:
    """Drive the collect/scope/exit path over synthetic files so a change to the
    exit code, the .md scope, or the collector is caught without a repo scan."""
    files = {
        "ind.md": "1. S\n\n   ```python\n   a=1\n\n\n   b=2\n   ```\n\n2. N\n",   # indented, cut -> reported
        "col0.md": "1. Title\n```python\nq = 1\n\nr = 2\n```\n",                  # column-0, cut -> reported
        "wrongext.mdx": "1. Title\n```python\nq = 1\n\nr = 2\n```\n",             # not .md -> ignored
        "clean.md": "1. S\n\n   ```python\n   a=1\n   ```\n",                     # fine -> not reported
    }
    offenders = _collect(list(files), reader=lambda rel: files[rel])
    hit = {rel for rel, _, _ in offenders}
    problems = []
    if "ind.md" not in hit:
        problems.append("indented in-list fence not reported")
    if "col0.md" not in hit:
        problems.append("column-0 in-list fence not reported")
    if "wrongext.mdx" in hit:
        problems.append(".mdx scanned -- scope must be .md only")
    if "clean.md" in hit:
        problems.append("a fence that renders as code was reported")
    if _exit_code(offenders) != 1:
        problems.append("exit code is not 1 when offenders exist")
    if _exit_code([]) != 0:
        problems.append("exit code is not 0 when there are no offenders")
    return problems


_KIND = "fenced code in a list renders as prose"
_FIX = ("indent the blank lines (or the marker-like code line) to the item's "
        "content column, or leave a blank line between the item and the fence")


def _collect(targets, reader=read_text) -> list[tuple]:
    offenders = []
    for rel in targets:
        if not rel.endswith(_EXT):
            continue
        text = reader(rel)
        if text is None:
            continue
        for ln in find_broken_list_fences(text):
            offenders.append((rel, ln, _KIND))
    return offenders


def _targets(argv: list[str]) -> list[str]:
    files = [a for a in argv if not a.startswith("-")]
    if files:
        return [f.replace("\\", "/") for f in files]
    return list(tracked_files())


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    offenders = _collect(_targets(argv))
    if "--scan" in argv:
        for rel, ln, kind in sorted(offenders):
            print(f"{rel}:{ln}  ({kind})")
        files = len({r for r, _, _ in offenders})
        print(f"\n{len(offenders)} block(s) that render as prose in {files} file(s)")
        return 0
    if offenders:
        print("Fenced code in a list renders as prose on the site:")
        for rel, ln, kind in sorted(offenders):
            print(f"  {rel}:{ln} -- fix: {_FIX}")
        print(f"\n{len(offenders)} block(s) in "
              f"{len({r for r, _, _ in offenders})} file(s).")
        return _exit_code(offenders)
    print("OK: no fenced code in a list renders as prose")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
