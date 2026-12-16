#!/usr/bin/env python3
"""Fail when a GFM table's header row renders as raw pipes on the site.

docsify 4.13.1 (the site's renderer, via its bundled marked) parses a pipe
table only when its header row begins a new block. When the header row instead
continues the line above, marked folds the whole table into that line and the
live page shows a run of raw pipes ("| a | b |") instead of a table.

A candidate is a line (outside fenced code) whose stripped form starts with "|"
and whose next line is a table delimiter row. It is FLAGGED unless the line
above lets the table begin a block. Verified against the renderer, these
predecessors let it render (not flagged): a blank line; a bare ">" (an empty
blockquote); an ATX heading (one to six "#" then a space or end of line); a
one-line HTML comment "<!-- ... -->"; a list item; another pipe row; the header
being the file's first line; or a fenced-code line above (a block boundary). An
indented (>= 4 columns) header is a genuine indented code block only when the
line above is blank or also indented; under a column-0 prose line it is a lazy
continuation and renders raw, so it is flagged.

These DO render raw and ARE flagged: ordinary prose; blockquote text ("> x");
an HTML tag or autolink line ("<div>", "<https://...>"); prose beginning "<";
and a "#" run that is not a one-to-six-"#" heading ("#tag", seven "#").

The check is deliberately STRICTER than the renderer where it still flags a few
inputs that render: a "---" rule, a setext underline, the closing "-->" line of
a MULTI-line comment, and a list item's lazy continuation text. It is LENIENT
for two pipe rows in a row (not flagged, though they render raw). Reading is via
repo_files.read_text, which strips a BOM and normalises CRLF to LF; a file whose
lines end with a lone CR is not split into lines and so passes unread, and a
named file that cannot be read is skipped.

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

_BOM = "\ufeff"
_ATX_RE = re.compile(r"^#{1,6}(?:\s|$)")          # one to six "#" then space/eol
_LIST_RE = re.compile(r"^(?:[-*+]|\d+[.)])\s")      # bullet or ordered list item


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


# Verdict for a candidate (a pipe line whose next line is a delimiter row),
# against docsify 4.13.1's bundled marked:
#   "flag"       - renders raw; the header folds into the line above. THE BUG.
#   "start"      - header is the file's first line; nothing precedes it.
#   "fence"      - the line above is a fenced-code line (a block boundary).
#   "indented"   - header indented >= 4 cols with a blank or indented line above:
#                  a genuine indented code block, shown as literal text on purpose.
#   "blank"      - a blank line separates them.
#   "bare-quote" - the line above is a bare ">" (an empty blockquote).
#   "heading"    - an ATX heading (one to six "#" then space/eol).
#   "comment"    - a one-line HTML comment "<!-- ... -->".
#   "list"       - a list item.
#   "pipe"       - another pipe row above (two pipe rows in a row in fact render
#                  raw, but we do not flag them: a documented leniency).
# Every verdict but "flag" means the table renders (or is intentional code).
def _candidate_verdict(lines: list[str], mask: list[bool], i: int) -> str:
    if i == 0:
        return "start"
    if mask[i - 1]:
        return "fence"
    prev_raw = lines[i - 1]
    if _indent_cols(lines[i]) >= 4:
        # A table cannot be indented >= 4; this is either a genuine indented code
        # block (blank or indented line above) or a lazy continuation of a
        # column-0 paragraph (renders raw).
        if not prev_raw.strip() or _indent_cols(prev_raw) >= 4:
            return "indented"
        return "flag"
    prev = prev_raw.strip()
    if not prev:
        return "blank"
    if prev == ">":
        return "bare-quote"
    if _ATX_RE.match(prev):
        return "heading"
    if prev.startswith("<!--") and prev.endswith("-->"):
        return "comment"
    if _LIST_RE.match(prev):
        return "list"
    if prev[0] == "|":
        return "pipe"
    return "flag"


def _candidates(lines: list[str], mask: list[bool]):
    """Yield (i, verdict) for every candidate header row."""
    for i, line in enumerate(lines):
        if mask[i] or not line.lstrip().startswith("|"):
            continue
        if i + 1 >= len(lines) or mask[i + 1] or not _is_delimiter_row(lines[i + 1]):
            continue
        yield i, _candidate_verdict(lines, mask, i)


def find_offenders(text: str) -> list[int]:
    """Return 1-based line numbers of header rows that render as raw pipes."""
    lines = text.split("\n")
    mask = _fence_mask(lines)
    return [i + 1 for i, verdict in _candidates(lines, mask) if verdict == "flag"]


_VERDICTS = ("flag", "start", "fence", "indented", "blank", "bare-quote",
             "heading", "comment", "list", "pipe")


def categorize(text: str) -> dict:
    """1-based line numbers bucketed by verdict, for the --scan report."""
    lines = text.split("\n")
    mask = _fence_mask(lines)
    cats = {k: [] for k in _VERDICTS}
    for i, verdict in _candidates(lines, mask):
        cats[verdict].append(i + 1)
    return cats


def apply_fix(rel: str) -> int:
    """Insert one blank line before each non-indented offender, preserving the
    file's EOL, BOM and trailing newline. An indented offender is NOT auto-fixed
    (a blank line alone would make it a code block); it is reported for a manual
    blank-line-and-dedent. Returns the number of blank lines inserted."""
    raw = read_bytes(rel)
    if raw is None:
        return 0
    data = raw.decode("utf-8")
    bom = data.startswith(_BOM)
    if bom:
        data = data[1:]
    eol = "\r\n" if "\r\n" in data else "\n"
    norm = data.replace("\r\n", "\n")
    offenders = find_offenders(norm)
    if not offenders:
        return 0
    lines = norm.split("\n")
    # A single blank line is the correct repair ONLY for a non-indented offender.
    # For an indented (>= 4 col) offender under prose, a blank line above would
    # turn it into an indented CODE block, not a table - it needs a blank line AND
    # a dedent - so do not auto-fix it; report it for a manual fix instead.
    blank_before = set()
    for ln in offenders:
        if _indent_cols(lines[ln - 1]) >= 4:
            print(f"WARNING: {rel}:{ln} is an indented table under prose; fix by hand "
                  "(add a blank line AND dedent it; a blank line alone makes it a "
                  "code block)", file=sys.stderr)
        else:
            blank_before.add(ln)
    if not blank_before:
        return 0
    out: list[str] = []
    for i, line in enumerate(lines):
        if (i + 1) in blank_before:
            out.append("")       # the blank line
        out.append(line)
    new = (_BOM if bom else "") + eol.join(out)
    with open(os.path.join(ROOT, rel), "wb") as f:
        f.write(new.encode("utf-8"))
    return len(blank_before)


def _targets(argv: list[str]) -> list[str]:
    files = [a for a in argv if not a.startswith("-")]
    if files:
        return [f.replace("\\", "/") for f in files]
    return [f for f in tracked_files() if f.endswith(".md")]


SELF_TEST_CASES = [
    # (markdown, expected offenders) -- expected == docsify 4.13.1's verdict
    ("Intro text.\n| a | b |\n| - | - |\n| 1 | 2 |\n", [2]),         # prose above: raw
    ("Intro text.\n\n| a | b |\n| - | - |\n", []),                   # blank above: renders
    ("## Heading\n| a | b |\n| - | - |\n", []),                      # ATX heading: renders
    ("> quote\n| a | b |\n| - | - |\n", [2]),                        # blockquote text: raw (lazy continuation)
    (">\n| a | b |\n| - | - |\n", []),                               # bare ">" empty blockquote: renders
    ("<summary>x</summary>\n| a | b |\n| - | - |\n", [2]),           # HTML tag line: raw
    ("<!-- note -->\n| a | b |\n| - | - |\n", []),                   # one-line HTML comment: renders
    ("<https://example.com>\n| a | b |\n| - | - |\n", [2]),          # autolink line: raw
    ("#tag\n| a | b |\n| - | - |\n", [2]),                           # "#tag" (no space): raw
    ("#######\n| a | b |\n| - | - |\n", [2]),                        # seven "#": raw
    ("- a list item\n| a | b |\n| - | - |\n", []),                   # list item: renders
    ("1. ordered item\n| a | b |\n| - | - |\n", []),                 # ordered list: renders
    ("```\nIntro.\n| a | b |\n| - | - |\n```\n", []),                # inside fence
    ("```\nprose\n~~~\nIntro.\n| a | b |\n| - | - |\n```\n", []),     # ~~~ does not close a ``` block
    ("````\n```\nIntro.\n| a | b |\n| - | - |\n````\n", []),         # shorter fence does not close a longer one
    ("```\ncode\n```\nIntro.\n| a | b |\n| - | - |\n", [5]),          # prose after a closed fence: raw
    ("```text\nexample\n```\n| a | b |\n| --- | --- |\n", []),        # table right after a closing fence: renders
    ("Intro.\n    | a | b |\n    | - | - |\n", [2]),                  # indented under prose: raw (lazy continuation)
    ("\n    | a | b |\n    | - | - |\n", []),                         # indented code block (blank above): code
    ("text\n\n    code\n    | a | b |\n    | - | - |\n", []),         # indented code block (indented above): code
    ("| a | b |\n| - | - |\n", []),                                  # table at file start: renders
    ("Intro.\r\n| a | b |\r\n| - | - |\r\n", [2]),                   # CRLF, prose above: raw
    ("Not a table line.\n| just | pipes |\nmore prose\n", []),       # no delimiter row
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
        grand = {k: 0 for k in _VERDICTS}
        per_file = []
        for rel in targets:
            text = read_text(rel)
            if text is None:
                continue
            cats = categorize(text)
            for k in grand:
                grand[k] += len(cats[k])
            if cats["flag"]:
                per_file.append((rel, cats["flag"]))
        print("=== tables whose header renders as raw pipes (the bug) ===")
        for rel, lines in sorted(per_file):
            print(f"{rel}: {len(lines)} -> lines {lines}")
        print(f"\nFiles with the bug: {len(per_file)}; "
              f"offending tables: {grand['flag']}")
        print(f"Not flagged (renders): blank={grand['blank']}, "
              f"heading={grand['heading']}, comment={grand['comment']}, "
              f"list={grand['list']}, bare-blockquote={grand['bare-quote']}, "
              f"after-fence={grand['fence']}, indented-code={grand['indented']}, "
              f"file-start={grand['start']}, pipe-above={grand['pipe']} (lenient)")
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
    print("OK: no table header renders as raw pipes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
