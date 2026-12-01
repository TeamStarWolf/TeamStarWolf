#!/usr/bin/env python3
"""Build BOOKS.md, the library's catalogue of every book its reading guide names.

The reading guide (CYBERSECURITY_BOOK_LIST.md) lists books in tables, grouped by topic,
but the titles are plain text with no link. This script turns that same set of books into
a linked index: one entry per distinct book, grouped by the guide's own topics, each title
linking to its Open Library catalogue record (a neutral, non-commercial source; never a
store or affiliate link).

Two layers keep the facts single-sourced:

  * CYBERSECURITY_BOOK_LIST.md is authoritative for which books exist and for each book's
    title, author and topic. This script reads the "| Book | Author | ... |" tables, cleans
    the cells (splitting on unescaped pipes only, so a title like "POC || GTFO" survives),
    and keeps the guide's section order. A book listed under several topics is shown once,
    under the first.
  * data/generated/books.json is the resolution layer: for each book, the Open Library work it
    resolved to, with that record's own title and authors recorded for audit. It is JSON,
    read with the standard library, so the build and its checks need no third-party module
    (the rest of the data pipeline avoids a PyYAML dependency the same way).

How a book is classified (the rule the reviewer set, enforced here and stated on the page):

  * record   - the Open Library record's title AND at least one of its authors agree with
               the guide's row. Only then is the title linked to the record, with the
               record's first-published year.
  * search   - the title agrees but the author does not, or the row has no single author
               (for example "Various"): the title links to an Open Library search instead,
               tagged "catalogue search", with no year (the year is only as good as a
               record match).
  * unverified - the guide itself marks the row as a course, an online resource or
               otherwise not a single catalogued book: that mark is kept and the entry is
               never attached to a record. The guide is the curated source; this index
               does not undo its corrections.

Only --refresh reaches the network (the Open Library search API); it rewrites
data/generated/books.json. A row the guide flags, or one with no single author, is classified
without a request. The default build, --check and --self-test are offline and
deterministic, so CI never depends on a live service.

    python scripts/build_books.py            # write the books:start..books:end block in BOOKS.md
    python scripts/build_books.py --refresh  # re-resolve against Open Library, rewrite data/generated/books.json
    python scripts/build_books.py --check     # fail on drift or a book missing from data/generated/books.json
    python scripts/build_books.py --self-test # planted parse and classification cases
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from repo_files import ROOT, read_text  # noqa: E402

SOURCE = "CYBERSECURITY_BOOK_LIST.md"
SNAPSHOT = "data/generated/books.json"
PAGE = "BOOKS.md"
START = "<!-- books:start (written by scripts/build_books.py from data/generated/books.json; do not edit) -->"
END = "<!-- books:end -->"
# Match the block by its markers, not the exact "from ..." text, so the start line can be
# rewritten in place.
BLOCK_RE = re.compile(r"<!-- books:start\b.*?<!-- books:end -->", re.S)
CATALOG = "https://openlibrary.org"
API = "https://openlibrary.org/search.json"
UA = "teamstarwolf-library-build (+https://github.com/TeamStarWolf/TeamStarWolf)"
# The author cell sometimes carries the guide's own editorial flag; such a book is never
# matched to a catalogue record. A benign note like "(ed.)" is not one of these.
FLAG_WORDS = ("unverified", "not a book", "no catalogue", "no catalog", "course",
              "survey paper", "online)", "(online")
# "Various" and the like are not a single author to agree with, so they never make a record.
NO_SINGLE_AUTHOR = ("various", "")
TITLE_JACCARD = 0.6

LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
EMPH_RE = re.compile(r"[*_`]")
SEP_RE = re.compile(r"^\|[\s:|-]+\|$")
HEADER_RE = re.compile(r"^\|\s*Book\s*\|\s*Author\s*\|")
UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")


# --------------------------------------------------------------------------- parse source

def clean(cell: str) -> str:
    cell = cell.replace("\\|", "|")          # an escaped pipe is a literal pipe in the text
    cell = LINK_RE.sub(r"\1", cell)
    cell = EMPH_RE.sub("", cell)
    return re.sub(r"\s+", " ", cell).strip()


def split_cells(line: str) -> list[str]:
    """A table row's cells, splitting on unescaped pipes only so a title such as
    "POC \\|\\| GTFO" is one cell, not three."""
    inner = line.strip()
    inner = UNESCAPED_PIPE_RE.sub("\0", inner)      # mark the real separators
    parts = inner.split("\0")
    if parts and parts[0].strip() == "":
        parts = parts[1:]
    if parts and parts[-1].strip() == "":
        parts = parts[:-1]
    return [clean(p) for p in parts]


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def toks(s: str) -> set:
    return set(re.findall(r"[a-z0-9]+", s.lower()))


def is_flagged(raw: str) -> bool:
    low = raw.lower()
    return any(w in low for w in FLAG_WORDS)


def flag_note(raw: str) -> str:
    """The guide's flag text, taken from the trailing parenthetical of a flagged cell."""
    m = re.search(r"\(([^)]*)\)\s*$", raw)
    return m.group(1).strip() if m else raw.strip()


def author_of(raw: str) -> str:
    """Display author: a flagged cell drops its flag parenthetical; a benign one (an
    editor note such as "(ed.)") is kept as written."""
    if is_flagged(raw):
        return re.sub(r"\([^)]*\)\s*$", "", raw).strip()
    return raw


def parse_source(text: str) -> list[dict]:
    """Distinct books in the guide's order: title, author, flagged, note, sections."""
    section = None
    in_table = False
    order: list[str] = []
    seen: dict[str, dict] = {}
    for ln in text.split("\n"):
        if ln.startswith("## "):
            section = clean(ln[3:])
            in_table = False
            continue
        if HEADER_RE.match(ln):
            in_table = True
            continue
        if not in_table:
            continue
        if SEP_RE.match(ln):
            continue
        if not ln.startswith("|"):
            in_table = False
            continue
        cells = split_cells(ln)
        if len(cells) < 2:
            in_table = False
            continue
        title, raw_author = cells[0], cells[1]
        if not title or title.lower() == "book":
            continue
        flagged = is_flagged(raw_author)
        k = norm(title)
        if k not in seen:
            seen[k] = {"title": title, "author": author_of(raw_author),
                       "flagged": flagged, "note": flag_note(raw_author) if flagged else "",
                       "sections": []}
            order.append(k)
        if section and section not in seen[k]["sections"]:
            seen[k]["sections"].append(section)
    return [seen[k] for k in order]


def section_order(text: str) -> list[str]:
    return [clean(ln[3:]) for ln in text.split("\n") if ln.startswith("## ")]


# --------------------------------------------------------------------------- classify

def author_toks(a: str) -> set:
    a = a.replace("et al.", "").replace("&", " ").replace(",", " ")
    return {t for t in toks(a) if len(t) > 2}


def title_ok(row_title: str, doc_title: str) -> bool:
    st, dt = norm(row_title), norm(doc_title)
    if not st or not dt:
        return False
    if st == dt:
        return True
    if len(st) >= 4 and (st in dt or dt in st):
        return True
    rt, dtk = toks(row_title), toks(doc_title)
    return bool(rt and dtk) and len(rt & dtk) / len(rt | dtk) >= TITLE_JACCARD


def is_summary_record(row_title: str, doc_title: str) -> bool:
    """A "Summary of ... <book>" study guide is a different work from the book."""
    return "summaryof" in norm(doc_title) and "summaryof" not in norm(row_title)


def classify(title: str, author: str, flagged: bool, docs: list) -> dict:
    """Decide record / search / unverified for one book given Open Library candidates.
    Pure: --self-test drives it with planted docs, so the rule is tested without a network."""
    rec = {"status": "search", "ol_key": None, "ol_year": None,
           "ol_title": None, "ol_authors": None}
    if flagged:
        rec["status"] = "unverified"
        return rec
    atoks = author_toks(author)
    if not atoks or author.strip().lower() in NO_SINGLE_AUTHOR:
        return rec                                    # no single author to agree with
    for d in docs:
        dt = d.get("title", "")
        da = d.get("author_name", []) or []
        if not title_ok(title, dt) or is_summary_record(title, dt):
            continue
        if atoks & author_toks(" ".join(da)):
            rec.update(status="record", ol_key=d.get("key"),
                       ol_year=d.get("first_publish_year"), ol_title=dt, ol_authors=list(da))
            return rec
    return rec                                        # title-only or no match -> search


# --------------------------------------------------------------------------- resolve (online)

def _query(q: str, tries: int = 4) -> list:
    url = API + "?" + urllib.parse.urlencode(
        {"q": q, "limit": 5, "fields": "title,author_name,first_publish_year,key"})
    for t in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=40) as r:  # noqa: S310 (fixed host)
                docs = json.loads(r.read().decode("utf-8")).get("docs", [])
            if docs:
                return docs
        except Exception:  # noqa: BLE001 (any transient failure: retry then give up)
            pass
        time.sleep(1.5 * (t + 1))
    return []


def resolve(book: dict) -> dict:
    """One book's resolution. A flagged row or one with no single author needs no request."""
    title, author, flagged = book["title"], book["author"], book["flagged"]
    if flagged or not author_toks(author) or author.strip().lower() in NO_SINGLE_AUTHOR:
        return classify(title, author, flagged, [])
    docs = _query(f"{title} {author}")
    rec = classify(title, author, flagged, docs)
    if rec["status"] != "record":
        stripped = re.sub(r"\(.*?\)", "", title).split(":")[0].strip()
        if stripped and norm(stripped) != norm(title):
            time.sleep(1.1)
            rec2 = classify(title, author, flagged, _query(f"{stripped} {author}"))
            if rec2["status"] == "record":
                rec = rec2
    return rec


def refresh() -> None:
    raw = read_text(SOURCE)
    if raw is None:
        sys.exit("[build_books] cannot read " + SOURCE)
    books = parse_source(raw)
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    records = []
    for i, b in enumerate(books, 1):
        print(f"[build_books] resolving {i}/{len(books)}: {b['title']}", file=sys.stderr)
        r = resolve(b)
        rec = {"title": b["title"], "author": b["author"], "sections": list(b["sections"]),
               "status": r["status"], "ol_key": r["ol_key"]}
        if b["flagged"]:
            rec["flagged"] = True
            rec["note"] = b["note"]
        if r["ol_year"]:
            rec["ol_year"] = r["ol_year"]
        if r["ol_title"]:
            rec["ol_title"] = r["ol_title"]
        if r["ol_authors"]:
            rec["ol_authors"] = r["ol_authors"]
        records.append(rec)
        if not (b["flagged"] or not author_toks(b["author"])
                or b["author"].strip().lower() in NO_SINGLE_AUTHOR):
            time.sleep(1.4)
    counts = {s: sum(1 for r in records if r["status"] == s)
              for s in ("record", "search", "unverified")}
    doc = {
        "_about": "Open Library resolution for BOOKS.md, written by scripts/build_books.py "
                  "--refresh. The book set, titles, authors and topics come from " + SOURCE
                  + "; this file records the catalogue match and the matched record's own "
                  "title and authors for audit. Rebuild the page with: "
                  "python scripts/build_books.py",
        "meta": {
            "generated_from": SOURCE,
            "source_sha256": sha,
            "resolved": datetime.date.today().isoformat(),
            "resolver": "Open Library search API (" + API + ")",
            "catalog": CATALOG,
            "rule": "A record link needs the record's title and at least one author to "
                    "agree with the guide's row; a title-only match gets a search link; a "
                    "guide-flagged row stays unverified and is never linked to a record.",
            "counts": {"distinct": len(records), **counts},
        },
        "books": records,
    }
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    with open(os.path.join(ROOT, SNAPSHOT), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("[build_books] wrote " + SNAPSHOT + " (record " + str(counts["record"])
          + ", search " + str(counts["search"]) + ", unverified " + str(counts["unverified"])
          + ")")


# --------------------------------------------------------------------------- render (offline)

def load_snapshot() -> dict:
    text = read_text(SNAPSHOT)
    if text is None:
        sys.exit("[build_books] " + SNAPSHOT + " is missing; run: python scripts/build_books.py --refresh")
    return json.loads(text)


def sort_key(title: str) -> str:
    return re.sub(r"^(the|a|an)\s+", "", title.lower()).strip()


def render_block(books: list[dict], order: list[str], snap: dict) -> str:
    by_key = {norm(r["title"]): r for r in snap["books"]}
    missing = [b["title"] for b in books if norm(b["title"]) not in by_key]
    if missing:
        sys.exit("[build_books] not in " + SNAPSHOT + " (run --refresh): " + ", ".join(missing))
    groups: dict[str, list[dict]] = {}
    for b in books:
        groups.setdefault(b["sections"][0], []).append(b)
    meta = snap["meta"]
    c = meta["counts"]
    lines = [START, ""]
    lines.append(
        "The books the [reading guide](CYBERSECURITY_BOOK_LIST.md) names, one entry each, "
        "grouped by its topics. A title in bold with a link goes to its catalogue record on "
        "[Open Library](" + CATALOG + "), a neutral library source; there are no store or "
        "affiliate links. A record is linked only when its title and at least one author "
        "agree with the guide's row. A title matched by name alone keeps a plain Open Library "
        "search-by-title link instead, tagged *catalogue search*, and shows no year. An entry "
        "the guide itself marks as a course, an online resource or otherwise not a single "
        "catalogued book keeps that mark, tagged *unverified*, and is left unlinked.")
    lines.append("")
    lines.append("Distinct books: **" + str(c["distinct"]) + "** (" + str(c["record"])
                 + " linked to a catalogue record, " + str(c["search"]) + " to a catalogue "
                 "search, " + str(c["unverified"]) + " unverified). Resolved against Open "
                 "Library on " + meta["resolved"] + ".")
    lines.append("")
    for sec in order:
        if sec not in groups:
            continue
        items = sorted(groups[sec], key=lambda b: sort_key(b["title"]))
        lines.append("## " + sec)
        lines.append("")
        for b in items:
            r = by_key[norm(b["title"])]
            author = b["author"]
            also = [s for s in b["sections"] if s != sec]
            suffix = "  \n  Also listed under: " + ", ".join(also) if also else ""
            status = r.get("status")
            if status == "record" and r.get("ol_key"):
                url = CATALOG + r["ol_key"]
                year = (" (" + str(r["ol_year"]) + ")") if r.get("ol_year") else ""
                line = "- [**" + b["title"] + "**](" + url + ") - " + author + year
            elif status == "unverified":
                note = r.get("note") or b.get("note") or ""
                if not note:
                    tag = "*unverified*"
                elif "unverified" in note.lower():
                    tag = "*" + note + "*"                  # the guide's note already says it
                else:
                    tag = "*unverified: " + note + "*"
                line = "- **" + b["title"] + "** - " + author + " - " + tag
            else:
                search = CATALOG + "/search?" + urllib.parse.urlencode({"q": b["title"] + " " + author})
                line = "- [**" + b["title"] + "**](" + search + ") - " + author + " - *catalogue search*"
            lines.append(line + suffix)
        lines.append("")
    lines.append(END)
    return "\n".join(lines).rstrip()


def build(write: bool) -> str:
    raw = read_text(SOURCE)
    if raw is None:
        sys.exit("[build_books] cannot read " + SOURCE)
    books = parse_source(raw)
    order = section_order(raw)
    snap = load_snapshot()
    block = render_block(books, order, snap)
    page = read_text(PAGE)
    if page is None:
        sys.exit("[build_books] " + PAGE + " is missing (create it with the header and the "
                 "books:start/books:end markers)")
    if not BLOCK_RE.search(page):
        sys.exit("[build_books] " + PAGE + " has no books:start..books:end block")
    new = BLOCK_RE.sub(lambda m: block, page, count=1)
    if write and new != page:
        with open(os.path.join(ROOT, PAGE), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(new)
        print("[build_books] wrote " + PAGE)
    return new


# --------------------------------------------------------------------------- self-test

def self_test() -> int:
    fails = []

    def check(name, cond):
        if not cond:
            fails.append(name)

    # 1. an escaped pipe in a title is one cell, both volumes survive, and "(ed.)" is kept
    sample = ("## Hacker Culture\n\n"
              "| Book | Author | Difficulty | Why Read It |\n"
              "|------|--------|-----------|-------------|\n"
              "| POC \\|\\| GTFO | Manul Laphroaig (ed.) | Advanced | culture |\n"
              "| POC \\|\\| GTFO II | Manul Laphroaig (ed.) | Advanced | volume two |\n")
    books = parse_source(sample)
    check("escaped-pipe: two volumes", len(books) == 2)
    check("escaped-pipe: title literal", books[0]["title"] == "POC || GTFO")
    check("escaped-pipe: editor note kept", books[0]["author"] == "Manul Laphroaig (ed.)")
    check("escaped-pipe: not flagged", books[0]["flagged"] is False)

    # 2. title matches but the author does not -> search, not a record
    r = classify("Adversarial Machine Learning", "Biggio & Roli", False,
                 [{"title": "Adversarial Machine Learning",
                   "author_name": ["Yevgeniy Vorobeychik", "Murat Kantarcioglu"],
                   "key": "/works/OL20568660W", "first_publish_year": 2018}])
    check("wrong-author -> search", r["status"] == "search" and r["ol_key"] is None)

    # 3. a guide-flagged row stays unverified and is never attached to a record
    r = classify("Hacking AI", "Various", True,
                 [{"title": "Hacking AI", "author_name": ["Some Author"],
                   "key": "/works/OL25593817W"}])
    check("flagged -> unverified", r["status"] == "unverified" and r["ol_key"] is None)

    # 4. a "Summary of ..." study guide is not the book
    r = classify("The Fifth Domain", "Clarke & Knake", False,
                 [{"title": "Summary of Richard A. Clarke & Robert K. Knake's the Fifth Domain",
                   "author_name": ["IRB Media"], "key": "/works/OL27940471W",
                   "first_publish_year": 2022}])
    check("summary-of -> not a record", r["status"] == "search")

    # positive: title and author agree -> record with the record's year
    r = classify("Practical Malware Analysis", "Sikorski & Honig", False,
                 [{"title": "Practical Malware Analysis", "author_name": ["Michael Sikorski"],
                   "key": "/works/OL16509463W", "first_publish_year": 2012}])
    check("title+author -> record", r["status"] == "record"
          and r["ol_key"] == "/works/OL16509463W" and r["ol_year"] == 2012)

    # no single author ("Various") -> search, never a record
    r = classify("CEH Certified Ethical Hacker", "Various", False,
                 [{"title": "CEH Certified Ethical Hacker", "author_name": ["Matt Walker"],
                   "key": "/works/OLx"}])
    check("various -> search", r["status"] == "search")

    if fails:
        print("FAIL self-test: " + "; ".join(fails))
        return 1
    print("OK: build_books self-test (parse and classify)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--refresh", action="store_true", help="re-resolve against Open Library")
    ap.add_argument("--check", action="store_true", help="fail on drift or a missing resolution")
    ap.add_argument("--self-test", dest="self_test", action="store_true",
                    help="planted parse and classification cases")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.refresh:
        refresh()
        return 0
    if args.check:
        new = build(write=False)
        if new != read_text(PAGE):
            print("FAIL: BOOKS.md is out of date; run: python scripts/build_books.py")
            return 1
        print("OK: BOOKS.md matches " + SNAPSHOT + " and " + SOURCE)
        return 0
    build(write=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
