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
# The description column sometimes carries the flag instead (the DFIR Report row says
# "Not a book" there). Only these unambiguous phrases are read from the description, so a
# passing mention of a "course" or being "online" in prose does not flag a real book.
DESC_FLAG_WORDS = ("not a book", "no catalogue record", "no catalog record", "unverified")
YEAR_RE = re.compile(r"\b(19|20)\d{2}\b")
YEAR_TOLERANCE = 1    # a one-year gap is edition/printing slop, not a different work
MIN_PLAUSIBLE_YEAR = 1970    # a catalogue year before this (Open Library sometimes stores 1900) is bad data
# "Various" and the like are not a single author to agree with, so they never make a record.
NO_SINGLE_AUTHOR = ("various", "")
# Filler words ignored when comparing titles, so a subtitle or a volume tag may differ but
# a swapped content word does not.
TITLE_STOP = {"the", "a", "an", "and", "of", "to", "for", "in", "on", "with", "your", "you",
              "edition", "ed", "vol", "volume", "part"}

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


def desc_flagged(desc: str) -> bool:
    low = desc.lower()
    return any(w in low for w in DESC_FLAG_WORDS)


def flag_note(raw: str) -> str:
    """The guide's flag text, taken from the trailing parenthetical of a flagged cell."""
    m = re.search(r"\(([^)]*)\)\s*$", raw)
    return m.group(1).strip() if m else raw.strip()


def guide_year(cell: str) -> int | None:
    m = YEAR_RE.search(cell)
    return int(m.group(0)) if m else None


def author_of(raw: str) -> str:
    """Display author: a flagged cell drops its flag parenthetical; a benign one (an
    editor note such as "(ed.)") is kept as written."""
    if is_flagged(raw):
        return re.sub(r"\([^)]*\)\s*$", "", raw).strip()
    return raw


def parse_source(text: str) -> list[dict]:
    """Distinct books in the guide's order: title, author, flagged, note, guide_year,
    sections. A book's flag or year may come from any of the tables that list it."""
    section = None
    in_table = False
    has_year = False
    order: list[str] = []
    seen: dict[str, dict] = {}
    for ln in text.split("\n"):
        if ln.startswith("## "):
            section = clean(ln[3:])
            in_table = False
            continue
        if HEADER_RE.match(ln):
            in_table = True
            has_year = "year" in [c.strip().lower() for c in split_cells(ln)]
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
        desc = cells[-1] if len(cells) > 2 else ""
        year = guide_year(cells[2]) if has_year and len(cells) > 2 else None
        flagged = is_flagged(raw_author) or desc_flagged(desc)
        if is_flagged(raw_author):
            note = flag_note(raw_author)
        elif desc_flagged(desc):
            note = desc
        else:
            note = ""
        k = norm(title)
        if k not in seen:
            seen[k] = {"title": title, "author": author_of(raw_author),
                       "flagged": flagged, "note": note, "guide_year": year, "sections": []}
            order.append(k)
        else:
            cur = seen[k]
            if flagged and not cur["flagged"]:
                cur["flagged"], cur["note"] = True, note
            if cur.get("guide_year") is None and year is not None:
                cur["guide_year"] = year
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
    """Titles agree only when, ignoring common filler words, one title's significant words
    are all present in the other (a subtitle or a volume tag may differ). A substantive
    word swapped for another (Practice vs Tao of Network Security Monitoring) is rejected,
    even though most words overlap and the author may be the same."""
    if norm(row_title) == norm(doc_title):
        return True
    rs = toks(row_title) - TITLE_STOP
    ds = toks(doc_title) - TITLE_STOP
    if not rs or not ds:
        return False
    return rs <= ds or ds <= rs


def is_summary_record(row_title: str, doc_title: str) -> bool:
    """A "Summary of ... <book>" study guide is a different work from the book."""
    return "summaryof" in norm(doc_title) and "summaryof" not in norm(row_title)


def year_ok(row_year, doc_year) -> bool:
    """When the guide gives a year, a record whose first-published year is far from it is a
    different work (The Practice of ... 2013 vs The Tao of ... 2004)."""
    if not row_year or not doc_year:
        return True
    return abs(int(row_year) - int(doc_year)) <= YEAR_TOLERANCE


def display_year(guide_yr, ol_yr, resolution_yr):
    """The year to print beside a record: the guide's own year when it gives one, else the
    catalogue's first-publication year, and only when plausible for this set (Open Library
    sometimes stores 1900; a year after the resolution year is also bad). None means omit."""
    for y in (guide_yr, ol_yr):
        if y and MIN_PLAUSIBLE_YEAR <= int(y) <= resolution_yr:
            return int(y)
    return None


def classify(title: str, author: str, flagged: bool, docs: list, row_year=None) -> dict:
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
        dy = d.get("first_publish_year")
        if not title_ok(title, dt) or is_summary_record(title, dt) or not year_ok(row_year, dy):
            continue
        if atoks & author_toks(" ".join(da)):
            # keep the catalogue year only when plausible, so bad data (Open Library stores
            # 1900 for some works) never reaches the snapshot or the page.
            stored_year = dy if (dy and MIN_PLAUSIBLE_YEAR <= int(dy) <= datetime.date.today().year) else None
            rec.update(status="record", ol_key=d.get("key"),
                       ol_year=stored_year, ol_title=dt, ol_authors=list(da))
            return rec
    return rec                                        # title-only, wrong year or no match -> search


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
    yr = book.get("guide_year")
    if flagged or not author_toks(author) or author.strip().lower() in NO_SINGLE_AUTHOR:
        return classify(title, author, flagged, [], yr)
    docs = _query(f"{title} {author}")
    rec = classify(title, author, flagged, docs, yr)
    if rec["status"] != "record":
        stripped = re.sub(r"\(.*?\)", "", title).split(":")[0].strip()
        if stripped and norm(stripped) != norm(title):
            time.sleep(1.1)
            rec2 = classify(title, author, flagged, _query(f"{stripped} {author}"), yr)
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
        if b.get("guide_year"):
            rec["guide_year"] = b["guide_year"]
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
                  "title and authors for audit. One row per guide title: a book the guide "
                  "names under two titles (with and without a subtitle) is resolved "
                  "separately here, and BOOKS.md merges rows that resolved to the same work "
                  "into one entry, so the page's distinct-book count can be below the row "
                  "count. Rebuild the page with: python scripts/build_books.py",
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


def effective(b: dict, r: dict) -> dict:
    """The classification for rendering, recomputed offline from the CURRENT guide row and
    the snapshot's stored record. So a guide correction made since the last --refresh (an
    author change, or a new not-a-book flag) is honoured without the network, and a stored
    record is kept only while it still agrees with the row under today's rule."""
    cand = []
    if r.get("ol_key"):
        cand = [{"title": r.get("ol_title") or b["title"], "author_name": r.get("ol_authors") or [],
                 "key": r["ol_key"], "first_publish_year": r.get("ol_year")}]
    return classify(b["title"], b["author"], b["flagged"], cand, b.get("guide_year"))


def merge_aliases(books: list[dict], eff: dict) -> list[dict]:
    """One entry per book. When two rows resolve to the same Open Library work (the guide
    names a book with and without its subtitle, both -> OL19547722W), keep the first and
    fold the other's topics into its section list, so the index is not inflated."""
    merged: list[dict] = []
    pos: dict[str, int] = {}
    for b in books:
        e = eff[norm(b["title"])]
        key = e.get("ol_key") if e.get("status") == "record" else None
        if key and key in pos:
            tgt = merged[pos[key]]
            for s in b["sections"]:
                if s not in tgt["sections"]:
                    tgt["sections"].append(s)
            continue
        entry = {"book": b, "eff": e, "sections": list(b["sections"])}
        if key:
            pos[key] = len(merged)
        merged.append(entry)
    return merged


def render_block(books: list[dict], order: list[str], snap: dict) -> str:
    by_key = {norm(r["title"]): r for r in snap["books"]}
    missing = [b["title"] for b in books if norm(b["title"]) not in by_key]
    if missing:
        sys.exit("[build_books] not in " + SNAPSHOT + " (run --refresh): " + ", ".join(missing))
    eff = {norm(b["title"]): effective(b, by_key[norm(b["title"])]) for b in books}
    entries = merge_aliases(books, eff)
    resolution_yr = int(str(snap["meta"].get("resolved", ""))[:4] or datetime.date.today().year)
    groups: dict[str, list[dict]] = {}
    for en in entries:
        groups.setdefault(en["sections"][0], []).append(en)
    meta = snap["meta"]
    c = {"distinct": len(entries),
         "record": sum(1 for en in entries if en["eff"]["status"] == "record"),
         "search": sum(1 for en in entries if en["eff"]["status"] == "search"),
         "unverified": sum(1 for en in entries if en["eff"]["status"] == "unverified")}
    lines = [START, ""]
    lines.append(
        "The books the [reading guide](CYBERSECURITY_BOOK_LIST.md) names, one entry each, "
        "grouped by its topics. A title in bold with a link goes to its catalogue record on "
        "[Open Library](" + CATALOG + "), a neutral library source; there are no store or "
        "affiliate links. A record is linked only when its title and at least one author "
        "agree with the guide's row. A title matched by name alone keeps a plain Open Library "
        "search-by-title link instead, tagged *catalogue search*, and shows no year. An entry "
        "the guide itself marks as a course, an online resource or otherwise not a single "
        "catalogued book keeps that mark, tagged *unverified*, and is left unlinked. A year "
        "shown is the book's year from the guide where it gives one, otherwise the "
        "catalogue's first-publication year for the work, which can predate the edition the "
        "guide names.")
    lines.append("")
    lines.append("Distinct books: **" + str(c["distinct"]) + "** (" + str(c["record"])
                 + " linked to a catalogue record, " + str(c["search"]) + " to a catalogue "
                 "search, " + str(c["unverified"]) + " unverified). Resolved against Open "
                 "Library on " + meta["resolved"] + ".")
    lines.append("")
    for sec in order:
        if sec not in groups:
            continue
        items = sorted(groups[sec], key=lambda en: sort_key(en["book"]["title"]))
        lines.append("## " + sec)
        lines.append("")
        for en in items:
            b, e = en["book"], en["eff"]
            author = b["author"]
            also = [s for s in en["sections"] if s != sec]
            suffix = "  \n  Also listed under: " + ", ".join(also) if also else ""
            status = e["status"]
            if status == "record" and e.get("ol_key"):
                url = CATALOG + e["ol_key"]
                dy = display_year(b.get("guide_year"), e.get("ol_year"), resolution_yr)
                year = (" (" + str(dy) + ")") if dy else ""
                line = "- [**" + b["title"] + "**](" + url + ") - " + author + year
            elif status == "unverified":
                note = b.get("note") or ""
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

    # a substantive title-word substitution is rejected even when the author agrees
    r = classify("The Practice of Network Security Monitoring", "Richard Bejtlich", False,
                 [{"title": "The Tao of Network Security Monitoring",
                   "author_name": ["Richard Bejtlich"], "key": "/works/OL5835429W",
                   "first_publish_year": 2004}], row_year=2013)
    check("word-substitution -> search", r["status"] == "search")

    # when the guide gives a year, a record whose first-published year is far off is rejected
    r = classify("Some Networking Book", "A Author", False,
                 [{"title": "Some Networking Book", "author_name": ["A Author"],
                   "key": "/works/OLy", "first_publish_year": 2004}], row_year=2013)
    check("year-mismatch -> search", r["status"] == "search")
    r = classify("Some Networking Book", "A Author", False,
                 [{"title": "Some Networking Book", "author_name": ["A Author"],
                   "key": "/works/OLy", "first_publish_year": 2013}], row_year=2013)
    check("year-match -> record", r["status"] == "record")

    # the not-a-book flag can live in the description column, not just the author cell
    sample2 = ("## IR\n\n| Book | Author | Difficulty | Why Read It |\n"
               "|---|---|---|---|\n"
               "| The DFIR Report | Various | Intermediate | Not a book - thedfirreport.com |\n")
    dfir = parse_source(sample2)[0]
    check("desc-flag: flagged", dfir["flagged"] is True)
    check("desc-flag: note kept", "not a book" in dfir["note"].lower())

    # a subtitle or a volume tag may differ: still a record
    r = classify("Penetration Testing", "Georgia Weidman", False,
                 [{"title": "Penetration Testing: A Hands-On Introduction to Hacking",
                   "author_name": ["Georgia Weidman"], "key": "/works/OL19547722W",
                   "first_publish_year": 2014}])
    check("subtitle -> record", r["status"] == "record")

    # offline revalidation: a flag added to the guide row after --refresh demotes a stored
    # record to unverified without the network
    stored = {"title": "Penetration Testing", "status": "record", "ol_key": "/works/OL19547722W",
              "ol_year": 2014, "ol_title": "Penetration Testing: A Hands-On Introduction to Hacking",
              "ol_authors": ["Georgia Weidman"]}
    row = {"title": "Penetration Testing", "author": "Georgia Weidman", "flagged": True,
           "note": "not a book; unverified", "sections": ["x"]}
    check("revalidate flag-added -> unverified", effective(row, stored)["status"] == "unverified")
    row_ok = {**row, "flagged": False, "note": ""}
    check("revalidate unchanged -> record", effective(row_ok, stored)["status"] == "record")

    # an implausible catalogue year (Open Library's 1900 for Computer Networking) is omitted;
    # the guide's year wins when given; a plausible catalogue year is kept
    check("year 1900 omitted", display_year(None, 1900, 2026) is None)
    check("year in the future omitted", display_year(None, 2030, 2026) is None)
    check("guide year preferred", display_year(2013, 2008, 2026) == 2013)
    check("plausible catalogue year kept", display_year(None, 2012, 2026) == 2012)

    # an implausible catalogue year is not stored on the record in the first place
    r = classify("A Networking Book", "A Author", False,
                 [{"title": "A Networking Book", "author_name": ["A Author"],
                   "key": "/works/OLz", "first_publish_year": 1900}])
    check("classify drops implausible year", r["status"] == "record" and r["ol_year"] is None)

    # two rows that resolve to the same work merge into one entry, topics folded in
    b1 = {"title": "Penetration Testing", "author": "Georgia Weidman", "flagged": False,
          "note": "", "guide_year": None, "sections": ["Core"]}
    b2 = {"title": "Penetration Testing: A Hands-On Introduction", "author": "Georgia Weidman",
          "flagged": False, "note": "", "guide_year": None, "sections": ["Offensive"]}
    rec = {"status": "record", "ol_key": "/works/OL19547722W", "ol_year": 2014,
           "ol_title": "Penetration Testing", "ol_authors": ["Georgia Weidman"]}
    em = {norm(b1["title"]): rec, norm(b2["title"]): rec}
    m = merge_aliases([b1, b2], em)
    check("alias merge -> one entry", len(m) == 1)
    check("alias merge folds topics", "Offensive" in m[0]["sections"])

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
