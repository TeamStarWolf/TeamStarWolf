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
    the cells, and keeps the guide's section order. A book listed under several topics is
    shown once, under the first.
  * data/books.yaml is the resolution layer: for each book, the Open Library work it
    resolved to (ol_key), or status "unverified" when no confident match was found. The
    guide already flags some entries in the author cell (a course, an online resource, or
    "unverified"); those are carried straight through as unverified, never guessed.

Only --refresh reaches the network (the Open Library search API); it rewrites
data/books.yaml. The default build and --check are offline and deterministic, so CI never
depends on a live service.

    python scripts/build_books.py            # write the books:start..books:end block in BOOKS.md
    python scripts/build_books.py --refresh  # re-resolve against Open Library, rewrite data/books.yaml
    python scripts/build_books.py --check     # fail on drift or a book missing from data/books.yaml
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

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from repo_files import ROOT, read_text  # noqa: E402

SOURCE = "CYBERSECURITY_BOOK_LIST.md"
SNAPSHOT = "data/books.yaml"
PAGE = "BOOKS.md"
START = "<!-- books:start (written by scripts/build_books.py from data/books.yaml; do not edit) -->"
END = "<!-- books:end -->"
BLOCK_RE = re.compile(re.escape(START) + r".*?" + re.escape(END), re.S)
CATALOG = "https://openlibrary.org"
API = "https://openlibrary.org/search.json"
UA = "teamstarwolf-library-build (+https://github.com/TeamStarWolf/TeamStarWolf)"
# The author cell sometimes carries the guide's own editorial flag; such a book is never
# matched to a catalogue record on a guess.
FLAG_WORDS = ("unverified", "not a book", "no catalogue", "no catalog", "course",
              "survey paper", "online)", "(online")
MATCH_MIN = 0.6

LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
EMPH_RE = re.compile(r"[*_`]")
SEP_RE = re.compile(r"^\|[\s:|-]+\|$")
HEADER_RE = re.compile(r"^\|\s*Book\s*\|\s*Author\s*\|")


# --------------------------------------------------------------------------- parse source

def clean(cell: str) -> str:
    cell = LINK_RE.sub(r"\1", cell)
    cell = EMPH_RE.sub("", cell)
    return re.sub(r"\s+", " ", cell).strip()


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def toks(s: str) -> set:
    return set(re.findall(r"[a-z0-9]+", s.lower()))


def split_author(raw: str) -> tuple[str, str]:
    """(author, note): the guide flags some entries in a trailing parenthetical."""
    note = ""
    m = re.search(r"\(([^)]*)\)\s*$", raw)
    if m:
        note = m.group(1).strip()
        raw = raw[:m.start()].strip()
    return raw, note


def is_flagged(raw: str) -> bool:
    low = raw.lower()
    return any(w in low for w in FLAG_WORDS)


def parse_source(text: str) -> list[dict]:
    """Distinct books in the guide's order: title, author, note, sections (first wins)."""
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
        parts = [p.strip() for p in ln.split("|")[1:-1]]
        if len(parts) < 2:
            in_table = False
            continue
        title = clean(parts[0])
        raw_author = clean(parts[1])
        if not title or title.lower() == "book":
            continue
        author, note = split_author(raw_author)
        flagged = is_flagged(raw_author)
        k = norm(title)
        if k not in seen:
            seen[k] = {"title": title, "author": author, "note": note,
                       "flagged": flagged, "sections": []}
            order.append(k)
        if section and section not in seen[k]["sections"]:
            seen[k]["sections"].append(section)
    return [seen[k] for k in order]


def section_order(text: str) -> list[str]:
    out = []
    for ln in text.split("\n"):
        if ln.startswith("## "):
            out.append(clean(ln[3:]))
    return out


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


def _author_toks(a: str) -> set:
    a = a.replace("et al.", "").replace("&", " ").replace(",", " ")
    return {t for t in toks(a) if len(t) > 2}


def _best(title: str, author: str, docs: list) -> tuple[dict | None, float]:
    st = norm(title)
    stoks = toks(title)
    atoks = _author_toks(author)
    best_doc, best_score = None, -1.0
    for d in docs:
        ndt = norm(d.get("title", ""))
        dtoks = toks(d.get("title", ""))
        if st == ndt:
            ts = 1.0
        elif st and (st in ndt or ndt in st):
            ts = 0.9
        elif stoks and dtoks:
            ts = len(stoks & dtoks) / len(stoks | dtoks)
        else:
            ts = 0.0
        da = _author_toks(" ".join(d.get("author_name", [])))
        ascore = 0.5 if not atoks else (1.0 if atoks & da else 0.0)
        score = ts * 0.75 + ascore * 0.25
        if score > best_score:
            best_doc, best_score = d, score
    return best_doc, best_score


def resolve(book: dict) -> dict:
    """One book's resolution record against Open Library."""
    title, author = book["title"], book["author"]
    rec = {"status": "unverified", "ol_key": None, "ol_year": None}
    if book["flagged"] or author.lower() in ("various", ""):
        # respect the guide's own flag / non-single-book entries: accept only an exact
        # title match on a title-only query, else leave unverified.
        doc, _ = _best(title, "", _query(title))
        if doc and norm(doc.get("title", "")) == norm(title):
            rec.update(status="verified", ol_key=doc["key"],
                       ol_year=doc.get("first_publish_year"))
        return rec
    doc, score = _best(title, author, _query(f"{title} {author}"))
    if not doc or score < MATCH_MIN:
        stripped = re.sub(r"\(.*?\)", "", title).split(":")[0].strip()
        if stripped and norm(stripped) != norm(title):
            time.sleep(1.1)
            d2, s2 = _best(stripped, author, _query(f"{stripped} {author}"))
            if d2 and s2 > score:
                doc, score = d2, s2
    if doc and score >= MATCH_MIN:
        rec.update(status="verified", ol_key=doc["key"],
                   ol_year=doc.get("first_publish_year"))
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
        if b["note"]:
            rec["note"] = b["note"]
        if r["ol_year"]:
            rec["ol_year"] = r["ol_year"]
        records.append(rec)
        time.sleep(1.1)
    verified = sum(1 for r in records if r["status"] == "verified")
    doc = {
        "_about": "Open Library resolution for BOOKS.md, written by scripts/build_books.py "
                  "--refresh. The book set, titles, authors and topics come from "
                  + SOURCE + "; this file only records the catalogue match. Rebuild the page "
                  "with: python scripts/build_books.py",
        "meta": {
            "generated_from": SOURCE,
            "source_sha256": sha,
            "resolved": datetime.date.today().isoformat(),
            "resolver": "Open Library search API (" + API + ")",
            "catalog": CATALOG,
            "counts": {"distinct": len(records), "verified": verified,
                       "unverified": len(records) - verified},
        },
        "books": records,
    }
    text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100)
    with open(os.path.join(ROOT, SNAPSHOT), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("[build_books] wrote " + SNAPSHOT + " (" + str(verified) + " verified, "
          + str(len(records) - verified) + " unverified)")


# --------------------------------------------------------------------------- render (offline)

def load_snapshot() -> dict:
    text = read_text(SNAPSHOT)
    if text is None:
        sys.exit("[build_books] " + SNAPSHOT + " is missing; run: python scripts/build_books.py --refresh")
    return yaml.safe_load(text)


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

    def kind(b: dict) -> str:
        r = by_key[norm(b["title"])]
        if r["status"] == "verified" and r.get("ol_key"):
            return "record"
        if b.get("note") or r.get("note"):
            return "flagged"
        return "search"

    n_record = sum(1 for b in books if kind(b) == "record")
    n_search = sum(1 for b in books if kind(b) == "search")
    n_flagged = sum(1 for b in books if kind(b) == "flagged")
    lines = [START, ""]
    lines.append(
        "The books the [reading guide](CYBERSECURITY_BOOK_LIST.md) names, one entry each, "
        "grouped by its topics. A title in bold with a link goes to its catalogue record on "
        "[Open Library](" + CATALOG + "), a neutral library source; there are no store or "
        "affiliate links. A title this pass did not match to a single record keeps a plain "
        "Open Library search-by-title link as a fallback, tagged *catalogue search*. An entry "
        "the guide itself marks as a course or online resource rather than a book, or that has "
        "no catalogue record, is left unlinked and tagged *unverified*.")
    lines.append("")
    lines.append("Distinct books: **" + str(meta["counts"]["distinct"]) + "** ("
                 + str(n_record) + " linked to a catalogue record, " + str(n_search)
                 + " to a catalogue search, " + str(n_flagged) + " unverified). Resolved "
                 "against Open Library on " + meta["resolved"] + ". Re-running "
                 "`scripts/build_books.py --refresh` matches more of the search-fallback "
                 "titles to a specific record.")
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
            suffix = ""
            if also:
                suffix = "  \n  Also listed under: " + ", ".join(also)
            search = CATALOG + "/search?" + urllib.parse.urlencode({"q": b["title"] + " " + author})
            if r["status"] == "verified" and r.get("ol_key"):
                url = CATALOG + r["ol_key"]
                year = (" (" + str(r["ol_year"]) + ")") if r.get("ol_year") else ""
                line = "- [**" + b["title"] + "**](" + url + ") - " + author + year
            elif b.get("note") or r.get("note"):
                note = b.get("note") or r.get("note")
                line = ("- **" + b["title"] + "** - " + author + " - *unverified: " + note
                        + "* ([catalogue search](" + search + "))")
            else:
                line = ("- [**" + b["title"] + "**](" + search + ") - " + author
                        + " - *catalogue search*")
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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--refresh", action="store_true", help="re-resolve against Open Library")
    ap.add_argument("--check", action="store_true", help="fail on drift or a missing resolution")
    args = ap.parse_args()
    if args.refresh:
        refresh()
        return 0
    if args.check:
        new = build(write=False)
        current = read_text(PAGE)
        if new != current:
            print("FAIL: BOOKS.md is out of date; run: python scripts/build_books.py")
            return 1
        print("OK: BOOKS.md matches data/books.yaml and " + SOURCE)
        return 0
    build(write=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
