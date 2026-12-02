#!/usr/bin/env python3
"""Build the site navigation from docs/site_nav.json.

Writes, from the config and the pages themselves:

    _sidebar.md                 the root sidebar: a few short sections (Start, Domains,
                                Frameworks, ...) instead of one link per page
    _navbar.md                  the top bar: category menus, each a dropdown list of pages
    <folder>/_sidebar.md        nested sidebars for guides/, disciplines/, tools/,
                                ai-tooling/ and mitre/, each opening with the same
                                "Library" block of ways back
    hubs/README.md, hubs/*.md   the domain hubs: each lists its references with a one-line
                                summary and a reading time, then the learning paths, guides,
                                platform and developer reference pages and framework pages
                                that go with them
    assets/site-nav.json        the breadcrumb trail of every hand-written page, read by the
                                breadcrumb plugin in index.html
    index.html                  the docsify alias block (between the nav-aliases markers),
                                so a page in a folder without a sidebar of its own loads the
                                nearest one directly instead of 404ing on the missing files

Titles come from each page's H1. A reference's summary is its line in INDEX.md, or else
the first sentence of the page's opening paragraph. Reading time is the page's words
(code blocks, comments, script-written blocks, fold summaries and link targets left out)
at 230 words a minute, the same count the page's own header card shows
(scripts/build_doc_meta.py); a reference with more than three quarters of its words in
tables shows "Lookup page (N min end to end)", as its card does. A guide's time and level come from its own header table, as
on the homepage.

Rules the --check run enforces (CI, validate-data.yml):
  * the committed files match what this script writes;
  * every root reference (a root .md page that is not chrome, an about-the-repo page or a
    superseded stub) is in exactly one hub, and every hub entry exists;
  * every hand-written page is in a nav section: linked from a sidebar, the navbar or a
    hub, or from a folder landing page (a README.md that one of those links to) in its
    own folder. docs/site_nav.json "not_in_nav" lists the exceptions, each with a reason;
  * every hub lists at least one platform or developer reference page ("pages"), each an
    existing page under one of PAGE_FOLDERS;
  * INDEX.md links every hand-written folder landing page (a README.md below the root),
    so the A to Z index reaches every section of the library.

Usage:
    python scripts/build_site_nav.py            # write every file above
    python scripts/build_site_nav.py --check    # exit 1 on drift or a nav-coverage gap
    python scripts/build_site_nav.py --report   # link counts and clicks from the homepage
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import posixpath
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from repo_files import ROOT, read_text, tracked_files  # noqa: E402
import build_search_index as bsi  # noqa: E402  (title, summary and comment helpers)
import build_home_guides as bhg  # noqa: E402  (a guide's Time and Difficulty header)
import check_docsify_links as cdl  # noqa: E402  (link extraction, docsify routing)

CONFIG = "docs/site_nav.json"
INDEX_HTML = "index.html"
CRUMBS = "assets/site-nav.json"
HOMEPAGE = "HOME.md"
WPM = 230
GENERATED_BY = "written by scripts/build_site_nav.py from docs/site_nav.json; do not edit"
# Pages other generators own: not hand-written, so not held to the nav-coverage rule
# (each is reached through its family index, Explore and search).
GENERATED = ("mitre/", "techniques/", "detections/strategies/", "scores/", "navigator/index.md",
             "hubs/")
GENERATED_FILES = {"explore.md"}
# The folders a hub's "pages" (platform and developer reference pages) may come from.
PAGE_FOLDERS = ("platforms/", "languages/", "paradigms/", "frameworks/", "commands/", "formats/",
                "databases/", "operating-systems/", "ai-tooling/")
FRAMEWORKS_SECTION = "MITRE frameworks"
# Root pages that are not references (same set as build_stats.py, plus Explore).
ROOT_META = {
    "README.md", "HOME.md", "INDEX.md", "ABOUT_THE_DATA.md", "CHANGELOG.md",
    "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "SECURITY.md", "THIRD_PARTY_NOTICES.md",
    "explore.md",
}
ALIAS_RE = re.compile(r"(// nav-aliases:start[^\n]*\n)(.*?)(\n[ \t]*// nav-aliases:end)", re.S)


# ----------------------------------------------------------------------------- inputs


def load_config() -> dict:
    text = read_text(CONFIG)
    if text is None:
        raise SystemExit(CONFIG + ": not found")
    return json.loads(text)


def page_text(rel: str) -> str:
    text = read_text(rel)
    if text is None:
        raise SystemExit(rel + ": not found")
    return text


def file_of(target: str) -> str | None:
    """A nav target ('/', '/X.md', '/folder/', '/X.md?id=a') -> repo file, None if external."""
    if cdl.SCHEME_RE.match(target):
        return None
    path = target.split("?", 1)[0].split("#", 1)[0]
    if path == "/":
        return HOMEPAGE
    if path == "/navigator/":
        return "navigator/index.md"
    if path.endswith("/"):
        return path.lstrip("/") + "README.md"
    return path.lstrip("/")


def route(rel: str) -> str:
    """Repo file -> docsify route without '#/' (the form the breadcrumbs link to)."""
    return bsi.route_of(rel)


def is_stub(rel: str) -> bool:
    return bsi.STUB_MARK in (read_text(rel) or "")[:600]


def references(files: list[str]) -> list[str]:
    return sorted(f for f in files if f.endswith(".md") and "/" not in f and not f.startswith("_")
                  and f not in ROOT_META and not is_stub(f))


def hand_written(files: list[str]) -> list[str]:
    out = []
    for f in files:
        if not f.endswith(".md") or f.startswith(".github/") or f.startswith(GENERATED):
            continue
        if f in GENERATED_FILES or posixpath.basename(f).startswith("_"):
            continue
        out.append(f)
    return sorted(out)


def title(rel: str) -> str:
    return bsi.title_of(page_text(rel), rel)


def index_entries(rel: str = "INDEX.md") -> dict[str, tuple[str, str]]:
    """The (label, one-line description) of each page in a two-column link table (INDEX.md,
    or a folder landing page), keyed by repo path."""
    out = {}
    for line in (read_text(rel) or "").split("\n"):
        m = re.match(r"^\|\s*\[([^\]]+)\]\(([^)\s]+)\)\s*\|\s*(.+?)\s*\|\s*$", line)
        if m and not cdl.SCHEME_RE.match(m.group(2)):
            out[m.group(2).lstrip("/")] = (bsi.strip_inline(m.group(1)),
                                           bsi.strip_inline(m.group(3).replace("\\|", "|")))
    return out


def first_sentence(text: str) -> str:
    m = re.match(r"(.+?[.!?])(?:\s+[A-Z(\"]|$)", text)
    s = m.group(1) if m else text
    if len(s) > 240:
        s = s[:240].rsplit(" ", 1)[0].rstrip(",;:") + "..."
    return s


def landing_entries() -> dict[str, tuple[str, str]]:
    """The one-line description of each platform and developer reference page in its folder's
    landing table (platforms/README.md, commands/README.md, ...)."""
    out = {}
    for folder in PAGE_FOLDERS:
        out.update({k: v for k, v in index_entries(folder + "README.md").items() if k.startswith(folder)})
    return out


def summary(rel: str, descs: dict) -> str:
    if rel in descs and descs[rel][1]:
        return descs[rel][1]
    text = page_text(rel)
    return first_sentence(bsi.summary_of(text, bsi.title_of(text, rel)))


SCRIPT_BLOCK_RE = re.compile(r"<!--\s*([\w-]+):start\b.*?<!--\s*\1:end\s*-->", re.S)
LOCAL_ID_LINK_RE = re.compile(r" \(\[local\]\(/mitre/[^()\s]+\.md\)\)")


# The opening line of a fold that scripts/build_doc_meta.py wraps around a long appendix or
# table. Its summary ("Show this section ...") is a button label, not reading.
FOLD_OPEN_RE = re.compile(r'^<details class="tsw-fold"><summary>[^<>\n]*</summary>[ \t]*$', re.M)

# One row of the header card scripts/build_doc_meta.py writes: an HTML row whose label is a
# row header (<th scope="row">) and whose value is a Markdown paragraph between blank lines,
# so GitHub and docsify both render its links.
CARD_ROW_HTML_RE = re.compile(r'^<tr><th scope="row" align="left" valign="top">([^<>\n]+)</th><td>\n\n'
                              r'([^\n]*)\n\n</td></tr>$', re.M)


def card_rows(block: str) -> list[tuple[str, str]]:
    """(label, value) of every row in a header card block."""
    return CARD_ROW_HTML_RE.findall(block)


def words(text: str) -> list[str]:
    """The words a reader reads on the page, in order. Script-written blocks (the header
    card from build_doc_meta.py, the "Related pages" footer from build_crosslinks.py and
    the like), the "(local)" links after MITRE IDs, fold summaries, comments, code blocks
    and link targets are navigation, not reading, so they never move a reading time."""
    t = FOLD_OPEN_RE.sub(" ", LOCAL_ID_LINK_RE.sub("", SCRIPT_BLOCK_RE.sub(" ", text)))
    t = bsi.without_comments(t)
    t = re.sub(r"^\s*(```|~~~).*?^\s*\1[^\n]*$", " ", t, flags=re.S | re.M)
    t = re.sub(r"!\[([^\]]*)\]\([^)]*\)", " ", t)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"https?://\S+", " ", t)
    t = re.sub(r"<[^>\n]+>", " ", t)
    return re.findall(r"[A-Za-z0-9][\w'.-]*", t)


def word_count(text: str) -> int:
    return len(words(text))


# A reference with more than this share of its words in table rows (a catalogue, a matrix,
# a glossary) is a lookup page: it is looked up, not read through, so the hubs and its
# header card say so before giving the end-to-end time. Learning paths are always read.
LOOKUP_SHARE = 0.75


def table_words(text: str) -> int:
    """Words in the page's Markdown table rows, outside code and script-written blocks,
    counted the way word_count counts the whole page."""
    t = SCRIPT_BLOCK_RE.sub(" ", text)
    t = re.sub(r"^\s*(```|~~~).*?^\s*\1[^\n]*$", " ", t, flags=re.S | re.M)
    return word_count("\n".join(ln for ln in t.split("\n") if ln.lstrip().startswith("|")))


def is_lookup(rel: str, text: str) -> bool:
    n = word_count(text)
    return not rel.startswith("disciplines/") and n > 0 and table_words(text) / n > LOOKUP_SHARE


def reading_time(rel: str) -> str:
    text = page_text(rel)
    mins = str(max(1, round(word_count(text) / WPM))) + " min"
    return "Lookup page (" + mins + " end to end)" if is_lookup(rel, text) else mins


def cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ").strip()


def landing_order(landing: str, folder: str) -> list[str]:
    """The pages of `folder` (not its subfolders), in the order the landing page links
    them, then any it does not link, A to Z by title."""
    files = [f for f in tracked_files() if f.startswith(folder + "/") and f.endswith(".md")
             and "/" not in f[len(folder) + 1:] and not posixpath.basename(f).startswith("_")
             and f != landing]
    order = []
    for m in re.finditer(r"\]\((/[^)\s]+)\)", page_text(landing)):
        f = file_of(m.group(1))
        if f in files and f not in order:
            order.append(f)
    rest = sorted((f for f in files if f not in order), key=lambda f: title(f).lower())
    return order + rest


# ----------------------------------------------------------------------------- renderers


def md_link(label: str, target: str) -> str:
    return "[" + label.replace("[", "(").replace("]", ")") + "](" + target + ")"


def sidebar(name: str, sections: list[tuple[str, list[tuple[str, str]]]]) -> str:
    out = ["<!-- " + name + ": " + GENERATED_BY + " -->", ""]
    for i, (label, links) in enumerate(sections):
        if i:
            out += ["", "---", ""]
        out.append("- " + label)
        out += ["  - " + md_link(lab, tgt) for lab, tgt in links]
    return "\n".join(out) + "\n"


def hub_target(h: dict) -> str:
    return "/hubs/" + h["slug"] + ".md"


def root_sidebar(cfg: dict) -> str:
    sections = []
    for s in cfg["sections"]:
        if s.get("hubs"):
            sections.append((s["label"], [(h["title"], hub_target(h)) for h in cfg["hubs"]]))
        else:
            sections.append((s["label"], [tuple(x) for x in s["links"]]))
    return sidebar("_sidebar.md", sections)


def navbar_menu(cfg: dict, entry) -> tuple[str, str, list[tuple[str, str]]]:
    """A navbar entry -> (label, target, menu items). An entry is [label, target] (a plain
    link) or {"label", "path", "children": [[label, target], ...], "hubs": true|false}: a
    menu whose parent links to "path", listing the domain hubs first when "hubs" is set."""
    if isinstance(entry, list) and len(entry) == 2:
        return entry[0], entry[1], []
    if not isinstance(entry, dict) or not entry.get("label") or not entry.get("path"):
        raise SystemExit(CONFIG + ": navbar entry " + json.dumps(entry)[:80]
                         + " is not [label, target] or {label, path, children}")
    items = [(h["title"], hub_target(h)) for h in cfg["hubs"]] if entry.get("hubs") else []
    for child in entry.get("children", []):
        if not (isinstance(child, list) and len(child) == 2):
            raise SystemExit(CONFIG + ": navbar menu " + entry["label"] + ": item "
                             + json.dumps(child)[:80] + " is not [label, target]")
        items.append(tuple(child))
    return entry["label"], entry["path"], items


def navbar(cfg: dict) -> str:
    """The top bar. docsify shows a nested list as a dropdown menu under its parent link."""
    out = ["<!-- _navbar.md: " + GENERATED_BY + " -->", ""]
    for entry in cfg["navbar"]:
        lab, tgt, items = navbar_menu(cfg, entry)
        out.append("- " + md_link(lab, tgt))
        out += ["  - " + md_link(ilab, itgt) for ilab, itgt in items]
    return "\n".join(out) + "\n"


def frameworks_links(cfg: dict) -> list[tuple[str, str]]:
    for s in cfg["sections"]:
        if s["label"] == FRAMEWORKS_SECTION:
            return [tuple(x) for x in s["links"] if x[1] != "/explore.md"]
    raise SystemExit(CONFIG + ": no " + FRAMEWORKS_SECTION + " section")


def nested_sidebars(cfg: dict) -> dict[str, str]:
    header = ("Library", [tuple(x) for x in cfg["library_header"]])
    out = {}
    for n in cfg["nested"]:
        lead = [tuple(x) for x in n.get("lead", [])]
        if n.get("fixed") == FRAMEWORKS_SECTION:
            links = lead + frameworks_links(cfg)
        else:
            seen = {file_of(t) for _, t in lead} | {file_of(t) for _, t in header[1]}
            links = lead + [(title(f), "/" + f) for f in landing_order(n["landing"], n["folder"])
                            if f not in seen]
        sections = [header, (n["label"], links)]
        if n.get("sub"):
            s = n["sub"]
            sections.append((s["label"], [(title(f), "/" + f) for f in landing_order(s["landing"], s["folder"])]))
        out[n["folder"] + "/_sidebar.md"] = sidebar(n["folder"] + "/_sidebar.md", sections)
    return out


# The words a guide's Difficulty cell may open with, so the hub tables read as one scale.
# A qualifier may follow after a colon ("Advanced: decisions under pressure").
DIFFICULTY_LEVELS = ("Beginner", "Beginner to intermediate", "Intermediate",
                     "Intermediate to advanced", "Advanced")


def difficulty(guide: str, raw: str) -> str:
    text = bhg.plain(raw).strip()
    level = text.split(":", 1)[0].strip()
    if level not in DIFFICULTY_LEVELS:
        raise SystemExit("guides/" + guide + ".md: Difficulty '" + text + "' does not open with one of: "
                         + ", ".join(DIFFICULTY_LEVELS))
    return text


def hub_page(h: dict, descs: dict) -> str:
    docs = [d for g in h["groups"] for d in g["docs"]]
    out = ["<!-- hub:start (" + GENERATED_BY + ") -->", "",
           "# " + h["title"], "",
           "> " + h["summary"], "",
           "Part of the [domain hubs](/hubs/README.md). " + str(len(docs)) + " reference "
           + ("document" if len(docs) == 1 else "documents") + " in this domain; reading time "
           "is the page's words at " + str(WPM) + " words a minute.", ""]
    for g in h["groups"]:
        out += ["## " + g["heading"], "", "| Reference | What it covers | Reading time |", "|---|---|---|"]
        for d in g["docs"]:
            label = descs[d][0] if d in descs else title(d)
            out.append("| " + md_link(cell(label), "/" + d) + " | " + cell(summary(d, descs))
                       + " | " + reading_time(d) + " |")
        out.append("")
    if h.get("paths"):
        out += ["## Learning paths", ""]
        out += ["- " + md_link(title("disciplines/" + p + ".md"), "/disciplines/" + p + ".md") for p in h["paths"]]
        out.append("")
    if h.get("guides"):
        out += ["## How-to guides", "", "Time and difficulty are quoted in full from each guide's header table.", "",
                "| Guide | Time | Difficulty |", "|---|---|---|"]
        for g in h["guides"]:
            hd = bhg.header(g)
            out.append("| " + md_link(cell(hd["title"]), "/guides/" + g + ".md") + " | "
                       + cell(bhg.plain(hd["time"])) + " | " + cell(difficulty(g, hd["level"])) + " |")
        out.append("")
    if h.get("pages"):
        out += ["## Platforms and developer reference", "",
                "| Page | What it covers |", "|---|---|"]
        landing = landing_entries()
        for t in h["pages"]:
            d = file_of(t)
            label = descs[d][0] if d in descs else title(d)
            what = descs[d][1] if d in descs and descs[d][1] else summary(d, landing)
            out.append("| " + md_link(cell(label), t) + " | " + cell(what) + " |")
        out.append("")
    if h.get("see_also"):
        out += ["## See also", ""]
        out += ["- " + md_link(lab, tgt) for lab, tgt in h["see_also"]]
        out.append("")
    out += ["<!-- hub:end -->"]
    return "\n".join(out) + "\n"


def hubs_index(cfg: dict) -> str:
    out = ["<!-- hub:start (" + GENERATED_BY + ") -->", "",
           "# Domains", "",
           "> The reference documents, grouped by domain. Each domain page lists its references "
           "with a one-line summary and a reading time, then the learning paths, how-to guides, "
           "platform and developer reference pages and framework pages that go with them.", "",
           "| Domain | What it covers | References |", "|---|---|---|"]
    for h in cfg["hubs"]:
        n = sum(len(g["docs"]) for g in h["groups"])
        out.append("| " + md_link(h["title"], hub_target(h)) + " | " + cell(h["summary"]) + " | " + str(n) + " |")
    out += ["", "Every reference A to Z: the [reference index](/INDEX.md). The framework objects that have a "
            "page, in one filterable table: [Explore](/explore.md).", "", "<!-- hub:end -->"]
    return "\n".join(out) + "\n"


def crumbs(cfg: dict, nav_pages: set[str]) -> str:
    """Breadcrumb parents of each hand-written page in the nav: its hub for a reference,
    else the landing pages of the folders it sits in."""
    hub_of = {}
    for h in cfg["hubs"]:
        for g in h["groups"]:
            for d in g["docs"]:
                hub_of[d] = (h["title"], route("hubs/" + h["slug"] + ".md"))
    parents = sorted(cfg["crumb_parents"].items(), key=lambda kv: len(kv[0]))
    pages = {}
    for rel in sorted(nav_pages):
        if rel == HOMEPAGE:
            continue
        chain = []
        if rel in hub_of:
            chain.append(list(hub_of[rel]))
        for prefix, (label, target) in parents:
            f = file_of(target)
            if rel.startswith(prefix) and f != rel:
                chain.append([label, route(f)])
        pages[rel] = chain
    return json.dumps({"_about": "Breadcrumb parents per page, " + GENERATED_BY, "pages": pages},
                      indent=0, sort_keys=True, ensure_ascii=False).replace("\n", "") + "\n"


def alias_block(cfg: dict, indent: str) -> str:
    nested = [n["folder"] for n in cfg["nested"]]
    deep = [f for f in nested if f in ("mitre", "ai-tooling")]
    lines = [
        "// navigator/ ships index.md, not README.md; without this, /navigator/ 404s",
        "'/navigator/': '/navigator/index',",
        "// A folder without a sidebar of its own uses the nearest one, without first",
        "// requesting (and 404ing on) the missing _sidebar.md and _navbar.md files",
    ]
    for f in deep:
        lines.append("'/" + f + "/.+/_sidebar.md': '/" + f + "/_sidebar.md',")
    lines.append("'/(?!" + "|".join(f + "/" for f in nested) + ").+/_sidebar.md': '/_sidebar.md',")
    lines.append("'/.+/_navbar.md': '/_navbar.md'")
    return "\n".join(indent + x for x in lines)


def with_aliases(html: str, cfg: dict) -> str:
    m = ALIAS_RE.search(html)
    if not m:
        raise SystemExit(INDEX_HTML + ": no '// nav-aliases:start' ... '// nav-aliases:end' block")
    indent = re.match(r"[ \t]*", m.group(2)).group(0) if m.group(2) else "        "
    return html[:m.start(2)] + alias_block(cfg, indent) + html[m.end(2):]


HOME_RE = re.compile(r"(<!-- domains:start[^>]*-->\n)(.*?)(<!-- domains:end -->)", re.S)
SECTIONS_RE = re.compile(r"(<!-- sections:start[^>]*-->\n)(.*?)(<!-- sections:end -->)", re.S)


def html_esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def hash_route(target: str) -> str:
    """'/X.md' -> '#/X' (raw-HTML hrefs on HOME.md use the hash form, no .md)."""
    f = file_of(target)
    return "#/" + route(f)


def hash_route_q(target: str) -> str:
    """hash_route, but keeps the query ('/X.md?kind=era' -> '#/X?kind=era')."""
    h = hash_route(target)
    if "?" in target:
        h += "?" + target.split("?", 1)[1]
    return h


def with_home_domains(text: str, cfg: dict) -> str:
    m = HOME_RE.search(text)
    if not m:
        raise SystemExit(HOMEPAGE + ": no '<!-- domains:start ... -->' ... '<!-- domains:end -->' block")
    rows = ['<div class="tsw-domains">']
    for h in cfg["hubs"]:
        links = ['<a class="tsw-domain-t" href="' + hash_route(hub_target(h)) + '">' + html_esc(h["title"]) + "</a>"]
        links += ['<a href="' + hash_route(t) + '">' + html_esc(lab) + "</a>" for lab, t in h.get("home", [])]
        rows.append('  <div class="tsw-domain">' + " ".join(links) + "</div>")
    rows.append("</div>")
    return text[:m.start(2)] + "\n".join(rows) + "\n" + text[m.end(2):]


def with_home_sections(text: str, cfg: dict) -> str:
    """The "Browse the whole library" card grid on HOME.md: one card per top-level navbar
    section except Start, each with the blurb and the entry links held in site_nav.json beside
    that section. Keeps the cards in step with the menu and every linked entry reachable."""
    m = SECTIONS_RE.search(text)
    if not m:
        raise SystemExit(HOMEPAGE + ": no '<!-- sections:start ... -->' ... '<!-- sections:end -->' block")
    rows = ['<div class="tsw-sections">']
    for e in cfg["navbar"]:
        if e["label"] == "Start":
            continue
        card = e.get("card")
        if not card or not card.get("blurb"):
            raise SystemExit(CONFIG + ": navbar section " + e["label"]
                             + " needs a 'card' with a 'blurb' (and 'links') for the HOME map")
        inner = ['<a class="tsw-section-t" href="' + hash_route_q(e["path"]) + '">' + html_esc(e["label"]) + "</a>",
                 '<span class="tsw-section-d">' + html_esc(card["blurb"]) + "</span>"]
        las = ['<a href="' + hash_route_q(t) + '">' + html_esc(lab) + "</a>" for lab, t in card.get("links", [])]
        if las:
            inner.append('<span class="tsw-section-links">' + " ".join(las) + "</span>")
        rows.append('  <div class="tsw-section">' + " ".join(inner) + "</div>")
    rows.append("</div>")
    return text[:m.start(2)] + "\n".join(rows) + "\n" + text[m.end(2):]


# ----------------------------------------------------------------------------- platform band

PLATFORM_NAV = "docs/platform-nav.json"
BAND_RE = re.compile(r"(<!-- platform-band:start[^>]*-->\n)(.*?)(\n[ \t]*<!-- platform-band:end -->)", re.S)
# Every address the band shows must be https and on one of these hosts; a github.com
# path must be under /TeamStarWolf. The same rule is applied by every TeamStarWolf site,
# since each copy of the band is refreshed from a file another site publishes.
BAND_HOSTS = {"teamstarwolf.com", "library.teamstarwolf.com", "teamstarwolf.github.io", "github.com"}
BAND_MAX = 14            # entries in any non-Bookmarks menu
BAND_MAX_BOOKMARKS = 16  # entries in a Bookmarks list (category, subsection or leaf list)
BAND_EXT_MAX = 512       # longest allowed external-leaf address, in characters


def load_platform_nav() -> dict:
    return json.loads(read_text(PLATFORM_NAV))


def band_href_bad(href: str) -> str | None:
    """None if the address is allowed in the band, else why it is rejected. Besides the
    host allow-list this blocks the traversal and host-spoofing tricks a canonical-name
    check does not see: '.'/'..' path segments (plain or percent-encoded), a backslash,
    an explicit port, a look-alike host suffix, a userinfo host, and a scheme-relative
    address (which has no https:// scheme and is rejected on that alone)."""
    if not isinstance(href, str):
        return "not a string"
    if not href.startswith("https://"):
        return "not https"
    if "\\" in href or "%5c" in href.lower():
        return "backslash in address"
    u = urllib.parse.urlsplit(href)
    if "@" in u.netloc:
        return "userinfo in authority"
    try:
        port = u.port
    except ValueError:
        return "bad port"
    if port is not None:
        return "explicit port"
    host = (u.hostname or "").lower()
    if host not in BAND_HOSTS:
        return "host not allow-listed: " + (host or "(none)")
    for seg in u.path.split("/"):
        if seg.lower().replace("%2e", ".") in (".", ".."):
            return "'" + (seg or "/") + "' path segment"
    if host == "github.com" and not (u.path == "/TeamStarWolf" or u.path.startswith("/TeamStarWolf/")):
        return "github.com path not under /TeamStarWolf"
    return None


def band_external_href_bad(href: str) -> str | None:
    """None if `href` is allowed on a Bookmarks external leaf, else why. This is the only
    place an address off the four internal hosts is allowed, so the rule is strict and runs
    on the raw string (stacks parse URLs differently): https only; no userinfo, port,
    backslash, whitespace or control character; no '.'/'..' path segment (plain or %2e) and
    no %2f/%5c in the path; an ASCII DNS host with at least one dot and no IP literal,
    single-label host or punycode; at most BAND_EXT_MAX characters; and it must NOT be an
    address the internal rule would accept (an internal address wearing the flag is rejected,
    so the four-host rule stays the only way onto an internal host)."""
    if not isinstance(href, str) or not href:
        return "empty address"
    if len(href) > BAND_EXT_MAX:
        return "longer than " + str(BAND_EXT_MAX) + " characters"
    if not href.startswith("https://"):
        return "not https"
    # Reject any character above 0x7e (a \uXXXX escape in the ASCII file can still parse to a
    # non-ASCII character), plus whitespace and control characters, on the parsed string.
    if any(ord(c) <= 0x20 or ord(c) >= 0x7f for c in href):
        return "non-ASCII, whitespace or control character"
    low = href.lower()
    if "\\" in href or "%5c" in low:
        return "backslash in address"
    u = urllib.parse.urlsplit(href)
    if "@" in u.netloc:
        return "userinfo in authority"
    try:
        port = u.port
    except ValueError:
        return "bad port"
    if port is not None:
        return "explicit port"
    host = u.hostname or ""
    if not host:
        return "no host"
    if not host.isascii():
        return "non-ASCII host"
    if ":" in host or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return "IP literal host"
    # Validate every DNS label: no empty label (a leading, trailing or double dot), no label
    # that starts or ends with a hyphen, no punycode, nothing outside an ASCII DNS name.
    labels = host.split(".")
    if len(labels) < 2:
        return "single-label host (needs a dot)"
    for lab in labels:
        if lab == "":
            return "empty label in host (leading, trailing or double dot)"
        if lab[0] == "-" or lab[-1] == "-":
            return "host label starts or ends with a hyphen"
        if lab.startswith("xn--"):
            return "punycode host"
        if not re.fullmatch(r"[a-z0-9-]+", lab):
            return "host label outside an ASCII DNS name"
    # A browser reads non-dotted-quad numeric/hex forms as an IP (127.1, 1.2.3, 0x7f.0.0.1,
    # 1.2.3.0x7f). A real DNS name never ends in an all-digit or 0x label.
    if re.fullmatch(r"\d+", labels[-1]) or labels[-1][:2] == "0x":
        return "host a browser reads as an IP address (numeric or 0x last label)"
    path_low = u.path.lower()
    if "%2f" in path_low or "%5c" in path_low:
        return "encoded slash or backslash in path"
    for seg in u.path.split("/"):
        if seg.lower().replace("%2e", ".") in (".", ".."):
            return "'" + (seg or "/") + "' path segment"
    if band_href_bad(href) is None:
        return "internal address wearing the external flag"
    return None


def band_bytes_bad(raw: bytes) -> str | None:
    """None if the raw file is a byte-identical-safe copy (pure ASCII, LF endings),
    else why. Every site keeps a byte-identical copy, so a non-ASCII label or a CRLF
    checkout would break a byte comparison with the published file."""
    if not raw.isascii():
        return "not pure ASCII"
    if b"\r\n" in raw:
        return "CRLF line endings (must be LF)"
    return None


def _band_route(p: str) -> str:
    p = p.split("?", 1)[0].split("#", 1)[0].strip("/")
    return p[:-3] if p.endswith(".md") else p


def platform_band_problems(pnav: dict) -> list[str]:
    out = []

    try:
        bad = band_bytes_bad(open(os.path.join(ROOT, PLATFORM_NAV), "rb").read())
        if bad:
            out.append(PLATFORM_NAV + ": " + bad)
    except OSError:
        out.append(PLATFORM_NAV + ": cannot read the file")

    def check_node(node, where: str, depth: int, is_tree: bool, in_bookmarks: bool) -> None:
        if not isinstance(node, dict):
            out.append(PLATFORM_NAV + ": " + where + " is not an object")
            return
        label = node.get("label")
        if not isinstance(label, str) or not label:
            out.append(PLATFORM_NAV + ": " + where + " has no label")
            label = where
        href = node.get("href")
        menu = node.get("menu")
        external = node.get("external") is True
        if not isinstance(href, str) or not href:
            out.append(PLATFORM_NAV + ": " + label + " has no href")
        elif external:
            # external leaves are allowed only inside Bookmarks, only on a leaf, and only
            # under the dedicated rule; an internal address wearing the flag is rejected.
            if not in_bookmarks:
                out.append(PLATFORM_NAV + ": " + label + ": external flag outside Bookmarks")
            if menu is not None:
                out.append(PLATFORM_NAV + ": " + label + ": external entry has children")
            bad = band_external_href_bad(href)
            if bad:
                out.append(PLATFORM_NAV + ": " + label + ": external " + bad + " (" + href + ")")
        else:
            bad = band_href_bad(href)
            if bad:
                out.append(PLATFORM_NAV + ": " + label + ": " + bad + " (" + href + ")")
        if menu is None:
            return
        # A tree item - one whose menu holds sub-menus, like Library, the Hub or Bookmarks -
        # may nest item > category > subsection (a menu on each); a flat item is one level. A
        # menu deeper than the item's kind allows is too deep. (External leaves stay
        # Bookmarks-only, below, keyed to the id, not to the tree shape.)
        max_menu_depth = 2 if is_tree else 0
        if depth > max_menu_depth:
            out.append(PLATFORM_NAV + ": " + label + " nests a menu too deep"
                       + (" (Bookmarks: two levels)" if in_bookmarks else " (one level only)"))
        elif not isinstance(menu, list):
            out.append(PLATFORM_NAV + ": " + label + " menu is not a list")
        else:
            cap = BAND_MAX_BOOKMARKS if is_tree else BAND_MAX
            if len(menu) > cap:
                out.append(PLATFORM_NAV + ": menu '" + label + "' has " + str(len(menu))
                           + " entries (max " + str(cap) + ")")
            for i, s in enumerate(menu):
                check_node(s, label + "[" + str(i) + "]", depth + 1, is_tree, in_bookmarks)

    hhref = (pnav.get("home") or {}).get("href")
    if isinstance(hhref, str) and hhref and band_href_bad(hhref):
        out.append(PLATFORM_NAV + ": home: " + band_href_bad(hhref) + " (" + hhref + ")")

    items = pnav.get("items", [])
    for key, n in collections.Counter(it.get("id") for it in items if isinstance(it, dict)).items():
        if key is not None and n > 1:
            out.append(PLATFORM_NAV + ": item id '" + str(key) + "' is used " + str(n) + " times")
    for idx, it in enumerate(items):
        tmenu = it.get("menu") if isinstance(it, dict) else None
        is_tree = isinstance(tmenu, list) and any(isinstance(s, dict) and s.get("menu") for s in tmenu)
        check_node(it, "item[" + str(idx) + "]", 0, is_tree,
                   isinstance(it, dict) and it.get("id") == "bookmarks")

    # Every Library-menu entry must point at a route the library's navigation has: a stale menu
    # entry is an error. The coverage is one-way: from menu version 9 the front site generates the
    # bar's Library menu from a pinned snapshot of _navbar.md, so a newly added navbar category
    # reaches the menu one snapshot later. A navbar category the menu file does not list yet is a
    # note, not a failure. (Labels differ from the navbar's by design, so match on routes.)
    lib = next((it for it in items if isinstance(it, dict) and it.get("id") == "library"), None)
    if lib is not None:
        top, every = [], set()
        for entry in load_config().get("navbar", []):
            if isinstance(entry, dict):
                label, path = entry.get("label"), entry.get("path", "")
                children = [c[1] for c in entry.get("children", []) if isinstance(c, list) and len(c) > 1]
            else:
                label, path, children = (entry[0] if entry else None), (entry[1] if len(entry) > 1 else ""), []
            for p in [path, *children]:
                if isinstance(p, str) and p.startswith("/"):
                    every.add(_band_route(p))
            if isinstance(path, str) and path.startswith("/") and path != "/":
                top.append((label, _band_route(path)))
        lib_routes = {_band_route(e["href"].split("#/", 1)[1]) for e in lib.get("menu", [])
                      if isinstance(e, dict) and isinstance(e.get("href"), str) and "#/" in e["href"]}
        for label, route in top:
            if route and route not in lib_routes:
                print(PLATFORM_NAV + ": NOTE the Library menu does not list the navbar category "
                      + repr(label) + " yet; it reaches the shared bar at the next snapshot of _navbar.md")
        for e in lib.get("menu", []):
            if isinstance(e, dict) and isinstance(e.get("href"), str) and "#/" in e["href"]:
                route = _band_route(e["href"].split("#/", 1)[1])
                if route and route not in every:
                    out.append(PLATFORM_NAV + ": Library entry " + repr(e.get("label"))
                               + " target '" + route + "' is not in the library navbar")
    return out


def _band_z_index(html: str, selector: str) -> int | None:
    """The z-index declared on the rule whose selector is exactly `selector` (the selector
    then optional whitespace then '{'), or None. `#tsw-theme` matches the base rule, not
    `#tsw-theme:hover` or `#tsw-theme svg`, because those put a ':' or ' svg' before the brace."""
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", html)
    if not m:
        return None
    z = re.search(r"z-index:\s*(\d+)", m.group(1))
    return int(z.group(1)) if z else None


def band_overlay_problems(html: str) -> list[str]:
    """On the phone layout the open band must sit above the library's own fixed header buttons
    (the docsify sidebar-toggle, #tsw-theme and the search button, all z-index 30); otherwise
    those buttons cover the top rows - Home included - and a tap lands on the button, not the
    menu. Assert the open band declares a z-index that clears #tsw-theme (read from the same
    file) and the 30 the sidebar-toggle uses."""
    out = []
    open_z = _band_z_index(html, ".tsw-bar.tsw-bar--open")
    theme_z = _band_z_index(html, "#tsw-theme")
    if open_z is None:
        out.append(INDEX_HTML + ": .tsw-bar.tsw-bar--open has no z-index; the open band must rise "
                   "above the fixed sidebar-toggle / #tsw-theme / search buttons (z-index 30) on phones")
    else:
        floor = max(30, theme_z or 0)
        if open_z <= floor:
            out.append(INDEX_HTML + ": open-band z-index " + str(open_z) + " does not clear the fixed "
                       "header buttons (z-index " + str(floor) + "); the top rows would be covered at phone width")
    return out


def _band_entry(e: dict, out: list, indent: str) -> None:
    """Render one menu entry. A group (an entry carrying its own menu) is a link plus a
    caret plus a side fly-out holding its own entries, rendered the same way at every depth,
    so a Bookmarks category and a subsection are built alike. A plain leaf is a lone link; an
    external leaf adds the --ext class, target/rel, a silent arrow marker and a visually
    hidden "opens in a new tab" note so its accessible name ends with it. Pending entries are
    dropped by the caller."""
    sub = [s for s in e.get("menu", []) if "pending" not in s]
    if sub:
        out.append(indent + '<div class="tsw-bar__group">')
        out.append(indent + '  <a class="tsw-bar__mlink tsw-bar__mlink--parent" href="'
                   + html_esc(e["href"]) + '">' + html_esc(e["label"]) + "</a>")
        out.append(indent + '  <button class="tsw-bar__caret" type="button" aria-expanded="false"'
                   ' aria-label="' + html_esc(e["label"]) + ' submenu">'
                   '<span class="tsw-bar__chev tsw-bar__chev--right" aria-hidden="true"></span></button>')
        out.append(indent + '  <div class="tsw-bar__flyout">')
        for s in sub:
            _band_entry(s, out, indent + "    ")
        out.append(indent + "  </div>")
        out.append(indent + "</div>")
    elif e.get("external") is True:
        out.append(indent + '<a class="tsw-bar__mlink tsw-bar__mlink--ext" href="' + html_esc(e["href"])
                   + '" target="_blank" rel="noopener noreferrer">' + html_esc(e["label"])
                   + '<span class="tsw-bar__ext" aria-hidden="true"></span>'
                   + '<span class="tsw-bar__sr"> (opens in a new tab on an external site)</span></a>')
    else:
        out.append(indent + '<a class="tsw-bar__mlink" href="' + html_esc(e["href"])
                   + '">' + html_esc(e["label"]) + "</a>")


def platform_band(pnav: dict) -> str:
    """The band markup: one <li> per top-level item. An item that carries a menu is a real
    link plus a toggle button and a dropdown panel, each menu entry rendered by _band_entry,
    which recurses for the two Bookmarks levels. An item with no menu - no 'menu' key, an
    empty one, or one whose only entries are pending - renders as a plain link: the extra
    'tsw-bar__item--plain' class, no toggle, no panel, no aria-expanded. The behaviour script
    wires such an item as a plain link that opens nothing but closes any open menu on hover or
    focus. An entry with a 'pending' note (agreed but its address does not work yet) is not
    rendered."""
    # A div with role="navigation", not a <nav>: docsify's loadNavbar hijacks the first
    # <nav> in the body (it renders the library's category bar into it), which would wipe
    # the band. role="navigation" + aria-label is the same landmark to assistive tech.
    out = ['  <div class="tsw-bar" role="navigation" aria-label="TeamStarWolf platform">',
           '    <ul class="tsw-bar__list">']
    for it in pnav["items"]:
        menu = [e for e in it.get("menu", []) if "pending" not in e]
        li_class = "tsw-bar__item" if menu else "tsw-bar__item tsw-bar__item--plain"
        out.append('      <li class="' + li_class + '">')
        if it.get("id") == "home":
            # The Home item renders the brand mark - the shared #tsw-wolf insignia - in place of
            # a text label: a home link whose accessible name is "TeamStarWolf home", holding a
            # labelled svg (role img, its own title) that points at the symbol defined on the page.
            out.append('        <a class="tsw-bar__link tsw-bar__link--home" href="'
                       + html_esc(it["href"]) + '" aria-label="TeamStarWolf home">'
                       '<svg class="tsw-mark" viewBox="0 0 1181 633" role="img"'
                       ' aria-label="TeamStarWolf wolf insignia">'
                       '<title>TeamStarWolf wolf insignia</title><use href="#tsw-wolf"></use></svg></a>')
        else:
            out.append('        <a class="tsw-bar__link" href="' + html_esc(it["href"]) + '">'
                       + html_esc(it["label"]) + "</a>")
        if menu:
            out.append('        <button class="tsw-bar__toggle" type="button" aria-expanded="false"'
                       ' aria-label="' + html_esc(it["label"]) + ' menu">'
                       '<span class="tsw-bar__chev" aria-hidden="true"></span></button>')
            out.append('        <div class="tsw-bar__panel">')
            for e in menu:
                _band_entry(e, out, "          ")
            out.append("        </div>")
        out.append("      </li>")
    out.append("    </ul>")
    out.append("  </div>")
    return "\n".join(out)


def with_platform_band(html: str, pnav: dict) -> str:
    m = BAND_RE.search(html)
    if not m:
        raise SystemExit(INDEX_HTML + ": no '<!-- platform-band:start -->' ... "
                         "'<!-- platform-band:end -->' block")
    return html[:m.start(2)] + platform_band(pnav) + html[m.end(2):]


def band_symbol_problems(html: str, pnav: dict) -> list[str]:
    """The Home mark points at the shared #tsw-wolf insignia symbol, which must be defined on
    every page that carries the bar. If the generated band references the symbol, the page has
    to define it, or the mark renders empty."""
    if 'href="#tsw-wolf"' in platform_band(pnav) and 'id="tsw-wolf"' not in html:
        return [INDEX_HTML + ': the Home mark references #tsw-wolf but no <symbol id="tsw-wolf">'
                ' is defined on the page']
    return []


def band_self_test() -> int:
    """Planted cases for the band's address allow-list, cap and pending rule."""
    reject = {
        "http://teamstarwolf.com/": "not https",                               # non-https
        "//evil.example/x": "not https",                                       # scheme-relative
        "https://teamstarwolf.com:8443/": "explicit port",                     # explicit port
        "https://teamstarwolf.com.evil.example/": "host not allow-listed",     # look-alike suffix
        "https://teamstarwolf.com@evil.example/": "userinfo",                  # userinfo trick
        "https://evil.example/x": "host not allow-listed",                     # bad host
        "https://github.com/TeamStarWolf/../evil": "path segment",             # plain ..
        "https://github.com/TeamStarWolf/%2e%2e/evil": "path segment",         # %2e%2e
        "https://github.com/TeamStarWolf/%2E%2E/evil": "path segment",         # %2E%2E
        "https://github.com/TeamStarWolf/./evil": "path segment",              # single .
        "https://github.com/TeamStarWolf\\evil": "backslash",                  # backslash
        "https://github.com/TeamStarWolf/" "a%5cb": "backslash",               # percent-encoded backslash (literal split so the own-repos gate ignores it)
        "https://github.com/TeamStarWolfX/evil": "not under /TeamStarWolf",    # look-alike org prefix
        "https://user:pw@teamstarwolf.com/": "userinfo",                       # userinfo on an allowed host
    }
    for href, why in reject.items():
        bad = band_href_bad(href)
        assert bad and why in bad, (href, bad)
    for href in ("https://teamstarwolf.com/", "https://library.teamstarwolf.com/#/INDEX",
                 "https://teamstarwolf.github.io/intelligence-hub/#/kev", "https://github.com/TeamStarWolf",
                 "https://github.com/TeamStarWolf/cybersecurity-resources/blob/main/LINKS.md#%EF%B8%8F-offensive--tooling"):
        assert band_href_bad(href) is None, (href, band_href_bad(href))
    base = {"home": {"href": "https://teamstarwolf.com/"}}
    big = {**base, "items": [{"id": "x", "label": "X", "href": "https://teamstarwolf.com/",
                              "menu": [{"label": str(i), "href": "https://teamstarwolf.com/"} for i in range(15)]}]}
    assert any("max " in p for p in platform_band_problems(big)), "14-entry cap not enforced"
    pend = {**base, "items": [{"id": "x", "label": "X", "href": "https://teamstarwolf.com/", "menu": [
        {"label": "Live", "href": "https://teamstarwolf.com/a"},
        {"label": "Later", "href": "https://teamstarwolf.com/b", "pending": "x"}]}]}
    m = platform_band(pend)
    assert ">Live</a>" in m and ">Later</a>" not in m, "a pending entry was rendered"
    # The pending-filter case above is a fixture, not the real file, so it keeps testing the
    # filter even once the shipped file has no pending entry.
    # A top-level item with no menu, and one with an empty menu, both render as a plain link:
    # the --plain class, a link, and no toggle/panel/aria-expanded; and both pass the nesting,
    # list and cap checks (an item with no menu must pass them).
    for nomenu in ({"id": "x", "label": "X", "href": "https://teamstarwolf.com/"},
                   {"id": "x", "label": "X", "href": "https://teamstarwolf.com/", "menu": []}):
        fx = {**base, "items": [nomenu]}
        assert not any("X" in p for p in platform_band_problems(fx)), \
            ("a menu-less top item must pass the checks", platform_band_problems(fx))
        mk = platform_band(fx)
        assert "tsw-bar__item--plain" in mk, "a menu-less top item is not marked as a plain link"
        assert ">X</a>" in mk, "the plain link's label is missing"
        assert "tsw-bar__toggle" not in mk and "tsw-bar__panel" not in mk, "a plain link must have no toggle or panel"
        assert "aria-expanded" not in mk, "a plain link must have no aria-expanded"
    # The Home item renders the brand mark, not a text label, and references the shared symbol;
    # it stays a menu-less plain item, so the behaviour script treats it as a plain link. This
    # fails if Home falls back to a label or the insignia use is missing.
    hm = platform_band({**base, "items": [{"id": "home", "label": "Home", "href": "https://teamstarwolf.com/"}]})
    assert "tsw-bar__item--plain" in hm, "Home must stay a menu-less plain item"
    assert 'class="tsw-bar__link tsw-bar__link--home"' in hm, "Home missing the home-link class"
    assert 'aria-label="TeamStarWolf home"' in hm, "Home link missing its accessible name"
    assert 'class="tsw-mark"' in hm and 'href="#tsw-wolf"' in hm, "Home does not render the wolf mark"
    assert ('role="img"' in hm and 'aria-label="TeamStarWolf wolf insignia"' in hm
            and "<title>TeamStarWolf wolf insignia</title>" in hm), "insignia role/label/title missing"
    assert ">Home</a>" not in hm, "Home fell back to a text label"
    assert "tsw-bar__toggle" not in hm and "aria-expanded" not in hm, "the Home mark must have no disclosure"
    hpnav = {**base, "items": [{"id": "home", "label": "Home", "href": "https://teamstarwolf.com/"}]}
    assert band_symbol_problems('<svg class="tsw-defs"><symbol id="tsw-wolf"></symbol></svg>', hpnav) == [], \
        "a page that defines the symbol should pass"
    assert any("#tsw-wolf" in p for p in band_symbol_problems("<html>no symbol here</html>", hpnav)), \
        "a missing insignia symbol was not caught"
    # an item whose only menu entry is pending collapses to a plain link (nothing left to show)
    allpending = {**base, "items": [{"id": "home", "label": "Home", "href": "https://teamstarwolf.com/",
        "menu": [{"label": "Later", "href": "https://teamstarwolf.com/x", "pending": "x"}]}]}
    assert "tsw-bar__item--plain" in platform_band(allpending), "an all-pending menu should collapse to a plain link"
    # file bytes: ASCII with LF
    assert band_bytes_bad(b"plain ascii\n") is None
    assert "ASCII" in (band_bytes_bad("café".encode("utf-8")) or ""), "non-ASCII not caught"
    assert "CRLF" in (band_bytes_bad(b"a\r\nb") or ""), "CRLF not caught"
    # structure: duplicate id, missing label, null href, nesting too deep
    dup = {**base, "items": [{"id": "x", "label": "A", "href": "https://teamstarwolf.com/"},
                             {"id": "x", "label": "B", "href": "https://teamstarwolf.com/"}]}
    assert any("item id 'x' is used" in p for p in platform_band_problems(dup)), "duplicate id not caught"
    assert any("has no label" in p for p in
               platform_band_problems({**base, "items": [{"id": "x", "href": "https://teamstarwolf.com/"}]})), "missing label"
    assert any("has no href" in p for p in
               platform_band_problems({**base, "items": [{"id": "x", "label": "X", "href": None}]})), "null href"
    # Three levels of folders is too deep even for a tree item (a tree may nest two:
    # item > category > subsection > links). x > L1 > L2 > L3 > L4 puts a menu at depth 3.
    deep = {**base, "items": [{"id": "x", "label": "X", "href": "https://teamstarwolf.com/", "menu": [
        {"label": "L1", "href": "https://teamstarwolf.com/", "menu": [
            {"label": "L2", "href": "https://teamstarwolf.com/", "menu": [
                {"label": "L3", "href": "https://teamstarwolf.com/", "menu": [
                    {"label": "L4", "href": "https://teamstarwolf.com/"}]}]}]}]}]}
    assert any("too deep" in p for p in platform_band_problems(deep)), "deep nesting not caught"
    # A two-level tree on a non-Bookmarks item (the Library/Hub shape) is allowed by shape, not
    # keyed to the bookmarks id: item > folder > links passes.
    twotree = {**base, "items": [{"id": "x", "label": "X", "href": "https://teamstarwolf.com/",
        "menu": [{"label": "Folder", "href": "https://teamstarwolf.com/", "menu": [
            {"label": "Leaf", "href": "https://teamstarwolf.com/"}]}]}]}
    assert not any("too deep" in p for p in platform_band_problems(twotree)), \
        ("a two-level non-Bookmarks tree wrongly flagged by shape", platform_band_problems(twotree))
    # Library target must exist in the navbar (reverse check)
    libtest = {**base, "items": [{"id": "library", "label": "Library", "href": "https://library.teamstarwolf.com/",
               "menu": [{"label": "Bogus", "href": "https://library.teamstarwolf.com/#/NOT_A_REAL_ROUTE_XYZ"}]}]}
    assert any("is not in the library navbar" in p for p in platform_band_problems(libtest)), "reverse Library check"
    # Forward check (one-way): a navbar category the menu file does not list yet is a note, not a
    # failure. The menu here lists one real navbar route (so the reverse check passes), covering
    # none of the other navbar categories; those must not produce a failure.
    libfwd = {**base, "items": [{"id": "library", "label": "Library", "href": "https://library.teamstarwolf.com/",
              "menu": [{"label": "Guides", "href": "https://library.teamstarwolf.com/#/guides/README"}]}]}
    fwd_probs = platform_band_problems(libfwd)
    assert not any("navbar category" in p for p in fwd_probs), \
        ("an uncovered navbar category must be a note, not a failure", fwd_probs)
    assert not any("is not in the library navbar" in p for p in fwd_probs), \
        ("a real navbar route wrongly flagged as stale", fwd_probs)

    # ---- external-leaf address rule (band_external_href_bad) ----
    for ok in ("https://nvd.nist.gov/", "https://attack.mitre.org/", "https://owasp.org/www-project-top-ten/"):
        assert band_external_href_bad(ok) is None, (ok, band_external_href_bad(ok))
    ext_reject = {
        "https://nvd.nist.gov/a/..?x=1": "path segment",                 # .. after cutting the query
        "https://nvd.nist.gov:8443/": "explicit port",                   # explicit port
        "https://u@nvd.nist.gov/": "userinfo",                           # userinfo
        "https://1.2.3.4/": "IP literal",                                # IPv4 literal
        "https://[2001:db8::1]/": "IP literal",                          # IPv6 literal
        "https://xn--d1acj3b.xn--p1ai/": "punycode",                     # punycode host
        "https://localhost/x": "single-label",                           # no dot in host
        "http://nvd.nist.gov/": "not https",                             # non-https
        "https://nvd.nist.gov/a%2fb": "encoded slash",                   # %2f in path
        "https://nvd.nist.gov/a" "\\b": "backslash",                     # backslash (literal split so no stray escape)
        "https://1.2.3.0x7f/": "browser reads as an IP",                 # hex last label (0x7f == 127)
        "https://127.1/": "browser reads as an IP",                      # short-form IPv4
        "https://1.2.3/": "browser reads as an IP",                      # three-part IPv4
        "https://0x7f.0.0.1/": "browser reads as an IP",                 # 0x first label, numeric last
        "https://nvd.nist.gov./": "empty label",                         # trailing dot
        "https://nvd..nist.gov/": "empty label",                         # double dot
        "https://-nvd.nist.gov/": "hyphen",                              # label starts with a hyphen
        "https://nvd-.nist.gov/": "hyphen",                              # label ends with a hyphen
        "https://nvd.nist.gov/café": "non-ASCII",                   # non-ASCII in the parsed address
        "https://github.com/TeamStarWolf/cybersecurity-resources": "internal address wearing the external flag",  # on an internal host
    }
    for href, why in ext_reject.items():
        bad = band_external_href_bad(href)
        assert bad and why in bad, (href, bad)

    # ---- external-flag placement, Bookmarks nesting and caps in platform_band_problems ----
    def bm(menu):  # a Bookmarks item wrapping the given menu
        return {**base, "items": [{"id": "bookmarks", "label": "Bookmarks",
                "href": "https://github.com/TeamStarWolf/cybersecurity-resources", "menu": menu}]}
    GH = "https://github.com/TeamStarWolf/cybersecurity-resources/blob/main/LINKS.md#a"
    outside = {**base, "items": [{"id": "x", "label": "X", "href": "https://teamstarwolf.com/",
                "menu": [{"label": "E", "href": "https://nvd.nist.gov/", "external": True}]}]}
    assert any("external flag outside Bookmarks" in p for p in platform_band_problems(outside)), "flag outside Bookmarks"
    ownhost = bm([{"label": "C", "href": GH,
                   "menu": [{"label": "E", "href": "https://library.teamstarwolf.com/x", "external": True}]}])
    assert any("wearing the external flag" in p for p in platform_band_problems(ownhost)), "internal host wearing the flag"
    withkids = bm([{"label": "E", "href": "https://nvd.nist.gov/", "external": True,
                    "menu": [{"label": "L", "href": "https://owasp.org/", "external": True}]}])
    assert any("external entry has children" in p for p in platform_band_problems(withkids)), "flagged entry with children"
    twolevels = bm([{"label": "Cat", "href": GH, "menu": [{"label": "Sub", "href": GH,
        "menu": [{"label": "Leaf", "href": "https://nvd.nist.gov/", "external": True}]}]}])
    assert not any("too deep" in p for p in platform_band_problems(twolevels)), \
        ("two-level Bookmarks wrongly flagged", platform_band_problems(twolevels))
    threelevels = bm([{"label": "Cat", "href": GH, "menu": [{"label": "Sub", "href": GH,
        "menu": [{"label": "SubSub", "href": GH,
            "menu": [{"label": "Leaf", "href": "https://nvd.nist.gov/", "external": True}]}]}]}])
    assert any("too deep" in p for p in platform_band_problems(threelevels)), "three-level Bookmarks not caught"
    big16 = bm([{"label": "Cat", "href": GH, "menu": [
        {"label": str(i), "href": "https://nvd.nist.gov/", "external": True} for i in range(17)]}])
    assert any("max 16" in p for p in platform_band_problems(big16)), "16-entry tree cap not enforced"
    ok16 = bm([{"label": "Cat", "href": GH, "menu": [
        {"label": str(i), "href": "https://nvd.nist.gov/", "external": True} for i in range(16)]}])
    assert not any("max 16" in p for p in platform_band_problems(ok16)), \
        "exactly 16 tree entries wrongly flagged"
    extmarkup = platform_band(bm([{"label": "NVD", "href": "https://nvd.nist.gov/", "external": True}]))
    assert 'target="_blank"' in extmarkup and 'rel="noopener noreferrer"' in extmarkup, "external link attributes missing"
    assert "tsw-bar__ext" in extmarkup and "opens in a new tab on an external site" in extmarkup, "external marker/note missing"
    # band_href_bad must return a reason, not raise, on a null/non-string href
    assert band_href_bad(None) == "not a string", "band_href_bad(None) should not raise"
    assert band_href_bad(5) == "not a string", "band_href_bad(5) should not raise"
    # platform_band_problems catches a DNS-invalid and a non-ASCII external leaf on a real leaf
    badext = bm([{"label": "E1", "href": "https://-nvd.nist.gov/", "external": True}])
    assert any("external" in p and "hyphen" in p for p in platform_band_problems(badext)), "DNS-invalid external leaf not caught"
    nonascii = bm([{"label": "E2", "href": "https://nvd.nist.gov/café", "external": True}])
    assert any("external" in p and "non-ASCII" in p for p in platform_band_problems(nonascii)), "non-ASCII external leaf not caught"

    # band overlay: at phone width the open band must outrank the fixed header buttons (z-index 30)
    good_html = ".tsw-bar.tsw-bar--open { z-index: 40; }\n#tsw-theme { position: fixed; z-index: 30; }"
    assert band_overlay_problems(good_html) == [], ("a clearing z-index should pass", band_overlay_problems(good_html))
    low_html = ".tsw-bar.tsw-bar--open { z-index: 25; }\n#tsw-theme { position: fixed; z-index: 30; }"
    assert any("does not clear" in p for p in band_overlay_problems(low_html)), "an open band under the buttons should fail"
    none_html = ".tsw-bar { z-index: 25; }\n#tsw-theme { z-index: 30; }"
    assert any("no z-index" in p for p in band_overlay_problems(none_html)), "a missing open-band z-index should fail"

    print("build_site_nav band self-test: all cases pass")
    return 0


# ----------------------------------------------------------------------------- build + checks


def build(cfg: dict) -> dict[str, str]:
    descs = index_entries()
    files = {"_sidebar.md": root_sidebar(cfg), "_navbar.md": navbar(cfg)}
    files.update(nested_sidebars(cfg))
    files["hubs/README.md"] = hubs_index(cfg)
    for h in cfg["hubs"]:
        files["hubs/" + h["slug"] + ".md"] = hub_page(h, descs)
    covered, _ = coverage(files)
    hand = set(hand_written(tracked_files())) | {"explore.md"}
    nav_pages = {p for p in covered if p in hand} | {f for f in files if f.startswith("hubs/")}
    files[CRUMBS] = crumbs(cfg, nav_pages)
    return files


def links_in(text: str) -> list[str]:
    out = []
    for _ln, line, in_fence, _raw in cdl.code_free_lines(text):
        if in_fence:
            continue
        for m in cdl.LINK_RE.finditer(line):
            if m.group(1) != "!":
                out.append(m.group(2).strip())
        for m in cdl.HTML_ATTR_RE.finditer(line):
            href = m.group(3)[1:-1].strip()
            if href.startswith("#/"):
                out.append(href[1:])
    return out


def target_file(href: str, aliases: dict) -> str | None:
    if not href or cdl.SCHEME_RE.match(href) or href.startswith("#") and not href.startswith("#/"):
        return None
    if href.startswith("#/"):
        href = href[1:]
    path, _ = cdl.split_href(href)
    if path == "":
        return None
    f, kind = cdl.route_to_file("/" + path, aliases)
    return None if kind else f


def coverage(gen: dict[str, str]) -> tuple[set[str], set[str]]:
    """(pages linked from a nav file or from a folder landing page in their folder,
    the landing pages). Nav files: the sidebars, the navbar and the hubs."""
    aliases = cdl.load_aliases()
    nav = [t for f, t in gen.items() if f.endswith("_sidebar.md") or f.endswith("_navbar.md")
           or f.startswith("hubs/")]
    direct = set()
    for text in nav:
        for href in links_in(text):
            f = target_file(href, aliases)
            if f:
                direct.add(f)
    landings = {f for f in direct if posixpath.basename(f) == "README.md"}
    covered = set(direct)
    for land in landings:
        folder = posixpath.dirname(land)
        text = gen[land] if land in gen else read_text(land)
        if text is None:
            continue
        for href in links_in(text):
            f = target_file(href, aliases)
            if f and folder and f.startswith(folder + "/"):
                covered.add(f)
    return covered, landings


def problems(cfg: dict, gen: dict[str, str]) -> list[str]:
    files = tracked_files()
    tracked = set(files)
    out = []
    # hubs: every reference in exactly one hub; every entry real
    seen = collections.Counter(d for h in cfg["hubs"] for g in h["groups"] for d in g["docs"])
    refs = references(files)
    for d, n in seen.items():
        if n > 1:
            out.append(CONFIG + ": " + d + " is in " + str(n) + " hubs (one only)")
        if d not in refs:
            out.append(CONFIG + ": hub entry " + d + " is not a root reference document")
    for d in refs:
        if d not in seen:
            out.append(CONFIG + ": reference " + d + " is in no hub")
    for h in cfg["hubs"]:
        for p in h.get("paths", []):
            if "disciplines/" + p + ".md" not in tracked:
                out.append(CONFIG + ": hub " + h["slug"] + ": no learning path disciplines/" + p + ".md")
        for g in h.get("guides", []):
            if "guides/" + g + ".md" not in tracked:
                out.append(CONFIG + ": hub " + h["slug"] + ": no guide guides/" + g + ".md")
        own = {"/" + d for g in h["groups"] for d in g["docs"]} | {t for _, t in h.get("see_also", [])}
        for _, t in h.get("home", []):
            if t not in own:
                out.append(CONFIG + ": hub " + h["slug"] + ": home link " + t + " is not one of its references or see_also pages")
        for _, t in h.get("see_also", []):
            if file_of(t) and file_of(t) not in tracked:
                out.append(CONFIG + ": hub " + h["slug"] + ": see-also target " + t + " does not exist")
        out += page_problems(h, tracked)
    for f, text in gen.items():
        for t in re.findall(r"\]\((/[^)\s]*)\)", text):
            fl = file_of(t)
            if fl and fl not in tracked and fl not in gen:
                out.append(f + ": link target " + t + " does not exist")
    # every hand-written page in a nav section
    covered, _ = coverage(gen)
    exempt = cfg.get("not_in_nav", {})
    for p in hand_written(files):
        if p in covered or p in exempt or is_stub(p):
            continue
        out.append(p + ": hand-written page in no nav section (link it from docs/site_nav.json, "
                   "a hub, or its folder's README.md, or list it under not_in_nav with a reason)")
    for p in exempt:
        if p not in tracked:
            out.append(CONFIG + ": not_in_nav entry " + p + " does not exist")
    out += index_problems(files, read_text("INDEX.md") or "")
    out += platform_band_problems(load_platform_nav())
    out += band_overlay_problems(read_text(INDEX_HTML) or "")
    out += band_symbol_problems(read_text(INDEX_HTML) or "", load_platform_nav())
    return out


def page_problems(h: dict, tracked: set[str]) -> list[str]:
    """A hub's "pages": at least one, each an existing page under PAGE_FOLDERS, no repeats."""
    out = []
    pages = h.get("pages", [])
    if not pages:
        out.append(CONFIG + ": hub " + h["slug"] + ": lists no platform or developer reference page ('pages')")
    for t in pages:
        f = file_of(t) if isinstance(t, str) else None
        if not f or not t.startswith("/") or not f.startswith(PAGE_FOLDERS):
            out.append(CONFIG + ": hub " + h["slug"] + ": page " + str(t) + " is not a page under "
                       + ", ".join(PAGE_FOLDERS))
        elif f not in tracked:
            out.append(CONFIG + ": hub " + h["slug"] + ": page " + t + " does not exist")
    for t, n in collections.Counter(x for x in pages if isinstance(x, str)).items():
        if n > 1:
            out.append(CONFIG + ": hub " + h["slug"] + ": page " + t + " is listed " + str(n) + " times")
    return out


def folder_landings(files: list[str]) -> list[str]:
    """The hand-written folder landing pages: every README.md below the root."""
    return [f for f in hand_written(files) if "/" in f and posixpath.basename(f) == "README.md"]


def index_problems(files: list[str], index_text: str) -> list[str]:
    """INDEX.md must link every hand-written folder landing page."""
    linked = set()
    for href in links_in(index_text):
        path = href.split("?", 1)[0].split("#", 1)[0]
        if path and not cdl.SCHEME_RE.match(path):
            linked.add(path.lstrip("/").removeprefix("./"))
    return ["INDEX.md: no link to the folder landing page " + f + " (add a row for it)"
            for f in folder_landings(files) if f not in linked]


def block_edits(cfg: dict) -> list[tuple[str, str, object]]:
    """Generated blocks inside hand-written files: (file, what, text -> text)."""
    return [(INDEX_HTML, "nav-aliases block", lambda t: with_aliases(t, cfg)),
            (INDEX_HTML, "platform band", lambda t: with_platform_band(t, load_platform_nav())),
            (HOMEPAGE, "Browse the whole library cards", lambda t: with_home_sections(t, cfg)),
            (HOMEPAGE, "Browse by domain cards", lambda t: with_home_domains(t, cfg))]


def drift(gen: dict[str, str], cfg: dict) -> list[str]:
    out = []
    for f, text in sorted(gen.items()):
        cur = read_text(f)
        if cur != text:
            out.append(f + (" is missing" if cur is None else " is stale"))
    for f in tracked_files():
        if f.startswith("hubs/") and f not in gen:
            out.append(f + " is an orphan: no hub in " + CONFIG + " writes it")
    for f, what, edit in block_edits(cfg):
        cur = read_text(f) or ""
        if edit(cur) != cur:
            out.append(f + ": the " + what + " is stale")
    return out


def write(gen: dict[str, str], cfg: dict) -> None:
    for f, text in sorted(gen.items()):
        if os.path.exists(os.path.join(ROOT, f)) and read_text(f) == text:
            continue
        p = os.path.join(ROOT, f)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print("wrote " + f)
    keep = set(gen)
    for f in tracked_files():
        if f.startswith("hubs/") and f not in keep and os.path.exists(os.path.join(ROOT, f)):
            os.remove(os.path.join(ROOT, f))
            print("removed " + f)
    for f, what, edit in block_edits(cfg):
        p = os.path.join(ROOT, f)
        with open(p, "rb") as fh:
            raw = fh.read().decode("utf-8")
        crlf = "\r\n" in raw          # keep the checkout's line endings
        text = raw.replace("\r\n", "\n")
        new = edit(text)
        if new != text:
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(new.replace("\n", "\r\n") if crlf else new)
            print("wrote " + f + " " + what)


# ----------------------------------------------------------------------------- report


def count_links(text: str) -> int:
    return len(re.findall(r"\]\(", text))


def sidebar_for(rel: str, gen: dict[str, str], cfg: dict) -> str:
    """The sidebar docsify shows on a page, after the alias rules."""
    folder = rel.split("/", 1)[0] if "/" in rel else ""
    nested = {n["folder"] for n in cfg["nested"]}
    if folder in nested:
        return gen[folder + "/_sidebar.md"]
    return gen["_sidebar.md"]


def click_depths(gen: dict[str, str], cfg: dict) -> dict[str, int]:
    """Fewest clicks from the homepage to every served page, where each page offers its
    body links, its sidebar and the navbar."""
    aliases = cdl.load_aliases()
    served = [f for f in tracked_files() if f.endswith(".md") and not f.startswith(".github/")
              and not posixpath.basename(f).startswith("_")]
    for f in gen:
        if f.endswith(".md") and not posixpath.basename(f).startswith("_") and f not in served:
            served.append(f)
    chrome_cache: dict[str, list[str]] = {}

    def out_links(rel: str) -> list[str]:
        text = gen.get(rel) if rel in gen else read_text(rel)
        side = sidebar_for(rel, gen, cfg)
        if side not in chrome_cache:
            chrome_cache[side] = [x for x in (target_file(h, aliases) for h in links_in(side + "\n" + gen["_navbar.md"])) if x]
        body = [x for x in (target_file(h, aliases) for h in links_in(text or "")) if x]
        return body + chrome_cache[side]

    depth = {HOMEPAGE: 0}
    queue = collections.deque([HOMEPAGE])
    while queue:
        cur = queue.popleft()
        for nxt in out_links(cur):
            if nxt not in depth:
                depth[nxt] = depth[cur] + 1
                queue.append(nxt)
    return {f: depth.get(f, -1) for f in served}


def report(cfg: dict, gen: dict[str, str]) -> None:
    root, nav = gen["_sidebar.md"], gen["_navbar.md"]
    labels = len(re.findall(r"^- [^\[]", root, flags=re.M))
    print("root sidebar: " + str(count_links(root)) + " links in " + str(labels) + " sections")
    print("navbar: " + str(count_links(nav)) + " links")
    print("phone layout (navbar merged into the sidebar): " + str(count_links(root) + count_links(nav))
          + " links, " + str(count_links(root) + count_links(nav) + labels) + " items with the section labels")
    for f in sorted(gen):
        if f.endswith("/_sidebar.md"):
            print(f + ": " + str(count_links(gen[f])) + " links")
    d = click_depths(gen, cfg)
    hand = set(hand_written(tracked_files())) | {f for f in gen if f.startswith("hubs/")} | {"explore.md"}
    for name, group in (("hand-written", [f for f in d if f in hand]),
                        ("generated", [f for f in d if f not in hand])):
        vals = [d[f] for f in group]
        reach = [v for v in vals if v >= 0]
        hist = collections.Counter(reach)
        print(name + " pages: " + str(len(vals)) + ", clicks from the homepage: "
              + ", ".join(str(k) + ": " + str(hist[k]) for k in sorted(hist))
              + ("; unreachable: " + str(len(vals) - len(reach)) if len(reach) < len(vals) else ""))
        far = sorted((f for f in group if d[f] == max(reach or [0])))[:5]
        print("  deepest: " + ", ".join(far))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="fail on drift or a nav-coverage gap")
    ap.add_argument("--report", action="store_true", help="print link counts and click depths")
    ap.add_argument("--self-test", action="store_true", help="planted cases for the platform-band checks")
    args = ap.parse_args()
    if args.self_test:
        return band_self_test()
    cfg = load_config()
    gen = build(cfg)
    probs = problems(cfg, gen)
    if args.report:
        report(cfg, gen)
        return 0
    if args.check:
        probs += drift(gen, cfg)
        if probs:
            print("FAIL: site navigation (fix docs/site_nav.json or the pages, then run "
                  "python scripts/build_site_nav.py):")
            for p in probs:
                print("  - " + p)
            return 1
        print("OK: navigation, hubs, breadcrumbs and aliases match " + CONFIG
              + "; every hand-written page is in a nav section")
        return 0
    if probs:
        print("FAIL:")
        for p in probs:
            print("  - " + p)
        return 1
    write(gen, cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
