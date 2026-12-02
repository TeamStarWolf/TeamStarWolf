#!/usr/bin/env python3
"""Theme-token enforcement for the library's stylesheet (index.html's <style>).

Release-1 theme-and-bar unification, rule R5: fail when the stylesheet declares a
`font-size` that is not a scale step, or a colour that is not a token. Without it the
page drifts off the shared theme again (the 46 hand-rolled sizes this check replaced
are what un-enforced drift looks like).

This is the LIBRARY'S OWN copy of the enforcement check. The reference build owns the
canonical implementation that the four sites are meant to share; when that script lands,
this one is replaced by a copy of it. Until then the library enforces the same two rules
here, beside the repo's other checks.

Rules
  font-size: every declared value must be `var(--t-NN)` (a scale step) or `inherit`, OR a
             named variable on SIZE_ALLOW (dense data cells, with a reason). The scale and
             the role map live in index.html's token block.
  colour:    no raw colour literal (hex, rgb(), hsl()) in a component rule. Literals are
             allowed only inside the `:root` token-definition blocks (where the palette is
             defined) and on COLOUR_ALLOW (data-visualisation colours), and shadow/gradient
             values are not scanned (they are not text/surface colours).

Usage:
    python scripts/check_theme_tokens.py              # exit 1 on any violation
    python scripts/check_theme_tokens.py --self-test  # confirm it fails on a planted fault
"""
from __future__ import annotations
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "index.html")

# Sizes allowed off the fixed scale, each with a one-line reason. The library keeps code at
# the reference build's relative size: inline code sits at 0.9em of its surrounding text, so
# code in a 14px cell is smaller than code in 16px prose (a code block takes --t-14 on <pre>
# and its <code> inherits that, so blocks stay on the scale).
SIZE_ALLOW: dict[str, str] = {
    "0.9em": "inline code, sized relative to its surrounding text (reference build's rule)",
}

# The copied canonical token block: these names hold the palette as literals (that is what a
# token definition is), so the :root scan below does not police them.
CANONICAL = {
    "--bg", "--bg-2", "--bg-3", "--fg", "--fg-2", "--muted", "--accent",
    "--line", "--line-2", "--stage-fg", "--stage-link",
}

# Functional colour literals (rgb/rgba/hsl) allowed in the library's own --tsw-* definitions,
# keyed by the literal with whitespace removed, each with its reason. These are effects that do
# not derive from a palette token (shadows, brand glows, the selection highlight, a near-token
# row stripe, the overlay backdrop); the accent/background tints are color-mix(var(--token) ...)
# instead and carry no literal. Data-visualisation colours in component rules go here too.
COLOUR_ALLOW: dict[str, str] = {
    "rgba(255,255,255,.022)": "dark row stripe, near-white at 2%",
    "rgba(21,19,31,.03)": "light row stripe, the text colour at 3%",
    "rgba(155,92,255,.30)": "dark text selection highlight",
    "rgba(91,33,182,.20)": "light text selection highlight",
    "rgba(0,0,0,.5)": "dark card shadow",
    "rgba(21,19,31,.14)": "light card shadow",
    "rgba(166,59,255,.12)": "dark brand glow a",
    "rgba(122,22,230,.05)": "dark brand glow b",
    "rgba(166,59,255,.05)": "light brand glow a",
    "rgba(122,22,230,.03)": "light brand glow b",
    "rgba(4,4,10,.74)": "dark search-overlay backdrop",
    "rgba(21,19,31,.45)": "light search-overlay backdrop",
}

COMMENT = re.compile(r"/\*.*?\*/", re.S)
STYLE = re.compile(r"<style[^>]*>(.*?)</style>", re.S | re.I)
HEX = re.compile(r"#[0-9a-fA-F]{3,8}\b")
COLOUR_FUNC = re.compile(r"\b(?:rgb|rgba|hsl|hsla)\s*\(", re.I)
# A pure token block: its whole selector list is :root / :root[...] with no combinator.
ROOT_SEL = re.compile(r"^\s*:root(?:\[[^\]]*\])?\s*(?:,\s*:root(?:\[[^\]]*\])?\s*)*$")
# Properties whose value is a colour we police (not shadows or gradients).
COLOUR_PROP = re.compile(
    r"(?<![\w-])(color|background-color|background|border(?:-(?:top|right|bottom|left))?-color|"
    r"border(?:-(?:top|right|bottom|left))?|outline(?:-color)?|fill|stroke|"
    r"text-decoration-color|caret-color|column-rule-color)\s*:\s*([^;]+)", re.I)


def read_style(text: str) -> str:
    m = STYLE.search(text)
    if not m:
        raise SystemExit(TARGET + ": no <style> block found")
    return COMMENT.sub(" ", m.group(1))


def iter_rules(css: str):
    """Yield (selector, body) for each rule, descending into @media/@supports once."""
    i, n = 0, len(css)
    while i < n:
        brace = css.find("{", i)
        if brace == -1:
            break
        sel = css[i:brace].strip().split("}")[-1].strip()
        depth, j = 1, brace + 1
        while j < n and depth:
            if css[j] == "{":
                depth += 1
            elif css[j] == "}":
                depth -= 1
            j += 1
        body = css[brace + 1:j - 1]
        if sel.startswith("@"):
            yield from iter_rules(body)
        else:
            yield sel, body
        i = j


def check(text: str) -> list[str]:
    css = read_style(text)
    problems: list[str] = []
    # The scale steps are whatever --t-NN tokens the stylesheet actually defines, so the
    # check follows the scale. A font-size must reference one of THESE (not just any --t-*
    # name): var(--t-99) or a mistyped var(--t-15) is off the scale and fails.
    scale = set(re.findall(r"(--t-\d+)\s*:", css))
    for m in re.finditer(r"font-size\s*:\s*([^;}]+)", css):
        val = m.group(1).strip()
        core = re.sub(r"\s*!important\s*$", "", val).strip()
        if core == "inherit" or core in SIZE_ALLOW:
            continue
        ref = re.fullmatch(r"var\(\s*(--[\w-]+)\s*(?:,[^)]*)?\)", core)
        if ref and (ref.group(1) in scale or ref.group(1) in SIZE_ALLOW):
            continue
        problems.append(f"font-size off the scale: '{val}' (use a defined var(--t-NN) step)")
    # colour. In component rules (not the :root blocks): no hex and no colour-function literal
    # in a colour property. In the :root blocks: the library's own --tsw-* definitions may not
    # hold a colour-function literal (rgb/rgba/hsl) either, unless it is on COLOUR_ALLOW; the
    # copied canonical tokens and the --t-* scale are exempt, and color-mix(var(--token) ...)
    # carries no literal and passes.
    func_lit = re.compile(r"(?:rgba?|hsla?)\([^)]*\)", re.I)
    norm = lambda s: re.sub(r"\s+", "", s).lower()
    for sel, body in iter_rules(css):
        if ROOT_SEL.match(sel):
            for dm in re.finditer(r"(--[\w-]+)\s*:\s*([^;]+)", body):
                name, value = dm.group(1), dm.group(2)
                if name in CANONICAL or name.startswith("--t-"):
                    continue
                for lit in func_lit.findall(value):
                    if norm(lit) not in COLOUR_ALLOW:
                        problems.append(f"functional colour literal in {name}: '{lit.strip()}' "
                                        "(derive it from a token with color-mix, or allow-list it)")
            continue
        for pm in COLOUR_PROP.finditer(body):
            prop, val = pm.group(1), pm.group(2)
            for lit in HEX.findall(val):
                if norm(lit) not in COLOUR_ALLOW:
                    problems.append(f"colour literal '{lit}' in {prop} on '{sel.strip()[:60]}' (use a token)")
            for lit in func_lit.findall(val):
                if norm(lit) not in COLOUR_ALLOW:
                    problems.append(f"colour function literal '{lit.strip()}' in {prop} on '{sel.strip()[:60]}' (use a token)")
    return problems


def main() -> int:
    text = open(TARGET, encoding="utf-8").read()
    if "--self-test" in sys.argv:
        planted = text.replace(
            "</style>",
            "  .tsw-planted { font-size: 15px; color: #123456; background: rgba(1, 2, 3, .5); }\n"
            "  .tsw-planted2 { font-size: var(--t-99); }\n</style>", 1)
        # a functional literal planted in a non-canonical :root definition
        planted = planted.replace("color-scheme: dark;",
                                  "color-scheme: dark; --tsw-planted-def: rgba(9, 8, 7, .6);", 1)
        probs = check(planted)
        sizes = [p for p in probs if p.startswith("font-size")]
        hexlit = [p for p in probs if p.startswith("colour literal")]
        funclit = [p for p in probs if "colour function literal" in p]
        rootlit = [p for p in probs if "--tsw-planted-def" in p]
        undefined = [p for p in sizes if "--t-99" in p]
        if sizes and undefined and hexlit and funclit and rootlit:
            print("self-test OK: fails on a planted off-scale size, an undefined scale var, a hex and "
                  "rgba() literal in a rule, and a functional literal in a :root definition")
            return 0
        print("self-test FAILED: planted fault not caught")
        for p in probs:
            print("  -", p)
        return 1
    problems = check(text)
    if problems:
        print("FAIL: theme-token violations in index.html (rule R5):")
        for p in problems:
            print("  -", p)
        return 1
    print("OK: every font-size is a scale step and every component colour is a token")
    return 0


if __name__ == "__main__":
    sys.exit(main())
