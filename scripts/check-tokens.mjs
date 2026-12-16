// Token enforcement (release 1, rule R5). Fails when a stylesheet declares a font-size that is
// not a theme scale step and not on the allow-list, or a colour literal (hex OR rgb/rgba/hsl/hsla)
// that is not a theme token and not an allow-listed data colour. The scale and the palette are
// read from the token file, so the check has the same single source of truth as the styles.
//
// This is the CANONICAL check and has no dependencies. The target is for the Library, the
// Intelligence Hub and ATT&CK-Navi to copy this one file and change only TARGETS, SCALE_FILE
// and the two allow-lists. That has not landed yet: today each runs its own implementation of
// the same rule (the library's scripts/check_theme_tokens.py, the Hub's tests/check_style_tokens.py
// and tests/check_font_size.py, and ATT&CK-Navi's scripts/check-style-tokens.mjs, a ratchet against
// a recorded baseline).
//
// A target may be a .css file (its whole text is policed) or a .html file (every <style> block and
// every style= attribute is policed), so a site whose styles live in index.html is covered too.
//
// CONSUMER MODE (--consumer) checks token VALUE parity for a site that renames the tokens. The
// three sites use their own token names, so the local rule above (and a plain copy of it) cannot
// tell whether a renamed token still holds the canonical value. The consumer mode reads a config:
//   - canonicalCopy / canonicalSha256: a vendored copy of this repo's tokens.css, pinned by sha256
//   - styles: the site's stylesheets (compiled CSS, or .html whose <style> blocks are read; a Sass/Less
//       source, or a stylesheet with a // line comment, is refused with a note to compile to CSS first)
//   - siteThemes.{dark,light}: { selectors, mediaSelectors?, systemSelectors?, map }. selectors are
//       the unconditional selectors a reader who CHOSE this theme renders with. A site that themes by
//       system preference also gives mediaSelectors (the selectors used inside its
//       @media (prefers-color-scheme: <theme>) block) and systemSelectors (the unconditional selectors
//       that apply when NO theme attribute is set); the theme is then checked twice, once per path.
//       map is { siteToken: canonicalToken }.
//   - absentThemes.{dark,light}: a reason string where the site has no such theme
//   - notUsed: canonical tokens the site does not use
//   - exceptions: [{ token, theme, value, reason, condition? | selector? }] for a deliberate,
//       documented divergence. With neither condition nor selector it describes the token's
//       unconditional rendered value; with condition (the at-rule text, e.g. "@media (max-width: 600px)")
//       it legitimizes a declaration inside exactly that conditional block, in its own theme, and only
//       at the recorded value; with selector (a bare root/body/type selector no theme names, e.g.
//       "body") it legitimizes an unconditional declaration of the token under exactly that selector,
//       only at the recorded value.
// It resolves each value's var() to a literal within its own theme, compares by the author cascade,
// reads canonical values from the hash-pinned copy, and so needs no network and no access to this repo.
// An alias (a mapped token whose value is a var()) resolves on the element its winning declaration sits
// on, along the sound html/:root -> body chain: an alias on :root reads the :root-level referent even
// when body overrides it (the value computes on :root and inherits down), an alias on body reads body's
// own referent else the one inherited from :root. It refuses an alias it cannot place: its own element is
// a bare class and it reads a reference that is not a plain :root literal and not declared under exactly
// that bare class alone (a :root helper, or a reference also declared at :root or on another element, is
// placement-dependent); its referent varies on an element off the chain (a bare class) or is declared
// only out of reach (a bare class, or body for a :root alias); or it
// falls back past a name declared on a bare class that could sit on the computing element.
// It does NOT read native CSS nesting: a mapped token declared inside a nested rule (a style rule inside
// another style rule, an & form, an at-rule inside a style rule, or an @scope block) is refused with no
// exception, since the flat parser sees only the inner selector; write such a rule flat. A style rule nested only inside
// @media / @supports / @layer is not native nesting and is handled as a conditional declaration. A value
// set inside @keyframes (a from/to or percentage stop, not a page element) is an animation value and is
// left unchecked. The parser scans braces aware of strings, escapes and comments, so a brace inside any
// of those does not mis-nest the rules after it.
//
// Usage:
//   node scripts/check-tokens.mjs              check the site; exit non-zero on any violation
//   node scripts/check-tokens.mjs --consumer <config.json>   check a consumer's token value parity
//   node scripts/check-tokens.mjs --self-test  prove both modes catch each kind of fault, then pass
// Run from a consumer checkout (a vendored copy with no public/ folder, e.g. tools/check-tokens.mjs),
// --self-test skips the reference-build local-rule test (which needs public/tokens.css) with a clear
// message and runs the consumer self-test on its own, so the same command works in every repository.
"use strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, isAbsolute } from "node:path";
import { createHash } from "node:crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

const SCALE_FILE = "public/tokens.css";
const TARGETS = ["public/components.css", "public/system.css", "public/index.html", "public/system.html", "public/404.html", "public/security-policy.html"];

// Selectors allowed to carry an off-scale font-size, each with the reason (rule R1's exception).
const FONT_SIZE_ALLOW = [
  { re: /(^|[\s,>+~])code\b/, why: "inline/pre code sizes relative to its surrounding text (0.92em, inherit)" },
  { re: /\.wall\b/, why: "the wall/kiosk display mode scales type up for distance viewing" },
];

// Colour literals allowed outside the token file (rule R2's data-colour exception). The front build
// has none; the others add their heatmap ramps / severity / grade colours here with a reason.
const COLOUR_ALLOW = [
  // { value: "#rrggbb" | "rgb(10, 20, 30)", why: "..." },
];

const read = (p) => readFileSync(join(ROOT, p), "utf8");
// A colour literal: a hex, or an rgb()/rgba()/hsl()/hsla() function.
const COLOUR_RE = /#[0-9a-fA-F]{3,8}\b|(?:rgba?|hsla?)\([^)]*\)/gi;
// A non-global copy for one-off tests (so lastIndex state never leaks between calls).
const COLOUR_TEST = /#[0-9a-fA-F]{3,8}\b|(?:rgba?|hsla?)\([^)]*\)/i;
const normColour = (s) => s.toLowerCase().replace(/\s+/g, "");
// Consumer-mode value compare: lowercase (CSS keywords, units and hex are case-insensitive) but
// PRESERVE the case of `--custom-property` identifiers, which CSS treats as case-sensitive, so a
// mis-cased reference like var(--SIGNAL) does not compare equal to var(--signal). Whitespace is
// MEANINGFUL between tokens (a space separates values in "0 10px 28px"), so runs collapse to one
// space and only the spaces beside "(", ")" and "," are dropped; "0 10px 28px" stays distinct from
// "010px28px". A bare leading-dot decimal is written with its zero (".74" -> "0.74").
const normVal = (s) => {
  const str = String(s);
  let out = "";
  let last = 0;
  const re = /--[A-Za-z0-9_-]+/g;
  let m;
  while ((m = re.exec(str))) {
    out += str.slice(last, m.index).toLowerCase() + m[0];
    last = re.lastIndex;
  }
  out += str.slice(last).toLowerCase();
  return out
    .replace(/\s+/g, " ")
    .trim()
    .replace(/(^|[\s,(:])\.(\d)/g, "$10.$2")
    .replace(/\s*([(),])\s*/g, "$1");
};

// Read the scale steps and every colour literal the token file defines.
function scaleTokens(scaleCss) {
  const sizes = new Set();
  const names = new Set();
  for (const m of scaleCss.matchAll(/(--t-\d+):\s*([0-9.]+rem)\s*;/g)) {
    names.add(m[1]);
    sizes.add(m[2]);
    sizes.add(Math.round(parseFloat(m[2]) * 16) + "px");
  }
  const colours = new Set();
  for (const m of scaleCss.matchAll(COLOUR_RE)) colours.add(normColour(m[0]));
  return { sizes, colours, names };
}

// The selector of the rule containing position `i` (text between the nearest preceding "}" or "{"
// and the "{" that opens this rule).
function selectorAt(css, i) {
  const open = css.lastIndexOf("{", i);
  if (open === -1) return "";
  const start = Math.max(css.lastIndexOf("}", open - 1), css.lastIndexOf("{", open - 1)) + 1;
  return css.slice(start, open).replace(/\s+/g, " ").trim();
}

// The CSS a target contributes: a .css file is its own text; a .html file contributes each <style>
// block (real rules) and the declarations of each style= attribute (inline, no selector).
function segmentsOf(path, text) {
  if (!/\.html?$/i.test(path)) return [{ path, inline: false, css: text }];
  const segs = [];
  for (const m of text.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi)) segs.push({ path, inline: false, css: m[1] });
  for (const m of text.matchAll(/\bstyle\s*=\s*"([^"]*)"|\bstyle\s*=\s*'([^']*)'/gi)) segs.push({ path, inline: true, css: m[1] ?? m[2] });
  return segs;
}

function check(targets, scale) {
  const problems = [];
  for (const [path, text] of targets) {
    for (const seg of segmentsOf(path, text)) {
      const css = seg.css;
      const where = (i) => (seg.inline ? "style= attribute" : selectorAt(css, i));
      for (const m of css.matchAll(/font-size:\s*([^;}]+)/g)) {
        const value = m[1].trim();
        const sel = where(m.index);
        // A value that uses the scale must be exactly one defined --t-* step, or a clamp()
        // bounded by two defined --t-* steps (fluid type). A calc()-shifted step or an
        // undefined ref (calc(var(--t-16) + 1px), var(--t-15)) is off-scale and fails.
        if (/var\(\s*--t-/.test(value)) {
          const refs = [...value.matchAll(/var\(\s*(--t-\d+)\b/g)].map((r) => r[1]);
          const allDefined = refs.every((n) => scale.names.has(n));
          const bare = /^var\(\s*--t-\d+\s*\)$/.test(value);
          const clamped = /^clamp\(\s*var\(\s*--t-\d+\s*\)\s*,[\s\S]*,\s*var\(\s*--t-\d+\s*\)\s*\)$/.test(value);
          if (allDefined && (bare || clamped)) continue;
          problems.push(`${path}: font-size "${value}" on "${sel}" must be a var(--t-*) step or a clamp() bounded by two scale steps, each defined in ${SCALE_FILE}`);
          continue;
        }
        if (value === "inherit" || scale.sizes.has(value)) {
          if (value === "inherit" && !FONT_SIZE_ALLOW.some((a) => a.re.test(sel)))
            problems.push(`${path}: font-size: inherit on "${sel}" is only allowed on an allow-listed selector`);
          continue;
        }
        if (!seg.inline && FONT_SIZE_ALLOW.some((a) => a.re.test(sel))) continue;
        problems.push(`${path}: off-scale font-size "${value}" on "${sel}" (use a --t-* step or add the selector to FONT_SIZE_ALLOW with a reason)`);
      }
      for (const m of css.matchAll(COLOUR_RE)) {
        const lit = normColour(m[0]);
        if (scale.colours.has(lit)) continue;
        if (COLOUR_ALLOW.some((a) => normColour(a.value) === lit)) continue;
        problems.push(`${path}: non-token colour "${m[0]}" on "${where(m.index)}" (use a token var or add it to COLOUR_ALLOW with a reason)`);
      }
    }
  }
  return problems;
}

function run() {
  const scale = scaleTokens(read(SCALE_FILE));
  return check(TARGETS.map((p) => [p, read(p)]), scale);
}

function selfTest() {
  const scale = scaleTokens(read(SCALE_FILE));
  const one = (name, targets, want) => {
    const got = check(targets, scale);
    if (want ? got.length < want : got.length) { console.error(`self-test "${name}" failed:`, got); process.exit(1); }
  };
  // A clean sheet passes; a token rgba() passes; a clamp() bounded by two scale steps (fluid type) passes.
  one("clean css", [["x.css", "a { font-size: var(--t-16); color: var(--accent); } b { font-size: 36px; } c { background: rgba(10, 10, 18, 0.74); }"]], 0);
  one("clamp between scale steps", [["x.css", ".w { font-size: clamp(var(--t-28), 1.1rem + 1.6vw, var(--t-36)); }"]], 0);
  // Planted faults are all caught: an off-scale size, a non-token hex, a non-token rgb().
  one("off-scale size", [["x.css", ".w { font-size: 15px; }"]], 1);
  // A scale var is not a loophole: calc()-shifting it or naming an undefined step is off-scale.
  one("calc-shifted scale var", [["x.css", ".w { font-size: calc(var(--t-16) + 1px); }"]], 1);
  one("undefined scale var", [["x.css", ".w { font-size: var(--t-15); }"]], 1);
  one("non-token hex", [["x.css", ".w { color: #abcdef; }"]], 1);
  one("non-token rgb()", [["x.css", ".w { color: rgb(1, 2, 3); }"]], 1);
  one("non-token rgba()", [["x.css", ".w { background: rgba(1, 2, 3, 0.5); }"]], 1);
  one("non-token hsl()", [["x.css", ".w { color: hsl(10, 50%, 50%); }"]], 1);
  // HTML targets are policed: a <style> block and a style= attribute both fail on a planted fault.
  one("html <style> block", [["x.html", "<style>.y { font-size: 15px; color: #123456; }</style>"]], 2);
  one("html style= attribute", [["x.html", '<div style="font-size: 15px; color: #123456">x</div>']], 2);
  console.log("check-tokens self-test: clean css/rgba and clamp-between-steps pass; off-scale sizes, calc-shifted and undefined scale vars, hex/rgb/rgba/hsl non-token colours, and faults in a <style> block and a style= attribute are all caught.");
}

// ----- Consumer mode (rule R5, value parity across renamed tokens) ----------
// Canonical theme selectors in tokens.css: the bare :root holds the dark set and every shared token
// (scale, radii, layout, fonts); the [data-theme="light"] block holds the light colour overrides.
const CANON_BASE_SEL = ":root";
const CANON_LIGHT_MARK = '[data-theme="light"]';

// Parse a stylesheet into rules, attributing each "--name: value" to the selector that encloses it,
// so a nested rule (@media, SCSS) never bleeds its declarations into the parent. Returns
// [{ selector, decls: Map(name -> value) }]. Values are read verbatim (trimmed); colours and
// color-mix() keep their commas and parentheses.
function parseRules(cssText) {
  const rules = [];
  const stack = [];
  const addDecls = (node, body) => {
    for (const d of body.split(";")) {
      const i = d.indexOf(":");
      if (i < 0) continue;
      const name = d.slice(0, i).trim();
      const val = d.slice(i + 1).trim();
      if (!name.startsWith("--") || !val) continue;
      // A property repeated within ONE rule resolves by the within-rule cascade: an !important
      // declaration beats a non-important one regardless of order; among same importance, the later
      // wins. Keep the winner, so an earlier "#fff !important" is not overwritten by a later normal value.
      const prev = node.decls.get(name);
      if (prev !== undefined && /!\s*important\s*$/i.test(prev) && !/!\s*important\s*$/i.test(val)) continue;
      node.decls.set(name, val);
    }
  };
  // Scan character by character so a brace counts as structural ONLY when it is real syntax. A `{` or
  // `}` inside a quoted string (either quote, with backslash escapes), inside a /* */ comment, or
  // backslash-escaped outside a string is copied into the selector/declaration text but does NOT open or
  // close a rule. Counting braces blindly would, for example, treat everything after `content: "{"` or a
  // `.t\{` class as nested and stop reading the theme blocks. Comments are stripped in this same pass, so
  // a comment marker inside a string is left intact.
  let buf = "";
  let quote = "";
  const n = cssText.length;
  for (let i = 0; i < n; i++) {
    const ch = cssText[i];
    if (quote) {
      buf += ch;
      if (ch === "\\" && i + 1 < n) { buf += cssText[i + 1]; i++; continue; }
      if (ch === quote) quote = "";
      continue;
    }
    if (ch === "/" && cssText[i + 1] === "*") {
      i += 2;
      while (i < n && !(cssText[i] === "*" && cssText[i + 1] === "/")) i++;
      i++; // land on the "/" of "*/"; the loop's i++ steps past it
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; buf += ch; continue; }
    if (ch === "\\") { buf += ch; if (i + 1 < n) { buf += cssText[i + 1]; i++; } continue; }
    if (ch === "{") {
      const semi = buf.lastIndexOf(";");
      const declPart = semi >= 0 ? buf.slice(0, semi + 1) : "";
      const sel = (semi >= 0 ? buf.slice(semi + 1) : buf).replace(/\s+/g, " ").trim();
      if (declPart && stack.length) addDecls(stack[stack.length - 1], declPart);
      // Record only the CONDITIONAL at-rules (@media / @supports / @container) this node sits inside,
      // so a declaration nested in a condition is never mistaken for an unconditional one. Grouping
      // at-rules such as @layer do not gate whether a declaration applies, so they are not conditions.
      const conditions = stack.filter((nd) => /^@(media|supports|container)\b/i.test(nd.selector)).map((nd) => nd.selector);
      const layered = stack.some((nd) => /^@layer\b/i.test(nd.selector));
      // A STYLE-rule ancestor (a selector, not an at-rule), OR an @scope at-rule (whose scope root
      // constrains the inner selector the same way), means this node is a nested rule whose real selector
      // the flat parser cannot reconstruct. Note the nearest such ancestor so the consumer check can
      // refuse mapped tokens declared here. An at-rule that itself sits inside a style rule is nested too
      // (its own ancestry carries the style rule), so this covers "@media inside a theme block", "selector
      // inside a selector", and "@scope ( ... ) { selector }".
      const styleAncestry = stack.filter((nd) => !/^@/.test(nd.selector) || /^@scope\b/i.test(nd.selector));
      const nestedUnderStyle = styleAncestry.length > 0;
      const styleAncestor = nestedUnderStyle ? styleAncestry[styleAncestry.length - 1].selector : null;
      // A @keyframes selector (from / to / a percentage) is an animation stop, not a page element, so a
      // declaration inside one is an animation value, never a theme value. Mark it so the checks leave it
      // alone (the bare-selector guard must not read "from" as a bare element).
      const inKeyframes = stack.some((nd) => /^@(-\w+-)?keyframes\b/i.test(nd.selector));
      stack.push({ selector: sel, decls: new Map(), conditions, layered, nestedUnderStyle, styleAncestor, inKeyframes });
      buf = "";
      continue;
    }
    if (ch === "}") {
      if (stack.length) {
        const node = stack[stack.length - 1];
        addDecls(node, buf);
        stack.pop();
        if (node.decls.size) rules.push(node);
      }
      buf = "";
      continue;
    }
    buf += ch;
  }
  return rules;
}

// An approximate CSS specificity [ids, classes+attrs+pseudo-classes, elements+pseudo-elements] of a
// single selector. It need only order the simple selectors a token map targets (:root,
// :root[data-theme="..."], body.theme-class); it degrades gracefully on anything more exotic.
function specificity(sel) {
  const ids = (sel.match(/#[\w-]+/g) || []).length;
  const attrs = (sel.match(/\[[^\]]*\]/g) || []).length;
  const classes = (sel.match(/\.[\w-]+/g) || []).length;
  const pseudoClasses = (sel.match(/(?<!:):[\w-]+(?:\([^)]*\))?/g) || []).length;
  const pseudoElements = (sel.match(/::[\w-]+/g) || []).length;
  const elements = ((sel
    .replace(/#[\w-]+/g, " ").replace(/\.[\w-]+/g, " ")
    .replace(/\[[^\]]*\]/g, " ").replace(/::?[\w-]+(?:\([^)]*\))?/g, " ")
    .match(/[a-zA-Z][\w-]*/g)) || []).length;
  return [ids, classes + attrs + pseudoClasses, elements + pseudoElements];
}

// The element a selector targets (its rightmost compound): ":root", a type name like "body", or "*"
// when no element is named (a bare class/attribute, which could sit on any element). Used to tell
// declarations that compete on one element from declarations the cascade never ranks against each
// other because they sit on different elements (one inheriting into the other).
function subjectElement(sel) {
  const last = sel.trim().split(/[\s>+~]+/).filter(Boolean).pop() || "";
  if (/:root\b/i.test(last)) return ":root";
  const m = last.match(/^[a-zA-Z][\w-]*/);
  return m ? m[0].toLowerCase() : "*";
}

// How deep in the tree a selector's element sits. A custom property set on a descendant overrides the
// value inherited from an ancestor on that descendant and everything below it (which is where the
// content lives), so a deeper element wins regardless of specificity: html/:root (0) < body (1) <
// anything more specific or a bare class, which is applied lower (2). This is inheritance, not the
// same-element cascade, so it ranks above specificity and importance.
function elementDepth(sel) {
  const el = subjectElement(sel);
  if (el === ":root" || el === "html") return 0;
  if (el === "body") return 1;
  return 2;
}
const cmpSpec = (a, b) => (a[0] - b[0]) || (a[1] - b[1]) || (a[2] - b[2]);

// The declared value of each token as the cascade would resolve it among UNCONDITIONAL rules whose
// selector lists one of `selectors` (matched against the comma-separated parts of each rule's
// selector, after trimming). Rules nested in an @media / @supports / @container condition are
// skipped. Among the rest, the winner is chosen by author-origin cascade order: !important beats
// normal; a normal unlayered declaration beats a normal layered one; then higher specificity; then
// source order (later wins). `!important` is stripped from the stored value. This models the
// declaration forms token files use (plain selectors, one @layer, a stray !important); it does not
// order competing named @layers against each other, which no site here uses.
function valuesForSelectors(rules, selectors) {
  const want = new Set(selectors);
  const out = new Map();
  const bestRank = new Map();
  let idx = 0;
  for (const r of rules) {
    if (r.conditions && r.conditions.length) continue;
    const matched = r.selector.split(",").map((s) => s.trim()).filter((p) => want.has(p));
    if (!matched.length) continue;
    const spec = matched.map(specificity).reduce((a, b) => (cmpSpec(b, a) > 0 ? b : a));
    const depth = Math.max(...matched.map(elementDepth));
    for (const [k, raw] of r.decls) {
      const important = /!\s*important\s*$/i.test(raw);
      const value = raw.replace(/!\s*important\s*$/i, "").trim();
      // Higher rank wins; compared lexicographically. A deeper element wins first (inheritance override),
      // then !important over normal; layer precedence reverses for !important (a layered !important beats
      // an unlayered one); then specificity; then source order.
      const layerBit = important ? (r.layered ? 1 : 0) : (r.layered ? 0 : 1);
      const rank = [depth, important ? 1 : 0, layerBit, spec[0], spec[1], spec[2], idx++];
      const prev = bestRank.get(k);
      if (!prev || cmpRank(rank, prev) >= 0) { out.set(k, value); bestRank.set(k, rank); }
    }
  }
  return out;
}
const cmpRank = (a, b) => { for (let i = 0; i < a.length; i++) { if (a[i] !== b[i]) return a[i] - b[i]; } return 0; };

// Canonical values per theme: the bare :root block, with the light block layered on top for light.
function canonicalThemes(canonText) {
  const rules = parseRules(canonText);
  const base = valuesForSelectors(rules, [CANON_BASE_SEL]);
  const light = new Map(base);
  for (const r of rules) {
    if (r.conditions && r.conditions.length) continue;
    if (r.selector.includes(CANON_LIGHT_MARK)) for (const [k, v] of r.decls) light.set(k, v);
  }
  return { dark: base, light };
}

// Split a var() argument list on its top-level commas (commas inside nested parens stay put).
function splitTopComma(s) {
  const parts = [];
  let depth = 0, cur = "";
  for (const ch of s) {
    if (ch === "(") { depth++; cur += ch; }
    else if (ch === ")") { depth--; cur += ch; }
    else if (ch === "," && depth === 0) { parts.push(cur); cur = ""; }
    else cur += ch;
  }
  parts.push(cur);
  return parts;
}

// Resolve every var() in a value to a literal, looking each reference up in `table` (the token set
// for one theme on one side: the site's declarations, or canonical's). A declared reference is
// followed (recursively) to its own literal; an undeclared one falls back to its var() fallback if
// present, else is reported; a reference cycle and excessive nesting are reported. Resolving each
// side within its own table lets a site alias one token to another (var(--x-fg)) and still be
// compared by the literal it renders.
function resolveValue(value, table, errors, label, touched = null, stack = [], depth = 0, undeclared = null) {
  let out = String(value);
  for (let guard = 0; guard < 200; guard++) {
    const i = out.indexOf("var(");
    if (i < 0) return out;
    let d = 0, end = -1;
    for (let j = i + 3; j < out.length; j++) {
      if (out[j] === "(") d++;
      else if (out[j] === ")") { d--; if (d === 0) { end = j; break; } }
    }
    if (end < 0) { errors.push(`${label}: malformed var() in "${value}"`); return out; }
    const args = splitTopComma(out.slice(i + 4, end));
    const name = args[0].trim();
    const fallback = args.length > 1 ? args.slice(1).join(",").trim() : undefined;
    let replacement;
    if (stack.includes(name)) { errors.push(`${label}: reference cycle through ${name}`); replacement = ""; }
    else if (depth > 32) { errors.push(`${label}: reference nesting too deep at ${name}`); replacement = ""; }
    else if (table.has(name)) { if (touched) touched.add(name); replacement = resolveValue(table.get(name), table, errors, label, touched, [...stack, name], depth + 1, undeclared); }
    else if (fallback !== undefined) { if (touched) touched.add(name); replacement = resolveValue(fallback, table, errors, label, touched, stack, depth + 1, undeclared); } // record the name even on the fallback branch (in `touched`), so a helper that exists only conditionally is still a dependency the off-chain checks see
    else { errors.push(`${label}: reference ${name} is not declared in this theme`); if (undeclared) undeclared.add(name); replacement = ""; }
    // CSS substitutes a var() as whole tokens, never merging with an adjacent one: "var(--n)rem" is a
    // number then an identifier, not a dimension. Keep that boundary so a concatenated fake value (e.g.
    // 0.875 + rem) cannot match canonical "0.875rem".
    const prevCh = i > 0 ? out[i - 1] : "";
    const nextCh = end + 1 < out.length ? out[end + 1] : "";
    const padL = /[A-Za-z0-9%]/.test(prevCh) ? " " : "";
    const padR = /[A-Za-z0-9%]/.test(nextCh) ? " " : "";
    out = out.slice(0, i) + padL + replacement + padR + out.slice(end + 1);
  }
  errors.push(`${label}: too many references in "${value}"`);
  return out;
}

// The prefers-color-scheme a condition establishes for the WHOLE block, or null. The condition must be
// the single prefers-color-scheme feature, optionally with a "screen and" / "all and" media-type prefix
// (both are always true on screen). Anything else adds an unchecked constraint, so its declarations do
// not apply throughout the theme and it returns null: "print and (prefers-color-scheme: dark)",
// "not (prefers-color-scheme: dark)", "(prefers-color-scheme: dark) and (min-width: 2000px)" all fail,
// and the block is then policed as an ordinary conditional.
function prefersScheme(condition) {
  const c = String(condition).trim().replace(/^@media\s+/i, "").replace(/\s+/g, "").toLowerCase();
  const m = /^(?:(?:screen|all)and)?\(prefers-color-scheme:(light|dark)\)$/.exec(c);
  return m ? m[1] : null;
}

// The token table a theme renders with: its unconditional selectors, plus any declarations inside an
// @media (prefers-color-scheme: <scheme>) whose selector the config named in mediaSelectors (a site
// that themes by system preference rather than a data-theme attribute). Resolved by the author
// cascade, exactly as valuesForSelectors does for unconditional rules.
function valuesForTheme(rules, spec, scheme) {
  const want = new Set(spec.selectors || []);
  const mediaWant = new Set(spec.mediaSelectors || []);
  const out = new Map();
  const bestRank = new Map();
  let idx = 0;
  for (const r of rules) {
    const parts = r.selector.split(",").map((s) => s.trim());
    const conditional = r.conditions && r.conditions.length;
    let use;
    if (!conditional) use = parts.filter((p) => want.has(p));
    else if (r.conditions.length === 1 && prefersScheme(r.conditions[0]) === scheme) use = parts.filter((p) => mediaWant.has(p));
    else use = [];
    if (!use.length) continue;
    const spc = use.map(specificity).reduce((a, b) => (cmpSpec(b, a) > 0 ? b : a));
    const depth = Math.max(...use.map(elementDepth));
    for (const [k, raw] of r.decls) {
      const important = /!\s*important\s*$/i.test(raw);
      const value = raw.replace(/!\s*important\s*$/i, "").trim();
      // A deeper element wins first (inheritance override), then !important over normal; layer precedence
      // reverses for !important (a layered !important beats an unlayered one); then specificity; then order.
      const layerBit = important ? (r.layered ? 1 : 0) : (r.layered ? 0 : 1);
      const rank = [depth, important ? 1 : 0, layerBit, spc[0], spc[1], spc[2], idx++];
      const prev = bestRank.get(k);
      if (!prev || cmpRank(rank, prev) >= 0) { out.set(k, value); bestRank.set(k, rank); }
    }
  }
  return out;
}

// The canonical tokens this rule governs: the type scale (--t-*) and every colour-bearing token
// (its value holds a hex / rgb / hsl literal or a color-mix()). Radii, layout sizes, fonts and the
// --tint percentage are neither colour nor scale and are not required to be mapped.
function colourScaleTokens(canonDark) {
  const set = new Set();
  for (const [k, v] of canonDark) {
    if (/^--t-\d+$/.test(k) || COLOUR_TEST.test(v) || /color-mix\(/i.test(v)) set.add(k);
  }
  return set;
}

// Pure core: given the canonical copy text, its pinned and actual sha256, the site's stylesheet
// texts and the config, return every token-parity problem.
function consumerCheck({ canonText, pinnedSha, actualSha, styleTexts, config }) {
  const problems = [];
  const tag = config.site ? config.site + ": " : "";
  if (pinnedSha !== actualSha)
    problems.push(`${tag}the vendored tokens.css has sha256 ${actualSha}, not the pinned ${pinnedSha} (the copy is not the canonical bytes it claims)`);
  const canon = canonicalThemes(canonText);
  // A native CSS nested rule (a style rule inside another style rule, or an at-rule inside one) is kept
  // apart: this flat parser cannot reconstruct its real selector, so every check below reads only the
  // flat rules, and mapped tokens declared in a nested context are refused outright further down.
  const allParsed = styleTexts.flatMap((t) => parseRules(t));
  const nestedRules = allParsed.filter((r) => r.nestedUnderStyle);
  const rules = allParsed.filter((r) => !r.nestedUnderStyle);
  const exceptions = config.exceptions || [];
  const notUsedList = config.notUsed || [];
  const notUsed = new Set(notUsedList);
  const siteThemes = config.siteThemes || {};
  const absentThemes = config.absentThemes || {};
  const governed = colourScaleTokens(canon.dark);
  // Every site token mapped in any theme, and every exception's (token, theme).
  const mappedTokensByTheme = {};
  const allMappedTokens = new Set();
  const allMappedCanon = new Set();
  // Every helper property a mapped value resolves THROUGH (so a conditional override of a helper that
  // a mapped token aliases cannot slip past the conditional-declaration check below).
  const dependencyTokens = new Set();
  for (const theme of ["dark", "light"]) {
    mappedTokensByTheme[theme] = new Set(Object.keys(siteThemes[theme]?.map || {}));
    for (const [sTok, cTok] of Object.entries(siteThemes[theme]?.map || {})) { allMappedTokens.add(sTok); allMappedCanon.add(cTok); }
  }

  const normCond = (c) => String(c).replace(/\s+/g, "").toLowerCase();
  // A theme that themes by system preference renders two different ways, each checked on its own:
  //   - EXPLICIT: a reader who chose this theme gets the unconditional `selectors` alone (no media).
  //   - SYSTEM PREFERENCE: a reader who chose nothing on a matching device gets the selectors that
  //     apply with NO theme attribute (`systemSelectors`) plus the named prefers-color-scheme block.
  // A theme without mediaSelectors renders one way, through its `selectors`.
  const pathsFor = (spec) => (spec.mediaSelectors && spec.mediaSelectors.length)
    ? [
        { label: " [explicit]", selectors: spec.selectors || [], mediaSelectors: [] },
        { label: " [system preference]", selectors: spec.systemSelectors || [], mediaSelectors: spec.mediaSelectors },
      ]
    : [{ label: "", selectors: spec.selectors || [], mediaSelectors: [] }];

  // The cascade only orders cross-element declarations soundly along the known chain html/:root -> body
  // (a descendant overrides the inherited value). Classify a selector's element as "root", "body", a
  // named type, or "?" (a bare class/attribute, which could sit on any element). Per selector set, map
  // each token to the element(s) that declare it and the value(s) each gives, so the checks below can
  // refuse a config the flat model cannot evaluate rather than guess.
  const elemClass = (sel) => { const e = subjectElement(sel); if (e === ":root" || e === "html") return "root"; return e === "*" ? "?" : e; };
  // Map each token to the element(s) it is declared on and the value(s) each gives, for ONE render path
  // and scheme, over exactly the rules that path renders: the unconditional p.selectors plus, when the
  // path names a prefers-color-scheme block, the matching media rules under p.mediaSelectors. Including
  // the media block matters because a token's winning declaration (hence the element a var() computes on)
  // may sit in it (a system-preference theme whose override lives under @media).
  const tokenElemValuesForPath = (p, scheme) => {
    const m = new Map();
    for (const r of rules) {
      const parts = r.selector.split(",").map((s) => s.trim());
      const conditional = r.conditions && r.conditions.length;
      let matched;
      if (!conditional) matched = parts.filter((s) => (p.selectors || []).includes(s));
      else if (r.conditions.length === 1 && prefersScheme(r.conditions[0]) === scheme) matched = parts.filter((s) => (p.mediaSelectors || []).includes(s));
      else matched = [];
      if (!matched.length) continue;
      const elems = [...new Set(matched.map(elemClass))];
      for (const [tok, raw] of r.decls) {
        const v = normVal(raw.replace(/!\s*important\s*$/i, "").trim());
        if (!m.has(tok)) m.set(tok, new Map());
        for (const e of elems) { if (!m.get(tok).has(e)) m.get(tok).set(e, new Set()); m.get(tok).get(e).add(v); }
      }
    }
    return m;
  };
  // Per render path and scheme: each token mapped to the ACTUAL selectors it is declared under (not the
  // collapsed element class). The bare-class check needs this because elemClass maps every bare class to
  // "?", so a reference on a DIFFERENT bare class than the alias would otherwise look guaranteed on the
  // alias's element; comparing real selectors keeps them distinct.
  const tokenSelsForPath = (p, scheme) => {
    const m = new Map();
    for (const r of rules) {
      const parts = r.selector.split(",").map((s) => s.trim());
      const conditional = r.conditions && r.conditions.length;
      let matched;
      if (!conditional) matched = parts.filter((s) => (p.selectors || []).includes(s));
      else if (r.conditions.length === 1 && prefersScheme(r.conditions[0]) === scheme) matched = parts.filter((s) => (p.mediaSelectors || []).includes(s));
      else matched = [];
      if (!matched.length) continue;
      for (const [tok] of r.decls) { if (!m.has(tok)) m.set(tok, new Set()); for (const s of matched) m.get(tok).add(s); }
    }
    return m;
  };
  const hasUnknownOrExotic = (byElem) => byElem && [...byElem.keys()].some((e) => e !== "root" && e !== "body");
  // The token table a reader sees ON a given element of the sound html/:root -> body chain, for one render
  // path. "root" reads only the root-class selectors (root-level values). "body" reads body's own raw
  // declarations overlaid on the :root tokens AS THEY COMPUTE ON :root: a custom property computes on its
  // declaring element and inherits the computed value, so a helper declared only on :root keeps its root-
  // computed value on body even when body overrides a token that helper references (the browser does not
  // re-substitute the inherited property on the descendant). Resolving the mapped token against this table
  // therefore reads body's own tokens with body's values and every inherited :root helper as its root
  // literal. The single deepest-wins table would instead re-substitute an inherited helper with body's
  // overrides (wrong), and a flat table would read a :root alias with body's overrides (wrong at :root).
  const ofClass = (arr, cls) => (arr || []).filter((s) => elemClass(s) === cls);
  const rawOn = (p, scheme, cls) => valuesForTheme(rules, { selectors: ofClass(p.selectors, cls), mediaSelectors: ofClass(p.mediaSelectors, cls) }, scheme);
  // Per render path: the raw :root table, the raw body table, and the body table a reader actually sees.
  // The body table overlays body's own raw declarations on the :root tokens AS THEY COMPUTE ON :root
  // (each resolved with the root table), because a custom property computes on its declaring element and
  // inherits the computed value. For each :root token we also keep the dependencies it resolved THROUGH
  // and any resolution errors, so that when a body alias reads an inherited :root helper (a literal in the
  // body table) those transitive dependencies are still seen by the conditional/nested checks and an
  // unresolved inherited reference is still reported, rather than lost behind the pre-resolved literal.
  const rootInfoFor = (p, scheme) => {
    const rawRoot = rawOn(p, scheme, "root");
    const bodyRaw = rawOn(p, scheme, "body");
    const lit = new Map(), deps = new Map(), err = new Map();
    for (const [k, v] of rawRoot) {
      const d = new Set(), e = [];
      lit.set(k, resolveValue(v, rawRoot, e, `${scheme}: :root ${k}`, d, [], 0, null));
      deps.set(k, d); err.set(k, e);
    }
    const bodyTable = new Map(lit);
    for (const [k, v] of bodyRaw) bodyTable.set(k, v);
    return { rawRoot, bodyRaw, bodyTable, deps, err };
  };

  for (const theme of ["dark", "light"]) {
    const spec = siteThemes[theme];
    if (!spec) {
      const why = absentThemes[theme];
      if (!why || !String(why).trim())
        problems.push(`${tag}the config declares no ${theme} theme; add its map, or state in absentThemes why the site has no ${theme} theme`);
      continue;
    }
    if (spec.mediaSelectors && spec.mediaSelectors.length && !(spec.systemSelectors && spec.systemSelectors.length))
      problems.push(`${tag}${theme}: mediaSelectors names a system-preference set, so systemSelectors must say which unconditional selectors apply when no theme attribute is set`);
    // A system-preference block whose selector also selects ANOTHER theme's explicit state can override
    // that explicit choice (the prefers-color-scheme block still applies to a reader who chose the other
    // theme on a matching device). Refuse it; a guarded selector such as :root:not([data-theme="dark"])
    // avoids the overlap.
    for (const mS of spec.mediaSelectors || []) {
      for (const other of ["dark", "light"]) {
        if (other === theme) continue;
        if ((siteThemes[other]?.selectors || []).some((eS) => eS.trim() === mS.trim()))
          problems.push(`${tag}${theme}: the system-preference selector ${mS} also selects the ${other} theme's explicit state, so this media block could override an explicit ${other} choice; constrain it (e.g. with :not([data-theme="${other}"]))`);
      }
    }
    const themeMapped = new Set(Object.values(spec.map || {}));
    // Per-theme coverage: in THIS theme every governed canonical token is mapped or listed not used.
    for (const tok of governed) {
      if (!themeMapped.has(tok) && !notUsed.has(tok))
        problems.push(`${tag}${theme}: canonical token ${tok} is neither mapped to a site token nor listed in notUsed`);
    }
    const paths = pathsFor(spec).map((p) => ({ p, vals: valuesForTheme(rules, p, theme), elemVals: tokenElemValuesForPath(p, theme), sels: tokenSelsForPath(p, theme), info: rootInfoFor(p, theme) }));
    for (const [siteTok, canonTok] of Object.entries(spec.map || {})) {
      const canonVal = canon[theme].get(canonTok);
      if (canonVal === undefined) {
        problems.push(`${tag}${theme}: ${siteTok} maps to ${canonTok}, which is not a canonical token in this theme`);
        continue;
      }
      const canonErr = [];
      const canonNorm = normVal(resolveValue(canonVal, canon[theme], canonErr, `${theme}: canonical ${canonTok}`));
      for (const e of canonErr) problems.push(`${tag}${e}`);
      // Only an UNCONDITIONAL exception (neither a condition nor a selector) describes a path's rendered
      // value; a conditional or selector-scoped exception is handled by its own check, not here.
      const exc = exceptions.find((e) => e.token === siteTok && e.theme === theme && !e.condition && !e.selector);
      let anyDrift = false;
      for (const { p, vals, elemVals, sels, info } of paths) {
        // Refuse a token the cascade model cannot order soundly: one declared BOTH off the sound
        // html/:root -> body chain (a bare class, which could sit on any element) AND on another element.
        // The two declarations compete where the bare class coincides with that element (a bare class placed
        // at :root is the same element as :root, where !important or source order decides), so the rendered
        // value is placement-dependent even when the raw declarations are identical (the same var() computes
        // against each element's own tokens). A token declared ONLY on the chain is evaluated normally; one
        // declared ONLY on a bare class is handled on the bare-class path below.
        const own = elemVals.get(siteTok);
        // The selector(s) in this path that declare the token off the sound html/:root -> body chain, named
        // in the messages below instead of an element class like "?".
        const offSel = [...p.selectors, ...p.mediaSelectors].filter((s) => { const c = elemClass(s); return c !== "root" && c !== "body"; });
        const offSelText = offSel.length ? offSel.join(", ") : "a bare class";
        if (own && own.size > 1 && hasUnknownOrExotic(own)) {
          problems.push(`${tag}${theme}${p.label}: ${siteTok} is declared on elements the cascade cannot order (under ${offSelText} and another element; a bare class may coincide with it, where order or !important decides); name the element or drop the ambiguous selector`);
          continue;
        }
        const ownKeys = own ? [...own.keys()] : [];
        const onChain = ownKeys.length > 0 && ownKeys.every((e) => e === "root" || e === "body");
        const elem = onChain ? (ownKeys.includes("body") ? "body" : "root") : null;
        const reach = elem === "body" ? new Set(["root", "body"]) : elem === "root" ? new Set(["root"]) : null;
        const table = elem === "body" ? info.bodyTable : elem === "root" ? info.rawRoot : vals;
        const siteVal = table.get(siteTok);
        let siteErr = [];
        const touched = new Set();
        const undeclared = new Set();
        // Resolve on the element this token computes on. Resolving against THAT element's table (not the
        // flattened one) is what honours a var() fallback: a reference absent on this element falls back
        // even if some other element declares it, so it is never wrongly treated as consumed here.
        const siteLit = resolveValue(siteVal ?? "", table, siteErr, `${theme}${p.label}: ${siteTok}`, touched, [], 0, undeclared);
        // On the body table an inherited :root helper is a pre-resolved literal, so fold back what it hid:
        // the dependencies it resolved THROUGH (so the conditional/nested/off-chain checks still see them,
        // including names a fallback inside it passed over, which resolveValue records in `touched`), and any
        // resolution errors it hit (so an unresolved inherited reference is still reported).
        if (elem === "body") for (const r of [...touched]) {
          if (info.deps.has(r) && !info.bodyRaw.has(r)) {
            for (const d of info.deps.get(r)) touched.add(d);
            for (const e of info.err.get(r)) siteErr.push(e);
          }
        }
        if (!elem) {
          // This token's own element is a bare class that could sit on any element, so its var() computes on
          // an unknown element. A reference it resolves through renders the same wherever the class sits only
          // when ONE of these holds, so anything else is refused:
          //   - it is a plain :root LITERAL (declared only at :root, resolving through nothing): every element
          //     inherits that one value identically. A :root HELPER does not qualify -- it computes on :root
          //     and inherits its root-computed value below :root, but if the class sits AT :root it would be
          //     recomputed with the class's own overrides, so the value is placement-dependent.
          //   - it is declared under EXACTLY the alias's own selectors and nowhere else: the two always
          //     co-occur and no other declaration competes. A reference ALSO declared at :root does not
          //     qualify, because if the class sits at :root that :root declaration competes on the same element
          //     (and !important or source order there can win), again placement-dependent.
          // Compare the real selectors, not the element class, so two different bare classes stay distinct. A
          // reference that took its own fallback (declared nowhere in this path) has no such declaration and is
          // safe. elemClass(s)==="root" marks :root/html selectors.
          const ownSels = new Set([...(sels.get(siteTok) || [])]);
          const setEqOwn = (rs) => rs.size === ownSels.size && [...rs].every((s) => ownSels.has(s));
          const isRootLiteral = (r, rs) => [...rs].every((s) => elemClass(s) === "root") && !(info.deps.get(r) && info.deps.get(r).size > 0);
          const uncertain = [...touched].find((r) => { const rs = sels.get(r); return rs && rs.size > 0 && !setEqOwn(rs) && !isRootLiteral(r, rs); });
          if (uncertain) {
            problems.push(`${tag}${theme}${p.label}: ${siteTok} is declared only under ${offSelText}, which the cascade cannot place (a bare class may sit on any element), and resolves through ${uncertain}, whose value is not guaranteed there: a reference is safe only when it is a plain :root literal (every element inherits it) or declared under exactly this selector and nowhere else; name the element or give ${siteTok} a literal value`);
            continue;
          }
        } else {
          // A reference actually consumed here is unplaceable when ANY of its declarations sits off the sound
          // chain (a bare class on any element) -- even one whose raw value matches another declaration's,
          // because the SAME var() expression computes against each element's own tokens and can render a
          // different value there (e.g. --helper:var(--base) on :root and on .skin, with .skin on <body>
          // reading body's --base). So refuse on any off-chain declaration, not only when the raw values
          // differ.
          const crossRef = [...touched].find((r) => hasUnknownOrExotic(elemVals.get(r)));
          if (crossRef) {
            problems.push(`${tag}${theme}${p.label}: ${siteTok} resolves through ${crossRef}, which is declared on an element the cascade cannot place (a bare class may sit on any element); name the element or drop the ambiguous selector`);
            continue;
          }
          // A reference that did not resolve here but IS declared out of this element's reach is unplaceable,
          // not simply undeclared: reword so it names the real reason -- a :root alias cannot read a value set
          // on body (body computes after :root), or a bare-class element cannot be placed. `every` and `some`
          // are equivalent on this condition: `nm` is in `undeclared` only because it did NOT resolve on this
          // element's table, so no declaration of it sits within reach, so EVERY declaring element is already
          // out of reach -- there is no in-reach declaration for a `some` to find. `every` states the invariant.
          for (const nm of undeclared) {
            const be = elemVals.get(nm);
            if (be && be.size && [...be.keys()].every((e) => !reach.has(e))) {
              siteErr = siteErr.filter((e) => !e.includes(`reference ${nm} is not declared`));
              siteErr.push([...be.keys()].every((e) => e === "body")
                ? `${theme}${p.label}: ${siteTok} resolves through ${nm}, which is declared on body; :root computes before body and cannot read a value set on body, so move ${nm} to :root or drop the reference`
                : `${theme}${p.label}: ${siteTok} resolves through ${nm}, which is declared only on an element the cascade cannot place (a bare class may sit on any element); name the element or drop the ambiguous selector`);
            }
          }
        }
        if (siteVal === undefined) {
          problems.push(`${tag}${theme}${p.label}: ${siteTok} is not declared under ${JSON.stringify([...p.selectors, ...p.mediaSelectors])}`);
          continue;
        }
        for (const t of touched) dependencyTokens.add(t);
        for (const e of siteErr) problems.push(`${tag}${e}`);
        if (siteErr.length) continue; // an unresolved reference is already a reported problem
        if (normVal(siteLit) === canonNorm) continue;
        anyDrift = true;
        if (exc && exc.reason && String(exc.reason).trim() && normVal(exc.value ?? "") === normVal(siteVal)) continue; // covered
        if (!exc) problems.push(`${tag}${theme}${p.label}: ${siteTok} = ${siteVal} differs from canonical ${canonTok} = ${canonVal} and is not an exception`);
        else if (!exc.reason || !String(exc.reason).trim()) problems.push(`${tag}${theme}: the exception for ${siteTok} has no reason`);
        else problems.push(`${tag}${theme}${p.label}: the exception for ${siteTok} records "${exc.value}", but it renders "${siteVal}"; update or remove it`);
      }
      if (exc && !anyDrift) problems.push(`${tag}${theme}: ${siteTok} now equals canonical ${canonTok} (${canonVal}) but is still listed as an exception; remove it`);
    }
  }

  // Native CSS nesting: a mapped token, or a helper a mapped token resolves through, declared inside a
  // style-rule-nested context (a selector inside a selector such as `.x { :root[data-theme="light"] {
  // ... } }`, an `&` form, an at-rule inside a style rule such as `:root[data-theme="light"] { @media
  // all { ... } }`, or an `@scope ( ... ) { selector }` block whose scope root constrains it) is REFUSED. The flat parser records such a rule by its inner selector alone, so
  // reading it would either hide a wrong value (the inner selector is mistaken for the theme block, or a
  // nested override of a helper that a mapped token aliases) or raise a false bare-selector or dark-drift
  // failure. There is no exception: write the rule flat so its real selector is visible. A style rule
  // nested only inside @media/@supports/@layer is not native nesting and is handled as a conditional
  // declaration below. dependencyTokens is populated by the value checks above, so it is ready here.
  const flaggedNested = new Set();
  for (const r of nestedRules) {
    for (const [tok] of r.decls) {
      if (!allMappedTokens.has(tok) && !dependencyTokens.has(tok)) continue;
      const where = `${r.styleAncestor} { ${r.selector} }`;
      const key = tok + " | " + where;
      if (flaggedNested.has(key)) continue;
      flaggedNested.add(key);
      problems.push(`${tag}${tok} is declared inside a nested rule (${where}); this check does not read native CSS nesting, so the value is not checked. Write the rule flat.`);
    }
  }

  // Conditional declarations: a mapped token (or a helper a mapped token resolves through) declared
  // inside @media/@supports/@container is unchecked unless (a) the whole block is a prefers-color-scheme
  // set a theme named in mediaSelectors (then it was compared through that theme's system-preference
  // path above), or (b) a conditional exception names the same condition and records the same value.
  // The theme(s) a selector renders: those whose selectors / systemSelectors / mediaSelectors name it.
  const themesOfParts = (parts) => {
    const s = new Set();
    for (const t of ["dark", "light"]) {
      const sp = siteThemes[t];
      if (sp && [...(sp.selectors || []), ...(sp.systemSelectors || []), ...(sp.mediaSelectors || [])].some((sel) => parts.includes(sel))) s.add(t);
    }
    return s;
  };
  const condExcUsed = new Set();
  const flaggedConditional = new Set();
  for (const r of rules) {
    if (!r.conditions || !r.conditions.length) continue;
    const cond = r.conditions.join(" ");
    const scheme = r.conditions.length === 1 ? prefersScheme(r.conditions[0]) : null;
    const parts = r.selector.split(",").map((s) => s.trim());
    const blockThemes = themesOfParts(parts);
    for (const [tok, raw] of r.decls) {
      if (!allMappedTokens.has(tok) && !dependencyTokens.has(tok)) continue;
      const namedForScheme = scheme && siteThemes[scheme]?.mediaSelectors?.some((sel) => parts.includes(sel));
      if (namedForScheme) {
        // The system-preference path checks this block's value, but an !important there also wins over
        // ANOTHER theme's explicit choice (an important declaration beats specificity), so it is not
        // confined to the system path; refuse it rather than pass it on the system path alone.
        if (/!\s*important\s*$/i.test(raw)) {
          const impKey = tok + " | !important | " + r.selector;
          if (!flaggedConditional.has(impKey)) {
            flaggedConditional.add(impKey);
            problems.push(`${tag}${tok} is declared !important inside the ${scheme} system-preference block (${cond}); !important there overrides an explicit choice of another theme, so drop !important or move the value out of the media block`);
          }
        }
        continue;
      }
      const declVal = raw.replace(/!\s*important\s*$/i, "").trim();
      const key = tok + " | " + cond + " | " + r.selector;
      if (flaggedConditional.has(key)) continue;
      // A conditional exception must also match the theme the block renders (when known), so a dark
      // exception cannot authorize a light override of the same token under the same condition.
      const condExc = exceptions.find((e) => e.token === tok && e.condition && normCond(e.condition) === normCond(cond) && e.reason && String(e.reason).trim() && (blockThemes.size === 0 || blockThemes.has(e.theme)));
      if (condExc) {
        condExcUsed.add(condExc);
        if (normVal(condExc.value ?? "") !== normVal(declVal)) {
          flaggedConditional.add(key);
          problems.push(`${tag}the exception for ${tok} inside ${cond} records "${condExc.value}", but the block now declares "${declVal}"; update or remove it`);
        }
        continue;
      }
      flaggedConditional.add(key);
      problems.push(`${tag}${tok} is declared inside ${cond} but not checked there; name its selector in that theme's mediaSelectors (for a prefers-color-scheme set) or add a reasoned exception with condition "${cond}"`);
    }
  }

  // Unconditional declarations under an UNNAMED selector that is built ENTIRELY from bare element,
  // universal or :root compounds (html, body, a type name, *, :root, in any combination and with any
  // combinators, e.g. "body", "html:root", "html body", "html > body", ":root body", "html *",
  // ":root:root"): every such selector matches the root/body of EVERY theme, so a mapped token (or a
  // helper a mapped token resolves through) declared there does apply to a governed theme, yet the
  // value checks above (which read only named selectors) never see it, and an override would pass
  // silently. Report it, unless a selector exception names that selector, token and value with a reason.
  // A selector is theme-dependent as soon as SOME compound carries a class, id, attribute, or a
  // pseudo-class other than :root (a component scope like .card, a sibling/separate-theme layer like
  // body.light-mode, a constrained descendant like "body.light-mode main" or '[data-theme="light"]
  // body', or a pseudo-class whose argument could carry a theme class such as body:not(.x) / :is(body)):
  // those are NOT refused here, because the flat model cannot tell such a layer from a real override
  // without the page's DOM, so they are a documented Known limit. Each part of a selector list is judged
  // on its own: a part read on an unconditional path (a theme's selectors or systemSelectors) is read by
  // the value checks above, but a bare, unnamed part is still refused even when another part of the same
  // list is such a named selector, since one rule carries one value for all its parts and the bare part
  // carries that value into the other themes unseen.
  // The skip set holds only selectors READ ON AN UNCONDITIONAL PATH: a theme's explicit `selectors` and
  // its `systemSelectors` (the ones that apply with no theme attribute). `mediaSelectors` are read only
  // inside the @media (prefers-color-scheme) block, so a bare selector named ONLY there does not have its
  // UNCONDITIONAL declarations checked; exempting it would let an unconditional override under that bare
  // selector escape. Media-only selectors are therefore left out of the skip set.
  const normSel = (s) => String(s).replace(/\s+/g, " ").trim();
  const namedSelectors = new Set();
  for (const t of ["dark", "light"]) {
    const sp = siteThemes[t];
    if (!sp) continue;
    for (const sel of [...(sp.selectors || []), ...(sp.systemSelectors || [])]) namedSelectors.add(normSel(sel));
  }
  // True only when EVERY compound of the selector is bare: a type name and/or `*` and/or one or more
  // `:root` pseudo-classes, with no class, id, attribute, functional pseudo-class (`(`), pseudo-element
  // (`::`), or any pseudo-class other than `:root`. One non-bare compound anywhere (including inside a
  // combinator chain) makes the selector theme-dependent and leaves it unrefused.
  const isAllBareSelector = (part) => {
    const p = normSel(part);
    if (p === "") return false;
    if (/[.#\[(]/.test(p) || /::/.test(p)) return false;
    for (const c of p.split(/\s*[>+~]\s*|\s+/).filter(Boolean)) {
      let rest = c;
      const typeMatch = rest.match(/^([a-zA-Z][\w-]*|\*)/);
      if (typeMatch) rest = rest.slice(typeMatch[0].length);
      rest = rest.replace(/^(?::root\b)+/i, "");
      if (rest !== "") return false;
    }
    return p.split(/\s*[>+~]\s*|\s+/).filter(Boolean).length > 0;
  };
  // Split a selector list only at TOP-LEVEL commas: a comma inside a functional pseudo-class
  // (:is(.card, h2), :where(...)), a bracketed attribute ([data-label="one,body,two"]) or a quoted
  // string is part of one compound, not a list separator. A naive split on every comma would turn such
  // an inner fragment into a bare "part" (h2, body) and refuse a selector that is in fact constrained
  // and outside this guard's scope. A CSS escape (a backslash and the character after it, e.g. the
  // escaped comma in `.card\,body`) is consumed as a literal before any punctuation is interpreted, so an
  // escaped comma is not a separator and an escaped opening bracket/paren/quote does not open a nesting
  // context that would hide a later real separator.
  const splitTopLevelCommas = (sel) => {
    const out = [];
    let buf = "", paren = 0, bracket = 0, quote = "";
    for (let i = 0; i < sel.length; i++) {
      const ch = sel[i];
      if (ch === "\\") { buf += ch; if (i + 1 < sel.length) { buf += sel[i + 1]; i++; } continue; }
      if (quote) { buf += ch; if (ch === quote) quote = ""; continue; }
      if (ch === '"' || ch === "'") { quote = ch; buf += ch; continue; }
      if (ch === "(") { paren++; buf += ch; continue; }
      if (ch === ")") { if (paren) paren--; buf += ch; continue; }
      if (ch === "[") { bracket++; buf += ch; continue; }
      if (ch === "]") { if (bracket) bracket--; buf += ch; continue; }
      if (ch === "," && paren === 0 && bracket === 0) { out.push(buf); buf = ""; continue; }
      buf += ch;
    }
    out.push(buf);
    return out;
  };
  const selExcUsed = new Set();
  const flaggedUnnamed = new Set();
  for (const r of rules) {
    if (r.conditions && r.conditions.length) continue;
    if (r.inKeyframes) continue;   // "from" / "to" / "50%" are keyframe stops, not page elements
    const parts = splitTopLevelCommas(r.selector).map((s) => normSel(s));
    for (const part of parts) {
      if (namedSelectors.has(part)) continue;   // a part read on an unconditional path by the value checks
      if (!isAllBareSelector(part)) continue;    // a theme-dependent unnamed part is a Known limit
      for (const [tok, raw] of r.decls) {
        if (!allMappedTokens.has(tok) && !dependencyTokens.has(tok)) continue;
        const declVal = raw.replace(/!\s*important\s*$/i, "").trim();
        const key = tok + " | " + part;
        if (flaggedUnnamed.has(key)) continue;
        const selExc = exceptions.find((e) => e.token === tok && e.selector && normSel(e.selector) === part && e.reason && String(e.reason).trim());
        if (selExc) {
          selExcUsed.add(selExc);
          if (normVal(selExc.value ?? "") !== normVal(declVal)) {
            flaggedUnnamed.add(key);
            problems.push(`${tag}the exception for ${tok} under ${part} records "${selExc.value}", but the rule now declares "${declVal}"; update or remove it`);
          }
          continue;
        }
        flaggedUnnamed.add(key);
        problems.push(`${tag}${tok} is declared under ${part}, which no theme names and is built only from bare element, universal or :root selectors, so it matches every theme and its value is never checked; name that selector in a theme's selectors, or add a reasoned exception with selector "${part}"`);
      }
    }
  }

  // Exception hygiene: an unconditional exception must match a mapped (token, theme); a conditional one
  // must match a conditional declaration of its token under its condition. Either way, a stale entry.
  const condDeclKeys = new Set();
  for (const r of rules) if (r.conditions && r.conditions.length) for (const [tok] of r.decls) condDeclKeys.add(tok + " | " + normCond(r.conditions.join(" ")));
  for (const e of exceptions) {
    if (e.condition) {
      if (!condExcUsed.has(e) && !condDeclKeys.has(e.token + " | " + normCond(e.condition)))
        problems.push(`${tag}the exception for ${e.token} inside ${e.condition} matches no conditional declaration; remove it`);
    } else if (e.selector) {
      if (!selExcUsed.has(e))
        problems.push(`${tag}the exception for ${e.token} under ${e.selector} matches no bare-selector declaration; remove it`);
    } else if (!mappedTokensByTheme[e.theme]?.has(e.token)) {
      problems.push(`${tag}the exception for ${e.token} (${e.theme}) matches no mapped token; remove it`);
    }
  }

  // notUsed hygiene: a not-used token must not also be mapped, and must be a real canonical token.
  for (const n of notUsedList) {
    if (allMappedCanon.has(n)) problems.push(`${tag}notUsed lists ${n}, which is also mapped; a token is either used (mapped) or not`);
    if (!canon.dark.has(n) && !canon.light.has(n)) problems.push(`${tag}notUsed lists ${n}, which is not a canonical token`);
  }
  return [...new Set(problems)];
}

// The 1-based line numbers where a Sass/Less "//" line comment begins. CSS has no // comment, so a
// bare // in comment position means the input is not CSS and this parser (which keeps // as ordinary
// text) would misread the rule around it (a // that comments out a ; or } or the next rule). A // is
// ignored when it sits inside a quoted string, inside a url(...) token (quoted or not, so url(//host)
// and url(https://...) are safe), inside a /* */ comment, backslash-escaped, OR inside a CUSTOM-PROPERTY
// value (between the : of a `--name:` declaration and its ; or }). Only a custom property accepts
// arbitrary value tokens, so --x: https://example.com is valid CSS: the whole value is captured to its
// terminator regardless of the //, nothing after it is misread. A // anywhere else -- selector position
// (a pseudo-class colon such as a:hover does NOT start a value), a normal property's value, an at-rule
// prelude, between declarations -- can swallow structure and is flagged. The value begins only at the
// colon of a name that starts with -- sitting in declaration position (after {, } or ;).
function slashSlashLines(cssText) {
  const hits = [];
  const n = cssText.length;
  let line = 1, quote = "", i = 0, depth = 0, inValue = false, declStart = 0, vdepth = 0, paren = 0;
  const step = (c) => { if (c === "\n") line++; };
  while (i < n) {
    const ch = cssText[i];
    if (quote) {
      if (ch === "\\") { step(cssText[i + 1]); i += 2; continue; }
      if (ch === quote) quote = "";
      step(ch); i++; continue;
    }
    if (ch === "/" && cssText[i + 1] === "*") { // /* */ comment
      i += 2;
      while (i < n && !(cssText[i] === "*" && cssText[i + 1] === "/")) { step(cssText[i]); i++; }
      i += 2; continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; i++; continue; }
    if (ch === "\\") { step(cssText[i + 1]); i += 2; continue; } // escaped char outside a string
    if ((ch === "u" || ch === "U") && /^url\(/i.test(cssText.slice(i, i + 4))) { // url(...): skip to the matching )
      i += 4;
      let q = "";
      while (i < n) {
        const c = cssText[i];
        if (c === "\\") { step(cssText[i + 1]); i += 2; continue; } // an escape (\) ... \) is URL text, not the end, quoted or not
        if (q) { if (c === q) q = ""; step(c); i++; continue; }
        if (c === '"' || c === "'") { q = c; i++; continue; }
        if (c === ")") { i++; break; }
        step(c); i++;
      }
      continue;
    }
    // A // in comment position (not inside a custom-property value) is the hazard; one inside such a value
    // is ordinary value text in CSS, so let it fall through and keep scanning (its terminator still ends it).
    if (ch === "/" && cssText[i + 1] === "/" && !inValue) { hits.push(line); i += 2; while (i < n && cssText[i] !== "\n") i++; continue; }
    if (inValue) {
      // Inside a custom-property value, a (), [] or {} block is value text: a ; or } within it does NOT end
      // the value. Only a declaration-level ; or } (vdepth 0) ends the exemption; a } there also closes the
      // rule. Strings, url() and /* */ were already skipped above, so these brackets are real value tokens.
      // A ) at vdepth 0 closes an enclosing @supports/feature test the value sits in (e.g.
      // @supports (--x: https://a)): it ends the value and closes that paren.
      if (ch === "(" || ch === "[" || ch === "{") vdepth++;
      else if (ch === ")" || ch === "]") { if (vdepth > 0) vdepth--; else { inValue = false; if (ch === ")" && paren > 0) paren--; declStart = i + 1; } }
      else if (ch === "}") { if (vdepth > 0) vdepth--; else { inValue = false; if (depth > 0) depth--; declStart = i + 1; } }
      else if (ch === ";" && vdepth === 0) { inValue = false; declStart = i + 1; }
    } else {
      // A custom-property declaration begins a value either inside a rule block (depth > 0) or inside an
      // @supports/feature-query parenthesis (paren > 0), e.g. @supports (--x: https://a){...}. Track paren
      // nesting so the value text in such a test is not misread as a // comment; a ( also resets the name
      // candidate so the property name is read from just after it.
      if (ch === "{") { depth++; declStart = i + 1; }
      else if (ch === "}") { if (depth > 0) depth--; declStart = i + 1; }
      else if (ch === ";") { declStart = i + 1; }
      else if (ch === "(") { paren++; declStart = i + 1; }
      else if (ch === ")") { if (paren > 0) paren--; declStart = i + 1; }
      else if (ch === ":" && (depth > 0 || paren > 0) && /^--(?:\\(?:[0-9a-fA-F]{1,6}\s?|[^\n])|[-\w]|[^\x00-\x7F])+$/.test(cssText.slice(declStart, i).replace(/\/\*[\s\S]*?\*\//g, "").trim())) { inValue = true; vdepth = 0; } // a custom-property value begins; a selector/pseudo-class colon does not. The name is -- then CSS name code points: ASCII [-\w], any non-ASCII char, or a backslash escape -- including a hex escape with its optional whitespace terminator like \31 -- so --donnees and --\31 x qualify; a /* */ comment before the name is stripped from the candidate
    }
    step(ch); i++;
  }
  return hits;
}

// Refuse a style input that is not plain CSS: a Sass/Less source (by extension) or any stylesheet that
// carries a // line comment. Either would be misread as CSS and let a drift pass silently, so the site
// is told to compile to CSS first and point `styles` at the compiled output. Takes the RAW file text and
// reports the file's OWN 1-based line: for an .html input it scans each <style> block's contents and
// offsets the line by where that block begins in the file, so the number points at the real comment (not
// at a line counted from the start of the extracted style text). Returns problem strings.
function scssGuard(path, rawText) {
  const out = [];
  const ext = /\.(scss|sass|less)$/i.exec(path);
  if (ext) out.push(`${path} is a ${ext[1].toLowerCase()} source, not CSS; this check reads CSS, so compile it to CSS first and point styles at the compiled output`);
  const note = (line) => out.push(`${path}:${line}: a Sass/Less "//" line comment is not valid CSS, so this check cannot read the rule around it; compile to CSS first`);
  if (/\.html?$/i.test(path)) {
    for (const m of rawText.matchAll(/<style[^>]*>([\s\S]*?)(<\/style>)/gi)) {
      // Content start measured from the match END (opening tag = whole match minus content minus closing
      // tag), so a content string that also occurs inside the opening tag (<style title="a">a</style>)
      // does not mislead a first-occurrence search.
      const contentStart = m.index + m[0].length - m[2].length - m[1].length;
      const baseLine = rawText.slice(0, contentStart).split("\n").length; // file line where the block content begins
      for (const line of slashSlashLines(m[1])) note(baseLine + line - 1);
    }
  } else {
    for (const line of slashSlashLines(rawText)) note(line);
  }
  return out;
}

// The token-bearing CSS of a style input: an .html/.htm file contributes the text of its <style>
// blocks (so a site whose theme lives in index.html is read); any other file is its own text.
function styleCssOf(path, text) {
  if (!/\.html?$/i.test(path)) return text;
  const blocks = [...text.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi)].map((m) => m[1]);
  return blocks.join("\n");
}

// The full consumer check from raw style inputs ([{ path, raw }]), the same path the command line takes:
// refuse any non-CSS input first (so a Sass/Less source or a // line comment never reaches the parser and
// passes silently), otherwise run the pure core on the extracted CSS. Kept separate from file reading so
// the self-test drives this exact wiring (the guard call AND the early return) without touching disk.
function consumerCheckFromInputs({ canonText, pinnedSha, actualSha, styleInputs, config }) {
  const tag = config.site ? config.site + ": " : "";
  const guardProblems = [];
  const styleTexts = styleInputs.map(({ path, raw }) => {
    for (const g of scssGuard(path, raw)) guardProblems.push(tag + g);
    return styleCssOf(path, raw);
  });
  if (guardProblems.length) return [...new Set(guardProblems)];
  return consumerCheck({ canonText, pinnedSha, actualSha, styleTexts, config });
}

// Read the config and its referenced files, then run the pure core.
function runConsumer(configPath) {
  const cfgAbs = isAbsolute(configPath) ? configPath : join(process.cwd(), configPath);
  const config = JSON.parse(readFileSync(cfgAbs, "utf8"));
  const baseDir = dirname(cfgAbs);
  const rel = (p) => (isAbsolute(p) ? p : join(baseDir, p));
  const canonBuf = readFileSync(rel(config.canonicalCopy));
  const actualSha = createHash("sha256").update(canonBuf).digest("hex");
  const styleInputs = (config.styles || []).map((p) => ({ path: p, raw: readFileSync(rel(p), "utf8") }));
  return consumerCheckFromInputs({ canonText: canonBuf.toString("utf8"), pinnedSha: config.canonicalSha256, actualSha, styleInputs, config });
}

function consumerSelfTest() {
  const sha256 = (t) => createHash("sha256").update(Buffer.from(t, "utf8")).digest("hex");
  const canon =
    ':root{--bg:#0a0a12;--accent:#b794ff;--muted:#8f8da6;--t-14:0.875rem;}\n' +
    ':root[data-theme="light"],.theme-light{--bg:#f4f3fa;--accent:#5b21b6;--muted:#5c5872;}';
  const sha = sha256(canon);
  const cleanStyles = [
    ".tsw-dark{--c-bg:#0a0a12;--c-accent:#b794ff;--c-muted:#8f8da6;--c-t14:0.875rem;}",
    ".tsw-light{--c-bg:#f4f3fa;--c-accent:#5b21b6;--c-muted:#5c5872;}",
  ];
  const driftStyles = [
    ".tsw-dark{--c-bg:#0a0a12;--c-accent:#ffffff;--c-muted:#8f8da6;--c-t14:0.875rem;}",
    ".tsw-light{--c-bg:#f4f3fa;--c-accent:#5b21b6;--c-muted:#5c5872;}",
  ];
  const baseCfg = () => ({
    site: "fixture",
    siteThemes: {
      dark: { selectors: [".tsw-dark"], map: { "--c-bg": "--bg", "--c-accent": "--accent", "--c-muted": "--muted", "--c-t14": "--t-14" } },
      light: { selectors: [".tsw-dark", ".tsw-light"], map: { "--c-bg": "--bg", "--c-accent": "--accent", "--c-muted": "--muted", "--c-t14": "--t-14" } },
    },
    notUsed: [],
    exceptions: [],
  });
  const one = (name, { actualSha = sha, styleTexts = cleanStyles, config }, wantAtLeast) => {
    const got = consumerCheck({ canonText: canon, pinnedSha: sha, actualSha, styleTexts, config });
    const ok = wantAtLeast ? got.length >= wantAtLeast : got.length === 0;
    if (!ok) { console.error(`consumer self-test "${name}" failed (want ${wantAtLeast ? ">=" + wantAtLeast : "0"}):`, got); process.exit(1); }
  };
  // A clean, fully-mapped config with matching values passes.
  one("clean parity", { config: baseCfg() }, 0);
  // 1) the vendored copy is not the pinned bytes.
  one("sha mismatch", { actualSha: "deadbeef", config: baseCfg() }, 1);
  // 2) a mapped token's value drifts and is not excepted.
  one("uncovered drift", { styleTexts: driftStyles, config: baseCfg() }, 1);
  // 3a) an exception that no longer differs from canonical.
  { const c = baseCfg(); c.exceptions = [{ token: "--c-accent", theme: "dark", value: "#b794ff", reason: "stale" }]; one("stale exception (now matches)", { config: c }, 1); }
  // 3b) a real drift whose exception has no reason.
  { const c = baseCfg(); c.exceptions = [{ token: "--c-accent", theme: "dark", value: "#ffffff", reason: "" }]; one("exception without a reason", { styleTexts: driftStyles, config: c }, 1); }
  // 3c) an exception whose recorded value no longer matches the stylesheet.
  { const c = baseCfg(); c.exceptions = [{ token: "--c-accent", theme: "dark", value: "#eeeeee", reason: "x" }]; one("stale exception value", { styleTexts: driftStyles, config: c }, 1); }
  // 4) a canonical colour/scale token neither mapped nor listed not-used.
  { const c = baseCfg(); delete c.siteThemes.dark.map["--c-t14"]; delete c.siteThemes.light.map["--c-t14"]; one("uncovered canonical token", { config: c }, 1); }
  // notUsed satisfies coverage for a token the site does not consume.
  { const c = baseCfg(); delete c.siteThemes.dark.map["--c-t14"]; delete c.siteThemes.light.map["--c-t14"]; c.notUsed = ["--t-14"]; one("notUsed covers it", { config: c }, 0); }
  // A legitimate, reasoned exception for a real drift passes.
  { const c = baseCfg(); c.exceptions = [{ token: "--c-accent", theme: "dark", value: "#ffffff", reason: "documented contrast tuning" }]; one("reasoned exception passes", { styleTexts: driftStyles, config: c }, 0); }
  // 5) a declaration nested in @media must not hide a drift in the unconditional (rendered) value.
  const mediaStyles = [
    ".tsw-dark{--c-bg:#ffffff;--c-accent:#b794ff;--c-muted:#8f8da6;--c-t14:0.875rem;} @media print{.tsw-dark{--c-bg:#0a0a12;}}",
    ".tsw-light{--c-bg:#f4f3fa;--c-accent:#5b21b6;--c-muted:#5c5872;}",
  ];
  one("@media override does not mask a drift", { styleTexts: mediaStyles, config: baseCfg() }, 1);
  // 6) a token whose value references other tokens: renamed references compare equal, a real drift is caught.
  {
    const c2 = ":root{--signal:#6d28d9;--bg-2:#11111c;--k:color-mix(in srgb, var(--signal) 52%, var(--bg-2));}";
    const sha2 = createHash("sha256").update(Buffer.from(c2, "utf8")).digest("hex");
    const cfg2 = () => ({ site: "ref", siteThemes: { dark: { selectors: [".d"], map: { "--s-signal": "--signal", "--s-bg2": "--bg-2", "--s-k": "--k" } } }, absentThemes: { light: "fixture is dark-only" }, notUsed: [], exceptions: [] });
    const run2 = (styleTexts) => consumerCheck({ canonText: c2, pinnedSha: sha2, actualSha: sha2, styleTexts, config: cfg2() });
    const okRefs = run2([".d{--s-signal:#6d28d9;--s-bg2:#11111c;--s-k:color-mix(in srgb, var(--s-signal) 52%, var(--s-bg2));}"]);
    if (okRefs.length) { console.error('consumer self-test "renamed references pass" failed:', okRefs); process.exit(1); }
    const badRefs = run2([".d{--s-signal:#6d28d9;--s-bg2:#11111c;--s-k:color-mix(in srgb, var(--s-signal) 60%, var(--s-bg2));}"]);
    if (!badRefs.length) { console.error('consumer self-test "referenced-value drift caught" failed'); process.exit(1); }
    // A mis-cased custom-property reference the browser cannot resolve is drift, not a match.
    const miscased = run2([".d{--s-signal:#6d28d9;--s-bg2:#11111c;--s-k:color-mix(in srgb, var(--S-SIGNAL) 52%, var(--s-bg2));}"]);
    if (!miscased.length) { console.error('consumer self-test "mis-cased reference caught" failed'); process.exit(1); }
  }
  // 7) a higher-specificity override wins even when a lower-specificity rule for the same token
  //    appears later in source order, so source order alone cannot hide drift.
  {
    const specCfg = () => ({ site: "spec", siteThemes: { light: { selectors: [":root", ':root[data-theme="light"]'], map: { "--c-bg": "--bg" } } }, absentThemes: { dark: "fixture is light-only" }, notUsed: ["--accent", "--muted", "--t-14"], exceptions: [] });
    // :root[data-theme="light"] (higher specificity) sets the drift first; :root (lower) "fixes" it later.
    const masked = [':root[data-theme="light"]{--c-bg:#ffffff} :root{--c-bg:#f4f3fa}'];
    const got = consumerCheck({ canonText: canon, pinnedSha: sha, actualSha: sha, styleTexts: masked, config: specCfg() });
    if (!got.length) { console.error('consumer self-test "specificity-masked drift caught" failed'); process.exit(1); }
    // Same token, matching value under the higher-specificity selector: passes.
    const okSpec = [':root[data-theme="light"]{--c-bg:#f4f3fa} :root{--c-bg:#ffffff}'];
    const got2 = consumerCheck({ canonText: canon, pinnedSha: sha, actualSha: sha, styleTexts: okSpec, config: specCfg() });
    if (got2.length) { console.error('consumer self-test "specificity winner matches" failed:', got2); process.exit(1); }
  }
  // 8) tokens inside an unconditional grouping at-rule (@layer) are read, not treated as conditional.
  {
    const layerCfg = () => ({ site: "layer", siteThemes: { dark: { selectors: [".d"], map: { "--c-bg": "--bg" } } }, absentThemes: { light: "fixture is dark-only" }, notUsed: ["--accent", "--muted", "--t-14"], exceptions: [] });
    const layered = ["@layer tokens { .d{--c-bg:#0a0a12;} }"];
    const got = consumerCheck({ canonText: canon, pinnedSha: sha, actualSha: sha, styleTexts: layered, config: layerCfg() });
    if (got.length) { console.error('consumer self-test "@layer declaration read" failed:', got); process.exit(1); }
    // An unlayered declaration outranks a layered one, so a layered "fix" cannot mask an unlayered drift.
    const mixed = [".d{--c-bg:#ffffff} @layer tokens { .d{--c-bg:#0a0a12;} }"];
    const gotMixed = consumerCheck({ canonText: canon, pinnedSha: sha, actualSha: sha, styleTexts: mixed, config: layerCfg() });
    if (!gotMixed.length) { console.error('consumer self-test "unlayered beats layered" failed'); process.exit(1); }
  }
  // 9) !important: a correct value with !important passes; an !important override that drifts is caught.
  {
    const impCfg = () => ({ site: "imp", siteThemes: { dark: { selectors: [".d"], map: { "--c-bg": "--bg" } } }, absentThemes: { light: "fixture is dark-only" }, notUsed: ["--accent", "--muted", "--t-14"], exceptions: [] });
    const okImp = consumerCheck({ canonText: canon, pinnedSha: sha, actualSha: sha, styleTexts: [".d{--c-bg:#0a0a12 !important;}"], config: impCfg() });
    if (okImp.length) { console.error('consumer self-test "!important value passes" failed:', okImp); process.exit(1); }
    const badImp = consumerCheck({ canonText: canon, pinnedSha: sha, actualSha: sha, styleTexts: [".d{--c-bg:#ffffff !important} .d{--c-bg:#0a0a12}"], config: impCfg() });
    if (!badImp.length) { console.error('consumer self-test "!important override drift caught" failed'); process.exit(1); }
  }
  // 10) coverage is PER THEME: a token mapped in dark but left out of the light map is a light-theme
  //     coverage gap, so a light drift can no longer slip through an unmapped light token.
  { const c = baseCfg(); delete c.siteThemes.light.map["--c-accent"]; one("per-theme coverage gap (light)", { config: c }, 1); }
  // 11) a config must declare both themes unless absentThemes says why; stating a reason clears it.
  { const c = baseCfg(); delete c.siteThemes.light; one("missing light theme", { config: c }, 1); }
  { const c = baseCfg(); delete c.siteThemes.light; c.absentThemes = { light: "this fixture has no light theme" };
    // dark still fully covers; declaring the absence clears the missing-theme problem.
    one("absent theme with a reason", { config: c }, 0); }
  // 12) a site that themes by system preference renders two ways, each checked on its own: the EXPLICIT
  //     path (chosen theme) and the SYSTEM-PREFERENCE path (no theme attribute on a matching device).
  {
    const cps = ':root{--bg:#0a0a12;--accent:#b794ff;--muted:#8f8da6;--t-14:0.875rem;}\n:root[data-theme="light"]{--bg:#f4f3fa;--accent:#5b21b6;--muted:#5c5872;}';
    const cpsSha = sha256(cps);
    const cfg = () => ({ site: "cps",
      siteThemes: {
        dark: { selectors: [":root"], map: { "--bg": "--bg", "--accent": "--accent", "--muted": "--muted", "--t-14": "--t-14" } },
        light: { selectors: [":root", ':root[data-theme="light"]'], systemSelectors: [":root"], mediaSelectors: [':root:not([data-theme="dark"])'], map: { "--bg": "--bg", "--accent": "--accent", "--muted": "--muted", "--t-14": "--t-14" } },
      }, notUsed: [], exceptions: [] });
    // explicit light block, then a system-preference block; `expl` and `sys` set each path independently.
    const run = (expl, sys) => consumerCheck({ canonText: cps, pinnedSha: cpsSha, actualSha: cpsSha,
      styleTexts: [':root{--bg:#0a0a12;--accent:#b794ff;--muted:#8f8da6;--t-14:0.875rem;}\n:root[data-theme="light"]{' + expl + '}\n@media (prefers-color-scheme: light){:root:not([data-theme="dark"]){' + sys + '}}'], config: cfg() });
    const correct = "--bg:#f4f3fa;--accent:#5b21b6;--muted:#5c5872;";
    const okCps = run(correct, correct);
    if (okCps.length) { console.error('consumer self-test "both light paths pass" failed:', okCps); process.exit(1); }
    // gap 2a: the explicit block drifts while the system block is correct. The merged check let the
    //         system block win and hid it; the explicit path now catches it.
    const explDrift = run("--bg:#f4f3fa;--accent:#000000;--muted:#5c5872;", correct);
    if (!explDrift.some((p) => p.includes("[explicit]") && p.includes("--accent"))) { console.error('consumer self-test "explicit-path drift caught" failed:', explDrift); process.exit(1); }
    // gap 2b: the system block omits --accent (so a no-choice reader on a light device gets :root's dark
    //         accent); the system path catches the uncovered token.
    const sysGap = run(correct, "--bg:#f4f3fa;--muted:#5c5872;");
    if (!sysGap.some((p) => p.includes("[system preference]") && p.includes("--accent"))) { console.error('consumer self-test "system-path uncovered token caught" failed:', sysGap); process.exit(1); }
    // a mediaSelectors theme with no systemSelectors is a config error.
    const noSys = () => { const c = cfg(); delete c.siteThemes.light.systemSelectors; return c; };
    const gotNoSys = consumerCheck({ canonText: cps, pinnedSha: cpsSha, actualSha: cpsSha, styleTexts: [':root{--bg:#0a0a12;--accent:#b794ff;--muted:#8f8da6;--t-14:0.875rem;}\n:root[data-theme="light"]{' + correct + '}\n@media (prefers-color-scheme: light){:root:not([data-theme="dark"]){' + correct + '}}'], config: noSys() });
    if (!gotNoSys.some((p) => p.includes("systemSelectors"))) { console.error('consumer self-test "missing systemSelectors flagged" failed:', gotNoSys); process.exit(1); }
    // A mapped token under a non-prefers @media is flagged as unchecked.
    const cfgNoMedia = () => ({ site: "cps2", siteThemes: { dark: { selectors: [":root"], map: { "--bg": "--bg", "--accent": "--accent", "--muted": "--muted", "--t-14": "--t-14" } } }, absentThemes: { light: "no light theme" }, notUsed: [], exceptions: [] });
    const badMedia = consumerCheck({ canonText: cps, pinnedSha: cpsSha, actualSha: cpsSha, styleTexts: [":root{--bg:#0a0a12;--accent:#b794ff;--muted:#8f8da6;--t-14:0.875rem;}\n@media (max-width: 600px){:root{--accent:#ff0000;}}"], config: cfgNoMedia() });
    if (!badMedia.length) { console.error('consumer self-test "mapped token under non-prefers @media flagged" failed'); process.exit(1); }
    // Codex 350: only the bare prefers-color-scheme feature (optionally a screen/all media type) is a
    //            whole-theme set. The base below is correct dark, so the paths pass; each compound query
    //            does NOT apply on a normal screen, so a mapped token inside it is an unchecked
    //            conditional and must be flagged as "declared inside <query>".
    const schemeCfg = () => ({ site: "cmp", siteThemes: { dark: { selectors: [":root"], systemSelectors: [":root"], mediaSelectors: [":root"], map: { "--bg": "--bg", "--accent": "--accent", "--muted": "--muted", "--t-14": "--t-14" } } }, absentThemes: { light: "no light theme" }, notUsed: [], exceptions: [] });
    const base = ":root{--bg:#0a0a12;--accent:#b794ff;--muted:#8f8da6;--t-14:0.875rem;}\n";
    for (const q of ["print and (prefers-color-scheme: dark)", "not (prefers-color-scheme: dark)", "(prefers-color-scheme: dark) and (min-width: 2000px)"]) {
      const got = consumerCheck({ canonText: cps, pinnedSha: cpsSha, actualSha: cpsSha, styleTexts: [base + "@media " + q + "{:root{--bg:#ff0000;}}"], config: schemeCfg() });
      if (!got.some((p) => p.includes("--bg") && p.includes("declared inside"))) { console.error('consumer self-test "compound prefers query flagged" failed for', q, got); process.exit(1); }
    }
    // A bare feature, and a "screen and" / "all and" media type, ARE whole-theme sets: a correct block passes.
    for (const q of ["(prefers-color-scheme: dark)", "screen and (prefers-color-scheme: dark)", "all and (prefers-color-scheme: dark)"]) {
      const got = consumerCheck({ canonText: cps, pinnedSha: cpsSha, actualSha: cpsSha, styleTexts: [base + "@media " + q + "{:root{--bg:#0a0a12;}}"], config: schemeCfg() });
      if (got.length) { console.error('consumer self-test "scheme set accepted" failed for', q, got); process.exit(1); }
    }
  }
  // 13) aliases resolve through the site's own declarations; an undeclared reference and a cycle are reported.
  {
    const ac = ":root{--fg:#ecebf5;--heading:var(--fg);}";
    const acSha = sha256(ac);
    const aCfg = () => ({ site: "alias", siteThemes: { dark: { selectors: [".d"], map: { "--x-fg": "--fg", "--x-heading": "--heading" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const okAlias = consumerCheck({ canonText: ac, pinnedSha: acSha, actualSha: acSha, styleTexts: [".d{--x-fg:#ecebf5;--x-heading:var(--x-fg);}"], config: aCfg() });
    if (okAlias.length) { console.error('consumer self-test "alias resolves and passes" failed:', okAlias); process.exit(1); }
    const undeclared = consumerCheck({ canonText: ac, pinnedSha: acSha, actualSha: acSha, styleTexts: [".d{--x-fg:#ecebf5;--x-heading:var(--x-missing);}"], config: aCfg() });
    if (!undeclared.length) { console.error('consumer self-test "undeclared reference caught" failed'); process.exit(1); }
    const cycle = consumerCheck({ canonText: ac, pinnedSha: acSha, actualSha: acSha, styleTexts: [".d{--x-fg:var(--x-heading);--x-heading:var(--x-fg);}"], config: aCfg() });
    if (!cycle.length) { console.error('consumer self-test "reference cycle caught" failed'); process.exit(1); }
  }
  // 14) exception hygiene: an exception for a token that is in no map and no conditional block does nothing.
  { const c = baseCfg(); c.exceptions = [{ token: "--c-nope", theme: "dark", value: "#000000", reason: "stale typo" }]; one("exception matches no mapped token", { config: c }, 1); }
  // 15) notUsed hygiene: a token that is also mapped, and a name that is not canonical, are both reported.
  { const c = baseCfg(); c.notUsed = ["--accent"]; one("notUsed also mapped", { config: c }, 1); }
  { const c = baseCfg(); c.notUsed = ["--not-a-token"]; one("notUsed not canonical", { config: c }, 1); }
  // 16) whitespace is meaningful: collapsing runs cannot make "0 10px 28px" equal "010px28px".
  {
    const wc = ":root{--shadow:0 10px 28px rgba(0, 0, 0, 0.5);}";
    const wcSha = sha256(wc);
    const wCfg = () => ({ site: "ws", siteThemes: { dark: { selectors: [".d"], map: { "--x-shadow": "--shadow" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const okWs = consumerCheck({ canonText: wc, pinnedSha: wcSha, actualSha: wcSha, styleTexts: [".d{--x-shadow:0 10px 28px rgba(0,0,0,.5);}"], config: wCfg() });
    if (okWs.length) { console.error('consumer self-test "whitespace-insensitive punctuation passes" failed:', okWs); process.exit(1); }
    const badWs = consumerCheck({ canonText: wc, pinnedSha: wcSha, actualSha: wcSha, styleTexts: [".d{--x-shadow:010px28px rgba(0,0,0,0.5);}"], config: wCfg() });
    if (!badWs.length) { console.error('consumer self-test "collapsed whitespace drift caught" failed'); process.exit(1); }
  }
  // 17) a conditional override of an UNMAPPED helper that a mapped token aliases is caught via the dependency.
  {
    const dc = ":root{--bg:#0a0a12;}";
    const dcSha = sha256(dc);
    const dCfg = () => ({ site: "dep", siteThemes: { dark: { selectors: [".d"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const okDep = consumerCheck({ canonText: dc, pinnedSha: dcSha, actualSha: dcSha, styleTexts: [".d{--helper:#0a0a12;--x-bg:var(--helper);}"], config: dCfg() });
    if (okDep.length) { console.error('consumer self-test "aliased helper passes when unconditional" failed:', okDep); process.exit(1); }
    const badDep = consumerCheck({ canonText: dc, pinnedSha: dcSha, actualSha: dcSha, styleTexts: [".d{--helper:#0a0a12;--x-bg:var(--helper);}\n@media print{.d{--helper:#ffffff;}}"], config: dCfg() });
    if (!badDep.length) { console.error('consumer self-test "conditional override of aliased helper caught" failed'); process.exit(1); }
  }
  // 18) Codex 375: when both are !important, a LAYERED declaration beats an unlayered one (the reverse
  //     of normal), so a layered !important cannot be used to hide an unlayered !important drift.
  {
    const ic = ":root{--bg:#0a0a12;}";
    const icSha = sha256(ic);
    const iCfg = () => ({ site: "impl", siteThemes: { dark: { selectors: [".d"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const okImpl = consumerCheck({ canonText: ic, pinnedSha: icSha, actualSha: icSha, styleTexts: ["@layer tokens{.d{--x-bg:#0a0a12 !important}} .d{--x-bg:#ffffff !important}"], config: iCfg() });
    if (okImpl.length) { console.error('consumer self-test "layered !important winner matches" failed:', okImpl); process.exit(1); }
    const badImpl = consumerCheck({ canonText: ic, pinnedSha: icSha, actualSha: icSha, styleTexts: ["@layer tokens{.d{--x-bg:#ffffff !important}} .d{--x-bg:#0a0a12 !important}"], config: iCfg() });
    if (!badImpl.length) { console.error('consumer self-test "layered !important beats unlayered caught" failed'); process.exit(1); }
  }
  // 19) gap 3: conditional exceptions. An override inside a condition is matched only by an exception
  //     naming that condition and value; an unconditional exception neither covers it nor is silenced by it.
  {
    const cc = ":root{--t-14:0.875rem;--accent:#b794ff;}";
    const ccSha = sha256(cc);
    const base = { site: "cx", siteThemes: { dark: { selectors: [".d"], map: { "--x-t-14": "--t-14", "--x-accent": "--accent" } } }, absentThemes: { light: "dark-only" }, notUsed: [] };
    const css = ".d{--x-t-14:0.875rem;--x-accent:#b794ff;}\n@media (max-width: 600px){.d{--x-t-14:1rem;}}";
    // Without a conditional exception, the legitimate responsive override is flagged as unchecked.
    const noExc = consumerCheck({ canonText: cc, pinnedSha: ccSha, actualSha: ccSha, styleTexts: [css], config: { ...base, exceptions: [] } });
    if (!noExc.some((p) => p.includes("--x-t-14") && p.includes("max-width"))) { console.error('consumer self-test "responsive override needs conditional exception" failed:', noExc); process.exit(1); }
    // A token+theme exception WITHOUT a condition does not cover a conditional override (still flagged),
    // and is itself stale because the unconditional value equals canonical.
    const flatExc = consumerCheck({ canonText: cc, pinnedSha: ccSha, actualSha: ccSha, styleTexts: [css], config: { ...base, exceptions: [{ token: "--x-t-14", theme: "dark", value: "1rem", reason: "responsive" }] } });
    if (!flatExc.some((p) => p.includes("--x-t-14") && p.includes("max-width"))) { console.error('consumer self-test "flat exception does not cover conditional" failed:', flatExc); process.exit(1); }
    // A conditional exception naming the condition and recording the value passes.
    const condExc = consumerCheck({ canonText: cc, pinnedSha: ccSha, actualSha: ccSha, styleTexts: [css], config: { ...base, exceptions: [{ token: "--x-t-14", theme: "dark", value: "1rem", condition: "@media (max-width: 600px)", reason: "larger body text on small screens" }] } });
    if (condExc.length) { console.error('consumer self-test "conditional exception passes" failed:', condExc); process.exit(1); }
    // An unconditional exception for --x-accent (real dark drift) must NOT silence a conditional override.
    const css2 = ".d{--x-t-14:0.875rem;--x-accent:#000000;}\n@media (max-width: 600px){.d{--x-accent:#ff0000;}}";
    const bleed = consumerCheck({ canonText: cc, pinnedSha: ccSha, actualSha: ccSha, styleTexts: [css2], config: { ...base, exceptions: [{ token: "--x-accent", theme: "dark", value: "#000000", reason: "deliberate" }] } });
    if (!bleed.some((p) => p.includes("--x-accent") && p.includes("max-width"))) { console.error('consumer self-test "flat exception does not silence conditional" failed:', bleed); process.exit(1); }
    // A conditional exception whose recorded value no longer matches the block is stale.
    const stale = consumerCheck({ canonText: cc, pinnedSha: ccSha, actualSha: ccSha, styleTexts: [css], config: { ...base, exceptions: [{ token: "--x-t-14", theme: "dark", value: "1.25rem", condition: "@media (max-width: 600px)", reason: "responsive" }] } });
    if (!stale.some((p) => p.includes("records") && p.includes("1.25rem"))) { console.error('consumer self-test "stale conditional exception caught" failed:', stale); process.exit(1); }
    // A conditional exception matching no block at all is an orphan.
    const orphan = consumerCheck({ canonText: cc, pinnedSha: ccSha, actualSha: ccSha, styleTexts: [css], config: { ...base, exceptions: [{ token: "--x-t-14", theme: "dark", value: "1rem", condition: "@media (max-width: 600px)", reason: "ok" }, { token: "--x-accent", theme: "dark", value: "1rem", condition: "@media print", reason: "nope" }] } });
    if (!orphan.some((p) => p.includes("--x-accent") && p.includes("print") && p.includes("no conditional"))) { console.error('consumer self-test "orphan conditional exception caught" failed:', orphan); process.exit(1); }
  }
  // 20) a property repeated within ONE rule resolves by the within-rule cascade, so an earlier
  //     !important is not overwritten by a later normal value.
  {
    const bc = ":root{--bg:#0a0a12;}";
    const bcSha = sha256(bc);
    const bCfg = () => ({ site: "dup", siteThemes: { dark: { selectors: [".d"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const dupImp = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [".d{--x-bg:#ffffff !important;--x-bg:#0a0a12;}"], config: bCfg() });
    if (!dupImp.length) { console.error('consumer self-test "within-rule !important duplicate caught" failed'); process.exit(1); }
    const dupNormal = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [".d{--x-bg:#ffffff;--x-bg:#0a0a12;}"], config: bCfg() });
    if (dupNormal.length) { console.error('consumer self-test "within-rule later normal wins" failed:', dupNormal); process.exit(1); }
  }
  // 21) a helper reached only through a var() FALLBACK is still a dependency, so a conditional override
  //     of it is policed.
  {
    const fc = ":root{--bg:#0a0a12;}";
    const fcSha = sha256(fc);
    const fCfg = () => ({ site: "fb", siteThemes: { dark: { selectors: [".d"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const okFb = consumerCheck({ canonText: fc, pinnedSha: fcSha, actualSha: fcSha, styleTexts: [".d{--x-bg:var(--helper,#0a0a12);}"], config: fCfg() });
    if (okFb.length) { console.error('consumer self-test "fallback value passes" failed:', okFb); process.exit(1); }
    const badFb = consumerCheck({ canonText: fc, pinnedSha: fcSha, actualSha: fcSha, styleTexts: [".d{--x-bg:var(--helper,#0a0a12);}\n@media print{.d{--helper:#ffffff;}}"], config: fCfg() });
    if (!badFb.some((p) => p.includes("--helper") && p.includes("print"))) { console.error('consumer self-test "conditional override of fallback helper caught" failed:', badFb); process.exit(1); }
  }
  // 22) var() substitution does not merge adjacent tokens: "var(--n)rem" is a number then an ident, not
  //     a dimension, so it cannot match canonical "0.875rem".
  {
    const tc = ":root{--t-14:0.875rem;}";
    const tcSha = sha256(tc);
    const tCfg = () => ({ site: "tok", siteThemes: { dark: { selectors: [".d"], map: { "--x-size": "--t-14" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const merged = consumerCheck({ canonText: tc, pinnedSha: tcSha, actualSha: tcSha, styleTexts: [".d{--x-n:0.875;--x-size:var(--x-n)rem;}"], config: tCfg() });
    if (!merged.length) { console.error('consumer self-test "var()+ident token-merge caught" failed'); process.exit(1); }
    const okTok = consumerCheck({ canonText: tc, pinnedSha: tcSha, actualSha: tcSha, styleTexts: [".d{--x-size:0.875rem;}"], config: tCfg() });
    if (okTok.length) { console.error('consumer self-test "plain dimension passes" failed:', okTok); process.exit(1); }
  }
  // 23) across elements the DESCENDANT wins (inheritance override), not specificity: body's own value
  //     is what the content below it renders. So a body drift behind a correct :root is caught, and a
  //     correct body value behind a wrong :root passes (the real shape of a body-class theme like Navi).
  {
    const xc = ":root{--bg:#0a0a12;}";
    const xcSha = sha256(xc);
    const xCfg = () => ({ site: "xel", siteThemes: { dark: { selectors: [":root", "body"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    // :root is correct but body (deeper) drifts: body is what renders, so this is caught.
    const bodyDrift = consumerCheck({ canonText: xc, pinnedSha: xcSha, actualSha: xcSha, styleTexts: [":root{--x-bg:#0a0a12} body{--x-bg:#ffffff}"], config: xCfg() });
    if (!bodyDrift.length) { console.error('consumer self-test "descendant drift caught" failed'); process.exit(1); }
    // body (deeper) carries the correct value while :root holds a different one: body wins, so it passes.
    const bodyWins = consumerCheck({ canonText: xc, pinnedSha: xcSha, actualSha: xcSha, styleTexts: [":root{--x-bg:#ffffff} body{--x-bg:#0a0a12}"], config: xCfg() });
    if (bodyWins.length) { console.error('consumer self-test "descendant value wins and passes" failed:', bodyWins); process.exit(1); }
  }
  // 24) a conditional exception is scoped to its theme: a dark exception does not authorize the same
  //     override in the light theme under the same condition.
  {
    const sc = ":root{--bg:#0a0a12;}";
    const scSha = sha256(sc);
    const sCfg = (exceptions) => ({ site: "scope", siteThemes: { dark: { selectors: [".dark"], map: { "--x-bg": "--bg" } }, light: { selectors: [".light"], map: { "--x-bg": "--bg" } } }, notUsed: [], exceptions });
    const css = ".dark{--x-bg:#0a0a12}.light{--x-bg:#0a0a12}\n@media print{.dark{--x-bg:#ffffff}.light{--x-bg:#ffffff}}";
    const darkOnly = [{ token: "--x-bg", theme: "dark", value: "#ffffff", condition: "@media print", reason: "dark print override" }];
    const leaked = consumerCheck({ canonText: sc, pinnedSha: scSha, actualSha: scSha, styleTexts: [css], config: sCfg(darkOnly) });
    if (!leaked.some((p) => p.includes("--x-bg") && p.includes("declared inside"))) { console.error('consumer self-test "conditional exception does not cross themes" failed:', leaked); process.exit(1); }
    const both = [...darkOnly, { token: "--x-bg", theme: "light", value: "#ffffff", condition: "@media print", reason: "light print override" }];
    const okScope = consumerCheck({ canonText: sc, pinnedSha: scSha, actualSha: scSha, styleTexts: [css], config: sCfg(both) });
    if (okScope.length) { console.error('consumer self-test "per-theme conditional exceptions pass" failed:', okScope); process.exit(1); }
  }
  // 25) a token declared with differing values on an AMBIGUOUS element (a bare class could sit on any
  //     element) cannot be ordered against a root declaration, so it is refused, not guessed.
  {
    const ac = ":root{--bg:#0a0a12;}";
    const acSha = sha256(ac);
    const aCfg = () => ({ site: "amb", siteThemes: { dark: { selectors: [':root[data-theme="dark"]', ".dark"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const ambiguous = consumerCheck({ canonText: ac, pinnedSha: acSha, actualSha: acSha, styleTexts: [':root[data-theme="dark"]{--x-bg:#ffffff}.dark{--x-bg:#0a0a12}'], config: aCfg() });
    if (!ambiguous.some((p) => p.includes("cannot order"))) { console.error('consumer self-test "ambiguous element refused" failed:', ambiguous); process.exit(1); }
    const okAmb = consumerCheck({ canonText: ac, pinnedSha: acSha, actualSha: acSha, styleTexts: [':root[data-theme="dark"]{--x-bg:#0a0a12}'], config: aCfg() });
    if (okAmb.length) { console.error('consumer self-test "single-selector token passes" failed:', okAmb); process.exit(1); }
  }
  // 26) an alias whose referent is overridden across the :root -> body chain computes on the element its
  //     winning declaration sits on and is inherited as that value: it is EVALUATED there (not refused).
  //     An alias on :root reads the :root-level referent even when body overrides it (the computed value
  //     inherits down); a helper overridden on an element OFF that chain (a bare class) stays unplaceable
  //     and is refused. (Fix B: this narrows the former blanket cross-element refusal.)
  {
    const rc = ":root{--bg:#0a0a12;}";
    const rcSha = sha256(rc);
    const rCfg = () => ({ site: "xref", siteThemes: { dark: { selectors: [":root", "body"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    // alias on :root reading a referent body later overrides: it computes #ffffff on :root and inherits
    // down, so it DIFFERS from canonical #0a0a12 -- reported as a value difference, not refused as unread.
    const rootAlias = consumerCheck({ canonText: rc, pinnedSha: rcSha, actualSha: rcSha, styleTexts: [":root{--helper:#ffffff;--x-bg:var(--helper)} body{--helper:#0a0a12}"], config: rCfg() });
    if (!rootAlias.some((p) => p.includes("differs from canonical")) || rootAlias.some((p) => p.includes("overridden on a different element"))) { console.error('consumer self-test ":root alias evaluated at :root level" failed:', rootAlias); process.exit(1); }
    // the same shape but the alias on :root reads a referent equal to canonical: passes.
    const rootAliasOk = consumerCheck({ canonText: rc, pinnedSha: rcSha, actualSha: rcSha, styleTexts: [":root{--helper:#0a0a12;--x-bg:var(--helper)} body{--helper:#ffffff}"], config: rCfg() });
    if (rootAliasOk.length) { console.error('consumer self-test ":root alias equal to canonical passes" failed:', rootAliasOk); process.exit(1); }
    const okRef = consumerCheck({ canonText: rc, pinnedSha: rcSha, actualSha: rcSha, styleTexts: [":root{--helper:#0a0a12;--x-bg:var(--helper)} body{--spacer:0}"], config: rCfg() });
    if (okRef.length) { console.error('consumer self-test "same-element alias passes" failed:', okRef); process.exit(1); }
    // a helper overridden on an element OFF the chain (a bare class could sit on html or body): still refused.
    const xCfg = () => ({ site: "xref2", siteThemes: { dark: { selectors: [":root", ".skin"], map: { "--x-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const exoticRef = consumerCheck({ canonText: rc, pinnedSha: rcSha, actualSha: rcSha, styleTexts: [":root{--helper:#ffffff;--x-bg:var(--helper)} .skin{--helper:#0a0a12}"], config: xCfg() });
    if (!exoticRef.some((p) => p.includes("--helper") && p.includes("the cascade cannot place"))) { console.error('consumer self-test "alias through a helper varying off-chain refused" failed:', exoticRef); process.exit(1); }
  }
  // 27) a system-preference selector that also selects another theme's explicit state can override that
  //     explicit choice; it is refused. A selector guarded against the other theme is accepted.
  {
    const mc = ":root{--bg:#0a0a12;}\n:root[data-theme=\"light\"]{--bg:#f4f3fa;}";
    const mcSha = sha256(mc);
    const css = ':root{--c-bg:#0a0a12}:root[data-theme="light"]{--c-bg:#f4f3fa}@media (prefers-color-scheme:light){:root{--c-bg:#f4f3fa}}';
    const leakyCfg = () => ({ site: "leak", siteThemes: {
      dark: { selectors: [":root"], map: { "--c-bg": "--bg" } },
      light: { selectors: [':root[data-theme="light"]'], systemSelectors: [":root"], mediaSelectors: [":root"], map: { "--c-bg": "--bg" } },
    }, notUsed: [], exceptions: [] });
    const leak = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [css], config: leakyCfg() });
    if (!leak.some((p) => p.includes("could override an explicit"))) { console.error('consumer self-test "unguarded media selector refused" failed:', leak); process.exit(1); }
    const guardedCss = ':root{--c-bg:#0a0a12}:root[data-theme="light"]{--c-bg:#f4f3fa}@media (prefers-color-scheme:light){:root:not([data-theme="dark"]){--c-bg:#f4f3fa}}';
    const guardedCfg = () => ({ site: "guard", siteThemes: {
      dark: { selectors: [":root"], map: { "--c-bg": "--bg" } },
      light: { selectors: [':root[data-theme="light"]'], systemSelectors: [':root:not([data-theme="dark"])'], mediaSelectors: [':root:not([data-theme="dark"])'], map: { "--c-bg": "--bg" } },
    }, notUsed: [], exceptions: [] });
    const okGuarded = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [guardedCss], config: guardedCfg() });
    if (okGuarded.length) { console.error('consumer self-test "guarded media selector passes" failed:', okGuarded); process.exit(1); }
    // 28) an !important mapped token inside the named system-preference block wins over another theme's
    //     explicit choice, so it is refused even when the selector itself is guarded.
    const impCss = ':root{--c-bg:#0a0a12}:root[data-theme="light"]{--c-bg:#f4f3fa}@media (prefers-color-scheme:light){:root:not([data-theme="dark"]){--c-bg:#f4f3fa !important}}';
    const imp = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [impCss], config: guardedCfg() });
    if (!imp.some((p) => p.includes("!important inside the"))) { console.error('consumer self-test "!important in system block refused" failed:', imp); process.exit(1); }
  }
  // 29) a mapped token declared UNCONDITIONALLY under an unnamed selector whose subject is a bare root
  //     or element (html:root, a bare body) matches every theme, so it is reported rather than passed
  //     silently; a selector exception naming the selector and value passes, and a stale or orphan one
  //     is caught. A component class (.card) is NOT refused here (it carries a class, so the flat model
  //     cannot place it): it stays a documented Known limit.
  {
    const uc = ":root{--bg:#0a0a12;--accent:#b794ff;}";
    const ucSha = sha256(uc);
    const uCfg = (exceptions = []) => ({ site: "root", siteThemes: { dark: { selectors: [".d"], map: { "--c-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: ["--accent"], exceptions });
    const base = ".d{--c-bg:#0a0a12}";
    // selectors built only from bare element/universal/:root compounds match every theme: refused,
    // whatever the combinators (html:root, bare body, "html body", repeated ":root:root").
    for (const [name, sel] of [["higher specificity (html:root)", "html:root"], ["deeper element (bare body)", "body"], ["descendant of bare compounds (html body)", "html body"], ["repeated root (:root:root)", ":root:root"], ["escaped paren does not hide a real bare part (a\\(b, body)", "a\\(b, body"]]) {
      const got = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [base + " " + sel + "{--c-bg:#123456}"], config: uCfg() });
      if (!got.some((p) => p.includes("--c-bg") && p.includes("matches every theme"))) { console.error('consumer self-test "bare-root override caught: ' + name + '" failed:', got); process.exit(1); }
    }
    // a component class carries a class, so it is NOT refused here (it is a documented Known limit): passes.
    const comp = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [base + " .card{--c-bg:#123456}"], config: uCfg() });
    if (comp.length) { console.error('consumer self-test "component class not refused (Known limit)" failed:', comp); process.exit(1); }
    // a selector with SOME non-bare compound is theme-dependent and NOT refused: a class/attribute
    // anywhere (body.light-mode main, [data-theme="light"] body) or a pseudo-class other than :root
    // whose argument could carry a theme class (body:not(.x)). A comma inside a functional pseudo-class
    // (:is(.card, h2, .panel)) or a quoted attribute ([data-label="one,body,two"]) is NOT a list
    // separator, so its inner fragments are not treated as bare parts. These stay Known limits.
    for (const sel of ["body.light-mode main", '[data-theme="light"] body', "body:not(.x)", ":is(.card, h2, .panel)", '[data-label="one,body,two"]', ".card\\,body"]) {
      const got = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [base + " " + sel + "{--c-bg:#123456}"], config: uCfg() });
      if (got.length) { console.error('consumer self-test "constrained descendant not refused" failed for ' + sel + ':', got); process.exit(1); }
    }
    // a declared selector exception (selector + value + reason) legitimizes a bare-root override.
    const okExc = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [base + " body{--c-bg:#123456}"], config: uCfg([{ token: "--c-bg", selector: "body", value: "#123456", reason: "a deliberate base override applied to the body element" }]) });
    if (okExc.length) { console.error('consumer self-test "selector exception passes" failed:', okExc); process.exit(1); }
    // a selector exception whose recorded value no longer matches the rule is stale.
    const staleExc = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [base + " body{--c-bg:#123456}"], config: uCfg([{ token: "--c-bg", selector: "body", value: "#654321", reason: "outdated" }]) });
    if (!staleExc.some((p) => p.includes("records") && p.includes("654321"))) { console.error('consumer self-test "stale selector exception caught" failed:', staleExc); process.exit(1); }
    // a selector exception matching no bare-root declaration is an orphan.
    const orphanExc = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [base], config: uCfg([{ token: "--c-bg", selector: "body", value: "#123456", reason: "nothing to cover" }]) });
    if (!orphanExc.some((p) => p.includes("--c-bg") && p.includes("matches no bare-selector declaration"))) { console.error('consumer self-test "orphan selector exception caught" failed:', orphanExc); process.exit(1); }
    // a selector exception that also carries a theme field stays INDEPENDENT of the rendered-value
    // lookup: the body override is covered, and the matching .d value does not trip a stale "now equals
    // canonical" report (the rendered-value exception lookup excludes selector-scoped entries).
    const okExcTheme = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [base + " body{--c-bg:#123456}"], config: uCfg([{ token: "--c-bg", theme: "dark", selector: "body", value: "#123456", reason: "deliberate base override on the body element" }]) });
    if (okExcTheme.length) { console.error('consumer self-test "selector exception with theme field stays independent" failed:', okExcTheme); process.exit(1); }
    // a selector LIST is judged per part: a bare, unnamed part is refused even when another part of the
    // same list is a named theme selector (the named part passes on its value; the bare part would carry
    // that value into the other themes unseen). The named part's correct value does not hide the bare one,
    // whichever comes first. A list whose every part is named is accepted.
    const listNamedFirst = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [".d, body{--c-bg:#0a0a12}"], config: uCfg() });
    if (!listNamedFirst.some((p) => p.includes("body") && p.includes("matches every theme"))) { console.error('consumer self-test "bare part refused after a named part" failed:', listNamedFirst); process.exit(1); }
    const listBareFirst = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: ["body, .d{--c-bg:#0a0a12}"], config: uCfg() });
    if (!listBareFirst.some((p) => p.includes("body") && p.includes("matches every theme"))) { console.error('consumer self-test "bare part refused before a named part" failed:', listBareFirst); process.exit(1); }
    const allNamedCfg = { site: "allnamed", siteThemes: { dark: { selectors: [".d", ".e"], map: { "--c-bg": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: ["--accent"], exceptions: [] };
    const listAllNamed = consumerCheck({ canonText: uc, pinnedSha: ucSha, actualSha: ucSha, styleTexts: [".d, .e{--c-bg:#0a0a12}"], config: allNamedCfg });
    if (listAllNamed.length) { console.error('consumer self-test "all-named selector list accepted" failed:', listAllNamed); process.exit(1); }
  }
  // 30) a bare selector named ONLY in a theme's mediaSelectors is read inside the @media block, not on an
  //     unconditional path, so it does NOT exempt an unconditional declaration under that bare selector
  //     from the guard. dark=:root, light explicit=html.light, light system=:root, light media=body: the
  //     media block restores canonical white under body, but an unconditional body override is still
  //     refused. Without that unconditional override the fixture passes.
  {
    const mc = ":root{--bg:#0a0a12;}\n:root[data-theme=\"light\"]{--bg:#f4f3fa;}";
    const mcSha = sha256(mc);
    const mediaOnlyCfg = () => ({ site: "mediaonly", siteThemes: {
      dark: { selectors: [":root"], map: { "--c-bg": "--bg" } },
      light: { selectors: ["html.light"], systemSelectors: [":root"], mediaSelectors: ["body"], map: { "--c-bg": "--bg" } },
    }, notUsed: [], exceptions: [] });
    const cleanCss = ':root{--c-bg:#0a0a12}html.light{--c-bg:#f4f3fa}@media (prefers-color-scheme:light){body{--c-bg:#f4f3fa}}';
    const cleanOk = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [cleanCss], config: mediaOnlyCfg() });
    if (cleanOk.length) { console.error('consumer self-test "media-only fixture without unconditional override passes" failed:', cleanOk); process.exit(1); }
    const overrideCss = cleanCss + '\nbody{--c-bg:#123456}';
    const overrideGot = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [overrideCss], config: mediaOnlyCfg() });
    if (!overrideGot.some((p) => p.includes("body") && p.includes("matches every theme"))) { console.error('consumer self-test "unconditional override under a media-only bare selector refused" failed:', overrideGot); process.exit(1); }
  }
  // 31) native CSS nesting is refused for a mapped token: the flat parser records a nested rule by its
  //     inner selector alone, so reading it would hide a wrong value (the inner selector mistaken for the
  //     theme block) or raise a false bare-selector / dark-drift failure. Each mapped-token nested form
  //     is refused with the nesting message. A nested rule that declares only unmapped properties, and a
  //     style rule nested only inside @media (not native nesting), are not refused.
  {
    const mc = ":root{--bg:#0a0a12;}\n:root[data-theme=\"light\"]{--bg:#f4f3fa;}";
    const mcSha = sha256(mc);
    const nestCfg = () => ({ site: "nest", siteThemes: {
      dark: { selectors: [":root"], map: { "--c-bg": "--bg" } },
      light: { selectors: [':root[data-theme="light"]'], map: { "--c-bg": "--bg" } },
    }, notUsed: [], exceptions: [] });
    const nestBase = ':root{--c-bg:#0a0a12}:root[data-theme="light"]{--c-bg:#f4f3fa}';
    for (const [name, nested] of [
      ["nested named selector", '.x{:root[data-theme="light"]{--c-bg:#f4f3fa}}'],
      ["at-rule inside a theme block", ':root[data-theme="light"]{@media all{--c-bg:#123456}}'],
      ["ampersand attribute form", ':root{&[data-theme="light"]{--c-bg:#123456}}'],
      ["ampersand self form", ':root[data-theme="light"]{&{--c-bg:#123456}}'],
      ["bare body nested under :root", ':root{body{--c-bg:#123456}}'],
      ["component descendant nested (the bot case)", '.other-theme{body{--c-bg:#123456}}'],
      ["@scope block (scope root constrains the inner selector)", '@scope (html.other-theme){body{--c-bg:#123456}}'],
    ]) {
      const got = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [nestBase + nested], config: nestCfg() });
      if (!got.some((p) => p.includes("declared inside a nested rule"))) { console.error('consumer self-test "native nesting refused: ' + name + '" failed:', got); process.exit(1); }
    }
    // a nested override of a HELPER that a mapped token resolves through is refused too: it would
    // otherwise render a wrong value at the matching condition, unseen (--c-bg aliases --helper, and a
    // nested @media overrides --helper).
    const helperNest = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [':root{--helper:#0a0a12;--c-bg:var(--helper);@media (min-width:600px){&{--helper:#123456}}}:root[data-theme="light"]{--c-bg:#f4f3fa}'], config: nestCfg() });
    if (!helperNest.some((p) => p.includes("--helper") && p.includes("declared inside a nested rule"))) { console.error('consumer self-test "nested helper override refused" failed:', helperNest); process.exit(1); }
    // a nested rule that declares only unmapped properties is not refused.
    const unmappedNest = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [nestBase + '.card{.title{color:red;--local:1}}'], config: nestCfg() });
    if (unmappedNest.length) { console.error('consumer self-test "nested unmapped-only rule not refused" failed:', unmappedNest); process.exit(1); }
    // a style rule nested only inside @media is NOT native nesting (handled by the conditional checks), so
    // a correctly guarded system-preference block still passes.
    const mediaOk = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha,
      styleTexts: [':root{--c-bg:#0a0a12}:root[data-theme="light"]{--c-bg:#f4f3fa}@media (prefers-color-scheme:light){:root:not([data-theme="dark"]){--c-bg:#f4f3fa}}'],
      config: { site: "nest", siteThemes: {
        dark: { selectors: [":root"], map: { "--c-bg": "--bg" } },
        light: { selectors: [':root[data-theme="light"]'], systemSelectors: [':root:not([data-theme="dark"])'], mediaSelectors: [':root:not([data-theme="dark"])'], map: { "--c-bg": "--bg" } },
      }, notUsed: [], exceptions: [] } });
    if (mediaOk.length) { console.error('consumer self-test "style rule inside @media not refused as nesting" failed:', mediaOk); process.exit(1); }
  }
  // 32) the brace scan is string/escape/comment-aware: a { held in a string, an attribute value, an
  //     escaped class or a comment is not structural, so it does not mis-nest the rules that follow.
  //     And a declaration inside @keyframes (from/to or a percentage) is an animation value, not a theme
  //     value, so the bare-selector guard leaves it alone and both keyframe-selector forms behave alike.
  {
    const mc = ":root{--bg:#0a0a12;}\n:root[data-theme=\"light\"]{--bg:#f4f3fa;}";
    const mcSha = sha256(mc);
    const scanCfg = () => ({ site: "scan", siteThemes: {
      dark: { selectors: [":root"], map: { "--c-bg": "--bg" } },
      light: { selectors: [':root[data-theme="light"]'], map: { "--c-bg": "--bg" } },
    }, notUsed: [], exceptions: [] });
    const clean = ':root{--c-bg:#0a0a12}:root[data-theme="light"]{--c-bg:#f4f3fa}';
    const drift = ':root{--c-bg:#0a0a12}:root[data-theme="light"]{--c-bg:#111111}';
    // a { inside a string, attribute value or escaped class is not structural: the clean sheet still
    // parses (passes), and a single real drift after the prefix is still the only finding (not a cascade).
    for (const pre of ['.t::before{content:"{";}', '.t[data-x="{"]{color:red}', '.t\\{{color:red}']) {
      const ok = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [pre + clean], config: scanCfg() });
      if (ok.length) { console.error('consumer self-test "brace in string/attr/escape does not mis-nest" failed for ' + pre + ':', ok); process.exit(1); }
      const bad = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [pre + drift], config: scanCfg() });
      if (bad.length !== 1 || !bad.some((p) => p.includes("--c-bg"))) { console.error('consumer self-test "brace prefix still catches exactly one real drift" failed for ' + pre + ':', bad); process.exit(1); }
    }
    // a string value that happens to hold a whole nested rule is just a string, not nesting.
    const strNest = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: ['.q::before{content:"{ :root { --c-bg: #123456; } }";}' + clean], config: scanCfg() });
    if (strNest.length) { console.error('consumer self-test "nested rule inside a string value passes" failed:', strNest); process.exit(1); }
    // @keyframes stops are not page elements, so neither the from/to nor the percentage form is read.
    for (const kf of ['@keyframes k{from{--c-bg:#123456}to{--c-bg:#000000}}', '@keyframes k{0%{--c-bg:#123456}100%{--c-bg:#000000}}']) {
      const got = consumerCheck({ canonText: mc, pinnedSha: mcSha, actualSha: mcSha, styleTexts: [kf + clean], config: scanCfg() });
      if (got.length) { console.error('consumer self-test "@keyframes stop not read as an element" failed for ' + kf + ':', got); process.exit(1); }
    }
  }
  // 33) Fix A: a non-CSS style input is refused before parsing. scssGuard flags a Sass/Less source by
  //     extension and any stylesheet carrying a "//" line comment in COMMENT position (naming its line),
  //     but never a "//" inside a string, a url(...) (quoted or unquoted), a /* */ comment, or a
  //     custom-property value (where arbitrary value tokens, URLs included, are valid CSS).
  {
    for (const p of ["a.scss", "a.sass", "a.less"])
      if (!scssGuard(p, ".d{--c-bg:#0a0a12}").some((m) => m.includes("not CSS"))) { console.error('consumer self-test "Sass/Less source refused by extension" failed for ' + p); process.exit(1); }
    const selPos = scssGuard("b.scss", ":root { --bg-base: #0a0a12; }\n// palette\nbody.mode { --bg-base: #ff0000; }");
    if (!selPos.some((m) => m.includes("b.scss:2") && m.includes("line comment"))) { console.error('consumer self-test "// in selector position refused with line" failed:', selPos); process.exit(1); }
    const betweenDecls = scssGuard("c.css", ".d{\n  color:red; // inline note\n  --c-bg:#0a0a12;\n}");
    if (!betweenDecls.some((m) => m.includes("c.css:2") && m.includes("line comment"))) { console.error('consumer self-test "// between declarations refused with line" failed:', betweenDecls); process.exit(1); }
    // Flagged: a // in comment position, including after a pseudo-class/selector colon, between a selector
    // and its brace, in an at-rule prelude, at depth 0 (selector list and a bare custom-property colon that
    // does not sit in a rule), and after a value closed by } -- none of these is a custom-property value.
    for (const css of [
      "@media (min-width: 600px) {\n  a:hover, // legacy\n  a:focus { color: red; }\n}",
      "@media (min-width: 600px) {\n  :root\n  // palette\n  { color: red; }\n}",
      "@media (min-width: 600px) {\n  @supports (display: grid) // why\n  { a { color: red; } }\n}",
      ":root{--panel:#0a0a12} @supports (--x:#0a0a12) {}\n// trailing",     // a // after an @supports custom-property test closes at ) then is flagged
      "body.x {\n  &:hover, // legacy\n  &:focus { color: red; }\n}",
      ":root:not([data-theme=\"dark\"]), // system light\n.legacy { --c-bg: #f4f3fa; }",  // case e: // in a media selector list (browser drops the whole rule)
      "a:hover, // x\n{ color: red; }",                      // a colon at depth 0 must not start a value
      "--x: // y\n",                                          // a bare custom-property colon outside any rule must not start a value
      ".a{--x:#0a0a12}\n// tail\n.b{color:red}",             // a value closed by } then a // in comment position
    ]) {
      const got = scssGuard("x.css", css);
      if (!got.some((m) => m.includes("line comment"))) { console.error('consumer self-test "// in comment position flagged" failed for ' + JSON.stringify(css) + ':', got); process.exit(1); }
    }
    // Not flagged: a // inside a string, a url(), a /* */ comment, or a custom-property value. These put the
    // // OUTSIDE any value (string/url/comment skips) or inside a custom-property value, so each exercises a
    // distinct skip: removing the string, url() or comment skip, or the value exemption, flags one of them.
    for (const css of [
      '.d::before{content:"// not a comment";--c-bg:#0a0a12}',
      '.d{background:url(//cdn.example.com/x.png);--c-bg:#0a0a12}',
      '.d{background:url(https://cdn.example.com/x.png);--c-bg:#0a0a12}',
      '.d{/* http://x // y */ --c-bg:#0a0a12}',
      ':root{--panel:#0a0a12;--endpoint:https://example.com/api}',   // // inside a custom-property value is valid CSS
      ':root{--u:http://a.example//b/c;--c-bg:#0a0a12}',             // consecutive // deeper in a value, still a value token
      ':root{--panel:#0a0a12;/* API */--endpoint:https://example.com/api}', // a /* */ comment before the name must not block value mode
      ':root{--panel:#0a0a12;--payload:(a;b https://example.com)}',  // a ; inside a () value block does not end the value, so the // stays value text
      ':root{--panel:#0a0a12;--payload:{endpoint:a} https://example.com}', // a } closing a {} value block does not end the value, so the // after it stays value text
      ':root{--panel:#0a0a12;--donn\u00e9es:https://example.com}',    // a non-ASCII-named property (source `--donn\u00e9es` is a \u00e9 escape, so the runtime name carries a raw e-acute) still begins a value
      ':root{--panel:#0a0a12;--donn\\u00e9es:https://example.com}',  // a backslash escape in a name (here a \\u, a non-hex single-character escape) still begins a value
      ':root{--panel:#0a0a12;--\\31 x:https://example.com}',          // a hex escape \\31 with its whitespace terminator is part of the name
      ':root{--panel:#0a0a12;background:url(https://example.com/a\\)//b)}', // an escaped ) inside an unquoted url() is URL text, not the end
      ':root{--panel:#0a0a12} @supports (--endpoint:https://example.com) { .foo{display:block} }', // a custom-property test inside @supports is a value, not a comment
      '/* see http://a // b */\n.d{--c-bg:#0a0a12}',                 // // in a comment BETWEEN rules (not in a value) -> comment skip
      '@import url(//host/x.css);\n.d{--c-bg:#0a0a12}',              // // in a url() at depth 0 -> url skip
      'a[href^="//"]{--c-bg:#0a0a12}',                                // // in a string at top level -> string skip
      '@media (min-width:600px){a:hover{color:red} a[href^="//"]{--c-bg:#0a0a12}}', // string skip after a pseudo-class inside @media
      '@font-face{src:url(//host/f.woff2)}\n:root{--c-bg:#0a0a12}',  // // in a url() in a normal property
      '@namespace svg url("//www.w3.org/2000/svg");\n:root{--c-bg:#0a0a12}', // // in a quoted url at depth 0
      'a:hover{content:"//"}\n:root{--c-bg:#0a0a12}',                // // in a string after a colon-bearing selector
      '@media (min-width:600px){:root /* http://a//b */ { --c-bg:#0a0a12 } }', // // in a comment between a selector and its brace
    ]) {
      const got = scssGuard("clean.css", css);
      if (got.length) { console.error('consumer self-test "// inside string/url/comment/value not flagged" failed for ' + JSON.stringify(css) + ':', got); process.exit(1); }
    }
  }
  // 34) Fix B: an alias on a site that themes by body class is evaluated on the element its winning
  //     declaration sits on, not refused. --bg-base differs between :root and the body class; --panel
  //     aliases it; canonical --bg is #0a0a12.
  {
    const bc = ":root{--bg:#0a0a12;}";
    const bcSha = sha256(bc);
    const bCfg = () => ({ site: "bodyalias", siteThemes: { dark: { selectors: [":root", "body.teamstarwolf-mode"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const run = (css) => consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [css], config: bCfg() });
    // 1: --panel declared on both elements, computing to the body value #0a0a12 -> passes.
    const c1 = run(":root{--bg-base:#101012;--panel:var(--bg-base)} body.teamstarwolf-mode{--bg-base:#0a0a12;--panel:var(--bg-base)}");
    if (c1.length) { console.error('consumer self-test "Fix B case 1 (alias on both elements) passes" failed:', c1); process.exit(1); }
    // 2: --panel only on body, reading body's #0a0a12 -> passes.
    const c2 = run(":root{--bg-base:#101012} body.teamstarwolf-mode{--bg-base:#0a0a12;--panel:var(--bg-base)}");
    if (c2.length) { console.error('consumer self-test "Fix B case 2 (alias on body) passes" failed:', c2); process.exit(1); }
    // 3: case 1 but the body --bg-base is wrong -> fails as a value difference.
    const c3 = run(":root{--bg-base:#101012;--panel:var(--bg-base)} body.teamstarwolf-mode{--bg-base:#0b0b12;--panel:var(--bg-base)}");
    if (!c3.some((p) => p.includes("--panel") && p.includes("differs from canonical"))) { console.error('consumer self-test "Fix B case 3 (body drift) fails as a value difference" failed:', c3); process.exit(1); }
    // 4: --panel only on :root (computes #101012 there); body overrides --bg-base but not --panel, so the
    //    computed #101012 inherits down -> fails as a value difference (renders #101012), not refused.
    const c4 = run(":root{--bg-base:#101012;--panel:var(--bg-base)} body.teamstarwolf-mode{--bg-base:#0a0a12}");
    if (!c4.some((p) => p.includes("--panel") && p.includes("differs from canonical")) || c4.some((p) => p.includes("overridden on a different element"))) { console.error('consumer self-test "Fix B case 4 (:root alias inherits unthemed value) fails as a value difference" failed:', c4); process.exit(1); }
    // 5: a body alias through a helper declared only on :root. The helper computes on :root (var(--base)
    //    there is #ffffff) and inherits that literal to body, so body's #0a0a12 override of --base must NOT
    //    bleed into it: --panel renders #ffffff and fails as a value difference, not pass.
    const c5 = run(":root{--base:#ffffff;--helper:var(--base)} body.teamstarwolf-mode{--base:#0a0a12;--panel:var(--helper)}");
    if (!c5.some((p) => p.includes("--panel") && p.includes("differs from canonical"))) { console.error('consumer self-test "Fix B case 5 (inherited :root helper resolved at :root) fails as a value difference" failed:', c5); process.exit(1); }
    // the same shape where the :root helper does compute to canonical: passes.
    const c5ok = run(":root{--base:#0a0a12;--helper:var(--base)} body.teamstarwolf-mode{--base:#ffffff;--panel:var(--helper)}");
    if (c5ok.length) { console.error('consumer self-test "Fix B case 5 (inherited :root helper equal to canonical) passes" failed:', c5ok); process.exit(1); }
    // 6: a transitive dependency of an inherited :root helper is still seen by the conditional check. --panel
    //    (body) reads --helper (:root), which reads --base (:root); a @media override of --base must be
    //    flagged as an unchecked conditional even though --helper is a pre-resolved literal in the body table.
    const c6 = run(":root{--base:#0a0a12;--helper:var(--base)} body.teamstarwolf-mode{--panel:var(--helper)} @media (max-width:600px){:root{--base:#ffffff}}");
    if (!c6.some((p) => p.includes("--base") && p.includes("not checked there"))) { console.error('consumer self-test "Fix B case 6 (transitive dep of inherited helper seen by conditional check)" failed:', c6); process.exit(1); }
    // 7: an unresolved reference inside an inherited :root helper is reported, not swallowed into the literal.
    const c7 = run(":root{--helper:var(--missing) #0a0a12} body.teamstarwolf-mode{--panel:var(--helper)}");
    if (!c7.some((p) => p.includes("--missing") && p.includes("not declared in this theme"))) { console.error('consumer self-test "Fix B case 7 (error from inherited helper reported)" failed:', c7); process.exit(1); }
    // 8: an alias declared ONLY under a bare class, whose referent differs between :root and body, is refused
    //    because the alias's OWN element is unplaceable (a bare class may sit on any element), so the value
    //    it would render cannot be determined -- the unplaceable element is the token's own, not the referent's.
    const bareCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", "body.teamstarwolf-mode", ".skin"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c8 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--base:#ffffff} body.teamstarwolf-mode{--base:#0a0a12} .skin{--panel:var(--base)}"], config: bareCfg });
    if (!c8.some((p) => p.includes("--panel") && p.includes("the cascade cannot place") && p.includes(".skin")) || c8.some((p) => p.includes("(?;"))) { console.error('consumer self-test "Fix B case 8 (alias on a bare class refused, naming the selector)" failed:', c8); process.exit(1); }
    // 9: an alias on :root through a helper declared ONLY on a bare class is refused because the helper sits
    //    on an element the check cannot place -- named for that reason, not reported as "not declared".
    const helperCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", ".skin"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c9 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--panel:var(--helper)} .skin{--helper:#0a0a12}"], config: helperCfg });
    if (!c9.some((p) => p.includes("--helper") && p.includes("the cascade cannot place")) || c9.some((p) => p.includes("not declared in this theme"))) { console.error('consumer self-test "Fix B case 9 (helper on a bare class refused, not reported undeclared)" failed:', c9); process.exit(1); }
    // 10: a :root alias that references a body-only helper but supplies a valid fallback is NOT refused: on
    //    :root the helper is absent, so the fallback is used and inherits down. Resolving on the element's
    //    own table (not the flattened one) honours the fallback, so this passes.
    const c10 = run(":root{--panel:var(--helper,#0a0a12)} body.teamstarwolf-mode{--helper:#0a0a12}");
    if (c10.length) { console.error('consumer self-test "Fix B case 10 (root alias with a fallback for a body-only helper) passes" failed:', c10); process.exit(1); }
    // 11: the same fallback but the helper is on a BARE CLASS, which could sit on the element this computes
    //    on (<html class="skin">), so the browser might read the helper (#ffffff) instead of the fallback.
    //    That is ambiguous and must be refused even though the fallback alone would match canonical.
    const fbClassCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", ".skin"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c11 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--panel:var(--helper,#0a0a12)} .skin{--helper:#ffffff}"], config: fbClassCfg });
    if (!c11.some((p) => p.includes("--helper") && p.includes("the cascade cannot place"))) { console.error('consumer self-test "Fix B case 11 (ambiguous bare-class fallback refused)" failed:', c11); process.exit(1); }
    // 12: the ambiguous fallback sits INSIDE an inherited :root helper read by a body alias. The helper is a
    //    pre-resolved literal in the body table, so the fallback it took must survive pre-resolution: --panel
    //    (body) reads --helper (:root), which falls back past --base, declared on bare class .skin. <html
    //    class="skin"> would make --base (and so the helper and panel) white, so this is refused too.
    const fbInheritCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", "body.teamstarwolf-mode", ".skin"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c12 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--helper:var(--base,#0a0a12)} body.teamstarwolf-mode{--panel:var(--helper)} .skin{--base:#ffffff}"], config: fbInheritCfg });
    if (!c12.some((p) => p.includes("--base") && p.includes("the cascade cannot place"))) { console.error('consumer self-test "Fix B case 12 (ambiguous fallback inside an inherited helper refused)" failed:', c12); process.exit(1); }
    // 13: a :root alias reading a helper declared ONLY on body is refused because :root computes before body
    //    and cannot read a value set on body -- the element IS placed (body), so the message says that, not
    //    the bare-class wording.
    const c13 = run(":root{--panel:var(--helper)} body.teamstarwolf-mode{--helper:#0a0a12}");
    if (!c13.some((p) => p.includes("--helper") && p.includes("cannot read a value set on body")) || c13.some((p) => p.includes("a bare class may sit on any element"))) { console.error('consumer self-test "Fix B case 13 (:root alias reading a body-only helper, body-specific message)" failed:', c13); process.exit(1); }
    // 14: an alias declared ONLY under a bare class whose referent is on body (so unreachable where the class
    //    may sit) is refused, with and without a fallback -- the sibling of cases 8 and 11.
    const c14a = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [".skin{--panel:var(--base)} body.teamstarwolf-mode{--base:#0a0a12}"], config: bareCfg });
    if (!c14a.some((p) => p.includes("--panel") && p.includes("the cascade cannot place") && p.includes(".skin"))) { console.error('consumer self-test "Fix B case 14a (bare-class alias, body referent, no fallback, refused)" failed:', c14a); process.exit(1); }
    const c14b = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [".skin{--panel:var(--base,#ffffff)} body.teamstarwolf-mode{--base:#0a0a12}"], config: bareCfg });
    if (!c14b.some((p) => p.includes("--panel") && p.includes("the cascade cannot place") && p.includes(".skin"))) { console.error('consumer self-test "Fix B case 14b (bare-class alias, body referent, with fallback, refused)" failed:', c14b); process.exit(1); }
    // 15: a bare-class alias whose referent is on a DIFFERENT bare class is refused. elemClass collapses
    //    both to "?", so the real selectors must be compared: with the referent on .other and the alias on
    //    .skin they need not co-occur, so the rendered value is indeterminate even though the referent's
    //    value matches canonical. (If .skin sits on body and .other on a descendant, --panel renders white.)
    const twoClassCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", ".skin", ".other"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c15 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--base:#ffffff} .skin{--panel:var(--base)} .other{--base:#0a0a12}"], config: twoClassCfg });
    if (!c15.some((p) => p.includes("--panel") && p.includes("the cascade cannot place") && p.includes(".skin"))) { console.error('consumer self-test "Fix B case 15 (alias and referent on different bare classes refused)" failed:', c15); process.exit(1); }
    // 16: the same alias and referent on the SAME bare class pass -- wherever that class sits, both apply.
    const oneClassCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", ".skin"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c16 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [".skin{--base:#0a0a12;--panel:var(--base)}"], config: oneClassCfg });
    if (c16.length) { console.error('consumer self-test "Fix B case 16 (alias and referent on the same bare class passes)" failed:', c16); process.exit(1); }
    // 17: a bare-class alias through a :root HELPER (one that resolves through other tokens the class
    //    overrides) is refused: on <body class="skin"> the helper inherits its root-computed white, so
    //    --panel differs, but the flat table would read #0a0a12. Refuse rather than read either placement.
    const c17 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--base:#ffffff;--helper:var(--base)} .skin{--base:#0a0a12;--panel:var(--helper)}"], config: oneClassCfg });
    if (!c17.some((p) => p.includes("--panel") && p.includes("--helper") && p.includes("the cascade cannot place"))) { console.error('consumer self-test "Fix B case 17 (bare-class alias through a :root helper refused)" failed:', c17); process.exit(1); }
    // 18: a bare-class alias through a plain :root LITERAL passes: every element inherits the same value, so
    //    the placement of the class does not change what renders.
    const litCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", ".skin"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c18 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--c:#0a0a12} .skin{--panel:var(--c)}"], config: litCfg });
    if (c18.length) { console.error('consumer self-test "Fix B case 18 (bare-class alias through a plain :root literal passes)" failed:', c18); process.exit(1); }
    // 19: a body alias reads a helper redeclared on a bare class with the SAME var() expression as on :root.
    //    The raw values match, so a value comparison would miss it, but the expression computes differently
    //    per element (on <body class="skin"> the helper recomputes to body's --base, white). Any off-chain
    //    declaration of a consumed reference is placement-dependent and refused, raw-equal or not.
    const sameExprCfg = { site: "bodyalias", siteThemes: { dark: { selectors: [":root", "body.teamstarwolf-mode", ".skin"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const c19 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--base:#0a0a12;--helper:var(--base)} body.teamstarwolf-mode{--base:#ffffff;--panel:var(--helper)} .skin{--helper:var(--base)}"], config: sameExprCfg });
    if (!c19.some((p) => p.includes("--helper") && p.includes("the cascade cannot place"))) { console.error('consumer self-test "Fix B case 19 (identical-expression off-chain helper refused)" failed:', c19); process.exit(1); }
    // 20: a bare-class alias reads a referent co-located on its class but ALSO declared on :root. Matching the
    //    bare-class selector is not enough: if the class sits at :root (<html class="skin">) the :root
    //    declaration competes on the same element (here !important wins -> white), while below :root the local
    //    one wins (#0a0a12). Refuse a co-located referent that is also declared at :root, not only off-chain.
    const c20 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--base:#ffffff !important} .skin{--base:#0a0a12;--panel:var(--base)}"], config: oneClassCfg });
    if (!c20.some((p) => p.includes("--panel") && p.includes("the cascade cannot place") && p.includes(".skin"))) { console.error('consumer self-test "Fix B case 20 (co-located referent also declared at :root refused)" failed:', c20); process.exit(1); }
    // 21: the ALIAS itself is declared on both :root and a bare class with the same var() expression. The raw
    //    values match, so a value-difference test would miss it, but on <html class="skin"> the two compete on
    //    one element (!important on :root wins -> white). A token declared off-chain AND on another element is
    //    refused up front, raw-equal or not -- not left to the bare-class reference check.
    const c21 = consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [":root{--base:#ffffff !important;--panel:var(--base)} .skin{--base:#0a0a12;--panel:var(--base)}"], config: oneClassCfg });
    if (!c21.some((p) => p.includes("--panel") && p.includes("the cascade cannot order") && p.includes(".skin"))) { console.error('consumer self-test "Fix B case 21 (alias on :root and a bare class refused up front)" failed:', c21); process.exit(1); }
  }
  // 36) Fix B matrix: a bare-class alias .skin{--panel:var(--ref)} is enumerated over where its ONE reference
  //     is declared. A pass is sound only when --ref renders the same value on every element .skin could sit
  //     on (<html>, <body>, any descendant): that holds ONLY for a plain :root literal (every element inherits
  //     the one value), for a declaration under exactly .skin and nowhere else (the two always co-occur), or
  //     for a pure fallback (no declaration anywhere). Every other placement is placement-dependent and refused,
  //     INCLUDING ones whose raw value is identical across elements (a :root helper, a co-located :root/body
  //     declaration): same raw value does not mean same rendered value, because the var() recomputes per
  //     element. Canonical --bg is #0a0a12; each pass row renders #0a0a12 so none is masked by a value miss.
  {
    const bc = ":root{--bg:#0a0a12;}";
    const bcSha = sha256(bc);
    const mkCfg = (sels) => ({ site: "matrix", siteThemes: { dark: { selectors: sels, map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] });
    const runB = (css, sels) => consumerCheck({ canonText: bc, pinnedSha: bcSha, actualSha: bcSha, styleTexts: [css], config: mkCfg(sels) });
    const refused = (ps) => ps.some((p) => p.includes("--ref") && p.includes("the cascade cannot place"));
    // [label, css, selectors, expectPass]
    const rows = [
      ["ref = plain :root literal", ":root{--ref:#0a0a12} .skin{--panel:var(--ref)}", [":root", ".skin"], true],
      ["ref = :root helper (recomputes if .skin sits at :root)", ":root{--x:#0a0a12;--ref:var(--x)} .skin{--panel:var(--ref)}", [":root", ".skin"], false],
      ["ref under exactly .skin and nowhere else", ".skin{--ref:#0a0a12;--panel:var(--ref)}", [".skin"], true],
      ["ref on a DIFFERENT bare class", ".other{--ref:#0a0a12} .skin{--panel:var(--ref)}", [".other", ".skin"], false],
      ["ref on :root AND .skin, same value (competes at :root)", ":root{--ref:#0a0a12} .skin{--ref:#0a0a12;--panel:var(--ref)}", [":root", ".skin"], false],
      ["ref on body only", "body.teamstarwolf-mode{--ref:#0a0a12} .skin{--panel:var(--ref)}", ["body.teamstarwolf-mode", ".skin"], false],
      ["ref on :root AND body, same value", ":root{--ref:#0a0a12} body.teamstarwolf-mode{--ref:#0a0a12} .skin{--panel:var(--ref)}", [":root", "body.teamstarwolf-mode", ".skin"], false],
      ["ref undeclared, pure fallback", ".skin{--panel:var(--ref,#0a0a12)}", [".skin"], true],
      // The alias here is on two bare classes (.a, .b); ref is under a SUBSET of them (.a only), so the two do
      // not always co-occur -- refused. This pins the size test in setEqOwn (a subset is not set equality):
      // dropping it would accept this.
      ["ref under a subset of the alias's own selectors", ".a{--ref:#0a0a12;--panel:var(--ref)} .b{--panel:var(--ref)}", [".a", ".b"], false],
    ];
    for (const [label, css, sels, expectPass] of rows) {
      const ps = runB(css, sels);
      if (expectPass && ps.length) { console.error(`consumer self-test "Fix B matrix: ${label} passes" failed:`, ps); process.exit(1); }
      if (!expectPass && !refused(ps)) { console.error(`consumer self-test "Fix B matrix: ${label} refused" failed:`, ps); process.exit(1); }
    }
  }
  // 35) Fix A end-to-end: the guard runs on the SAME path the command line takes (consumerCheckFromInputs),
  //     so a self-test here catches deleting the scssGuard call OR its early return (either restores the
  //     silent false pass). Covers a .scss entry, a .css carrying //, and an .html whose <style> block carries
  //     // (reported at the file's OWN line, not a line counted from the extracted style text).
  {
    const cc = ":root{--bg:#0a0a12;}";
    const ccSha = sha256(cc);
    const ccCfg = { site: "x", siteThemes: { dark: { selectors: [":root"], map: { "--panel": "--bg" } } }, absentThemes: { light: "dark-only" }, notUsed: [], exceptions: [] };
    const g = (styleInputs) => consumerCheckFromInputs({ canonText: cc, pinnedSha: ccSha, actualSha: ccSha, styleInputs, config: ccCfg });
    const gScss = g([{ path: "theme.scss", raw: ":root{--panel:#0a0a12}" }]);
    if (!gScss.some((m) => m.includes("theme.scss") && m.includes("not CSS"))) { console.error('consumer self-test "Fix A end-to-end: .scss entry refused through the command-line path" failed:', gScss); process.exit(1); }
    const gCss = g([{ path: "theme.css", raw: ":root{\n--panel:#0a0a12; // note\n}" }]);
    if (!gCss.some((m) => m.includes("theme.css:2") && m.includes("line comment"))) { console.error('consumer self-test "Fix A end-to-end: .css with // refused through the command-line path" failed:', gCss); process.exit(1); }
    const gHtml = g([{ path: "index.html", raw: "<!doctype html>\n<html>\n<head>\n<style>\n:root{--panel:#0a0a12}\n// bad\n</style>\n</head>\n</html>" }]);
    if (!gHtml.some((m) => m.includes("index.html:6") && m.includes("line comment"))) { console.error('consumer self-test "Fix A end-to-end: .html // reported at the file line (not the extracted-text line)" failed:', gHtml); process.exit(1); }
    // an .html is scanned only within its <style> blocks: a // in a <script> (outside any style block) is
    // not CSS the parser reads, so it must not be flagged.
    const gHtmlScript = g([{ path: "page.html", raw: "<html>\n<head>\n<script>// a js comment\nconst u = 'http://x';</script>\n<style>:root{--panel:#0a0a12}</style>\n</head>\n</html>" }]);
    if (gHtmlScript.length) { console.error('consumer self-test "Fix A end-to-end: .html // outside the style blocks not flagged" failed:', gHtmlScript); process.exit(1); }
  }
  console.log("check-tokens consumer self-test: clean parity, a reasoned exception, aliases and fallbacks, both light paths of a system-preference site, a per-theme conditional exception, a higher-specificity match, @layer and (layered) !important values pass; a sha mismatch, uncovered drift, per-theme coverage gap, a missing theme, explicit-path and system-path light drift, @media/specificity/layer/!important-masked drift (separate rules and within one rule), a compound prefers query, an unchecked/aliased/fallback conditional token, a var()+ident token merge, a cross-element (descendant-wins) drift, an alias on the :root/body chain evaluated on the element it computes on (a :root alias reads :root-level values even when body overrides the referent), an ambiguous-element config or an alias through a helper that varies off the :root/body chain refused, a non-CSS style input (a Sass/Less source or a // line comment, but not a // inside a string/url()/comment) refused, a system-preference selector that overlaps another theme's explicit state or carries an !important mapped token refused, a mapped token under a selector built only from bare element/universal/:root compounds (any combinators) no theme names refused (a selector exception covers it; a selector with any class/id/attribute or a non-:root pseudo-class is left as a Known limit; a selector-list part is judged on its own and a comma inside a pseudo-class, attribute or quote is not a separator; a bare selector named only in mediaSelectors does not exempt an unconditional override; a mapped token declared inside a native CSS nested rule is refused as unread; a brace inside a string/attribute/escape/comment does not mis-nest the rules after it; a value set inside @keyframes is left unchecked), undeclared/cyclic references, collapsed-whitespace drift, and stale/orphan/cross-theme/selector exception / notUsed entries are all caught.");
}

if (process.argv.includes("--self-test")) {
  // The local-rule self-test reads the reference build's public/tokens.css; a consumer vendors only the
  // script and its own tokens.css (no public/ folder), so skip that part with a clear message when the
  // file is absent and still run the consumer self-test, which is self-contained. The command is then
  // the same in every repository.
  if (existsSync(join(ROOT, SCALE_FILE))) selfTest();
  else console.log(`check-tokens --self-test: ${SCALE_FILE} is absent (this is a consumer checkout), so the reference-build local-rule self-test is skipped; running the consumer self-test only.`);
  consumerSelfTest();
} else if (process.argv.includes("--consumer")) {
  const cfg = process.argv[process.argv.indexOf("--consumer") + 1];
  if (!cfg) { console.error("usage: check-tokens.mjs --consumer <config.json>"); process.exit(2); }
  const problems = runConsumer(cfg);
  if (problems.length) {
    console.error("check-tokens --consumer: " + problems.length + " parity problem(s):");
    for (const p of problems) console.error("  " + p);
    process.exit(1);
  }
  console.log("check-tokens --consumer: the vendored tokens.css is the pinned canonical copy and every mapped token matches canonical (listed exceptions aside).");
} else {
  const problems = run();
  if (problems.length) {
    console.error("check-tokens: " + problems.length + " violation(s):");
    for (const p of problems) console.error("  " + p);
    process.exit(1);
  }
  console.log("check-tokens: every font-size is a scale step and every colour is a token (" + TARGETS.join(", ") + ").");
}
