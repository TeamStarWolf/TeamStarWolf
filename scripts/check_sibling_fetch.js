#!/usr/bin/env node
/*
 * check_sibling_fetch.js - behavioural guard for the "More in <hub>" sibling box.
 *
 * The whole decision lives in assets/nav-helpers.js (window.tswNav) as pure functions:
 * hubTarget(chain, file) says whether a page gets a box and which hub file to read;
 * buildBox(md, file, target) turns the hub Markdown into the box model (title, items with
 * the current page flagged, the "All of" link); hubFileFor and parseRefs are its parts.
 * index.html only builds DOM from the model. This check REQUIRES that module and runs the
 * real code over every page in assets/site-nav.json - no source scraping, no eval:
 *
 *   - hubFileFor maps a folder-root route ("hubs/") to README.md, others to "<route>.md".
 *   - parseRefs returns [] for a page with no "## Learning paths" heading (e.g. the domains
 *     index hubs/README.md), so a hub page never draws a box; it never reads the whole page.
 *   - For every site-nav page: a page NOT assigned to a specific hub (the hub pages, whose
 *     chain ends at the group root "hubs/"; hubs/README; anything outside hubs) yields no
 *     box and no fetch. A page assigned to a hub yields a fetch target that exists on disk,
 *     a box whose items equal the hub's site-nav pages, and exactly one current item - the
 *     page itself.
 *   - What stays in index.html (comments stripped first) takes the fetch target and the list
 *     only from the module, with no hub[1]/"<route>.md" bypass.
 *
 * --self-test plants each regression this must catch and confirms it exits 1.
 *
 * Usage:  node scripts/check_sibling_fetch.js             (verify; exit 1 on failure)
 *         node scripts/check_sibling_fetch.js --self-test (prove the guard catches regressions)
 */
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = path.resolve(__dirname, '..');
const htmlPath = path.join(ROOT, 'index.html');
const modPath = path.join(ROOT, 'assets', 'nav-helpers.js');
const navPath = path.join(ROOT, 'assets', 'site-nav.json');

const ASSIGNED = /^hubs\/[^/]+$/;   // a page's chain ends here iff it is assigned to one hub

function hubMembership(nav) {
  const by = {};
  const pages = (nav && nav.pages) || {};
  for (const f of Object.keys(pages)) {
    const ch = pages[f];
    if (Array.isArray(ch) && ch.length) {
      const route = String(ch[ch.length - 1][1]);
      if (ASSIGNED.test(route)) { (by[route] = by[route] || new Set()).add(f); }
    }
  }
  return by;
}
function routeOfHref(href) { return href.replace(/^#\//, '') + '.md'; }
function eqSet(a, b) { return a.size === b.size && [...a].every(x => b.has(x)); }

// ---- the checks (each pushes human-readable failures into `errs`) ---------------------------

// hubFileFor contract, in isolation.
function checkMapping(mod, errs) {
  const cases = [['hubs/', 'hubs/README.md'], ['disciplines/', 'disciplines/README.md'],
                 ['hubs/identity-and-data-protection', 'hubs/identity-and-data-protection.md']];
  for (const [route, want] of cases) {
    let got;
    try { got = mod.hubFileFor(route); } catch (e) { errs.push('hubFileFor threw on "' + route + '": ' + e.message); continue; }
    if (got !== want) { errs.push('hubFileFor("' + route + '") = "' + got + '", expected "' + want + '"'); }
  }
}

// parseRefs returns [] when there is no "## Learning paths" boundary (the domains index, and
// any page that is not a hub). The exact lowercase heading matters: a capital-P copy must fail.
function checkParserBoundary(mod, errs) {
  const noHeading = '# Domains\n\nPart of the [domain hubs](/hubs/README.md).\n\n## Something\n[a](/A.md) [b](/B.md)\n';
  let r;
  try { r = mod.parseRefs(noHeading); } catch (e) { errs.push('parseRefs threw on a headingless page: ' + e.message); return; }
  if (!Array.isArray(r) || r.length !== 0) {
    errs.push('parseRefs on a page without "## Learning paths" returned ' + JSON.stringify(r)
      + ' (must be [] - it must not fall back to reading the whole page)');
  }
}

// The core: run hubTarget + buildBox over every site-nav page. readHub(file) -> hub Markdown.
// Returns the number of pages covered via `counts`.
function checkPages(mod, nav, readHub, errs, counts) {
  const by = hubMembership(nav);
  const pages = (nav && nav.pages) || {};
  let box = 0, nobox = 0;
  for (const file of Object.keys(pages)) {
    const chain = pages[file];
    const route = Array.isArray(chain) && chain.length ? String(chain[chain.length - 1][1]) : '';
    const assigned = ASSIGNED.test(route);
    let target;
    try { target = mod.hubTarget(chain, file); } catch (e) { errs.push(file + ': hubTarget threw: ' + e.message); continue; }

    if (!assigned) {
      if (target !== null) { errs.push(file + ': expected no box (chain ends "' + route + '"), hubTarget returned ' + JSON.stringify(target)); }
      nobox++;
      continue;
    }
    box++;
    if (!target || target.hubFile !== route + '.md') {
      errs.push(file + ': hubTarget gave ' + JSON.stringify(target) + ', expected hubFile "' + route + '.md"'); continue;
    }
    let md;
    try { md = readHub(target.hubFile); } catch (e) { errs.push(file + ': hub file ' + target.hubFile + ' not readable: ' + e.message); continue; }
    let model;
    try { model = mod.buildBox(md, file, target); } catch (e) { errs.push(file + ': buildBox threw: ' + e.message); continue; }
    if (!model || !Array.isArray(model.items) || model.items.length < 2) {
      errs.push(file + ': buildBox gave no box (< 2 items) for an assigned page'); continue;
    }
    const got = new Set(model.items.map(it => routeOfHref(it.href))), want = by[route] || new Set();
    if (!eqSet(got, want)) {
      const extra = [...got].filter(x => !want.has(x)), missing = [...want].filter(x => !got.has(x));
      errs.push(file + ': box items (' + got.size + ') != site-nav hub pages (' + want.size + ')'
        + (extra.length ? '; extra ' + extra.slice(0, 3).join(', ') : '')
        + (missing.length ? '; missing ' + missing.slice(0, 3).join(', ') : ''));
    }
    const current = model.items.filter(it => it.current);
    if (current.length !== 1 || routeOfHref(current[0].href) !== file) {
      errs.push(file + ': expected exactly one current item = this page, got '
        + JSON.stringify(current.map(it => it.href)));
    }
  }
  if (counts) { counts.box = box; counts.nobox = nobox; }
}

// Remove a delimited span (HTML comment, JS block comment) repeatedly until the text stops
// changing, so removing one span cannot leave a fresh delimiter behind.
function stripAll(text, re) {
  let prev;
  do { prev = text; text = text.replace(re, ''); } while (text !== prev);
  return text;
}
function stripHtmlComments(html) { return stripAll(html, /<!--[\s\S]*?-->/g); }
function stripComments(html) {
  return stripAll(stripHtmlComments(html), /\/\*[\s\S]*?\*\//g)   // HTML then JS/CSS block comments
    .replace(/^[ \t]*\/\/.*$/mg, '');                             // whole-line JS comments
}
// Escape every regex metacharacter (backslash included) so a value can be matched literally.
function reEscape(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// What must stay in index.html: comments stripped, the fetch target and the item list come
// only from the module, no hub[1]/"<route>.md" bypass. The named-variable form is accepted.
function checkIntegrity(htmlRaw, errs) {
  const htmlNoHtml = stripHtmlComments(htmlRaw);
  if (!/<script src=["']assets\/nav-helpers\.js["']><\/script>/.test(htmlNoHtml)) {
    errs.push('index.html does not load assets/nav-helpers.js (is the <script> tag commented out?)');
  }
  const s = stripComments(htmlRaw);
  if (!/tswNav\.hubTarget\(/.test(s)) { errs.push('index.html does not call tswNav.hubTarget (the box decision must come from the module)'); }
  if (!/tswNav\.buildBox\(/.test(s)) { errs.push('index.html does not call tswNav.buildBox (the item list must come from the module)'); }
  if (!/\.items\b/.test(s)) { errs.push('index.html does not build the list from the model\'s .items'); }
  if (/tswNav\.parseRefs\(/.test(s) || /tswNav\.hubFileFor\(/.test(s)) {
    errs.push('index.html calls tswNav.parseRefs/hubFileFor directly; it must go through hubTarget/buildBox');
  }
  const args = [...s.matchAll(/getText\(\s*([^)]*?)\s*\)/g)].map(m => m[1]);
  for (const a of args) {
    if (/\bhub\[1\]\b/.test(a) || /\+\s*['"]\.md['"]/.test(a)) {
      errs.push('index.html builds a fetch straight from a route ("' + a + '"); the target must be tswNav.hubTarget(...).hubFile');
    }
  }
  const derived = args.some(a => /\.hubFile\b/.test(a))
    || args.some(a => /^[A-Za-z_$][\w$]*$/.test(a)
         && new RegExp('\\bvar\\s+' + reEscape(a) + '\\s*=\\s*[^;]*(?:\\.hubFile\\b|tswNav\\.hubTarget\\()').test(s));
  if (!derived) { errs.push('the hub fetch target is not taken from tswNav.hubTarget(...).hubFile'); }
}

// ---- self-test: plant each regression and confirm the right check catches it ---------------
// Module plants edit the real nav-helpers.js source and require the result, so the regression
// runs through the same closures the browser would - overriding an export would not reach a
// function another function calls internally.
function requirePlanted(edits) {
  let src = fs.readFileSync(modPath, 'utf8');
  for (const [a, b] of edits) {
    if (!src.includes(a)) { throw new Error('self-test plant anchor not found: ' + a); }
    src = src.replace(a, b);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'navh-'));
  const p = path.join(dir, 'nav-helpers.js');
  fs.writeFileSync(p, src);
  return require(p);
}

function selfTest(mod, nav, realHtml) {
  const readDisk = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
  const sampleHub = 'hubs/identity-and-data-protection.md';
  const readWith = (overrideFile, overrideMd) => (f => f === overrideFile ? overrideMd : readDisk(f));
  const goodMd = readDisk(sampleHub);

  const plants = [
    ['module: hubFileFor reverted to "<route>.md"', () => {
      const e = []; checkMapping(requirePlanted([
        ["return /\\/$/.test(route) ? route + 'README.md' : route + '.md';", "return route + '.md';"]]), e); return e;
    }],
    ['module: parser cut removed (reads whole page)', () => {
      const e = []; const m = requirePlanted([
        ["var cut = /^##\\s+Learning paths\\b/m.exec(md);\n    if (!cut) { return []; }\n    var head = md.slice(0, cut.index);", "var head = md;"]]);
      checkParserBoundary(m, e); checkPages(m, nav, readDisk, e, {}); return e;
    }],
    ['module: parser returns []', () => {
      const e = []; checkPages(requirePlanted([["return out;", "return [];"]]), nav, readDisk, e, {}); return e;
    }],
    ['module: hubTarget keeps the box on hub pages', () => {
      const e = []; checkPages(requirePlanted([
        ["if (!/^hubs\\/[^/]+$/.test(route)) { return null; }", "if (!/^hubs\\//.test(route)) { return null; }"]]), nav, readDisk, e, {}); return e;
    }],
    ['module: missing a function (buildBox not exported)', () => {
      const e = []; try {
        checkPages(requirePlanted([
          ["return { hubFileFor: hubFileFor, hubTarget: hubTarget, parseRefs: parseRefs, buildBox: buildBox };",
           "return { hubFileFor: hubFileFor, hubTarget: hubTarget, parseRefs: parseRefs };"]]), nav, readDisk, e, {});
      } catch (x) { e.push('threw: ' + x.message); } return e;
    }],
    ['content: a reference site-nav does not have', () => {
      const e = []; const bad = goodMd.replace(/\n## Learning paths/, '\n[Planted](/NOT_IN_SITE_NAV.md)\n\n## Learning paths');
      checkPages(mod, nav, readWith(sampleHub, bad), e, {}); return e;
    }],
    ['content: "## Learning Paths" (capital P)', () => {
      const e = []; const bad = goodMd.replace(/## Learning paths/, '## Learning Paths');
      checkPages(mod, nav, readWith(sampleHub, bad), e, {}); return e;
    }],
    ['index.html: good fetch commented, bare getText(r1 + ".md")', () => {
      const e = []; checkIntegrity(realHtml.replace('getText(target.hubFile)', '// getText(target.hubFile)\n              var r1 = chain[0][1]; getText(r1 + \'.md\')'), e); return e;
    }],
    ['index.html: buildBox call removed (empty list)', () => {
      const e = []; checkIntegrity(realHtml.replace('tswNav.buildBox(md, myFile, target)', '{ items: [], title: \'\', allHref: \'\', allLabel: \'\' }'), e); return e;
    }],
    ['index.html: list gated on a "## References" heading via parseRefs', () => {
      const e = []; checkIntegrity(realHtml.replace('tswNav.buildBox(md, myFile, target)', '(/## References/.test(md) ? { items: tswNav.parseRefs(md) } : null)'), e); return e;
    }],
    ['index.html: nav-helpers <script> wrapped in an HTML comment', () => {
      const e = []; checkIntegrity(realHtml.replace('<script src="assets/nav-helpers.js"></script>', '<!-- <script src="assets/nav-helpers.js"></script> -->'), e); return e;
    }]
  ];
  // positive sanity: the real code and a named-variable fetch form must NOT error
  const positives = [
    ['real module + index.html pass cleanly', () => {
      const e = []; checkMapping(mod, e); checkParserBoundary(mod, e); checkPages(mod, nav, readDisk, e, {}); checkIntegrity(realHtml, e); return e;
    }],
    ['index.html named-variable fetch form accepted', () => {
      const e = []; checkIntegrity(realHtml.replace('getText(target.hubFile)', 'var hf = target.hubFile; getText(hf)'), e); return e;
    }]
  ];

  let ok = true;
  for (const [name, run] of plants) {
    const caught = run().length > 0;
    console.log('  ' + (caught ? 'caught ' : 'MISSED ') + name + (caught ? ' -> exit 1' : ' -> exit 0'));
    if (!caught) { ok = false; }
  }
  for (const [name, run] of positives) {
    const clean = run().length === 0;
    console.log('  ' + (clean ? 'passes ' : 'FALSE+ ') + name + (clean ? ' -> exit 0' : ' -> exit 1'));
    if (!clean) { ok = false; }
  }
  return ok;
}

// ---- run ------------------------------------------------------------------------------------
let mod, nav, html;
try { mod = require(modPath); } catch (e) { console.error('FAIL: cannot load assets/nav-helpers.js: ' + e.message); process.exit(1); }
try { nav = JSON.parse(fs.readFileSync(navPath, 'utf8')); } catch (e) { console.error('FAIL: cannot read assets/site-nav.json: ' + e.message); process.exit(1); }
try { html = fs.readFileSync(htmlPath, 'utf8'); } catch (e) { console.error('FAIL: cannot read index.html: ' + e.message); process.exit(1); }

if (process.argv.includes('--self-test')) {
  console.log('self-test: planting regressions the guard must catch (and positives it must not flag)');
  const ok = selfTest(mod, nav, html);
  console.log(ok ? '\nOK: every planted regression caught; positives clean' : '\nFAIL: a plant slipped through or a positive was flagged');
  process.exit(ok ? 0 : 1);
}

const errs = [], counts = {};
checkMapping(mod, errs);
checkParserBoundary(mod, errs);
checkPages(mod, nav, f => fs.readFileSync(path.join(ROOT, f), 'utf8'), errs, counts);
checkIntegrity(html, errs);

if (errs.length) {
  errs.slice(0, 30).forEach(m => console.error('FAIL: ' + m));
  console.error('\nsibling-fetch check FAILED (' + errs.length + ')');
  process.exit(1);
}
console.log('ok   hubFileFor + parseRefs contracts hold (folder-root -> README.md; no whole-page fallback)');
console.log('ok   covered ' + (counts.box + counts.nobox) + ' site-nav pages: ' + counts.box
  + ' hub-assigned with a verified box (items = site-nav, current = the page), ' + counts.nobox + ' with no box and no fetch');
console.log('ok   index.html takes the fetch target and the list only from the module, no hub[1] bypass');
console.log('\nOK: sibling box guarded end to end (run --self-test for the planted regressions)');
