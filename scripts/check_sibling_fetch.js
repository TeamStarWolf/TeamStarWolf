#!/usr/bin/env node
/*
 * check_sibling_fetch.js - behavioural guard for the "More in <hub>" sibling box.
 *
 * The box (index.html navigation plugin) resolves a page's hub route to a Markdown file and
 * reads the hub's reference links from it. Both steps are pure functions in
 * assets/nav-helpers.js (window.tswNav), so this check REQUIRES that module and runs the real
 * code - no source scraping, no eval:
 *
 *   1. hubFileFor maps a folder-root route (ending "/", e.g. a hub group "hubs/") to README.md,
 *      the way docsify resolves it, and any other route to "<route>.md". "<route>.md" for a
 *      folder root fetches "hubs/.md", which 404s on every hub page.
 *   2. parseRefs, run on each hub page in hubs/, returns at least two pages and exactly the set
 *      of pages that assets/site-nav.json assigns to that hub (its chain's last entry) - so the
 *      box appears on every hub's reference pages, not only the eight with a "## References"
 *      heading, and never lists a learning-path, how-to, platform or domain-index link.
 *   3. index.html loads the module and builds the fetch through it: no bare getText(hub[1] ...)
 *      or hub[1] + '.md', and the helpers are defined once (in the module), not inline.
 *
 * --self-test plants the regressions this is meant to catch (a reverted mapping, a reverted
 * "## References"-only parser, a broken parser, and an index.html bypass) and confirms each is
 * caught.
 *
 * Usage:  node scripts/check_sibling_fetch.js             (verify; exit 1 on failure)
 *         node scripts/check_sibling_fetch.js --self-test (prove the guard catches regressions)
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const htmlPath = path.join(ROOT, 'index.html');
const modPath = path.join(ROOT, 'assets', 'nav-helpers.js');
const navPath = path.join(ROOT, 'assets', 'site-nav.json');
const hubsDir = path.join(ROOT, 'hubs');

// ---- site-nav hub membership: files whose chain's last entry is this hub route --------------
function hubMembership(nav) {
  const by = {};
  const pages = (nav && nav.pages) || {};
  for (const f of Object.keys(pages)) {
    const ch = pages[f];
    if (Array.isArray(ch) && ch.length) {
      const route = String(ch[ch.length - 1][1]);
      if (route.startsWith('hubs/') && route !== 'hubs/') {
        (by[route] = by[route] || new Set()).add(f);
      }
    }
  }
  return by;
}

function refRoutes(refs) {   // [{href:"#/X"}] -> Set("X.md")
  return new Set(refs.map(r => r.href.replace(/^#\//, '') + '.md'));
}
function eqSet(a, b) { return a.size === b.size && [...a].every(x => b.has(x)); }

// ---- the checks, each pushing human-readable failures into `errs` ---------------------------
function checkMapping(mod, errs) {
  const cases = [
    ['hubs/', 'hubs/README.md'],
    ['disciplines/', 'disciplines/README.md'],
    ['hubs/identity-and-data-protection', 'hubs/identity-and-data-protection.md'],
    ['IDENTITY_SECURITY_REFERENCE', 'IDENTITY_SECURITY_REFERENCE.md']
  ];
  for (const [route, want] of cases) {
    let got;
    try { got = mod.hubFileFor(route); } catch (e) { errs.push('hubFileFor threw on "' + route + '": ' + e.message); continue; }
    if (got !== want) {
      errs.push('hubFileFor("' + route + '") = "' + got + '", expected "' + want + '"'
        + (String(got).endsWith('/.md') ? ' (a folder-root route must resolve to README.md, not "/.md")' : ''));
    }
  }
}

function checkParse(mod, nav, hubFiles, errs) {
  const by = hubMembership(nav);
  for (const file of hubFiles) {
    const slug = 'hubs/' + path.basename(file, '.md');
    const md = fs.readFileSync(path.join(hubsDir, file), 'utf8');
    let refs;
    try { refs = mod.parseRefs(md); } catch (e) { errs.push('parseRefs threw on ' + slug + ': ' + e.message); continue; }
    if (!Array.isArray(refs) || refs.length < 2) {
      errs.push(slug + ': parseRefs returned ' + (Array.isArray(refs) ? refs.length : typeof refs)
        + ' pages (need >= 2; the box does not render otherwise)');
      continue;
    }
    if (refs.some(r => /^#\/hubs\//.test(r.href))) {
      errs.push(slug + ': parseRefs included a /hubs/ link (the domain back-link, not a reference)');
    }
    const got = refRoutes(refs), want = by[slug] || new Set();
    if (!eqSet(got, want)) {
      const extra = [...got].filter(x => !want.has(x)), missing = [...want].filter(x => !got.has(x));
      errs.push(slug + ': box pages (' + got.size + ') != site-nav hub pages (' + want.size + ')'
        + (extra.length ? '; extra ' + extra.slice(0, 4).join(', ') : '')
        + (missing.length ? '; missing ' + missing.slice(0, 4).join(', ') : ''));
    }
  }
}

function checkIntegrity(htmlText, modText, errs) {
  if (!/<script src=["']assets\/nav-helpers\.js["']><\/script>/.test(htmlText)) {
    errs.push('index.html does not load assets/nav-helpers.js');
  }
  if (!/getText\(\s*tswNav\.hubFileFor\(/.test(htmlText)) {
    errs.push('index.html does not fetch via getText(tswNav.hubFileFor(...)); the mapping may be bypassed');
  }
  if (/getText\(\s*hub\[1\]/.test(htmlText) || /hub\[1\]\s*\+\s*["']\.md["']/.test(htmlText)) {
    errs.push('index.html builds a fetch straight from hub[1] (a bare "<route>.md" 404s on folder-root routes)');
  }
  if (/function\s+(hubFileFor|parseRefs)\b/.test(htmlText)) {
    errs.push('index.html defines hubFileFor/parseRefs inline; they must live only in assets/nav-helpers.js');
  }
  for (const name of ['hubFileFor', 'parseRefs']) {
    const n = (modText.match(new RegExp('function\\s+' + name + '\\b', 'g')) || []).length;
    if (n !== 1) { errs.push('assets/nav-helpers.js defines ' + name + ' ' + n + ' time(s), expected exactly 1'); }
  }
}

// ---- self-test: plant each regression and confirm the relevant check catches it -------------
function selfTest(nav, hubFiles, realMod, realHtml, realModText) {
  const planted = [
    ['mapping reverted to "<route>.md"', () => {
      const e = []; checkMapping({ hubFileFor: r => r + '.md', parseRefs: realMod.parseRefs }, e); return e;
    }],
    ['parser reverted to "## References" only', () => {
      const e = [];
      const oldParse = md => {   // the pre-fix behaviour: only a "## References" section
        const m = /\n##\s+References?\b[^\n]*\n([\s\S]*?)(?:\n#{1,2}\s|$)/.exec('\n' + md);
        const block = m ? m[1] : '', re = /\[([^\]]+)\]\((\/[^)]+?)\.md\)/g, out = []; let x, seen = {};
        while ((x = re.exec(block))) { const h = '#' + x[2]; if (!seen[h]) { seen[h] = 1; out.push({ title: x[1], href: h }); } }
        return out;
      };
      checkParse({ parseRefs: oldParse }, nav, hubFiles, e); return e;
    }],
    ['parser broken (returns [])', () => {
      const e = []; checkParse({ parseRefs: () => [] }, nav, hubFiles, e); return e;
    }],
    ['index.html fetches hub[1] + ".md" directly', () => {
      const e = []; checkIntegrity(realHtml.replace(/getText\(\s*tswNav\.hubFileFor\(hub\[1\]\)\)/, "getText(hub[1] + '.md')"), realModText, e); return e;
    }]
  ];
  let ok = true;
  for (const [name, run] of planted) {
    const caught = run().length > 0;
    console.log('  ' + (caught ? 'caught' : 'MISSED') + '  ' + name + (caught ? ' -> exit 1' : ' -> exit 0'));
    if (!caught) { ok = false; }
  }
  return ok;
}

// ---- run ------------------------------------------------------------------------------------
let mod, nav, html, modText, hubFiles;
try { mod = require(modPath); } catch (e) { console.error('FAIL: cannot load assets/nav-helpers.js: ' + e.message); process.exit(1); }
try { nav = JSON.parse(fs.readFileSync(navPath, 'utf8')); } catch (e) { console.error('FAIL: cannot read assets/site-nav.json: ' + e.message); process.exit(1); }
try { html = fs.readFileSync(htmlPath, 'utf8'); } catch (e) { console.error('FAIL: cannot read index.html: ' + e.message); process.exit(1); }
modText = fs.readFileSync(modPath, 'utf8');
hubFiles = fs.readdirSync(hubsDir).filter(f => f.endsWith('.md') && f !== 'README.md');

if (process.argv.includes('--self-test')) {
  console.log('self-test: planting regressions the guard must catch');
  const ok = selfTest(nav, hubFiles, mod, html, modText);
  console.log(ok ? '\nOK: every planted regression was caught' : '\nFAIL: a planted regression slipped through');
  process.exit(ok ? 0 : 1);
}

const errs = [];
checkMapping(mod, errs);
checkParse(mod, nav, hubFiles, errs);
checkIntegrity(html, modText, errs);

if (errs.length) {
  errs.forEach(m => console.error('FAIL: ' + m));
  console.error('\nsibling-fetch check FAILED (' + errs.length + ')');
  process.exit(1);
}
console.log('ok   hubFileFor maps folder-root routes to README.md, others to "<route>.md"');
console.log('ok   parseRefs matches site-nav hub membership for all ' + hubFiles.length + ' hubs (>= 2 pages each)');
console.log('ok   index.html fetches via the shared module, with no hub[1] bypass');
console.log('\nOK: sibling-box fetch and hub reference list guarded (run --self-test for the planted regressions)');
