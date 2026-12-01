#!/usr/bin/env node
/*
 * check_category_bar.js - guard the library's category bar against the overlay regression.
 *
 * The in-page category bar (index.html, nav.app-nav) must never leave a wrapped second row
 * overlaying the page. With ten categories the list no longer fits one row below ~1460px, so
 * the shell collapses it to a single "Categories" disclosure button whenever it does not fit:
 *
 *   - A script MEASURES the real layout (does any item wrap to a lower row) and toggles
 *     .tsw-cat-compact, re-checked after each render and on resize. This is width-independent,
 *     so adding or renaming a category shifts the collapse point on its own.
 *   - A CSS media query is the no-script fallback only, disabled once the script sets
 *     html.tsw-cat-js. It is pinned at a width where ten categories fit one row with room to
 *     spare, so without the script the list is collapsed below it and never overlays.
 *
 * CI has no browser, so this is a STRUCTURAL guard: it fails when the measurement or the
 * fallback is removed or weakened, and when the navbar grows past the count last verified in a
 * browser (at which point the fallback width must be re-measured). The real per-width check -
 * "at 1100/1200/1280/1366/1440/1600px the list is one row OR the compact button shows" - is run
 * in a browser with the snippet printed by `--procedure`; its last result is recorded in
 * docs/MAINTAINING_THE_SITE.md.
 *
 * Usage:  node scripts/check_category_bar.js            (verify; exit 1 on failure)
 *         node scripts/check_category_bar.js --procedure (print the in-browser check and exit 0)
 */
'use strict';
const fs = require('fs');
const path = require('path');

// Last verified in a browser (see docs/MAINTAINING_THE_SITE.md). If the navbar grows past this,
// re-run the in-browser check at the widths below, set the fallback width above the new fit
// point with room to spare, and bump this count.
const VERIFIED_CATEGORIES = 10;
// The no-script fallback must collapse the list at least up to this width (ten categories fit
// one row with ~66px to spare at 1500px; they wrap at 1440px).
const MIN_FALLBACK_PX = 1499;
const MAX_FALLBACK_PX = 2200;   // sanity ceiling - a fallback far above this is almost certainly a typo
const CHECK_WIDTHS = [1100, 1200, 1280, 1366, 1440, 1600];

const ROOT = path.resolve(__dirname, '..');
const htmlPath = path.join(ROOT, 'index.html');
const navPath = path.join(ROOT, 'docs', 'site_nav.json');

function fail(msg) { console.error('FAIL: ' + msg); process.exitCode = 1; }

const PROCEDURE = [
  'In-browser category-bar check (no browser harness in CI - run this by hand after a change):',
  '  1. Serve the repo (e.g. `python -m http.server 4137`) and open a content page, e.g.',
  '     http://localhost:4137/#/guides/HOW_TO_USE_THIS_LIBRARY',
  '  2. At each of ' + CHECK_WIDTHS.join(', ') + ' and 900 and 600 px, reload, then paste in the console:',
  '',
  '     (function(){var n=document.querySelector("body > nav.app-nav");' ,
  '      if(!n)return"<=600: list folds into the sidebar (OK)";' ,
  '      var u=n.querySelector(":scope > ul"),b=n.querySelector(":scope > .tsw-catbtn");' ,
  '      var items=[].slice.call(u.children),rows=new Set(items.map(function(l){return l.offsetTop;})).size;' ,
  '      var compact=n.classList.contains("tsw-cat-compact");' ,
  '      return {width:innerWidth,control:(b&&getComputedStyle(b).display!=="none")?"compact":"full-bar",' ,
  '              listRows:compact?"(hidden)":rows,navHeight:n.offsetHeight,' ,
  '              OK:(compact||rows===1)};})();' ,
  '',
  '  3. Every width must report OK:true (the list is one row, or the compact button is shown).',
  '     Check both the light and dark theme (the control is layout-only, so the result is the',
  '     same in each). Record the results in docs/MAINTAINING_THE_SITE.md.'
].join('\n');

if (process.argv.includes('--procedure')) { console.log(PROCEDURE); process.exit(0); }

let html, nav;
try { html = fs.readFileSync(htmlPath, 'utf8'); } catch (e) { fail('cannot read index.html: ' + e.message); process.exit(1); }
try { nav = JSON.parse(fs.readFileSync(navPath, 'utf8')); } catch (e) { fail('cannot read docs/site_nav.json: ' + e.message); process.exit(1); }

// --- 1. category count -------------------------------------------------------
const categories = Array.isArray(nav.navbar) ? nav.navbar.length : null;
if (categories === null) { fail('docs/site_nav.json has no navbar array'); }
else if (categories > VERIFIED_CATEGORIES) {
  fail('the navbar now has ' + categories + ' categories, more than the ' + VERIFIED_CATEGORIES +
       ' last verified in a browser. Re-run the in-browser check (node scripts/check_category_bar.js' +
       ' --procedure), set the no-script fallback width above the new fit point with room to spare,' +
       ' then bump VERIFIED_CATEGORIES here.');
} else {
  console.log('ok   navbar has ' + categories + ' categories (verified up to ' + VERIFIED_CATEGORIES + ')');
}

// --- 2. the measurement mechanism (JS) --------------------------------------
const jsMarks = [
  ["classList.add('tsw-cat-compact')", 'collapses the bar when the list wraps'],
  ['.offsetTop', 'measures the real layout (wrap detection)'],
  ["document.documentElement.classList.add('tsw-cat-js')", 'disables the no-script fallback once measured'],
  ["addEventListener('resize', updateCatBar", 're-measures on resize'],
  ['updateCatBar();', 're-measures after each render (doneEach)']
];
let jsOk = true;
for (const [needle, why] of jsMarks) {
  if (!html.includes(needle)) { fail('the category measurement is missing `' + needle + '` (' + why + ')'); jsOk = false; }
}
if (jsOk) { console.log('ok   the script measures wrap and toggles .tsw-cat-compact on render and resize'); }

// --- 3. the no-script fallback (CSS) ----------------------------------------
if (!html.includes('.app-nav.tsw-cat-compact')) { fail('the compact appearance (.app-nav.tsw-cat-compact) is missing from the CSS'); }
const fb = html.match(/@media screen and \(min-width:\s*601px\)\s*and\s*\(max-width:\s*(\d+)px\)\s*\{\s*html:not\(\.tsw-cat-js\)\s+\.app-nav/);
if (!fb) {
  fail('the no-script fallback media query (html:not(.tsw-cat-js) .app-nav, max-width in px) is missing');
} else {
  const w = parseInt(fb[1], 10);
  if (w < MIN_FALLBACK_PX) {
    fail('the no-script fallback max-width is ' + w + 'px, below ' + MIN_FALLBACK_PX + 'px; below this the' +
         ' list can still wrap without the script. Raise it above the measured fit point.');
  } else if (w > MAX_FALLBACK_PX) {
    fail('the no-script fallback max-width is ' + w + 'px, suspiciously high (ceiling ' + MAX_FALLBACK_PX + 'px)');
  } else {
    console.log('ok   no-script fallback collapses the list below ' + w + 'px (html:not(.tsw-cat-js))');
  }
}

if (process.exitCode) { console.error('\ncategory-bar check FAILED'); }
else { console.log('\nOK: category-bar overlay guard (run `--procedure` for the in-browser per-width check)'); }
