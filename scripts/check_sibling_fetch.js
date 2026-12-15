#!/usr/bin/env node
/*
 * check_sibling_fetch.js - guard the "More in <hub>" sibling box against the folder-root 404.
 *
 * On a hand-written page the navigation script (index.html) builds a "More in <hub>" box from
 * the References section of the page's hub. It takes the last entry of the page's site-nav
 * chain and fetches that route's Markdown. A folder-root chain entry ends in "/" (e.g. the hub
 * pages carry [["Domains", "hubs/"]]); docsify resolves such a route to the folder's README.md,
 * so the fetch must ask for "<route>README.md", not "<route>.md" - the latter 404s (e.g.
 * "hubs/.md") in the console and network log on every hub page.
 *
 * CI has no browser, so this is a structural guard on the source (like check_category_bar.js):
 * it checks that index.html maps a trailing-slash route to README.md (and an ordinary route to
 * "<route>.md"), and that the fetch uses that mapping rather than a bare "<route>.md".
 *
 * Usage:  node scripts/check_sibling_fetch.js     (verify; exit 1 on failure)
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const htmlPath = path.join(ROOT, 'index.html');

function fail(msg) { console.error('FAIL: ' + msg); process.exitCode = 1; }

let html;
try { html = fs.readFileSync(htmlPath, 'utf8'); } catch (e) {
  fail('cannot read index.html: ' + e.message); process.exit(1);
}

// --- 1. the fetch uses the resolved file, not a bare "<route>.md" ------------
if (!/getText\(hubFile\)/.test(html)) {
  fail('the sibling-box fetch no longer calls getText(hubFile); a bare getText(hub[1] + \'.md\')'
     + ' 404s on folder-root routes like "hubs/" - resolve the route to a file first');
}

// --- 2. the route->file mapping sends a trailing-slash route to README.md -----
// Expected: var hubFile = /\/$/.test(hub[1]) ? hub[1] + 'README.md' : hub[1] + '.md';
// The trailing-slash branch MUST be README.md and the other branch "<route>.md". A revert to
// `hub[1] + '.md'`, a dropped slash test, or swapped branches all fail this.
const expr = html.match(/var\s+hubFile\s*=\s*([^;]+);/);
if (!expr) {
  fail('could not find the `var hubFile = ...;` route->file mapping in index.html');
} else {
  const rhs = expr[1].replace(/\s+/g, ' ').trim();
  const shaped = /\/\\\/\$\/\s*\.test\(\s*hub\[1\]\s*\)\s*\?\s*hub\[1\]\s*\+\s*(['"])README\.md\1\s*:\s*hub\[1\]\s*\+\s*(['"])\.md\2/.test(rhs);
  if (!shaped) {
    fail('the hubFile mapping is not the expected shape; a folder-root route (ending "/") must'
       + ' resolve to README.md and an ordinary route to "<route>.md". Found: ' + rhs);
  } else if (/\+\s*(['"])\/?\.md\1\s*$/.test(rhs) && !/README/.test(rhs)) {
    fail('the mapping resolves a folder-root route to "/.md" (404); it must be README.md');
  } else {
    console.log('ok   folder-root routes resolve to README.md, ordinary routes to "<route>.md"');
  }
}

if (process.exitCode) { console.error('\nsibling-fetch check FAILED'); }
else { console.log('\nOK: sibling-box fetch resolves folder-root routes to README.md (no "/.md" 404)'); }
