/* Shared helpers for the library navigation script (index.html) and its guard
 * (scripts/check_sibling_fetch.js). Pure functions, no DOM: they decide the whole
 * "More in <hub>" sibling box from site-nav data and the hub page's Markdown, so
 * index.html only builds DOM from the result and the check runs the same code in
 * node. Exposed as window.tswNav in the browser and as a node module. */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
  if (root) { root.tswNav = api; }
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : null), function () {
  'use strict';

  // Map a site-nav route to its Markdown file. docsify resolves a folder-root route -
  // one ending "/", e.g. the hub group "hubs/" - to that folder's README.md, and every
  // other route to "<route>.md". Using "<route>.md" for a folder root fetches "hubs/.md",
  // which 404s; this maps it to "hubs/README.md" instead.
  function hubFileFor(route) {
    return /\/$/.test(route) ? route + 'README.md' : route + '.md';
  }

  // Decide whether a page gets a sibling box and, if so, which hub page to read. The box
  // belongs only on a page assigned to a specific hub - its site-nav chain ends at a
  // "hubs/<slug>" route. A page whose chain ends at the group root "hubs/" (the hub pages
  // themselves) or anywhere outside hubs gets no box and no fetch, so this returns null.
  // Otherwise it returns { hubRoute, hubFile, hubLabel }.
  function hubTarget(chain, file) {
    if (!Array.isArray(chain) || !chain.length) { return null; }
    var last = chain[chain.length - 1];
    var route = String(last[1]);
    if (!/^hubs\/[^/]+$/.test(route)) { return null; }   // group root "hubs/" or non-hub
    return { hubRoute: route, hubFile: hubFileFor(route), hubLabel: String(last[0]) };
  }

  // The reference links on a hub page: every internal link above the hub's "## Learning
  // paths" heading. Hubs name their reference groups differently - a single "## References"
  // or several named groups (e.g. "## Incident response and forensics") - so this reads
  // every group above that heading, not a "## References" section. Learning paths, How-to
  // guides, platform and See-also links sit below it and stay out. A "/hubs/..." link is
  // the domain back-link in the intro, not a reference, so it is dropped. If the page has
  // no "## Learning paths" heading (e.g. hubs/README.md, the domains index) there is no
  // reference section, so it returns [] rather than reading the whole page. Returns
  // [{title, href}] with href "#<route>", in document order, deduped.
  function parseRefs(md) {
    var cut = /^##\s+Learning paths\b/m.exec(md);
    if (!cut) { return []; }
    var head = md.slice(0, cut.index);
    var re = /\[([^\]]+)\]\((\/[^)]+?)\.md\)/g, out = [], seen = {}, x;
    while ((x = re.exec(head))) {
      if (/^\/hubs\//.test(x[2])) { continue; }   // the domain back-link, not a reference
      var href = '#' + x[2];
      if (seen[href]) { continue; }
      seen[href] = 1;
      out.push({ title: x[1].replace(/\s+/g, ' ').trim(), href: href });
    }
    return out;
  }

  // The box model for a page assigned to a hub, from the hub page's Markdown (md), the
  // current page's file, and its target (from hubTarget). Returns null when the hub has
  // fewer than two reference links (nothing worth a box). Otherwise
  // { title, allHref, allLabel, items:[{title, href, current}] }, exactly one item being
  // the current page. index.html turns this into DOM; it makes no routing decisions itself.
  function buildBox(md, file, target) {
    var refs = parseRefs(md);
    if (refs.length < 2) { return null; }
    var here = '#/' + String(file).replace(/\.md$/i, '');
    return {
      title: 'More in ' + target.hubLabel,
      allHref: '#/' + target.hubRoute,
      allLabel: 'All of ' + target.hubLabel,
      items: refs.map(function (r) { return { title: r.title, href: r.href, current: r.href === here }; })
    };
  }

  return { hubFileFor: hubFileFor, hubTarget: hubTarget, parseRefs: parseRefs, buildBox: buildBox };
});
