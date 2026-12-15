/* Shared helpers for the library navigation script (index.html) and its guard
 * (scripts/check_sibling_fetch.js). Pure functions, no DOM: the map from a site-nav
 * route to its Markdown file, and the hub-page reference parser the "More in <hub>"
 * sibling box is built from. Exposed as window.tswNav in the browser and as a node
 * module for the check, so both run the exact same code. */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
  if (root) { root.tswNav = api; }
})(typeof self !== 'undefined' ? self : (typeof globalThis !== 'undefined' ? globalThis : null), function () {
  'use strict';

  // A site-nav chain entry is a route. docsify resolves a folder-root route - one
  // ending "/", e.g. the hub group "hubs/" - to that folder's README.md, and every
  // other route to "<route>.md". Using "<route>.md" for a folder root fetches
  // "hubs/.md", which 404s; this maps it to "hubs/README.md" instead.
  function hubFileFor(route) {
    return /\/$/.test(route) ? route + 'README.md' : route + '.md';
  }

  // The pages for the "More in <hub>" sibling box, read from the hub page's Markdown:
  // every internal reference link above the hub's "## Learning paths" heading. Hubs
  // name their reference groups differently - some a single "## References", others
  // several named groups (e.g. "## Incident response and forensics") - so this reads
  // every group above Learning paths, not just a "## References" section. Learning
  // paths, How-to guides, platform and See-also links sit below that heading and stay
  // out of the box. A "/hubs/..." link is the domain back-link in the hub's intro, not
  // a reference, so it is dropped. Returns [{title, href}] with href "#<route>", in
  // document order, deduped. This set matches the pages site-nav assigns to the hub.
  function parseRefs(md) {
    var cut = /^##\s+Learning paths\b/m.exec(md);
    var head = cut ? md.slice(0, cut.index) : md;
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

  return { hubFileFor: hubFileFor, parseRefs: parseRefs };
});
