#!/usr/bin/env python3
"""
Validate every TeamStarWolf JSONL dataset.

Layers of checks:
  1. Universal (every data/**/*.jsonl): each non-empty line is valid JSON and is
     a JSON object.
  2. Key integrity: a node/entity file's primary id field is present, non-empty and
     unique; an edge table's composite key (source, target) is unique, so an edge
     is never counted twice (control_to_technique.jsonl once shipped 50 duplicate
     (nist_control, attack_technique) rows).
  3. Rich per-field schema (the vendor/control/technique crosswalks): required
     fields, enumerated values and ATT&CK id format.
  4. Edge contract (source/target presence; see data/EDGES.md).
  5. Referential integrity of every ATT&CK technique reference (scripts/attack_ids.py):
     the id must be a live technique of the table's domain(s), or an id that
     data/attack/superseded_by.jsonl resolves to a live successor (a revoked id the
     upstream mapping is still keyed on; builders carry it forward). An unknown id
     (e.g. a Mobile id in an Enterprise table), a revoked id whose chain dead-ends,
     or a deprecated id (unless the table allows legacy deprecated targets) fails.
     A row's `via_revoked` provenance must name predecessors that resolve to its
     target, and a denormalised `tactics` copy must equal the target technique's
     current tactics in technique_profiles (no retired shortname such as
     defense-evasion survives a re-pin).
  6. Count-vs-edge consistency (COUNT_RULES): a denormalised count or list stored on
     a node row must equal what its edge table says, e.g. a technique profile's
     `group_count` must equal its rows in group_to_technique.jsonl and its
     `detection_strategies` must equal the strategy names detection_strategies.jsonl
     gives it. Page headers print these fields, so a stale snapshot of an older
     ATT&CK release would otherwise contradict the list printed under it (review
     findings gen-6/gen-7/gen-8: 167 technique pages, 8 mitigations).

  7. Entity vocabulary (data/vocab/entities.jsonl, written by scripts/build_vocab.py):
     each id is `<type>:<slug>` with a type in the locked set, an ATT&CK row's id is
     its attack_id and that id is a group or software row of the pinned release, a
     product's `vendor` is a vendor row, every `library_path` is a tracked page and
     every `library_anchor` resolves on it with the docsify slugger.

  8. Technique enrichment (data/attack/technique_enrichment.jsonl, the library's notes
     that scripts/generate_mitre_pages.py renders on new techniques): the name matches
     the technique profile, every related ATLAS id is a technique of the pinned ATLAS
     release, every reference is either linked (link_status ok, an https URL) or kept as
     plain text (link_status unreachable, no URL), dates are ISO, and no text carries an
     em dash (docs/VOICE.md).

Previously only the three crosswalks were validated (3 of 41 datasets); this
covers them all (Library Enhancement Roadmap Tier 1.9).
"""

import glob
import json
import os
import sys
from pathlib import Path

from attack_ids import AttackIds

ROOT = Path(__file__).resolve().parent.parent

# Layer 7: the entity vocabulary's locked types and record fields (scripts/build_vocab.py).
VOCAB = "data/vocab/entities.jsonl"
VOCAB_TYPES = ("vendor", "product", "actor", "malware", "sector")
VOCAB_FIELDS = ("id", "type", "label", "aliases", "match", "stop_aliases", "ambiguous_aliases",
                "kev_vendor_project", "vendor", "attack_id", "attack_domains", "software_type",
                "superseded_ids", "vendor_keys", "library_path", "library_anchor", "library_url",
                "source", "reviewed_at")

# Layer 8: the technique enrichment rows (scripts/generate_mitre_pages.py renders them).
ENRICH = "data/attack/technique_enrichment.jsonl"
ENRICH_FIELDS = ("technique_id", "name", "narrative", "detection_notes", "references",
                 "omitted_news", "related_atlas", "atlas_note", "capec_release",
                 "ctid_attack_release", "mappings_checked_at", "reviewed_at")
ENRICH_REF_FIELDS = ("author", "title", "date", "url", "link_status", "checked_at")

# Layer 3: rich per-field schemas for the vendor/control/technique crosswalks.
SCHEMAS = {
    "data/vendor_to_control.jsonl": {
        "required": ["vendor", "vendor_normalized", "market_family", "pipeline_stage", "nist_control", "control_desc", "confidence"],
        "field_values": {
            "confidence": ["high", "medium", "low"],
            "edge_type": ["vendor_satisfies_control"],
        }
    },
    "data/control_to_technique.jsonl": {
        "required": ["nist_control", "control_desc", "attack_technique", "technique_desc", "ctid_source", "confidence"],
        "field_values": {
            "ctid_source": ["nist800-53-r5"],
            "confidence": ["high", "medium", "low"],
            "mapping_type": ["mitigates"],
            "edge_type": ["control_mitigates_technique"],
        }
    },
    "data/vendor_to_technique.jsonl": {
        "required": ["vendor", "vendor_normalized", "attack_technique", "technique_desc", "via_control", "coverage_type", "confidence"],
        "field_values": {
            "coverage_type": ["prevent", "detect", "respond", "identify", "prevent_detect"],
            "confidence": ["high", "medium", "low"],
            "edge_type": ["vendor_covers_technique"],
        }
    },
    "data/attack/superseded_by.jsonl": {
        "required": ["old_id", "reason"],
        "field_values": {
            "reason": ["revoked", "deprecated"],
        }
    },
    # which ATT&CK release added (and, for a revoked id, revoked) each technique;
    # written by scripts/build_attack_core.py from the pinned STIX and index.json
    "data/attack/technique_releases.jsonl": {
        "required": ["technique_id", "domain", "status", "added_in"],
        "field_values": {
            "domain": ["enterprise", "ics", "mobile"],
            "status": ["live", "revoked", "deprecated"],
        }
    },
    # The shared entity vocabulary (scripts/build_vocab.py; field meanings in
    # data/VOCABULARIES.md) and its two curated inputs.
    "data/vocab/entities.jsonl": {
        "required": list(VOCAB_FIELDS),
        "field_values": {
            "type": list(VOCAB_TYPES),
            "software_type": [None, "malware", "tool"],
        }
    },
    "data/vocab/curated.jsonl": {
        "required": ["id", "type", "label", "aliases", "match", "kev_vendor_project", "vendor",
                     "platform_page", "library", "library_heading", "vendor_keys", "basis",
                     "reviewed_at"],
        "field_values": {
            "type": ["vendor", "product", "actor", "sector"],
        }
    },
    "data/vocab/stop_aliases.jsonl": {
        "required": ["alias", "reason"],
        "field_values": {
            "reason": ["ordinary-word", "command-name", "personal-name", "place-name", "legitimate-service"],
        }
    },
    # The library's notes for new ATT&CK techniques (rendered by generate_mitre_pages.py);
    # the cross-file rules are in enrichment_errors() (layer 8).
    ENRICH: {
        "required": list(ENRICH_FIELDS),
        "field_values": {},
    },
    # The operating-system catalog (scripts/build_os_pages.py renders operating-systems/ from
    # it and checks the full row shape; this is the structural half).
    "data/os/os-catalog.jsonl": {
        "required": ["id", "os", "family", "name", "summary", "version", "codename", "release_model",
                     "base", "kernel", "architectures", "package_manager", "update_channel",
                     "patch_commands", "shell", "patch_notes", "advisories", "advisory_notes", "identify",
                     "identify_basis", "os_release", "os_release_checked", "eol", "hardening", "case_studies",
                     "vocab_id", "licence", "sources", "reviewed_at"],
        "field_values": {
            "family": ["debian", "rhel", "suse", "independent", "cloud", "container", "security", "bsd",
                       "windows", "macos", "mobile", "network", "hypervisor", "embedded"],
            "shell": ["sh", "powershell", "cli", "none", "undocumented"],
            "release_model": ["point", "rolling", "channel"],
        }
    },
    # Per-technique prevalence extracted from the (uncommitted) 529-machine training
    # corpus; scripts/generate_mitre_pages.py renders the "corpus signal" paragraph from it.
    "data/generated/corpus_signal.jsonl": {
        "required": ["technique_id", "corpus_n", "machines", "pct", "linux", "windows"],
        "field_values": {},
    },
}

# Layer 2: the primary key of each node/entity file (must be unique per file).
# Edge tables (paths containing "_to_") are intentionally omitted.
PRIMARY_KEYS = {
    "data/ai/atlas_mitigations.jsonl": "mitigation_id",
    "data/ai/atlas_superseded_by.jsonl": "old_id",
    "data/ai/atlas_tactics.jsonl": "tactic_id",
    "data/ai/atlas_techniques.jsonl": "technique_id",
    "data/attack/analytics.jsonl": "analytic_id",
    "data/attack/campaign_profiles.jsonl": "campaign_id",
    "data/attack/campaigns.jsonl": "campaign_id",
    "data/attack/d3fend_countermeasures.jsonl": "d3fend_id",
    "data/attack/data_components.jsonl": "data_component",
    "data/inventory/capabilities.jsonl": "id",
    "data/inventory/companies.jsonl": "id",
    "data/inventory/products.jsonl": "id",
    "data/attack/superseded_by.jsonl": "old_id",
    "data/attack/group_profiles.jsonl": "group_id",
    "data/attack/groups.jsonl": "group_id",
    "data/attack/ics/groups.jsonl": "group_id",
    "data/attack/ics/mitigations.jsonl": "mitigation_id",
    "data/attack/ics/software.jsonl": "software_id",
    "data/attack/ics/technique_profiles.jsonl": "technique_id",
    "data/attack/mitigations.jsonl": "mitigation_id",
    "data/attack/mobile/groups.jsonl": "group_id",
    "data/attack/mobile/mitigations.jsonl": "mitigation_id",
    "data/attack/mobile/software.jsonl": "software_id",
    "data/attack/mobile/technique_profiles.jsonl": "technique_id",
    "data/attack/software.jsonl": "software_id",
    "data/attack/software_profiles.jsonl": "software_id",
    "data/attack/technique_profiles.jsonl": "technique_id",
    "data/attack/technique_enrichment.jsonl": "technique_id",
    "data/engage/engage_activities.jsonl": "activity_id",
    "data/engage/engage_approaches.jsonl": "approach_id",
    "data/engage/engage_goals.jsonl": "goal_id",
    "data/fraud/f3_tactics.jsonl": "tactic_id",
    "data/fraud/f3_techniques.jsonl": "technique_id",
    "data/fraud/f3_removed.jsonl": "technique_id",
    "data/generated/corpus_signal.jsonl": "technique_id",
    "data/weaknesses/capec.jsonl": "capec_id",
    "data/weaknesses/cwe.jsonl": "cwe_id",
    "data/vocab/entities.jsonl": "id",
    "data/vocab/curated.jsonl": "id",
    "data/vocab/stop_aliases.jsonl": "alias",
    "data/os/os-catalog.jsonl": "id",
}

# Files whose true primary key is a tuple. detection_strategies lists a strategy
# once per technique it covers (15 strategies appear against both a superseded
# and current technique id), so (strategy_id, technique_id) is the unique key.
COMPOSITE_KEYS = {
    "data/attack/detection_strategies.jsonl": ("strategy_id", "technique_id"),
    # one row per technique per domain (ICS and Enterprise share the T16xx range)
    "data/attack/technique_releases.jsonl": ("technique_id", "domain"),
    # edge tables: one row per (source, target)
    "data/control_to_technique.jsonl":                ("nist_control", "attack_technique"),
    "data/vendor_to_control.jsonl":                   ("vendor_normalized", "nist_control"),
    "data/vendor_to_technique.jsonl":                 ("vendor_normalized", "attack_technique"),
    "data/attack/mitigation_to_technique.jsonl":      ("mitigation_id", "technique_id"),
    "data/attack/software_to_technique.jsonl":        ("software_id", "technique_id"),
    "data/attack/group_to_technique.jsonl":           ("group_id", "technique_id"),
    "data/attack/ics/group_to_technique.jsonl":       ("group_id", "technique_id"),
    "data/attack/mobile/group_to_technique.jsonl":    ("group_id", "technique_id"),
    "data/attack/technique_to_d3fend.jsonl":          ("technique_id", "d3fend_technique"),
    "data/attack/technique_to_d3fend_internal.jsonl": ("technique_id", "d3fend_technique"),
    "data/engage/attack_to_engage.jsonl":             ("technique_id",),
    "data/attack/technique_to_car.jsonl":             ("technique_id",),
}

# Layer 5 - ATT&CK technique references: file -> (field, is_list, domains, allow_deprecated).
# technique_to_d3fend mixes Enterprise and ICS ids and, as a third-party mapping, may
# still name a technique ATT&CK deprecated without a successor (T1053.004).
# technique_to_d3fend_internal is keyed on D3FEND/SPARTA ids, not ATT&CK, so it is absent.
ENT, ALL = ("enterprise",), ("enterprise", "ics", "mobile")
TECHNIQUE_REFS = {
    "data/control_to_technique.jsonl":             ("attack_technique", False, ENT, False),
    "data/vendor_to_technique.jsonl":              ("attack_technique", False, ENT, False),
    "data/attack/mitigation_to_technique.jsonl":   ("technique_id", False, ENT, False),
    "data/attack/software_to_technique.jsonl":     ("technique_id", False, ENT, False),
    "data/attack/group_to_technique.jsonl":        ("technique_id", False, ENT, False),
    "data/attack/ics/group_to_technique.jsonl":    ("technique_id", False, ("ics",), False),
    "data/attack/mobile/group_to_technique.jsonl": ("technique_id", False, ("mobile",), False),
    "data/attack/technique_to_d3fend.jsonl":       ("technique_id", False, ("enterprise", "ics"), True),
    "data/attack/technique_to_car.jsonl":          ("technique_id", False, ENT, False),
    "data/engage/attack_to_engage.jsonl":          ("technique_id", False, ENT, False),
    "data/attack/detection_strategies.jsonl":      ("technique_id", False, ENT, False),
    "data/attack/analytics.jsonl":                 ("technique_ids", True, ENT, False),
    "data/generated/corpus_signal.jsonl":          ("technique_id", False, ENT, False),
    "data/attack/technique_enrichment.jsonl":      ("technique_id", False, ENT, False),
    "data/weaknesses/capec.jsonl":                 ("attack_techniques", True, ALL, False),
}

# Layer 4: edge contract (see data/EDGES.md). Each edge dataset asserts a
# relationship from a source id to a target id; every row must carry a non-empty
# source and a non-empty target (adjacency rows: a non-empty target list whose
# items carry the declared id key). The normalized (source_type, target_type,
# edge_type) interpretation is documented in data/EDGES.md; here we enforce the
# structural half of that contract so a consumer can join these edges reliably.
EDGES = {
    "data/control_to_technique.jsonl":             {"source": "nist_control",      "target": "attack_technique"},
    "data/vendor_to_control.jsonl":                {"source": "vendor_normalized", "target": "nist_control"},
    "data/vendor_to_technique.jsonl":              {"source": "vendor_normalized", "target": "attack_technique"},
    "data/attack/mitigation_to_technique.jsonl":   {"source": "mitigation_id",     "target": "technique_id"},
    "data/attack/software_to_technique.jsonl":     {"source": "software_id",       "target": "technique_id"},
    "data/attack/group_to_technique.jsonl":        {"source": "group_id",          "target": "technique_id"},
    "data/attack/ics/group_to_technique.jsonl":    {"source": "group_id",          "target": "technique_id"},
    "data/attack/mobile/group_to_technique.jsonl": {"source": "group_id",          "target": "technique_id"},
    "data/attack/technique_to_d3fend.jsonl":          {"source": "technique_id", "target": "d3fend_technique"},
    "data/attack/technique_to_d3fend_internal.jsonl": {"source": "technique_id", "target": "d3fend_technique"},
    "data/attack/superseded_by.jsonl":             {"source": "old_id", "target": "new_id", "target_nullable": True},
    "data/engage/attack_to_engage.jsonl":          {"source": "technique_id", "target": "engage_activities", "target_list_key": "id"},
    "data/attack/technique_to_car.jsonl":          {"source": "technique_id", "target": "car", "target_list_key": "car_id"},
}


# Layer 6 - count-vs-edge consistency. Each rule: (node file, node id field, stored
# field, edge file, edge source field, edge target/value field, kind). The edge side
# is grouped by `source` and the stored field is compared with:
#   count - the number of distinct values;   ids  - the sorted distinct values of
#   the list's `id` keys;   names - the sorted distinct values;   bool - non-empty.
# `*_profiles.jsonl` lists serve as the edge side where no edge table exists
# (campaign -> technique, group -> software, software -> group).
TP = "data/attack/technique_profiles.jsonl"
COUNT_RULES = [
    (TP, "technique_id", "group_count", "data/attack/group_to_technique.jsonl", "technique_id", "group_id", "count"),
    (TP, "technique_id", "software_count", "data/attack/software_to_technique.jsonl", "technique_id", "software_id", "count"),
    (TP, "technique_id", "campaign_count", "data/attack/campaign_profiles.jsonl", "techniques[]", "campaign_id", "count"),
    (TP, "technique_id", "mitigation_count", "data/attack/mitigation_to_technique.jsonl", "technique_id", "mitigation_id", "count"),
    (TP, "technique_id", "mitigations", "data/attack/mitigation_to_technique.jsonl", "technique_id", "mitigation_id", "ids"),
    (TP, "technique_id", "detection_strategies", "data/attack/detection_strategies.jsonl", "technique_id", "name", "names"),
    (TP, "technique_id", "has_detection_strategy", "data/attack/detection_strategies.jsonl", "technique_id", "name", "bool"),
    (TP, "technique_id", "nist_control_count", TP, "technique_id", "nist_800_53_controls[]", "count"),
    (TP, "technique_id", "nist_control_count_rolled", TP, "technique_id", "nist_800_53_controls_rolled[]", "count"),
    ("data/attack/mitigations.jsonl", "mitigation_id", "technique_count", "data/attack/mitigation_to_technique.jsonl", "mitigation_id", "technique_id", "count"),
    ("data/attack/groups.jsonl", "group_id", "technique_count", "data/attack/group_to_technique.jsonl", "group_id", "technique_id", "count"),
    ("data/attack/groups.jsonl", "group_id", "software_count", "data/attack/group_profiles.jsonl", "group_id", "software[]", "count"),
    ("data/attack/software.jsonl", "software_id", "technique_count", "data/attack/software_to_technique.jsonl", "software_id", "technique_id", "count"),
    ("data/attack/software.jsonl", "software_id", "group_count", "data/attack/software_profiles.jsonl", "software_id", "groups[]", "count"),
    ("data/attack/campaigns.jsonl", "campaign_id", "technique_count", "data/attack/campaign_profiles.jsonl", "campaign_id", "techniques[]", "count"),
    ("data/attack/ics/technique_profiles.jsonl", "technique_id", "group_count", "data/attack/ics/group_to_technique.jsonl", "technique_id", "group_id", "count"),
    ("data/attack/mobile/technique_profiles.jsonl", "technique_id", "group_count", "data/attack/mobile/group_to_technique.jsonl", "technique_id", "group_id", "count"),
    # ICS/Mobile ship no software or mitigation edge table; those counts are checked
    # against the pinned STIX by scripts/build_attack_core.py --check (CI).
    ("data/attack/ics/groups.jsonl", "group_id", "technique_count", "data/attack/ics/group_to_technique.jsonl", "group_id", "technique_id", "count"),
    ("data/attack/mobile/groups.jsonl", "group_id", "technique_count", "data/attack/mobile/group_to_technique.jsonl", "group_id", "technique_id", "count"),
]


def _rows(rel, cache):
    if rel not in cache:
        p = ROOT / rel
        rows = []
        if p.exists():
            with open(p, encoding="utf-8") as f:
                for raw in f:
                    raw = raw.strip()
                    if raw:
                        try:
                            rec = json.loads(raw)
                        except json.JSONDecodeError:
                            continue  # reported by layer 1
                        if isinstance(rec, dict):
                            rows.append(rec)
        cache[rel] = rows
    return cache[rel]


def _values(rec, field):
    """A field's values as a list; `name[]` means the field is itself a list."""
    if field.endswith("[]"):
        v = rec.get(field[:-2])
        return list(v) if isinstance(v, list) else []
    v = rec.get(field)
    return [] if v in (None, "") else [v]


def count_consistency_errors():
    """Layer 6: {node file: [error, ...]} for every COUNT_RULES mismatch."""
    cache, out = {}, {}
    for node_rel, node_key, stored, edge_rel, src, tgt, kind in COUNT_RULES:
        edges = {}
        for rec in _rows(edge_rel, cache):
            for s in _values(rec, src):
                edges.setdefault(s, set()).update(_values(rec, tgt))
        for rec in _rows(node_rel, cache):
            nid = rec.get(node_key)
            have = rec.get(stored)
            vals = edges.get(nid, set())
            if kind == "count":
                want = len(vals)
            elif kind == "bool":
                want = bool(vals)
            elif kind == "ids":
                want = sorted(vals)
                have = sorted(m.get("id") for m in have or [] if isinstance(m, dict))
            else:
                want = sorted(vals)
                have = sorted(have or [])
            if have != want:
                out.setdefault(node_rel, []).append(
                    f"  {nid}: '{stored}' = {have!r} but {edge_rel.split('/')[-1]} "
                    f"gives {want!r}")
    return out


def vocab_errors():
    """Layer 7: id shape, ATT&CK ids, vendor references and library links of every
    entities.jsonl row. Returns a list of error strings."""
    import re
    from check_docsify_links import anchors_of
    from repo_files import tracked_files

    cache, errs = {}, []
    rows = _rows(VOCAB, cache)
    if not rows:
        return [f"  {VOCAB} is missing or empty (run scripts/build_vocab.py)"]
    tracked = set(tracked_files())
    attack = {"actor": set(), "malware": set()}
    for sub in ("", "ics/", "mobile/"):
        attack["actor"].update(r.get("group_id") for r in _rows(f"data/attack/{sub}groups.jsonl", cache))
        attack["malware"].update(r.get("software_id") for r in _rows(f"data/attack/{sub}software.jsonl", cache))
    vendors = {r.get("id") for r in rows if r.get("type") == "vendor"}
    id_re = re.compile(r"^(vendor|product|actor|malware|sector):[A-Za-z0-9][A-Za-z0-9-]*$")
    for r in rows:
        rid, typ = r.get("id"), r.get("type")
        if not isinstance(rid, str) or not id_re.match(rid) or rid.split(":", 1)[0] != typ:
            errs.append(f"  {rid!r}: id must be '<type>:<slug>' with the row's type ({typ!r})")
            continue
        aid = r.get("attack_id")
        if aid is not None:
            if typ not in attack or aid not in attack[typ] or rid != f"{typ}:{aid}":
                errs.append(f"  {rid}: attack_id {aid!r} is not a {typ} row of the pinned ATT&CK release")
        elif typ in attack and re.match(r"^[GS]\d{4}$", rid.split(":", 1)[1]):
            errs.append(f"  {rid}: an ATT&CK-shaped id needs its attack_id")
        if r.get("vendor") is not None and r.get("vendor") not in vendors:
            errs.append(f"  {rid}: vendor {r.get('vendor')!r} is not a vendor row")
        path, anchor = r.get("library_path"), r.get("library_anchor")
        if path is not None:
            rel = path[1:] if isinstance(path, str) and path.startswith("/") else None
            if rel is None or rel not in tracked:
                errs.append(f"  {rid}: library_path {path!r} is not a tracked page ('/'-prefixed, from the repo root)")
            elif anchor is not None and anchor not in anchors_of(rel):
                errs.append(f"  {rid}: library_anchor {anchor!r} does not resolve on {path}")
        elif anchor is not None:
            errs.append(f"  {rid}: library_anchor without a library_path")
    return errs


def _ref_errors(record, ref, ids):
    """Layer 5 errors for one record (technique references, via_revoked, tactics)."""
    field, is_list, domains, allow_dep = ref
    val = record.get(field)
    vals = (val or []) if is_list else ([] if val in (None, "") else [val])
    errs = []
    resolved = {}
    for t in vals:
        states = [(d,) + ids.status(t, d) for d in domains]
        live = [s for s in states if s[1] == "live"]
        known = [s for s in states if s[1] != "unknown"]
        if not known:
            errs.append(f"'{field}' = '{t}' is not a technique in "
                        f"{'/'.join(domains)} ATT&CK and not in superseded_by.jsonl")
            continue
        d, st, _succ = (live or known)[0]
        if st == "dangling":
            errs.append(f"'{field}' = '{t}' is revoked but its superseded_by chain does not "
                        f"reach a live {d} technique")
        elif st == "deprecated" and not allow_dep:
            errs.append(f"'{field}' = '{t}' is deprecated in {d} ATT&CK with no successor")
        resolved[t] = d
    if not is_list and vals and vals[0] in resolved:
        t = vals[0]
        d = resolved[t]
        via = record.get("via_revoked")
        if via is not None:
            if not isinstance(via, list) or not via:
                errs.append("'via_revoked' must be a non-empty list of predecessor ids")
            else:
                for old in via:
                    if old == t or ids.resolve(old, d) != t:
                        errs.append(f"'via_revoked' id '{old}' does not resolve to '{t}' "
                                    f"through superseded_by.jsonl")
        if "tactics" in record:
            prof = ids.profiles[d].get(t)
            if prof is not None and record["tactics"] != (prof.get("tactics") or []):
                errs.append(f"'tactics' {record['tactics']} != {t}'s current tactics "
                            f"{prof.get('tactics') or []} (technique_profiles.jsonl)")
    return errs


def validate_file(rel: str, ids=None):
    """Return (line_count, errors, checks) for one JSONL file."""
    errors = []
    line_count = 0
    p = ROOT / rel
    if not p.exists():
        return 0, [f"File not found: {rel}"], []

    schema = SCHEMAS.get(rel)
    pk = PRIMARY_KEYS.get(rel)
    ck = COMPOSITE_KEYS.get(rel)
    edge = EDGES.get(rel)
    ref = TECHNIQUE_REFS.get(rel) if ids is not None else None
    seen_ids = {}
    checks = ["json-object"]
    if pk:
        checks.append(f"unique:{pk}")
    if ck:
        checks.append("unique:(" + "+".join(ck) + ")")
    if schema:
        checks.append("field-schema")
    if edge:
        checks.append("edge-contract")
    if ref:
        checks.append("technique-refs")

    with open(p, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            raw = raw.strip()
            if not raw:
                continue
            line_count += 1

            try:
                record = json.loads(raw)
            except json.JSONDecodeError as e:
                errors.append(f"  Line {lineno}: Invalid JSON: {e}")
                continue

            if not isinstance(record, dict):
                errors.append(f"  Line {lineno}: record is not a JSON object ({type(record).__name__})")
                continue

            # Layer 2: primary-key presence + uniqueness (single or composite)
            if pk:
                val = record.get(pk)
                if val in (None, ""):
                    errors.append(f"  Line {lineno}: missing/empty primary key '{pk}'")
                elif val in seen_ids:
                    errors.append(f"  Line {lineno}: duplicate '{pk}' = '{val}' (first seen line {seen_ids[val]})")
                else:
                    seen_ids[val] = lineno
            if ck:
                if any(record.get(k) in (None, "") for k in ck):
                    errors.append(f"  Line {lineno}: missing/empty composite key {ck}")
                else:
                    val = tuple(record[k] for k in ck)
                    if val in seen_ids:
                        errors.append(f"  Line {lineno}: duplicate {ck} = {val} (first seen line {seen_ids[val]})")
                    else:
                        seen_ids[val] = lineno

            # Layer 3: rich field schema
            if schema:
                for field in schema.get("required", []):
                    if field not in record:
                        errors.append(f"  Line {lineno}: Missing required field '{field}'")
                for field, allowed in schema.get("field_values", {}).items():
                    if field in record and record[field] not in allowed:
                        errors.append(f"  Line {lineno}: Field '{field}' = '{record[field]}' not in {allowed}")
                if "attack_technique" in record:
                    val = record["attack_technique"]
                    if not (isinstance(val, str) and val.startswith("T") and len(val) >= 5):
                        errors.append(f"  Line {lineno}: 'attack_technique' = '{val}' doesn't look like an ATT&CK technique ID")

            # Layer 4: edge contract (source/target presence; see data/EDGES.md)
            if edge:
                src = record.get(edge["source"])
                if src in (None, ""):
                    errors.append(f"  Line {lineno}: edge missing/empty source '{edge['source']}'")
                tkey = edge.get("target_list_key")
                if edge["target"] not in record:
                    errors.append(f"  Line {lineno}: edge missing target field '{edge['target']}'")
                else:
                    tgt = record[edge["target"]]
                    if tkey:
                        if not isinstance(tgt, list) or not tgt:
                            errors.append(f"  Line {lineno}: edge target '{edge['target']}' must be a non-empty list")
                        elif any(not isinstance(it, dict) or it.get(tkey) in (None, "") for it in tgt):
                            errors.append(f"  Line {lineno}: edge target list item missing '{tkey}'")
                    elif tgt is None:
                        if not edge.get("target_nullable"):
                            errors.append(f"  Line {lineno}: edge empty target '{edge['target']}'")
                    elif tgt == "":
                        errors.append(f"  Line {lineno}: edge empty target '{edge['target']}'")

            # Layer 5 - technique referential integrity / via_revoked / tactics copy
            if ref:
                for e in _ref_errors(record, ref, ids):
                    errors.append(f"  Line {lineno}: {e}")

            # superseded_by itself: a revoked old_id must reach a live successor
            if rel == "data/attack/superseded_by.jsonl" and ids is not None and record.get("new_id"):
                dom = record.get("domain") or "enterprise"
                if ids.status(record.get("old_id"), dom)[0] == "dangling":
                    errors.append(f"  Line {lineno}: '{record.get('old_id')}' -> "
                                  f"'{record['new_id']}' does not reach a live {dom} technique")

    return line_count, errors, checks


def enrichment_errors():
    """Layer 8: cross-file and content rules for data/attack/technique_enrichment.jsonl."""
    import re
    p = ROOT / ENRICH
    if not p.exists():
        return []
    def rows(rel):
        with open(ROOT / rel, encoding="utf-8") as f:
            return [json.loads(x) for x in f if x.strip()]
    names = {r["technique_id"]: r.get("name") for r in rows("data/attack/technique_profiles.jsonl")}
    atlas = {r["technique_id"] for r in rows("data/ai/atlas_techniques.jsonl")}
    day = re.compile(r"^\d{4}-\d{2}-\d{2}$")
    when = re.compile(r"^\d{4}(-\d{2}(-\d{2})?)?$")
    errs = []
    for n, r in enumerate(rows(ENRICH), start=1):
        tid = r.get("technique_id")
        at = f"  Line {n} ({tid}): "
        if names.get(tid) != r.get("name"):
            errs.append(at + f"name {r.get('name')!r} differs from technique_profiles ({names.get(tid)!r})")
        nar = r.get("narrative")
        if not (isinstance(nar, list) and nar and all(isinstance(x, str) and x.strip() for x in nar)):
            errs.append(at + "narrative must be a non-empty list of paragraphs")
        if not (isinstance(r.get("detection_notes"), str) and r["detection_notes"].strip()):
            errs.append(at + "detection_notes must be a non-empty string")
        for k in ("mappings_checked_at", "reviewed_at"):
            if not day.match(str(r.get(k) or "")):
                errs.append(at + f"{k} must be YYYY-MM-DD")
        if not (isinstance(r.get("omitted_news"), int) and r["omitted_news"] >= 0):
            errs.append(at + "omitted_news must be a count (int >= 0)")
        for a in r.get("related_atlas") or []:
            if a not in atlas:
                errs.append(at + f"related ATLAS id {a} is not a technique in data/ai/atlas_techniques.jsonl")
        refs = r.get("references")
        if not (isinstance(refs, list) and refs):
            errs.append(at + "references must be a non-empty list")
            refs = []
        for i, ref in enumerate(refs, start=1):
            missing = [k for k in ENRICH_REF_FIELDS if k not in ref]
            if missing:
                errs.append(at + f"reference {i} lacks {missing}")
                continue
            if ref["link_status"] == "ok":
                if not (isinstance(ref["url"], str) and ref["url"].startswith("https://")):
                    errs.append(at + f"reference {i} is linked but has no https URL")
            elif ref["link_status"] == "unreachable":
                if ref["url"] is not None:
                    errs.append(at + f"reference {i} did not open, so it must carry no URL (kept as plain text)")
            else:
                errs.append(at + f"reference {i} link_status {ref['link_status']!r} not in ['ok', 'unreachable']")
            if ref["date"] is not None and not when.match(str(ref["date"])):
                errs.append(at + f"reference {i} date {ref['date']!r} is not YYYY, YYYY-MM or YYYY-MM-DD")
            if not day.match(str(ref["checked_at"])):
                errs.append(at + f"reference {i} checked_at must be YYYY-MM-DD")
        if "\u2014" in json.dumps(r, ensure_ascii=False):
            errs.append(at + "contains an em dash (U+2014); docs/VOICE.md bans it")
    return errs


def main():
    ids = AttackIds(ROOT)
    files = sorted(
        os.path.relpath(p, ROOT).replace("\\", "/")
        for p in glob.glob(str(ROOT / "data" / "**" / "*.jsonl"), recursive=True)
    )
    total_errors = 0
    total_lines = 0
    no_pk = []

    for rel in files:
        line_count, errors, checks = validate_file(rel, ids)
        total_lines += line_count
        if (rel not in PRIMARY_KEYS and rel not in SCHEMAS
                and rel not in COMPOSITE_KEYS and rel not in EDGES
                and "_to_" not in rel):
            no_pk.append(rel)
        if errors:
            print(f"FAIL  {rel}  ({len(errors)} error(s) in {line_count} records)")
            for e in errors[:25]:
                print(e)
            if len(errors) > 25:
                print(f"  ... and {len(errors) - 25} more")
            total_errors += len(errors)
        else:
            print(f"OK    {rel}  ({line_count} records; {', '.join(checks)})")

    # Layer 6 - stored counts/lists vs their edge tables (cross-file)
    consistency = count_consistency_errors()
    for node_rel in sorted({r[0] for r in COUNT_RULES}):
        errs = consistency.get(node_rel, [])
        fields = ", ".join(r[2] for r in COUNT_RULES if r[0] == node_rel)
        if errs:
            print(f"FAIL  {node_rel}  count-vs-edge: {len(errs)} mismatch(es) "
                  f"(regenerate with scripts/build_attack_core.py)")
            for e in errs[:25]:
                print(e)
            if len(errs) > 25:
                print(f"  ... and {len(errs) - 25} more")
            total_errors += len(errs)
        else:
            print(f"OK    {node_rel}  (count-vs-edge: {fields})")

    # Layer 7 - the entity vocabulary's ids and library links (cross-file)
    verrs = vocab_errors()
    if verrs:
        print(f"FAIL  {VOCAB}  vocabulary links: {len(verrs)} error(s) (rebuild with scripts/build_vocab.py)")
        for e in verrs[:25]:
            print(e)
        if len(verrs) > 25:
            print(f"  ... and {len(verrs) - 25} more")
        total_errors += len(verrs)
    else:
        print(f"OK    {VOCAB}  (vocabulary: ids, attack_id, vendor refs, library_path + docsify anchors)")

    # Layer 8 - the technique enrichment rows (cross-file and content rules)
    eerrs = enrichment_errors()
    if eerrs:
        print(f"FAIL  {ENRICH}  enrichment: {len(eerrs)} error(s)")
        for e in eerrs[:25]:
            print(e)
        total_errors += len(eerrs)
    else:
        print(f"OK    {ENRICH}  (enrichment: profile names, ATLAS ids, reference links, dates, no em dash)")

    print("\n" + "=" * 60)
    print(f"Datasets validated: {len(files)}   Records: {total_lines}")
    if no_pk:
        print("Note: no primary-key check for (add to PRIMARY_KEYS if these are entity files): "
              + ", ".join(no_pk))
    if total_errors:
        print(f"FAILED: {total_errors} error(s) found")
        sys.exit(1)
    print("PASSED: all datasets valid")


if __name__ == "__main__":
    main()
