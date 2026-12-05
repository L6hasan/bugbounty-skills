#!/usr/bin/env python3
"""slicer.py — cut the coverage matrix into disjoint discipline slices.

usage: slicer.py <coverage.tsv> <out_dir> [max_cells_per_slice]

Writes <out_dir>/<discipline>.txt for each non-empty bucket and prints a JSON summary.
Row identity = host|endpoint|method|class. Only UNTESTED/DISCOVERED rows are sliced;
a cell already TESTED/CANDIDATE/VALIDATED is never re-assigned.
"""
import collections, json, os, sys, time

BUCKETS = {
    "injection": {"sqli", "rce", "command_injection", "ssti", "xxe", "deserialization",
                  "path_traversal", "lfi_file_read", "deserialization_viewstate"},
    "serverside": {"auth_bypass", "authz_idor", "api_broken_auth", "session_privesc",
                   "jwt_session_forgery", "oauth_bypass", "graphql_authz", "request_smuggling",
                   "file_upload", "data_exposure", "ssrf", "secrets_exposure", "info_disclosure",
                   "information_disclosure", "infrastructure", "cache_poisoning"},
    "clientside": {"xss", "xss_stored", "stored_xss", "prototype_pollution", "open_redirect",
                   "host_header_injection", "csrf", "info_disclosure_poc", "crlf_header_injection"},
    "business": {"business_logic", "cloud_infra", "supply_chain", "tenant_isolation"},
}
# classes that describe an AUTHORISATION boundary crossing. They are not owned by a
# single discipline, so they are dispatched to serverside AND business, because the
# only thing that can settle them is an authenticated second identity (a business
# constraint) applied to a server-side object reference.
AUTHZ = {"authz_idor_write", "authz_vertical_privesc", "authz_bfla", "authz", "bac_idor",
         "idor", "authz_bypass", "authn", "auth_broken", "tenant_isolation"}
WANT = {"UNTESTED", "DISCOVERED", "NOT_TESTED", ""}
# OWED: rows whose status means a DECISION IS STILL OWED, even though they are not
# literally UNTESTED. Without these the slicer emits ZERO slices once a target
# reaches "untested: 0", and every agent is dispatched with an empty queue.
OWED = {"CANDIDATE", "LEAD_UNTESTED", "INCONCLUSIVE"}
# classes that belong to no hunting discipline: they are paperwork/scope decisions,
# never a probe. They must not consume a slice slot.
BOOKKEEPING = {"coverage_review", "surface_inventory", "route_discriminator"}


def main():
    tsv, out = sys.argv[1], sys.argv[2]
    cap = int(sys.argv[3]) if len(sys.argv) > 3 else 25
    os.makedirs(out, exist_ok=True)
    slices = collections.defaultdict(list)
    seen = set()
    total = 0
    try:
        lines = open(tsv, errors="replace").read().splitlines()
    except FileNotFoundError:
        lines = []
    for i, line in enumerate(lines):
        if i == 0 or not line.strip():
            continue
        p = line.split("\t")
        if len(p) < 5:
            continue
        host, ep, method, cls, status = p[0], p[1], p[2], p[3], p[4]
        total += 1
        # A row is dispatchable if it has never been tested (WANT) OR if it still
        # owes a decision (OWED). OWED rows go first: they are the ones blocking
        # the programme, and they are few.
        if status in OWED:
            tier = 0
        elif status in WANT:
            tier = 1
        else:
            continue
        if cls in BOOKKEEPING:
            continue
        k = (host, ep, method, cls)
        if k in seen:
            continue
        seen.add(k)
        for name, classes in BUCKETS.items():
            if cls in classes:
                if len(slices[name]) < cap:
                    slices[name].append({"tier": tier, "status": status, "host": host,
                                         "endpoint": ep, "method": method,
                                         "class": cls, "reason": p[6] if len(p) > 6 else ""})
                break
        else:
            # authz-class rows belong to no single discipline: give them to both
            # serverside and business so a second identity actually gets applied.
            if cls in AUTHZ:
                for name in ("serverside", "business"):
                    if len(slices[name]) < cap:
                        slices[name].append({"tier": tier, "status": status, "host": host,
                                             "endpoint": ep, "method": method,
                                             "class": cls, "reason": p[6] if len(p) > 6 else ""})
    # dispatch owed-decision rows ahead of never-tested rows
    for name in slices:
        slices[name].sort(key=lambda r: r["tier"])
    summary = {}
    for name, rows in slices.items():
        path = os.path.join(out, name + ".txt")
        with open(path, "w") as f:
            for r in rows:
                f.write("%-40s %-6s %-28s %-22s [%s] %s\n" % (r["host"][:40], r["method"][:6],
                                                             r["endpoint"][:60], r["class"],
                                                             r["status"], (r["reason"] or "")[:90]))
        summary[name] = len(rows)
    print(json.dumps({"total_rows": total, "slices": summary,
                      "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))


if __name__ == "__main__":
    main()
