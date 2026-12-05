#!/usr/bin/env python3
"""Normalize and validate a CycloneDX JSON SBOM written by cargo-cyclonedx for one
Runfoil package. Standard library only; used by scripts/sbom.sh (run with `python3 -I`).

* rewrites the temporary source-copy path in every string to /runfoil-src;
* checks bomFormat, specVersion 1.5, the described component, purls, licenses of crates.io
  components and dependency references;
* compares the component set with the normal and build dependency closure of the package in
  `cargo metadata` output;
* refuses any remaining absolute host path (the temporary directory or the home directory);
* with --rust-std FILE (JSON from `runfoil_archive.py std-components`), adds the Rust
  standard library components that the toolchain links statically into the binary (and,
  for *-linux-musl, the musl C runtime) as components the package depends on: cargo's
  dependency graph does not contain them;
* writes the normalized SBOM to a new file (never overwrites).

Exit status: 0 valid and written; 1 invalid; 2 usage or I/O error.
"""

import argparse
import json
import os
import sys
import urllib.parse

PLACEHOLDER_ROOT = "/runfoil-src"


def rewrite(node, old_roots):
    if isinstance(node, dict):
        return {k: rewrite(v, old_roots) for k, v in node.items()}
    if isinstance(node, list):
        return [rewrite(v, old_roots) for v in node]
    if isinstance(node, str):
        for old in old_roots:
            node = node.replace(old, PLACEHOLDER_ROOT)
        return node
    return node


def walk_strings(node):
    if isinstance(node, dict):
        for v in node.values():
            yield from walk_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk_strings(v)
    elif isinstance(node, str):
        yield node


def closure(meta, package):
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    roots = [i for i in meta["workspace_members"] if pkgs[i]["name"] == package]
    if len(roots) != 1:
        raise SystemExit(f"sbom_check: package {package} not found in cargo metadata")
    seen, stack = set(), list(roots)
    while stack:
        i = stack.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if any(k.get("kind") in (None, "build") for k in d["dep_kinds"]):
                stack.append(d["pkg"])
    seen.discard(roots[0])
    return {(pkgs[i]["name"], pkgs[i]["version"], bool(pkgs[i].get("source"))) for i in seen}


def license_text(c):
    out = []
    for lic in c.get("licenses", []) or []:
        if "expression" in lic:
            out.append(lic["expression"])
        elif "license" in lic:
            l = lic["license"]
            out.append(l.get("id") or l.get("name") or "?")
    return " AND ".join(out)


def main(argv):
    ap = argparse.ArgumentParser(prog="sbom_check.py")
    ap.add_argument("--sbom", required=True)
    ap.add_argument("--package", required=True)
    ap.add_argument("--metadata", required=True)
    ap.add_argument("--tmp-root", required=True)
    ap.add_argument("--home", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--rust-std", help="JSON from runfoil_archive.py std-components")
    a = ap.parse_args(argv)
    try:
        with open(a.sbom, "r", encoding="utf-8") as f:
            bom = json.load(f)
        with open(a.metadata, "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError) as e:
        print(f"sbom_check: cannot read input: {e}", file=sys.stderr)
        return 2

    std = None
    if a.rust_std:
        try:
            with open(a.rust_std, "r", encoding="utf-8") as f:
                std = json.load(f)
            std_components = list(std["components"])
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"sbom_check: cannot read --rust-std: {e}", file=sys.stderr)
            return 2

    tmp = a.tmp_root.rstrip("/")
    roots = sorted({tmp, urllib.parse.quote(tmp)}, key=len, reverse=True)
    bom = rewrite(bom, roots)
    problems = []
    if bom.get("bomFormat") != "CycloneDX":
        problems.append("bomFormat is not CycloneDX")
    if bom.get("specVersion") != "1.5":
        problems.append(f"specVersion is {bom.get('specVersion')!r}, expected 1.5")
    comp = (bom.get("metadata") or {}).get("component") or {}
    if comp.get("name") != a.package:
        problems.append(f"metadata.component is {comp.get('name')!r}, expected {a.package}")
    components = bom.get("components") or []
    if not components:
        problems.append("no components")
    refs = {comp.get("bom-ref")}
    seen = set()
    no_license_ws = []
    licenses = {}
    for c in components:
        name, version, purl = c.get("name"), c.get("version"), c.get("purl") or ""
        refs.add(c.get("bom-ref"))
        if not name or not version:
            problems.append(f"component without name or version: {c.get('bom-ref')}")
            continue
        if not purl.startswith(f"pkg:cargo/{name}@{version}"):
            problems.append(f"{name} {version}: missing or unexpected purl")
        registry = "download_url=file" not in purl
        seen.add((name, version, registry))
        lic = license_text(c)
        if registry and not lic:
            problems.append(f"{name} {version}: crates.io component without a license")
        if not registry and not lic:
            no_license_ws.append(name)
        if registry:
            licenses[lic] = licenses.get(lic, 0) + 1
    for dep in bom.get("dependencies") or []:
        for r in [dep.get("ref")] + list(dep.get("dependsOn") or []):
            if r not in refs:
                problems.append(f"dependency reference does not resolve: {r}")
    std_refs = []
    if std is not None:
        # Added after the cargo components were checked: they are not in cargo's graph.
        for s in std_components:
            ref = f"rust-toolchain:{s['name']}@{s['version']}"
            props = [
                {"name": "runfoil:origin", "value": f"statically linked by {std['toolchain']}"},
                {"name": "runfoil:source", "value": s.get("source", "")},
                {"name": "runfoil:license-text", "value": s.get("license_text", "")},
            ]
            entry = {
                "type": "library",
                "bom-ref": ref,
                "name": s["name"],
                "version": s["version"],
                "licenses": [{"license": {"name": s.get("license") or "unknown"}}],
                "properties": props,
            }
            components.append(entry)
            std_refs.append(ref)
        bom["components"] = components
        root_ref = comp.get("bom-ref")
        deps = bom.setdefault("dependencies", [])
        for d in deps:
            if d.get("ref") == root_ref:
                d["dependsOn"] = list(d.get("dependsOn") or []) + std_refs
                break
        else:
            deps.append({"ref": root_ref, "dependsOn": std_refs})
    want = closure(meta, a.package)
    for x in sorted(want - seen):
        problems.append(f"missing from the SBOM: {x[0]} {x[1]}")
    for x in sorted(seen - want):
        problems.append(f"not a normal/build dependency per cargo metadata: {x[0]} {x[1]}")
    forbidden = [tmp] + ([a.home] if len(a.home) > 1 else [])
    for s in walk_strings(bom):
        if any(f and f in s for f in forbidden):
            problems.append("a host path remains in the SBOM")
            break

    registry_n = sum(1 for x in seen if x[2])
    print(f"{a.package}: CycloneDX {bom.get('specVersion')}, {len(components)} components "
          f"({registry_n} crates.io, {len(seen) - registry_n} workspace, "
          f"{len(std_refs)} Rust toolchain), "
          f"{len(bom.get('dependencies') or [])} dependency entries")
    print(f"  workspace components without a license: {', '.join(sorted(no_license_ws)) or 'none'}")
    for lic, n in sorted(licenses.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {n:>3}  {lic}")
    if problems:
        for p in problems:
            print(f"FAIL: {a.package}: {p}")
        return 1
    try:
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        print(f"sbom_check: {a.out} already exists", file=sys.stderr)
        return 2
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(bom, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"  ok: purls present, crates.io licenses present, closure matches cargo metadata")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
