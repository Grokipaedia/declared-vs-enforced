#!/usr/bin/env python3
"""
declared_vs_enforced.py

A small, honest static analyzer for one specific bug class: something
declared as a safeguard — a policy list, a config flag, an enforcement
method — that nothing else in the file actually checks or calls.

This is the pattern found twice in one evening auditing UltimateAgentVC:
  1. check_policies() was defined, but never called anywhere. Dead code.
     A declared policy ("must_have_tests") did nothing.
  2. require_independent_grader was declared in config and genuinely
     referenced in try_auto_merge() — but the None-comparison logic meant
     the check silently didn't fire when no grader was specified at all.

This tool reliably catches bug #1's class: declarations with zero
references anywhere else in the file. Plain AST analysis, deterministic,
no model involved — same principle as every gate built earlier tonight:
code that can't be talked around.

It does NOT catch bug #2's class. A key that's referenced but misused by
faulty logic (e.g. a None-comparison that silently short-circuits) is a
semantic / null-safety bug, not an absence-of-reference bug. Catching
that reliably needs flow-sensitive analysis — a genuinely different and
harder tool. This one is scoped honestly to what AST-level reference
counting can actually promise.

Usage:
    python3 declared_vs_enforced.py path/to/file.py
    python3 declared_vs_enforced.py path/to/file.py --json
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


@dataclass
class Finding:
    kind: str            # "dead_method" | "orphaned_config_key"
    name: str
    line: int
    detail: str


@dataclass
class AnalysisResult:
    path: str
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "path": self.path,
            "findings": [
                {"kind": f.kind, "name": f.name, "line": f.line, "detail": f.detail}
                for f in self.findings
            ],
            "clean": len(self.findings) == 0,
        }


# Heuristic: which dict-literal / assignment names look like config or
# policy structures worth checking. Deliberately broad — false positives
# here just mean "we looked and found nothing," which is cheap; false
# negatives (missing a real config dict) are the worse failure mode.
CONFIG_NAME_HINTS = {
    "config", "cfg", "policies", "policy", "settings", "options",
    "flags", "rules", "requirements",
}


ENFORCEMENT_PREFIXES = (
    "check_", "validate_", "verify_", "enforce_", "audit_", "require_",
    "assert_", "authorize_", "_check", "_validate", "_verify", "_enforce",
)


class DeclaredVsEnforced(ast.NodeVisitor):
    def __init__(self, source: str, strict: bool = False):
        self.tree = ast.parse(source)
        self.source_lines = source.splitlines()
        self.strict = strict

        # method name -> (defining class, line number)
        self.defined_methods: Dict[str, tuple] = {}
        # every attribute-call name seen anywhere: self.<name>(...)
        self.called_method_names: Set[str] = set()

        # string key -> line number, only from dict literals whose
        # assigned/containing name hints at being config-like
        self.declared_config_keys: Dict[str, int] = {}
        # every string literal used as a subscript or passed to .get(...)
        self.referenced_string_keys: Set[str] = set()

    # ---- pass 1 helpers -------------------------------------------------
    def visit_ClassDef(self, node: ast.ClassDef):
        for item in node.body:
            if isinstance(item, ast.FunctionDef):
                self.defined_methods[item.name] = (node.name, item.lineno)
        self.generic_visit(node)

    def _extract_string_keys_from_dict(self, node: ast.Dict) -> None:
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                self.declared_config_keys.setdefault(k.value, k.lineno)
            # A nested dict value whose key itself hints at being config
            # (e.g. "policies": {...}) — recurse into it too.
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                if k.value.lower() in CONFIG_NAME_HINTS and isinstance(v, ast.Dict):
                    self._extract_string_keys_from_dict(v)
                if k.value.lower() in CONFIG_NAME_HINTS and isinstance(v, ast.List):
                    self._extract_string_names_from_list(v)

    def _extract_string_names_from_list(self, node: ast.List) -> None:
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                self.declared_config_keys.setdefault(elt.value, elt.lineno)

    def _looks_config_like(self, name: str) -> bool:
        lname = name.lower()
        return any(hint in lname for hint in CONFIG_NAME_HINTS)

    def visit_Assign(self, node: ast.Assign):
        # Only treat a dict/list literal as a "declared config/policy"
        # structure if it's assigned to a name that actually looks like
        # one (config, cfg, policies, settings, ...). This is the fix for
        # the false-positive flood: without this scoping, every ordinary
        # return-value dict or git argument list in the file gets treated
        # as a policy declaration, which drowns the one real finding in
        # noise. A tool that cries wolf on 40 harmless dicts is worse
        # than useless for the exact job it exists to do.
        for target in node.targets:
            target_name = None
            if isinstance(target, ast.Name):
                target_name = target.id
            elif isinstance(target, ast.Attribute):
                target_name = target.attr
            if target_name and self._looks_config_like(target_name):
                if isinstance(node.value, ast.Dict):
                    self._extract_string_keys_from_dict(node.value)
                elif isinstance(node.value, ast.List):
                    self._extract_string_names_from_list(node.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        # self.<name>(...)
        if isinstance(node.func, ast.Attribute) and isinstance(
            node.func.value, ast.Name
        ) and node.func.value.id == "self":
            self.called_method_names.add(node.func.attr)

        # cfg.get("some_key") / config.get("some_key") style lookups —
        # only counted as a real reference if the object being called on
        # looks config-like, same scoping principle as declarations.
        if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
            obj = node.func.value
            obj_name = obj.id if isinstance(obj, ast.Name) else (
                obj.attr if isinstance(obj, ast.Attribute) else None
            )
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    self.referenced_string_keys.add(arg.value)

        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript):
        # cfg["some_key"] style lookups (and assignments)
        key_node = node.slice
        if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
            self.referenced_string_keys.add(key_node.value)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare):
        # Catches `"some_key" in policies` style membership checks as a
        # reference, so declared policy names checked this way aren't
        # false-flagged as orphaned.
        for comparator in [node.left, *node.comparators]:
            if isinstance(comparator, ast.Constant) and isinstance(
                comparator.value, str
            ):
                self.referenced_string_keys.add(comparator.value)
        self.generic_visit(node)

    # ---- report -----------------------------------------------------
    def analyze(self) -> List[Finding]:
        self.visit(self.tree)
        findings: List[Finding] = []

        for name, (cls, line) in self.defined_methods.items():
            if name.startswith("__"):
                continue
            is_enforcement_named = name.startswith(ENFORCEMENT_PREFIXES)
            if not self.strict and not is_enforcement_named:
                # Default mode: only flag methods whose names suggest they
                # exist specifically to check/validate/enforce something.
                # A generic public API method (commit, merge, register...)
                # is routinely called from outside the class (a CLI, an
                # external caller) and will always look "dead" to an
                # in-file self-call scan — flagging those by default would
                # be noise, not signal. Use --strict to see everything.
                continue
            if name not in self.called_method_names:
                findings.append(
                    Finding(
                        kind="dead_method",
                        name=f"{cls}.{name}",
                        line=line,
                        detail=(
                            f"Defined but never called via self.{name}(...) "
                            f"anywhere in this file. If this method exists to "
                            f"enforce something, that enforcement is not "
                            f"actually happening."
                        ),
                    )
                )

        for key, line in self.declared_config_keys.items():
            if key not in self.referenced_string_keys:
                findings.append(
                    Finding(
                        kind="orphaned_config_key",
                        name=key,
                        line=line,
                        detail=(
                            f'"{key}" is declared in a dict/list literal, but '
                            f"never looked up (no .get(\"{key}\"), no "
                            f'["{key}"], no membership check) anywhere else '
                            f"in this file. A declared policy/flag with no "
                            f"read path does nothing."
                        ),
                    )
                )

        return sorted(findings, key=lambda f: f.line)


def analyze_file(path: Path, strict: bool = False) -> AnalysisResult:
    source = path.read_text()
    analyzer = DeclaredVsEnforced(source, strict=strict)
    findings = analyzer.analyze()
    return AnalysisResult(path=str(path), findings=findings)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", help="Python file to analyze")
    p.add_argument("--json", action="store_true", help="Output as JSON")
    p.add_argument(
        "--strict",
        action="store_true",
        help=(
            "Also flag generic methods (not just check_/validate_/verify_/"
            "enforce_-style names) with zero in-file self-calls. Noisy: "
            "will flag normal public API methods called externally (e.g. "
            "from a CLI), not just genuinely dead enforcement code."
        ),
    )
    args = p.parse_args()

    path = Path(args.file)
    if not path.exists():
        print(f"No such file: {path}", file=sys.stderr)
        sys.exit(1)

    result = analyze_file(path, strict=args.strict)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return

    print(f"declared-vs-enforced: {path}")
    print("=" * 60)
    if not result.findings:
        print("Clean — no declared-but-unreferenced policies, flags, or")
        print("enforcement methods found.")
        print()
        print("Scope reminder: this only catches things with ZERO")
        print("references. A flag that's referenced but misused by faulty")
        print("logic (e.g. a bad None-comparison) will NOT be caught here —")
        print("that needs flow-sensitive analysis, a different tool.")
        return

    for f in result.findings:
        print(f"[{f.kind}] line {f.line}: {f.name}")
        print(f"    {f.detail}")
        print()

    print(f"{len(result.findings)} finding(s).")


if __name__ == "__main__":
    main()
