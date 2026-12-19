"""Conservative, intraprocedural Python taint analysis.

This module parses source only. It never imports or executes repository code.
Flows are investigation signals, not confirmed vulnerabilities.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class TaintFlow:
    category: str
    file_path: str
    source_line: int
    sink_line: int
    source: str
    sink: str
    symbol: str
    excerpt: str


def _attribute_chain(node: ast.AST) -> tuple[str, ...]:
    parts: list[str] = []
    current = node
    while isinstance(current, (ast.Attribute, ast.Subscript, ast.Call)):
        if isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        elif isinstance(current, ast.Subscript):
            current = current.value
        else:
            current = current.func
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return tuple(reversed(parts))


def _source_name(node: ast.AST) -> str | None:
    chain = _attribute_chain(node)
    if not chain or chain[0] not in {"request", "req"}:
        return None
    attributes = set(chain[1:])
    if attributes & {
        "query", "query_params", "args", "params", "body", "json", "form",
        "values", "data", "cookies", "headers", "get_json",
    }:
        return ".".join(chain)
    return None


def _sink_kind(call: ast.Call) -> str | None:
    chain = _attribute_chain(call.func)
    name = chain[-1] if chain else ""
    if name in {"execute", "executemany", "raw"}:
        return "sql"
    if name in {"system", "Popen"} or (
        name in {"run", "call"} and len(chain) > 1 and chain[-2] == "subprocess"
    ):
        return "command_execution"
    if name in {"eval", "exec"}:
        return "dynamic_code_execution"
    if name in {"open", "read_text", "write_text"}:
        return "file_access"
    return None


def _excerpt(node: ast.AST) -> str:
    return ast.unparse(node)[:240]


def analyze_python_taint(source: str, file_path: str) -> tuple[TaintFlow, ...]:
    """Find simple source-to-sink flows within individual Python functions."""
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return ()

    lines = source.splitlines()
    flows: dict[tuple[str, int, int, str], TaintFlow] = {}

    def analyze_body(
        body: list[ast.stmt],
        environment: dict[str, tuple[tuple[int, str], ...]],
        symbol: str,
    ) -> dict[str, tuple[tuple[int, str], ...]]:
        env = dict(environment)

        def origins(node: ast.AST) -> tuple[tuple[int, str], ...]:
            direct = _source_name(node)
            if direct:
                return ((getattr(node, "lineno", 1), direct),)
            if isinstance(node, ast.Name):
                return env.get(node.id, ())
            found: set[tuple[int, str]] = set()
            for child in ast.iter_child_nodes(node):
                found.update(origins(child))
            return tuple(sorted(found))

        for statement in body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(statement, ast.Assign):
                tainted = origins(statement.value)
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        if tainted:
                            env[target.id] = tainted
                        else:
                            env.pop(target.id, None)
            elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
                tainted = origins(statement.value)
                if isinstance(statement.target, ast.Name):
                    if tainted:
                        env[statement.target.id] = tainted
                    else:
                        env.pop(statement.target.id, None)
            elif isinstance(statement, ast.AugAssign):
                tainted = tuple(sorted(set(origins(statement.target) + origins(statement.value))))
                if isinstance(statement.target, ast.Name) and tainted:
                    env[statement.target.id] = tainted

            for node in ast.walk(statement):
                if not isinstance(node, ast.Call):
                    continue
                kind = _sink_kind(node)
                if kind is None or not node.args:
                    continue
                for source_line, source_name in origins(node.args[0]):
                    sink_line = node.lineno
                    key = (kind, source_line, sink_line, source_name)
                    excerpt = (
                        lines[sink_line - 1].strip()[:240]
                        if sink_line <= len(lines)
                        else _excerpt(node)
                    )
                    flows[key] = TaintFlow(
                        category=kind,
                        file_path=file_path,
                        source_line=source_line,
                        sink_line=sink_line,
                        source=source_name,
                        sink=_excerpt(node.func),
                        symbol=symbol,
                        excerpt=excerpt,
                    )

            if isinstance(statement, ast.If):
                left = analyze_body(statement.body, env, symbol)
                right = analyze_body(statement.orelse, env, symbol)
                merged = dict(env)
                for name in set(left) | set(right):
                    combined = tuple(sorted(set(left.get(name, ()) + right.get(name, ()))))
                    if combined:
                        merged[name] = combined
                env = merged
            elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                loop_env = analyze_body(statement.body, env, symbol)
                for name, values in loop_env.items():
                    if values:
                        env[name] = tuple(sorted(set(env.get(name, ()) + values)))
                env = analyze_body(statement.orelse, env, symbol)
            elif isinstance(statement, (ast.With, ast.AsyncWith)):
                env = analyze_body(statement.body, env, symbol)
            elif isinstance(statement, ast.Try):
                branches = [analyze_body(statement.body, env, symbol)]
                branches.extend(
                    analyze_body(handler.body, env, symbol)
                    for handler in statement.handlers
                )
                branches.append(analyze_body(statement.orelse, env, symbol))
                branches.append(analyze_body(statement.finalbody, env, symbol))
                merged = dict(env)
                for branch in branches:
                    for name, values in branch.items():
                        if values:
                            merged[name] = tuple(sorted(set(merged.get(name, ()) + values)))
                env = merged
        return env

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            analyze_body(node.body, {}, node.name)

    return tuple(sorted(flows.values(), key=lambda flow: (
        flow.file_path, flow.sink_line, flow.source_line, flow.category
    )))
