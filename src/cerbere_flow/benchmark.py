"""Reproducible, rule-level benchmark runner for labelled source fixtures.

The benchmark executes only the installed Semgrep engine against repository-owned
fixtures. It never imports or executes fixture code. Missing engines, malformed
manifests and scanner errors are reported as indeterminate rather than clean.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class ConfusionMetrics:
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    precision: float | None
    recall: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None


@dataclass(frozen=True, slots=True)
class BenchmarkCase:
    case_id: str
    path: str
    rule_id: str
    expected: bool


def calculate_metrics(
    expected: tuple[bool, ...] | list[bool],
    observed: tuple[bool, ...] | list[bool],
) -> ConfusionMetrics:
    """Calculate binary detection metrics; None means denominator is zero."""
    if len(expected) != len(observed):
        raise ValueError("Expected and observed labels must have equal length")
    if not expected:
        raise ValueError("Benchmark set cannot be empty")
    if any(type(value) is not bool for value in (*expected, *observed)):
        raise ValueError("Benchmark labels must be booleans")
    pairs = list(zip(expected, observed, strict=True))
    tp = sum(actual and predicted for actual, predicted in pairs)
    fp = sum(not actual and predicted for actual, predicted in pairs)
    fn = sum(actual and not predicted for actual, predicted in pairs)
    tn = sum(not actual and not predicted for actual, predicted in pairs)
    positives, negatives = tp + fn, fp + tn
    predicted_positive = tp + fp
    return ConfusionMetrics(
        true_positive=tp,
        false_positive=fp,
        false_negative=fn,
        true_negative=tn,
        precision=tp / predicted_positive if predicted_positive else None,
        recall=tp / positives if positives else None,
        false_positive_rate=fp / negatives if negatives else None,
        false_negative_rate=fn / positives if positives else None,
    )


def load_manifest(path: Path, root: Path) -> tuple[BenchmarkCase, ...]:
    """Load strict JSONL benchmark cases; paths must stay inside the benchmark root."""
    cases: list[BenchmarkCase] = []
    seen: set[str] = set()
    base = root.resolve(strict=True)
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            item: Any = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid manifest JSON on line {line_number}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"Manifest line {line_number} must be an object")
        case_id, rel, rule_id, expected = (
            item.get("id"), item.get("path"), item.get("rule_id"), item.get("expected")
        )
        if (
            not isinstance(case_id, str) or not case_id.strip()
            or not isinstance(rel, str) or not rel.strip()
            or not isinstance(rule_id, str) or not rule_id.strip()
            or type(expected) is not bool
        ):
            raise ValueError(f"Manifest line {line_number} has invalid fields")
        if case_id in seen:
            raise ValueError(f"Duplicate benchmark case id: {case_id}")
        target = (base / rel).resolve(strict=True)
        if base not in target.parents or not target.is_file():
            raise ValueError(f"Benchmark fixture escapes root or is not a file: {rel}")
        seen.add(case_id)
        cases.append(BenchmarkCase(case_id, target.relative_to(base).as_posix(), rule_id, expected))
    if not cases:
        raise ValueError("Benchmark manifest has no cases")
    return tuple(cases)


def run_semgrep_benchmark(
    *, manifest: Path, root: Path, rules: Path, binary: str = "semgrep"
) -> dict[str, Any]:
    """Run one isolated Semgrep invocation per fixture and aggregate per-rule metrics."""
    cases = load_manifest(manifest, root)
    base = root.resolve(strict=True)
    rules_path = rules.resolve(strict=True)
    results: list[dict[str, Any]] = []
    grouped: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
    indeterminate: dict[str, int] = defaultdict(int)
    rule_runtimes: dict[str, list[float]] = defaultdict(list)
    total_seconds = 0.0
    for case in cases:
        target = (base / case.path).resolve(strict=True)
        started = time.perf_counter()
        try:
            completed = subprocess.run(
                [binary, "scan", "--json", "--config", str(rules_path), str(target)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                shell=False, close_fds=True, timeout=90, check=False,
            )
            elapsed = time.perf_counter() - started
            total_seconds += elapsed
            if completed.returncode not in (0, 1):
                raise RuntimeError(f"Semgrep exited with code {completed.returncode}")
            payload = json.loads(completed.stdout)
            if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                raise ValueError("Semgrep returned an invalid JSON result")
            observed_rule_ids = sorted({
                finding["check_id"]
                for finding in payload["results"]
                if isinstance(finding, dict) and isinstance(finding.get("check_id"), str)
            })
            observed = any(
                rule_id == case.rule_id or rule_id.endswith("." + case.rule_id)
                for rule_id in observed_rule_ids
            )
            paths = payload.get("paths", {})
            scanned_paths = paths.get("scanned", []) if isinstance(paths, dict) else []
            grouped[case.rule_id].append((case.expected, observed))
            rule_runtimes[case.rule_id].append(elapsed)
            results.append({
                "id": case.case_id, "rule_id": case.rule_id,
                "expected": case.expected, "observed": observed,
                "observed_rule_ids": observed_rule_ids,
                "scanned_paths": scanned_paths,
                "status": "matched" if case.expected == observed else "mismatch",
                "runtime_seconds": round(elapsed, 4),
            })
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
            elapsed = time.perf_counter() - started
            total_seconds += elapsed
            indeterminate[case.rule_id] += 1
            rule_runtimes[case.rule_id].append(elapsed)
            results.append({
                "id": case.case_id, "rule_id": case.rule_id,
                "expected": case.expected, "observed": None,
                "status": "indeterminate", "runtime_seconds": round(elapsed, 4),
                "error": str(exc)[:240],
            })
    summary: dict[str, Any] = {}
    for rule_id in sorted(set(grouped) | set(indeterminate)):
        pairs = grouped[rule_id]
        metrics = calculate_metrics(
            [pair[0] for pair in pairs], [pair[1] for pair in pairs]
        ) if pairs else None
        summary[rule_id] = {
            "cases": len(pairs) + indeterminate[rule_id],
            "evaluated": len(pairs),
            "indeterminate": indeterminate[rule_id],
            "runtime_seconds": round(sum(rule_runtimes[rule_id]), 4),
            "mean_runtime_seconds": round(
                sum(rule_runtimes[rule_id]) / len(rule_runtimes[rule_id]), 4
            ) if rule_runtimes[rule_id] else None,
            "metrics": asdict(metrics) if metrics else None,
        }
    return {
        "schema_version": "1.0",
        "benchmark": "grepurpl-labelled-fixtures",
        "rules_sha256": hashlib.sha256(rules_path.read_bytes()).hexdigest(),
        "case_count": len(cases),
        "indeterminate_count": sum(indeterminate.values()),
        "runtime_seconds": round(total_seconds, 4),
        "rules": summary,
        "cases": results,
    }
