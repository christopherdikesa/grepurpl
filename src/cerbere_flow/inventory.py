"""Deterministic, bounded repository intelligence. Source code is parsed, never executed."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cerbere_flow.taint import TaintFlow, analyze_python_taint

MAX_FILES = 20_000
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 100_000_000
MAX_TEXT_FILES = 8_000
IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
}
LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".kt": "kotlin",
    ".swift": "swift",
    ".tf": "terraform",
    ".sh": "shell",
    ".sql": "sql",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
}
MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
    "composer.lock",
}
PYTHON_FRAMEWORKS = {"fastapi": "FastAPI", "flask": "Flask", "django": "Django"}
JS_FRAMEWORKS = {
    "express": "Express",
    "next": "Next.js",
    "react": "React",
    "vue": "Vue",
    "svelte": "Svelte",
    "vite": "Vite",
}
SENSITIVE_PATTERNS = (
    (
        "user_input",
        re.compile(
            r"\b(request\.(?:query|body|args|form|json)|req\.(?:query|body|params)|input\s*\()"
        ),
    ),
    ("database_access", re.compile(r"\b(?:execute|executemany|query)\s*\(")),
    (
        "authentication",
        re.compile(
            r"\b(?:authenticate|login_required|jwt\.decode|verify_token|OAuth2PasswordBearer|HTTPBearer)\b"
        ),
    ),
    (
        "system_call",
        re.compile(
            r"\b(?:subprocess\.(?:run|Popen|call)|os\.system|child_process\.(?:exec|spawn))\s*\("
        ),
    ),
    ("file_access", re.compile(r"\b(?:open|Path)\s*\(")),
)


@dataclass(frozen=True, slots=True)
class Dependency:
    name: str
    version_spec: str | None
    manifest: str
    direct: bool = True


@dataclass(frozen=True, slots=True)
class Technology:
    name: str
    version: str | None
    evidence: str


@dataclass(frozen=True, slots=True)
class Entrypoint:
    kind: str
    framework: str
    method: str | None
    path: str | None
    symbol: str
    file_path: str
    line: int


@dataclass(frozen=True, slots=True)
class Component:
    name: str
    kind: str
    file_path: str
    imports: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SensitiveZone:
    category: str
    file_path: str
    line: int
    symbol: str | None
    excerpt: str


@dataclass(frozen=True, slots=True)
class Inventory:
    files_seen: int
    files_analyzed: int
    bytes_analyzed: int
    languages: tuple[str, ...]
    manifests: tuple[str, ...]
    skipped_files: tuple[str, ...]
    truncated: bool
    technologies: tuple[Technology, ...] = ()
    dependencies: tuple[Dependency, ...] = ()
    entrypoints: tuple[Entrypoint, ...] = ()
    components: tuple[Component, ...] = ()
    sensitive_zones: tuple[SensitiveZone, ...] = ()
    unsupported_files: tuple[str, ...] = ()
    parse_errors: tuple[str, ...] = ()
    taint_flows: tuple[TaintFlow, ...] = ()

    @property
    def coverage(self) -> dict[str, int | bool]:
        return {
            "files_seen": self.files_seen,
            "files_analyzed": self.files_analyzed,
            "files_skipped": len(self.skipped_files),
            "files_unsupported": len(self.unsupported_files),
            "parse_errors": len(self.parse_errors),
            "bytes_analyzed": self.bytes_analyzed,
            "truncated": self.truncated,
            "taint_flows": len(self.taint_flows),
        }


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _requirement(value: str) -> tuple[str, str | None]:
    match = re.match(r"\s*([A-Za-z0-9_.-]+)\s*(.*)", value)
    if not match:
        return value.strip().lower(), None
    return match.group(1).lower().replace("_", "-"), match.group(2).strip() or None


def _manifest(path: Path, relative_path: str) -> tuple[list[Dependency], list[Technology]]:
    deps: list[Dependency] = []
    techs: list[Technology] = []
    rel = relative_path
    if path.name == "pyproject.toml":
        data = tomllib.loads(_read(path))
        project = data.get("project", {})
        raw = project.get("dependencies", []) if isinstance(project, dict) else []
        groups = [raw]
        optional = project.get("optional-dependencies", {}) if isinstance(project, dict) else {}
        if isinstance(optional, dict):
            groups.extend(v for v in optional.values() if isinstance(v, list))
        poetry = data.get("tool", {}).get("poetry", {})
        if isinstance(poetry, dict):
            groups.extend(
                v
                for k, v in poetry.items()
                if k in {"dependencies", "dev-dependencies"} and isinstance(v, dict)
            )
        for group in groups:
            if isinstance(group, list):
                for item in group:
                    if isinstance(item, str):
                        name, spec = _requirement(item)
                        deps.append(Dependency(name, spec, rel))
            elif isinstance(group, dict):
                for name, spec in group.items():
                    deps.append(Dependency(str(name).lower(), str(spec), rel))
    elif path.name in {"requirements.txt", "requirements-dev.txt"}:
        for line in _read(path).splitlines():
            value = line.split("#", 1)[0].strip()
            if value and not value.startswith(("-", "git+", "http:")):
                name, spec = _requirement(value)
                deps.append(Dependency(name, spec, rel))
    elif path.name == "package.json":
        data = json.loads(_read(path))
        if isinstance(data, dict):
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                values = data.get(group, {})
                if isinstance(values, dict):
                    for name, version in values.items():
                        deps.append(
                            Dependency(str(name), str(version), rel, group == "dependencies")
                        )
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                values = data.get(group, {})
                if isinstance(values, dict):
                    for package_name, framework in JS_FRAMEWORKS.items():
                        if package_name in values:
                            techs.append(Technology(framework, str(values[package_name]), rel))
    elif path.name == "package-lock.json":
        data = json.loads(_read(path))
        if isinstance(data, dict):
            packages = data.get("packages", {})
            root = packages.get("", {}) if isinstance(packages, dict) else {}
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                values = root.get(group, {}) if isinstance(root, dict) else {}
                if isinstance(values, dict):
                    for name, spec in values.items():
                        deps.append(Dependency(str(name), str(spec), rel, group == "dependencies"))
            if isinstance(packages, dict):
                direct_names = {
                    str(name).lower()
                    for group in ("dependencies", "devDependencies", "optionalDependencies")
                    for name in (root.get(group, {}) if isinstance(root, dict) else {})
                }
                for package_path, details in packages.items():
                    if (
                        package_path
                        and isinstance(details, dict)
                        and "node_modules/" in package_path
                    ):
                        name = package_path.rsplit("node_modules/", 1)[-1]
                        deps.append(
                            Dependency(
                                name,
                                str(details.get("version", "")) or None,
                                rel,
                                name.lower() in direct_names,
                            )
                        )
            if not packages and isinstance(data.get("dependencies"), dict):

                def add_nested(items: dict[str, Any]) -> None:
                    for name, details in items.items():
                        if isinstance(details, dict):
                            deps.append(
                                Dependency(
                                    str(name), str(details.get("version", "")) or None, rel, False
                                )
                            )
                            children = details.get("dependencies", {})
                            if isinstance(children, dict):
                                add_nested(children)

                add_nested(data["dependencies"])
    elif path.name in {"poetry.lock", "Pipfile.lock"}:
        data = tomllib.loads(_read(path)) if path.name == "poetry.lock" else json.loads(_read(path))
        packages = (
            data.get("package", [])
            if path.name == "poetry.lock"
            else [
                {"name": name, "version": details.get("version")}
                for group in ("default", "develop")
                for name, details in data.get(group, {}).items()
                if isinstance(details, dict)
            ]
        )
        if isinstance(packages, list):
            for package in packages:
                if isinstance(package, dict) and isinstance(package.get("name"), str):
                    deps.append(
                        Dependency(
                            package["name"].lower(),
                            str(package.get("version", "")) or None,
                            rel,
                            False,
                        )
                    )
    elif path.name == "Cargo.lock":
        data = tomllib.loads(_read(path))
        for package in data.get("package", []):
            if isinstance(package, dict) and isinstance(package.get("name"), str):
                deps.append(
                    Dependency(
                        package["name"].lower(), str(package.get("version", "")) or None, rel, False
                    )
                )
    elif path.name == "Pipfile":
        data = tomllib.loads(_read(path))
        for group in ("packages", "dev-packages"):
            values = data.get(group, {})
            if isinstance(values, dict):
                for name, version in values.items():
                    deps.append(
                        Dependency(str(name).lower(), str(version), rel, group == "packages")
                    )
    for dep in deps:
        python_framework = PYTHON_FRAMEWORKS.get(dep.name)
        if python_framework:
            techs.append(Technology(python_framework, dep.version_spec, rel))
    return deps, techs


def _python(
    text: str, rel: str
) -> tuple[list[Entrypoint], list[Component], list[tuple[str, int, str, str | None]], list[str]]:
    eps: list[Entrypoint] = []
    comps: list[Component] = []
    zones: list[tuple[str, int, str, str | None]] = []
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError as exc:
        return eps, comps, zones, [f"{rel}:{exc.lineno or 0}: syntax error"]
    imports: set[str] = set()
    app_frameworks: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value.func
            class_name = (
                call.id
                if isinstance(call, ast.Name)
                else call.attr
                if isinstance(call, ast.Attribute)
                else ""
            )
            framework = {"FastAPI": "FastAPI", "Flask": "Flask"}.get(class_name)
            if framework:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        app_frameworks[target.id] = framework
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and isinstance(dec.func.value, ast.Name)
                ):
                    receiver, method = dec.func.value.id, dec.func.attr.lower()
                    framework = app_frameworks.get(receiver)
                    if framework is None and receiver == "router":
                        framework = "FastAPI"
                    if framework is None and receiver in {"bp", "blueprint"}:
                        framework = "Flask"
                    if framework and method in {"get", "post", "put", "patch", "delete", "route"}:
                        try:
                            route = ast.literal_eval(dec.args[0]) if dec.args else None
                        except (ValueError, TypeError):
                            route = None
                        eps.append(
                            Entrypoint(
                                "http_route",
                                framework,
                                method.upper() if method != "route" else None,
                                str(route) if route is not None else None,
                                node.name,
                                rel,
                                node.lineno,
                            )
                        )
                if isinstance(dec, ast.Name) and dec.id in {"task", "shared_task"}:
                    eps.append(
                        Entrypoint("task", "Celery", None, None, node.name, rel, node.lineno)
                    )
            if node.name in {"main", "cli"} and Path(rel).name in {
                "main.py",
                "__main__.py",
                "cli.py",
            }:
                eps.append(Entrypoint("command", "Python", None, None, node.name, rel, node.lineno))
        if (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in node.targets)
            and isinstance(node.value, (ast.List, ast.Tuple))
        ):
            for route_node in node.value.elts:
                if not isinstance(route_node, ast.Call):
                    continue
                function = route_node.func.id if isinstance(route_node.func, ast.Name) else ""
                if function not in {"path", "re_path"} or len(route_node.args) < 2:
                    continue
                try:
                    route_path = ast.literal_eval(route_node.args[0])
                except (ValueError, TypeError):
                    route_path = None
                callback = route_node.args[1]
                symbol = (
                    callback.id if isinstance(callback, ast.Name) else ast.unparse(callback)[:100]
                )
                eps.append(
                    Entrypoint(
                        "http_route",
                        "Django",
                        None,
                        str(route_path) if route_path is not None else None,
                        symbol,
                        rel,
                        route_node.lineno,
                    )
                )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else node.func.attr
                if isinstance(node.func, ast.Attribute)
                else ""
            )
            if name in {"execute", "executemany", "query"}:
                zones.append(("database_access", node.lineno, ast.unparse(node)[:180], None))
            if name in {"system", "Popen", "run", "call"}:
                zones.append(("system_call", node.lineno, ast.unparse(node)[:180], None))
    for lineno, line in enumerate(text.splitlines(), 1):
        for category, pattern in SENSITIVE_PATTERNS:
            if pattern.search(line):
                zones.append((category, lineno, line.strip()[:180], None))
    comps.append(Component(Path(rel).stem, "python_module", rel, tuple(sorted(imports))))
    return eps, comps, zones, []


def _javascript(
    text: str, rel: str
) -> tuple[list[Entrypoint], list[Component], list[tuple[str, int, str, str | None]]]:
    eps: list[Entrypoint] = []
    zones: list[tuple[str, int, str, str | None]] = []
    route = re.compile(
        r"\b(?:app|router)\.(get|post|put|patch|delete|all)\s*\(\s*(['"
        + '"'
        + r"])([^'"
        + '"'
        + r"]+)\2"
    )
    imports = set(
        re.findall(
            r"(?:require\s*\(\s*['"
            + '"'
            + r"]([^'"
            + '"'
            + r"]+)|from\s+['"
            + '"'
            + r"]([^'"
            + '"'
            + r"]+))",
            text,
        )
    )
    for lineno, line in enumerate(text.splitlines(), 1):
        match = route.search(line)
        if match:
            eps.append(
                Entrypoint(
                    "http_route",
                    "Express",
                    match.group(1).upper(),
                    match.group(3),
                    "<inline-handler>",
                    rel,
                    lineno,
                )
            )
        for category, pattern in SENSITIVE_PATTERNS:
            if pattern.search(line):
                zones.append((category, lineno, line.strip()[:180], None))
    flattened = tuple(sorted({a or b for a, b in imports}))
    return eps, [Component(Path(rel).stem, "javascript_module", rel, flattened)], zones


def build_inventory(root: Path) -> Inventory:
    if not root.is_dir():
        raise ValueError("Repository root must be a directory")
    seen = analyzed = byte_count = 0
    languages: set[str] = set()
    manifests: list[str] = []
    skipped: list[str] = []
    unsupported: list[str] = []
    errors: list[str] = []
    techs: dict[str, Technology] = {}
    deps: dict[tuple[str, str], Dependency] = {}
    eps: list[Entrypoint] = []
    comps: list[Component] = []
    zones: set[tuple[str, str, int, str | None, str]] = set()
    taint_flows: list[TaintFlow] = []
    truncated = False

    for path in sorted(root.rglob("*")):
        relpath = path.relative_to(root)
        if (
            any(part in IGNORED_DIRS for part in relpath.parts)
            or path.is_symlink()
            or not path.is_file()
        ):
            continue
        seen += 1
        rel = relpath.as_posix()
        if seen > MAX_FILES:
            skipped.append(rel)
            truncated = True
            break
        try:
            size = path.stat().st_size
        except OSError:
            skipped.append(rel)
            continue
        if size > MAX_FILE_BYTES or byte_count + size > MAX_TOTAL_BYTES:
            skipped.append(rel)
            truncated = True
            continue
        language = LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
        if language:
            languages.add(language)
        if path.name in MANIFEST_NAMES:
            manifests.append(rel)
            try:
                found, found_techs = _manifest(path, rel)
                for dep in found:
                    deps[(dep.name.lower(), dep.manifest)] = dep
                for tech in found_techs:
                    techs[tech.name] = tech
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                errors.append(f"{rel}: manifest parse failed ({type(exc).__name__})")
        if language not in {"python", "javascript", "typescript"}:
            if language and language not in {"json", "yaml"}:
                unsupported.append(rel)
            if language or path.name in MANIFEST_NAMES:
                analyzed += 1
                byte_count += size
            continue
        if analyzed >= MAX_TEXT_FILES:
            skipped.append(rel)
            truncated = True
            continue
        try:
            text = _read(path)
            if language == "python":
                found_eps, found_comps, found_zones, found_errors = _python(text, rel)
                errors.extend(found_errors)
                taint_flows.extend(analyze_python_taint(text, rel))
            else:
                found_eps, found_comps, found_zones = _javascript(text, rel)
            eps.extend(found_eps)
            comps.extend(found_comps)
            for component in found_comps:
                for module in component.imports:
                    root_module = module.split(".", 1)[0]
                    framework = {
                        "fastapi": "FastAPI",
                        "flask": "Flask",
                        "django": "Django",
                        "express": "Express",
                    }.get(root_module)
                    if framework:
                        techs.setdefault(framework, Technology(framework, None, rel))
            zones.update(
                (category, rel, line, symbol, excerpt)
                for category, line, excerpt, symbol in found_zones
            )
            analyzed += 1
            byte_count += size
        except (OSError, UnicodeError) as exc:
            skipped.append(rel)
            errors.append(f"{rel}: read failed ({type(exc).__name__})")

    if any(t.name in {"FastAPI", "Flask", "Django"} for t in techs.values()):
        techs.setdefault("Python", Technology("Python", None, "source files"))
    if "Express" in techs:
        techs.setdefault("Node.js", Technology("Node.js", None, "package.json"))
    return Inventory(
        files_seen=seen,
        files_analyzed=analyzed,
        bytes_analyzed=byte_count,
        languages=tuple(sorted(languages)),
        manifests=tuple(sorted(manifests)),
        skipped_files=tuple(sorted(set(skipped))),
        truncated=truncated,
        technologies=tuple(sorted(techs.values(), key=lambda x: x.name)),
        dependencies=tuple(sorted(deps.values(), key=lambda x: (x.name, x.manifest))),
        entrypoints=tuple(sorted(eps, key=lambda x: (x.file_path, x.line, x.symbol))),
        components=tuple(sorted(comps, key=lambda x: x.file_path)),
        sensitive_zones=tuple(
            SensitiveZone(*x) for x in sorted(zones, key=lambda x: (x[1], x[2], x[0]))
        ),
        unsupported_files=tuple(sorted(set(unsupported))),
        parse_errors=tuple(sorted(set(errors))),
        taint_flows=tuple(
            sorted(taint_flows, key=lambda flow: (flow.file_path, flow.sink_line, flow.category))
        ),
    )
