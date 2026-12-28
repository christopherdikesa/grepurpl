import json
from pathlib import Path

from cerbere_flow.inventory import build_inventory


def test_inventory_detects_languages_and_manifests(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('safe')", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies": {}}', encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "ignored.js").write_text("x", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "skip.js").write_text("x", encoding="utf-8")
    inventory = build_inventory(tmp_path)
    assert inventory.languages == ("json", "python")
    assert inventory.manifests == ("package.json",)
    assert inventory.files_analyzed == 2
    assert inventory.files_seen == 2


def test_inventory_rejects_missing_root(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(ValueError):
        build_inventory(tmp_path / "missing")


def test_python_framework_routes_dependencies_and_sensitive_zones(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["fastapi==0.115.0", "httpx>=0.27"]\n', encoding="utf-8"
    )
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/users')\n"
        "async def users(request):\n    query = request.query_params\n"
        "    db.execute(query)\n    return query\n",
        encoding="utf-8",
    )
    inventory = build_inventory(tmp_path)
    assert any(x.name == "FastAPI" and x.version == "==0.115.0" for x in inventory.technologies)
    assert {x.name for x in inventory.dependencies} == {"fastapi", "httpx"}
    assert any(x.path == "/users" and x.method == "GET" for x in inventory.entrypoints)
    assert {x.category for x in inventory.sensitive_zones} >= {"user_input", "database_access"}
    assert any(x.kind == "python_module" for x in inventory.components)


def test_express_routes_and_package_dependencies(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"express": "^4.18.0", "pg": "^8.0.0"}}), encoding="utf-8"
    )
    (tmp_path / "server.js").write_text(
        "const express = require('express');\nconst app = express();\n"
        "app.post('/login', (req, res) => { res.send(req.body); });\n",
        encoding="utf-8",
    )
    inventory = build_inventory(tmp_path)
    assert any(x.name == "Express" for x in inventory.technologies)
    assert {x.name for x in inventory.dependencies} == {"express", "pg"}
    assert any(x.path == "/login" and x.method == "POST" for x in inventory.entrypoints)
    assert any(x.category == "user_input" for x in inventory.sensitive_zones)


def test_frontend_frameworks_are_detected_from_all_package_groups(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({
            "dependencies": {"next": "15.2.0", "react": "19.0.0"},
            "devDependencies": {"vite": "6.1.0"},
        }),
        encoding="utf-8",
    )
    inventory = build_inventory(tmp_path)
    technologies = {item.name: item.version for item in inventory.technologies}
    assert technologies["Next.js"] == "15.2.0"
    assert technologies["React"] == "19.0.0"
    assert technologies["Vite"] == "6.1.0"


def test_python_syntax_error_is_reported_not_executed(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    inventory = build_inventory(tmp_path)
    assert inventory.parse_errors
    assert inventory.files_analyzed == 1


def test_unsupported_language_is_counted(tmp_path: Path) -> None:
    (tmp_path / "main.go").write_text("package main\n", encoding="utf-8")
    inventory = build_inventory(tmp_path)
    assert inventory.unsupported_files == ("main.go",)
    assert inventory.coverage["files_unsupported"] == 1


def test_flask_and_django_route_discovery(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("Flask==3.0.0\nDjango==5.0.0\n", encoding="utf-8")
    (tmp_path / "flask_app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.route('/health', methods=['GET'])\ndef health():\n    return 'ok'\n",
        encoding="utf-8",
    )
    (tmp_path / "urls.py").write_text(
        "from django.urls import path\nfrom . import views\n"
        "urlpatterns = [path('admin/', views.admin), path('health/', views.health)]\n",
        encoding="utf-8",
    )
    inventory = build_inventory(tmp_path)
    assert any(x.name == "Flask" for x in inventory.technologies)
    assert any(x.name == "Django" for x in inventory.technologies)
    assert any(x.framework == "Flask" and x.path == "/health" for x in inventory.entrypoints)
    assert any(x.framework == "Django" and x.path == "admin/" for x in inventory.entrypoints)


def test_package_lockfile_records_resolved_transitive_dependencies(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "sample",
                "packages": {
                    "": {"dependencies": {"express": "^4.18.0"}},
                    "node_modules/express": {"version": "4.18.2"},
                    "node_modules/accepts": {"version": "1.3.8"},
                },
            }
        ),
        encoding="utf-8",
    )
    inventory = build_inventory(tmp_path)
    locked = {x.name: x for x in inventory.dependencies if x.manifest == "package-lock.json"}
    assert locked["express"].version_spec == "4.18.2"
    assert locked["express"].direct is True
    assert locked["accepts"].version_spec == "1.3.8"
