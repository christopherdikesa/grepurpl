from pathlib import Path

from cerbere_flow.taint import analyze_python_taint


def test_tracks_http_input_through_assignment_and_fstring_to_sql(tmp_path: Path) -> None:
    source = (
        "def get_user(request, db):\n"
        "    user_id = request.query_params.get('id')\n"
        "    query = f\"SELECT * FROM users WHERE id = '{user_id}'\"\n"
        "    db.execute(query)\n"
    )
    flows = analyze_python_taint(source, "app.py")
    assert len(flows) == 1
    assert flows[0].category == "sql"
    assert flows[0].source_line == 2
    assert flows[0].sink_line == 4
    assert flows[0].symbol == "get_user"


def test_tracks_request_body_to_command_execution() -> None:
    source = (
        "def run_tool(req):\n"
        "    command = req.body['command']\n"
        "    subprocess.run(command)\n"
    )
    flows = analyze_python_taint(source, "api.py")
    assert len(flows) == 1
    assert flows[0].category == "command_execution"


def test_does_not_flag_constant_sql_query_with_parameter_values() -> None:
    source = (
        "def get_user(request, db):\n"
        "    user_id = request.args.get('id')\n"
        "    db.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
    )
    assert analyze_python_taint(source, "safe.py") == ()


def test_tracks_taint_through_if_branches() -> None:
    source = (
        "def get_user(request, db):\n"
        "    if request.args.get('id'):\n"
        "        query = request.args.get('id')\n"
        "    else:\n"
        "        query = '0'\n"
        "    db.execute(query)\n"
    )
    flows = analyze_python_taint(source, "branch.py")
    assert any(flow.category == "sql" and flow.sink_line == 6 for flow in flows)


def test_syntax_errors_and_module_level_code_are_not_executed() -> None:
    assert analyze_python_taint("def broken(:\n", "broken.py") == ()
    source = "request = get_request()\ndb.execute(request)\n"
    assert analyze_python_taint(source, "module.py") == ()


def test_inventory_exposes_taint_flows(tmp_path: Path) -> None:
    from cerbere_flow.inventory import build_inventory

    (tmp_path / "app.py").write_text(
        "def handler(request, db):\n"
        "    value = request.args.get('q')\n"
        "    db.execute('SELECT ' + value)\n",
        encoding="utf-8",
    )
    inventory = build_inventory(tmp_path)
    assert len(inventory.taint_flows) == 1
    assert inventory.taint_flows[0].file_path == "app.py"
