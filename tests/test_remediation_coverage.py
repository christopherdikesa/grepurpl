from cerbere_flow.fixer import plan_dependency_fixes
from cerbere_flow.remediate import remediate_directory


def _finding(fid, fixed):
    return {
        "finding_id": fid, "package": "jinja2", "installed_version": "3.0.0",
        "fixed_versions": fixed,
        "evidence": {"source": "osv", "file_path": "requirements.txt", "fingerprint": fid},
    }


def _report(findings):
    return {
        "schema_version": 6, "rules_digest": "d",
        "score": {"score_status": "incomplete_coverage"},
        "engines": [{"engine": "osv", "version": "1", "status": "success", "findings": findings}],
    }


def test_partial_repo_coverage_and_unfixable_advisory_still_allow_pr(tmp_path):
    (tmp_path / "requirements.txt").write_text("jinja2==3.0.0\n")
    fixable, unfixable = _finding("a", ["3.0.1"]), _finding("b", [])

    def audit(directory):
        patched = "3.0.1" in (directory / "requirements.txt").read_text()
        return _report([unfixable] if patched else [fixable, unfixable])

    outcome = remediate_directory(tmp_path, rules_path=tmp_path / "r.yml", audit_fn=audit)
    assert outcome.ready_for_pr, outcome.reasons_not_ready
    assert plan_dependency_fixes([unfixable], tmp_path).applied == ()
