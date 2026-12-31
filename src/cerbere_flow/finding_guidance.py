"""Evidence-based, rule-specific remediation guidance for Security Events.

Unknown rules deliberately return no guidance; callers must not infer advice from a title.
"""

# Guidance copy is intentionally kept as single-line literals.
# ruff: noqa: E501

_GUIDANCE: dict[str, tuple[str, str]] = {
    "cerbere.python.sql-string-formatting": (
        "User-controlled values inserted into SQL text can change the query structure and expose or modify database records.",
        "Use the database driver's parameterized query API. Keep SQL structure constant and pass values separately; do not use string formatting or f-strings for SQL values.",
    ),
    "cerbere.python.subprocess-shell-true": (
        "A shell interprets metacharacters and substitutions. If untrusted input reaches the command, an attacker may execute additional commands.",
        "Prefer subprocess.run with an argument list and shell=False. Validate each argument against an allowlist and avoid passing user-controlled command fragments.",
    ),
    "cerbere.python.eval-exec": (
        "Dynamic evaluation can execute attacker-controlled Python code with the application's permissions.",
        "Replace eval/exec with explicit parsing or a fixed dispatch table. If parsing data, use a data-only format and validate its schema.",
    ),
    "cerbere.python.pickle-loads": (
        "Unpickling untrusted bytes can execute arbitrary code during deserialization.",
        "Do not unpickle data from users or untrusted storage. Use JSON or another data-only format and validate the decoded structure.",
    ),
    "cerbere.python.yaml-unsafe-load": (
        "An unsafe YAML loader can construct Python objects from input and may execute code during deserialization.",
        "Use yaml.safe_load (or CSafeLoader) for untrusted YAML, then validate the resulting data against an explicit schema.",
    ),
    "cerbere.python.requests-verify-false": (
        "Disabling TLS certificate checks allows an active network attacker to impersonate the remote service and inspect or alter traffic.",
        "Remove verify=False and use the platform trust store. If a private CA is required, configure its CA bundle rather than disabling verification.",
    ),
    "grepurpl.javascript.sql-string-concatenation": (
        "Concatenating values into SQL text can let attacker-controlled input alter the query and access or modify database records.",
        "Use parameterized queries or prepared statements supported by the database client. Keep SQL text constant and pass values through bound parameters.",
    ),
    "grepurpl.javascript.command-injection": (
        "Shell execution of a dynamically composed command can turn untrusted input into additional operating-system commands.",
        "Replace exec/execSync with an argument-based API such as spawn or execFile without a shell. Validate arguments against an allowlist.",
    ),
    "grepurpl.javascript.dynamic-eval": (
        "Dynamic evaluation executes strings as code and can give attacker-controlled input the application's execution privileges.",
        "Remove eval and dynamic Function construction. Use explicit parsing, data structures, or a fixed mapping of permitted operations.",
    ),
    "grepurpl.javascript.react-raw-html": (
        "Rendering untrusted HTML can enable cross-site scripting, allowing scripts to act in a user's browser session.",
        "Prefer normal React text rendering. If HTML is required, sanitize it with a maintained allowlist-based sanitizer immediately before rendering.",
    ),
    "grepurpl.javascript.tls-verification-disabled": (
        "Disabling TLS certificate validation makes it possible for an attacker to impersonate the remote endpoint.",
        "Keep certificate validation enabled. Configure the trusted CA bundle for private services instead of setting rejectUnauthorized to false.",
    ),
    "grepurpl.javascript.request-data-to-fetch": (
        "A request-controlled destination passed to a network client can enable server-side request forgery against internal services.",
        "Allowlist expected hostnames and protocols, resolve and validate destination IPs, reject private/loopback/link-local ranges, and enforce network egress restrictions.",
    ),
    "grepurpl.go.sql-string-concatenation": (
        "Building SQL statements by concatenating values can allow input to change query structure.",
        "Use database/sql placeholders and pass user values as separate arguments to Query, QueryRow, or Exec.",
    ),
    "grepurpl.go.shell-command-injection": (
        "Passing a composed string to sh -c or bash -c lets shell syntax in untrusted input execute additional commands.",
        "Avoid invoking a shell. Use exec.Command with a fixed executable and separate, validated arguments.",
    ),
    "grepurpl.java.sql-string-concatenation": (
        "Concatenated SQL values can alter statement structure and expose or modify database records.",
        "Use PreparedStatement placeholders and bind each value with the appropriate typed setter.",
    ),
    "grepurpl.java.runtime-command-injection": (
        "A dynamically composed Runtime.exec command can allow attacker-controlled input to influence operating-system execution.",
        "Use ProcessBuilder with a fixed executable and separate validated arguments. Avoid constructing a command string from request data.",
    ),
    "grepurpl.php.sql-string-concatenation": (
        "Concatenating input into SQL text can permit SQL injection and unauthorized data access or modification.",
        "Use PDO prepared statements or mysqli prepared statements, binding values separately from the SQL statement.",
    ),
    "grepurpl.php.dynamic-eval": (
        "eval executes dynamically supplied PHP as application code, potentially allowing arbitrary code execution.",
        "Remove eval. Replace it with explicit control flow, a fixed mapping of supported operations, or data parsing that never evaluates code.",
    ),
    "grepurpl.ruby.dynamic-eval": (
        "Dynamic evaluation executes supplied Ruby code in the application's process and permissions.",
        "Remove eval, instance_eval, and class_eval for untrusted values. Use explicit parsing or a fixed mapping of allowed operations.",
    ),
    "grepurpl.ruby.sql-string-concatenation": (
        "Dynamically assembled SQL can allow input values to alter query structure.",
        "Use the database adapter's parameter binding or prepared statement support; pass values separately from SQL text.",
    ),
    "grepurpl.rust.shell-command-injection": (
        "Passing dynamic input through sh -c delegates interpretation to a shell and can execute attacker-controlled commands.",
        "Invoke the intended executable directly with Command::new and separate arguments. Validate each argument and avoid sh -c.",
    ),
    "grepurpl.csharp.sql-string-concatenation": (
        "Concatenated SQL values can change the statement structure and enable unauthorized database access or modification.",
        "Use SqlParameter values with parameterized SqlCommand text. Never concatenate request values into the SQL statement.",
    ),
    "grepurpl.csharp.process-start-command-injection": (
        "Dynamically composed process arguments may let untrusted input influence which command or options the application executes.",
        "Use ProcessStartInfo with a fixed executable and separately assigned ArgumentList entries. Validate values and avoid shell execution.",
    ),
}


def finding_guidance(
    rule_id: str | None,
    *,
    package: str | None = None,
    installed_version: str | None = None,
    fixed_versions: list[str] | tuple[str, ...] | None = None,
) -> dict[str, str] | None:
    """Return reviewed rule/package guidance, or None when evidence is insufficient."""
    if package and fixed_versions:
        versions = ", ".join(str(version) for version in fixed_versions if str(version).strip())
        if versions:
            installed = installed_version or "the installed version"
            return {
                "why_it_matters": (
                    f"The scanner reports {package} ({installed}) as affected by a known "
                    "dependency advisory. Review the linked advisory and its impact on the "
                    "features your application uses."
                ),
                "how_to_fix": (
                    f"Upgrade {package} to one of the scanner-reported fixed versions: "
                    f"{versions}. Update the lockfile, run the project's tests, then run a "
                    "fresh GrePurpl audit to check the result."
                ),
            }
    if not rule_id:
        return None
    guidance = _GUIDANCE.get(rule_id.strip())
    if guidance is None:
        return None
    return {"why_it_matters": guidance[0], "how_to_fix": guidance[1]}
