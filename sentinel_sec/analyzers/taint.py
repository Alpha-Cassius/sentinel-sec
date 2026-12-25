"""Intra- and inter-procedural Python AST taint analyzer for OWASP Top 10 sinks."""

from __future__ import annotations

import ast
from pathlib import Path

from sentinel_sec.analyzers.common import Finding, iter_files, sort_findings

TAINT_SOURCE_ATTRS = {
    ("request", "args"),
    ("request", "form"),
    ("request", "json"),
    ("request", "data"),
    ("request", "values"),
    ("request", "headers"),
    ("request", "cookies"),
    ("request", "files"),
    ("request", "GET"),
    ("request", "POST"),
    ("request", "body"),
    ("request", "query_params"),
    ("req", "query"),
    ("req", "params"),
    ("req", "body"),
    ("os", "environ"),
    ("sys", "argv"),
}

TAINT_SOURCE_CALLS = {"input", "getenv", "get_json"}

SANITIZER_CALLS = {
    "int",
    "float",
    "bool",
    "UUID",
    "quote",
    "escape",
    "clean",
    "basename",
    "literal_eval",
}

ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "api_view"}

# (func_name, rule_id, severity, owasp, cwe, title, recommendation)
SINK_SPECS: dict[str, tuple[str, str, str, str, str, str]] = {
    "execute": (
        "TAINT-SQLI",
        "CRITICAL",
        "A03:2021",
        "CWE-89",
        "Tainted data flows into SQL `execute()` query string",
        "Use parameterized queries (`cursor.execute('SELECT ... WHERE id = ?', (val,))`) instead of interpolating tainted values into the SQL string.",
    ),
    "executemany": (
        "TAINT-SQLI",
        "CRITICAL",
        "A03:2021",
        "CWE-89",
        "Tainted data flows into SQL `executemany()` query string",
        "Keep SQL statement constant and bind parameters as a sequence.",
    ),
    "raw": (
        "TAINT-SQLI",
        "CRITICAL",
        "A03:2021",
        "CWE-89",
        "Tainted data flows into ORM `.raw()` SQL query",
        "Pass bind parameters separately or use parameterized ORM query builders.",
    ),
    "system": (
        "TAINT-CMDI",
        "CRITICAL",
        "A03:2021",
        "CWE-78",
        "Tainted data flows into `os.system()` shell execution",
        "Replace `os.system()` with `subprocess.run([...], shell=False)` and strict argument allowlisting.",
    ),
    "popen": (
        "TAINT-CMDI",
        "CRITICAL",
        "A03:2021",
        "CWE-78",
        "Tainted data flows into `os.popen()` shell execution",
        "Use `subprocess.run([...], shell=False, capture_output=True)` with validated args.",
    ),
    "eval": (
        "TAINT-CODEI",
        "CRITICAL",
        "A03:2021",
        "CWE-95",
        "Tainted data flows into `eval()`",
        "Remove `eval()`; use `json.loads()`, `ast.literal_eval()`, or an explicit allowlisted dispatch map.",
    ),
    "exec": (
        "TAINT-CODEI",
        "CRITICAL",
        "A03:2021",
        "CWE-95",
        "Tainted data flows into `exec()`",
        "Never execute dynamically constructed code from untrusted input.",
    ),
    "urlopen": (
        "TAINT-SSRF",
        "HIGH",
        "A10:2021",
        "CWE-918",
        "Tainted URL flows into `urlopen()` (SSRF)",
        "Enforce https scheme, resolve DNS and block RFC1918/loopback/169.254.169.254 metadata IPs, and use an allowlist.",
    ),
    "render_template_string": (
        "TAINT-SSTI",
        "CRITICAL",
        "A03:2021",
        "CWE-1336",
        "Tainted template string flows into `render_template_string()` (SSTI/XSS)",
        "Use `render_template()` with a static template file and pass user data strictly as context variables.",
    ),
    "send_file": (
        "TAINT-PATH",
        "HIGH",
        "A01:2021",
        "CWE-22",
        "Tainted path flows into `send_file()` (Path Traversal)",
        "Canonicalize with `Path.resolve()`, verify `.is_relative_to(SAFE_BASE_DIR)`, or use `send_from_directory`.",
    ),
}

SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_output", "check_call"}
HTTP_CLIENT_FUNCS = {"get", "post", "put", "delete", "patch", "request"}


def _attr_root_and_name(node: ast.AST) -> tuple[str, str]:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id, node.attr
    return "", ""


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _is_route_handler(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in ROUTE_DECORATORS:
            return True
        if isinstance(target, ast.Name) and target.id in ROUTE_DECORATORS:
            return True
    return False


class _ModuleTaintAnalyzer:
    """Two-pass AST taint tracker supporting intra-module inter-procedural calls."""

    def __init__(self, file_path: Path, tree: ast.Module) -> None:
        self.file_path = str(file_path)
        self.tree = tree
        self.funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
            node.name: node
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.func_returns_taint: dict[str, bool] = {}
        self.param_taints: dict[str, set[str]] = {name: set() for name in self.funcs}
        self.findings: list[Finding] = []
        self._seen_keys: set[tuple[str, int, str]] = set()

    def _expr_taint(self, node: ast.AST | None, env: dict[str, str]) -> str | None:
        """Return taint source description if `node` depends on tainted data, else None."""
        if node is None:
            return None

        if isinstance(node, ast.Name):
            return env.get(node.id)

        if isinstance(node, ast.Attribute):
            pair = _attr_root_and_name(node)
            if pair in TAINT_SOURCE_ATTRS:
                return f"{pair[0]}.{pair[1]}"
            return self._expr_taint(node.value, env)

        if isinstance(node, ast.Subscript):
            return self._expr_taint(node.value, env) or self._expr_taint(node.slice, env)

        if isinstance(node, ast.JoinedStr):
            for val in node.values:
                if isinstance(val, ast.FormattedValue):
                    t = self._expr_taint(val.value, env)
                    if t:
                        return t
            return None

        if isinstance(node, ast.BinOp):
            return self._expr_taint(node.left, env) or self._expr_taint(node.right, env)

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for el in node.elts:
                t = self._expr_taint(el, env)
                if t:
                    return t
            return None

        if isinstance(node, ast.Dict):
            for val in node.values:
                t = self._expr_taint(val, env)
                if t:
                    return t
            return None

        if isinstance(node, ast.IfExp):
            return self._expr_taint(node.body, env) or self._expr_taint(node.orelse, env)

        if isinstance(node, ast.Call):
            cname = _call_name(node)
            if cname in SANITIZER_CALLS:
                return None
            if cname in TAINT_SOURCE_CALLS:
                return f"{cname}()"
            root, attr = _attr_root_and_name(node.func)
            if (root, attr) in TAINT_SOURCE_ATTRS:
                return f"{root}.{attr}()"
            if isinstance(node.func, ast.Attribute):
                # e.g. request.args.get('id') or tainted_str.strip() or "...{}".format(tainted)
                recv_taint = self._expr_taint(node.func.value, env)
                if recv_taint:
                    return recv_taint
            if cname in self.funcs and self.func_returns_taint.get(cname):
                return f"{cname}()"
            for arg in node.args:
                t = self._expr_taint(arg, env)
                if t:
                    return t
            for kw in node.keywords:
                t = self._expr_taint(kw.value, env)
                if t:
                    return t
            return None

        return None

    def _emit(
        self,
        rule_id: str,
        severity: str,
        owasp: str,
        cwe: str,
        title: str,
        line: int,
        evidence: str,
        rec: str,
    ) -> None:
        key = (rule_id, line, title)
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        self.findings.append(
            Finding(
                domain="owasp",
                rule_id=rule_id,
                severity=severity,
                title=title,
                file_path=self.file_path,
                line=line,
                evidence=evidence[:140],
                recommendation=rec,
                cwe=cwe,
                owasp=owasp,
            )
        )

    def _check_call_sink(self, node: ast.Call, env: dict[str, str], record_findings: bool) -> None:
        cname = _call_name(node)
        root, attr = _attr_root_and_name(node.func)

        # Inter-procedural argument taint propagation
        if cname in self.funcs:
            callee = self.funcs[cname]
            pos_args = [a.arg for a in callee.args.args]
            for idx, arg in enumerate(node.args):
                if idx < len(pos_args) and self._expr_taint(arg, env):
                    self.param_taints[cname].add(pos_args[idx])
            for kw in node.keywords:
                if kw.arg and self._expr_taint(kw.value, env):
                    self.param_taints[cname].add(kw.arg)

        if not record_findings:
            return

        # 1. Generic single-arg sinks (SQL execute, os.system, eval, exec, urlopen, SSTI, send_file)
        if cname in SINK_SPECS and node.args:
            taint_src = self._expr_taint(node.args[0], env)
            if taint_src:
                rule_id, sev, owasp, cwe, title, rec = SINK_SPECS[cname]
                self._emit(
                    rule_id,
                    sev,
                    owasp,
                    cwe,
                    title,
                    node.lineno,
                    f"Source `{taint_src}` -> `{cname}(...)`",
                    rec,
                )

        # 2. subprocess.*(cmd, ...)
        if cname in SUBPROCESS_FUNCS and (root == "subprocess" or cname == "Popen") and node.args:
            taint_src = self._expr_taint(node.args[0], env)
            if taint_src:
                shell_true = any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                sev = "CRITICAL" if shell_true else "HIGH"
                self._emit(
                    "TAINT-CMDI",
                    sev,
                    "A03:2021",
                    "CWE-78",
                    f"Tainted data flows into `subprocess.{cname}()`",
                    node.lineno,
                    f"Source `{taint_src}` -> `subprocess.{cname}(..., shell={shell_true})`",
                    "Pass an explicit argv list with `shell=False` and validate every user-supplied token.",
                )

        # 3. requests.* / httpx.* SSRF
        if root in {"requests", "httpx"} and attr in HTTP_CLIENT_FUNCS:
            url_node = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "url"), None)
            taint_src = self._expr_taint(url_node, env)
            if taint_src:
                self._emit(
                    "TAINT-SSRF",
                    "HIGH",
                    "A10:2021",
                    "CWE-918",
                    f"Tainted URL flows into `{root}.{attr}()` (SSRF)",
                    node.lineno,
                    f"Source `{taint_src}` -> `{root}.{attr}(...)`",
                    "Allowlist destination hosts/schemes and block RFC1918, loopback, and cloud metadata IPs post-DNS resolution.",
                )

        # 4. pickle.loads / yaml.load / marshal.loads
        if (root == "pickle" and attr in {"loads", "load"}) or (root == "marshal" and attr == "loads"):
            if node.args and self._expr_taint(node.args[0], env):
                taint_src = self._expr_taint(node.args[0], env) or "tainted"
                self._emit(
                    "TAINT-DESER",
                    "CRITICAL",
                    "A08:2021",
                    "CWE-502",
                    f"Tainted data flows into `{root}.{attr}()` (RCE via Deserialization)",
                    node.lineno,
                    f"Source `{taint_src}` -> `{root}.{attr}(...)`",
                    "Never deserialize untrusted bytes with pickle/marshal; use JSON with strict schema validation.",
                )
        if root == "yaml" and attr == "load" and node.args:
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value) for kw in node.keywords
            )
            if not has_safe_loader and self._expr_taint(node.args[0], env):
                taint_src = self._expr_taint(node.args[0], env) or "tainted"
                self._emit(
                    "TAINT-DESER",
                    "HIGH",
                    "A08:2021",
                    "CWE-502",
                    "Tainted YAML flows into unsafe `yaml.load()`",
                    node.lineno,
                    f"Source `{taint_src}` -> `yaml.load(...)`",
                    "Use `yaml.safe_load()` instead of `yaml.load()`.",
                )

        # 5. open(tainted_path)
        if cname == "open" and node.args:
            taint_src = self._expr_taint(node.args[0], env)
            if taint_src:
                self._emit(
                    "TAINT-PATH",
                    "HIGH",
                    "A01:2021",
                    "CWE-22",
                    "Tainted path flows into `open()` (Path Traversal)",
                    node.lineno,
                    f"Source `{taint_src}` -> `open(...)`",
                    "Resolve path canonically and enforce `Path(p).resolve().is_relative_to(SAFE_DIR)`.",
                )

    def _walk_stmts(self, stmts: list[ast.stmt], env: dict[str, str], fn_name: str | None, record_findings: bool) -> None:
        for stmt in stmts:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call):
                    self._check_call_sink(sub, env, record_findings)

            if isinstance(stmt, ast.Assign):
                t = self._expr_taint(stmt.value, env)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if t:
                            env[tgt.id] = t
                        else:
                            env.pop(tgt.id, None)
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                t = self._expr_taint(stmt.value, env)
                if t:
                    env[stmt.target.id] = t
                else:
                    env.pop(stmt.target.id, None)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                t = self._expr_taint(stmt.value, env)
                if t:
                    env[stmt.target.id] = t
            elif isinstance(stmt, ast.Return) and fn_name and stmt.value is not None:
                if self._expr_taint(stmt.value, env):
                    self.func_returns_taint[fn_name] = True
            elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
                self._walk_stmts(stmt.body, dict(env), fn_name, record_findings)
                self._walk_stmts(getattr(stmt, "orelse", []), dict(env), fn_name, record_findings)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                self._walk_stmts(stmt.body, env, fn_name, record_findings)
            elif isinstance(stmt, ast.Try):
                self._walk_stmts(stmt.body, dict(env), fn_name, record_findings)
                for h in stmt.handlers:
                    self._walk_stmts(h.body, dict(env), fn_name, record_findings)
                self._walk_stmts(stmt.finalbody, dict(env), fn_name, record_findings)

    def run(self) -> list[Finding]:
        # Pass 1 & 2: propagate inter-procedural parameter & return taint; Pass 3: emit findings
        for pass_idx in range(3):
            record = pass_idx == 2
            top_env: dict[str, str] = {}
            top_stmts = [s for s in self.tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
            self._walk_stmts(top_stmts, top_env, None, record)

            for fname, fn in self.funcs.items():
                env: dict[str, str] = {}
                is_route = _is_route_handler(fn)
                for arg in fn.args.args:
                    if is_route or arg.arg in self.param_taints[fname]:
                        env[arg.arg] = f"param:{fname}({arg.arg})"
                self._walk_stmts(fn.body, env, fname, record)

        return sort_findings(self.findings)


def analyze_python_taint(target: Path) -> list[Finding]:
    """Run intra-module inter-procedural Python taint analysis across file or directory."""
    findings: list[Finding] = []
    for path in iter_files(target, {".py"}):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(text, filename=str(path))
        except (OSError, SyntaxError):
            continue
        findings.extend(_ModuleTaintAnalyzer(path, tree).run())
    return sort_findings(findings)
