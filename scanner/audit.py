import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
from scanner.packages import verify_imports

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

def _snippet(lines, lineno):
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:240]
    return ""

def custom_checks(code):
    lines = code.splitlines()
    findings = []
    def add(rule, title, line, severity, description, fix, cwe):
        findings.append({
            "rule": rule, "title": title, "line": line, "severity": severity,
            "description": description, "fix": fix, "cwe": cwe,
            "snippet": _snippet(lines, line), "source": "Custom rule"
        })

    patterns = [
        (r"\b(?:password|passwd|secret|api_key|apikey|token)\s*=\s*(['\"])[^'\"]{4,}\1",
         "Hardcoded credential", "high", "A credential-like value is stored directly in source code. If committed, it may be exposed.", "Load secrets from environment variables or a secrets manager; rotate any real exposed credential.", "CWE-798"),
        (r"\beval\s*\(", "Use of eval()", "high", "eval() executes a string as Python code and can enable arbitrary code execution when input is untrusted.", "Avoid eval(); parse the expected data format or use a strict allow-list.", "CWE-95"),
        (r"\bexec\s*\(", "Use of exec()", "high", "exec() dynamically executes Python code and is dangerous with untrusted input.", "Remove dynamic execution or tightly constrain the operation.", "CWE-95"),
        (r"\bshell\s*=\s*True", "Shell execution enabled", "high", "Using a shell for subprocess commands can allow shell injection if input is influenced by a user.", "Pass an argument list to subprocess and leave shell=False.", "CWE-78"),
        (r"\b(?:md5|sha1)\s*\(", "Weak hash function", "medium", "MD5 and SHA-1 are unsuitable for security-sensitive hashing.", "Use SHA-256 or a modern password-hashing function such as Argon2/bcrypt for passwords.", "CWE-328"),
        (r"\bdebug\s*=\s*True", "Debug mode enabled", "medium", "Debug mode can expose diagnostic details and should not be enabled in production.", "Disable debug mode in production and configure it through a safe environment setting.", "CWE-489"),
        (r"pickle\.loads?\s*\(", "Potential unsafe deserialization", "high", "Unpickling untrusted data can execute attacker-controlled code.", "Do not unpickle untrusted data; use JSON or another non-executable format.", "CWE-502"),
    ]
    for i, line in enumerate(lines, 1):
        for pattern, title, severity, description, fix, cwe in patterns:
            if re.search(pattern, line, re.IGNORECASE):
                rule = "CUSTOM-" + re.sub(r"[^A-Z0-9]+", "-", title.upper()).strip("-")
                add(rule, title, i, severity, description, fix, cwe)

    # Detect likely SQL string interpolation passed to execute().
    for i, line in enumerate(lines, 1):
        if re.search(r"\.execute\s*\(.*(?:f['\"]|\+)", line):
            add("CUSTOM-SQL-STRING-BUILD", "Possible SQL injection", i, "high",
                "SQL appears to be assembled with string formatting or concatenation. User-controlled values can alter the query.",
                "Use parameterized queries (for example cursor.execute('... WHERE id = ?', (value,))).", "CWE-89")
        # Heuristic XSS: unescaped variable interpolated into HTML response.
        if re.search(r"(?:return|write|html)\s*.*(?:f['\"]|\.format\()", line, re.IGNORECASE) and re.search(r"<(?:html|div|script|p|h[1-6])", line, re.IGNORECASE):
            add("CUSTOM-POSSIBLE-XSS", "Possible unescaped HTML output", i, "medium",
                "HTML is built dynamically. If untrusted input is inserted without escaping, cross-site scripting may result.",
                "HTML-escape untrusted values or use a templating engine with auto-escaping.", "CWE-79")
    return findings

def bandit_checks(code):
    if not shutil.which("bandit"):
        return [], "Bandit not installed; custom rules were used."
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "submitted.py")
        out = os.path.join(td, "bandit.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(code)
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "bandit", "-f", "json", "-o", out, path],
                capture_output=True, text=True, timeout=20
            )
            if not os.path.exists(out):
                return [], "Bandit ran but did not produce JSON output."
            import json
            data = json.load(open(out, encoding="utf-8"))
            findings = []
            for item in data.get("results", []):
                sev = str(item.get("issue_severity", "LOW")).lower()
                findings.append({
                    "rule": item.get("test_id", "BANDIT"),
                    "title": item.get("issue_text", "Bandit finding"),
                    "line": item.get("line_number", 1),
                    "severity": sev if sev in SEVERITY_ORDER else "low",
                    "description": item.get("issue_text", "Potential security issue detected by Bandit."),
                    "fix": "Review the flagged code and follow Bandit's recommendation; validate whether the input is trusted.",
                    "cwe": "See Bandit rule documentation",
                    "snippet": _snippet(code.splitlines(), item.get("line_number", 1)),
                    "source": "Bandit"
                })
            return findings, f"Bandit completed (exit code {proc.returncode})."
        except subprocess.TimeoutExpired:
            return [], "Bandit timed out; custom rules were used."
        except Exception as exc:
            return [], f"Bandit unavailable for this scan ({type(exc).__name__}); custom rules were used."

def audit_code(code):
    custom = custom_checks(code)
    bandit, bandit_status = bandit_checks(code)
    # De-duplicate equivalent findings by rule/title and line.
    merged = {}
    for f in custom + bandit:
        key = (f["title"].lower(), int(f["line"]))
        if key not in merged:
            merged[key] = f
        elif f["source"] == "Bandit":
            merged[key]["source"] = "Bandit + custom"
    findings = sorted(merged.values(), key=lambda x: (SEVERITY_ORDER.get(x["severity"], 3), x["line"]))
    packages, package_status = verify_imports(code)
    return findings, packages, {
        "bandit": bandit_status,
        "package_check": package_status,
        "checks_enabled": ["Bandit (if installed)", "custom Python security rules", "AST-based import extraction", "PyPI package existence/metadata"],
        "note": "Static analysis only; no submitted code is executed."
    }
