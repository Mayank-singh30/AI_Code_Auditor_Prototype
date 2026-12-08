# AI Code Auditor — working prototype

A Streamlit prototype for the Next-Gen Frontier Technologies tech-expo proposal. It audits **Python source code** using Bandit (when installed), custom security-pattern checks, AST-based import extraction, and PyPI package existence/metadata lookups.

## Features
- Paste code or upload a `.py` file.
- Bandit scan with JSON output (optional fallback if unavailable).
- Custom checks for hardcoded credentials, `eval`, `exec`, `shell=True`, weak hashes, debug mode, unsafe pickle, possible SQL injection, and possible unescaped HTML.
- Extract imports without executing the submitted code.
- Skip Python standard-library modules and map common import names (`cv2`, `yaml`, `PIL`, etc.) to PyPI distribution names.
- Check package existence and basic release metadata on PyPI.
- Findings with line, severity, explanation, suggested action, CWE label and JSON export.

## Run on Windows / macOS / Linux

Python 3.10+ recommended.

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local URL printed by Streamlit (usually http://localhost:8501).

## Demo
The app opens with `samples/vulnerable_demo.py` preloaded. Click **Audit code**. It intentionally contains unsafe patterns for demonstration; do not run that sample.

## Important limitations
- This is static analysis, not a proof that code is secure.
- The app does not execute submitted code.
- Custom rules are pattern-based and can produce false positives or miss issues split across multiple lines.
- PyPI package names do not always match import names. A small mapping covers common cases, but verify flagged packages manually.
- A PyPI project existing does not prove it is safe. This prototype does not inspect malware, maintainer trust, typosquatting, or dependency vulnerabilities.
- A package missing from PyPI under the checked name is only a warning, not proof of an AI hallucination.
- The score is an educational heuristic, not an industry-standard risk score.
- The optional AI explanation/auto-fix layer is intentionally not included in this first working version. Add it only after the deterministic scanner is reliable.

## Suggested expo demo
1. Scan the included vulnerable sample.
2. Explain two high-severity results (hardcoded secret and `eval`/SQL construction).
3. Show a missing package warning and explain that the package name must be manually checked.
4. Replace unsafe patterns with safer alternatives and rescan.
5. State the limitations honestly.

## Project structure
```
app.py
scanner/
  audit.py
  packages.py
  report.py
samples/
  vulnerable_demo.py
tests/
  test_rules.py
requirements.txt
```
