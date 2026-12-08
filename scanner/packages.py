import ast
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from functools import lru_cache

# Import module names that differ from their PyPI distribution names.
IMPORT_TO_DIST = {
    "PIL": "Pillow",
    "cv2": "opencv-python",
    "yaml": "PyYAML",
    "sklearn": "scikit-learn",
    "bs4": "beautifulsoup4",
    "Crypto": "pycryptodome",
    "dotenv": "python-dotenv",
    "attr": "attrs",
    "dateutil": "python-dateutil",
}
STDLIB = set(getattr(sys, "stdlib_module_names", []))

def extract_imports(code):
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return set(), f"Syntax error at line {exc.lineno}: {exc.msg}"
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names, None

@lru_cache(maxsize=256)
def pypi_lookup(dist_name):
    url = "https://pypi.org/pypi/" + urllib.parse.quote(dist_name, safe="") + "/json"
    req = urllib.request.Request(url, headers={"User-Agent": "Student-AI-Code-Auditor/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))
        info = data.get("info", {})
        releases = data.get("releases", {})
        nonempty_releases = sum(1 for versions in releases.values() if versions)
        return {
            "exists": True,
            "version": info.get("version") or "Unknown",
            "published": info.get("project_urls", {}).get("Homepage") or "",
            "release_count": nonempty_releases,
            "summary": (info.get("summary") or "")[:120],
        }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"exists": False}
        return {"error": f"PyPI HTTP {exc.code}"}
    except Exception as exc:
        return {"error": f"Network unavailable ({type(exc).__name__})"}

def verify_imports(code):
    names, parse_error = extract_imports(code)
    if parse_error:
        return [], parse_error
    results = []
    for module in sorted(names):
        if module in STDLIB:
            continue
        dist = IMPORT_TO_DIST.get(module, module)
        data = pypi_lookup(dist)
        if data.get("exists"):
            results.append({
                "Import": module,
                "PyPI package checked": dist,
                "Status": "Found",
                "Latest version": data.get("version", "Unknown"),
                "Releases": data.get("release_count", "Unknown"),
                "Risk": "Review" if data.get("release_count", 0) <= 1 else "No issue detected",
                "Note": data.get("summary", "")
            })
        elif data.get("exists") is False:
            results.append({
                "Import": module, "PyPI package checked": dist,
                "Status": "Not found", "Latest version": "—",
                "Releases": "—", "Risk": "Possible hallucinated dependency",
                "Note": "No PyPI project found under this distribution name; verify the intended package manually."
            })
        else:
            results.append({
                "Import": module, "PyPI package checked": dist,
                "Status": "Could not verify", "Latest version": "—",
                "Releases": "—", "Risk": "Unknown",
                "Note": data.get("error", "Lookup failed")
            })
    status = "Checked against PyPI (results may be affected by network access)." if results else "No third-party imports to check."
    return results, status
