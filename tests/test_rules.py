import unittest
from scanner.audit import custom_checks
from scanner.packages import extract_imports

class ScannerTests(unittest.TestCase):
    def test_detects_eval_and_secret(self):
        findings = custom_checks('password = "demo-secret-value"\nx = eval(user_input)')
        titles = {f["title"] for f in findings}
        self.assertIn("Hardcoded credential", titles)
        self.assertIn("Use of eval()", titles)

    def test_extracts_imports(self):
        names, error = extract_imports("import json\nimport requests\nfrom yaml import safe_load")
        self.assertIsNone(error)
        self.assertEqual(names, {"json", "requests", "yaml"})

if __name__ == "__main__":
    unittest.main()
