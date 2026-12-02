import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_demo_blocks_in_docs_match_real_output():
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "update_demos.py"), "--check"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_every_documented_rule_id_exists():
    import re
    from lintel import audit as audit_module
    src = open(audit_module.__file__, encoding="utf-8").read()
    in_code = set(re.findall(r'"(LNT\d{3})"', src))
    path = os.path.join(ROOT, "docs", "RULES.md")
    if os.path.exists(path):
        documented = set(re.findall(r"^### (LNT\d{3})", open(path, encoding="utf-8").read(), re.M))
        assert in_code == documented, f"code only: {sorted(in_code - documented)}, docs only: {sorted(documented - in_code)}"
