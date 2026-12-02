import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from lintel.engine import Policy  # noqa: E402
from lintel.rules import Rule, parse_rule_string  # noqa: E402

CWD = "/proj"
HOME = "/home/alice"


def make_policy(deny=(), ask=(), allow=(), cwd=CWD, home=HOME, anchor=None, mode="default", extra_dirs=(), source="test"):
    rules = []
    for kind, items in (("deny", deny), ("ask", ask), ("allow", allow)):
        for order, raw in enumerate(items):
            tool, spec = parse_rule_string(raw)
            rules.append(Rule(raw, tool, spec, kind, source, anchor or cwd, order))
    return Policy(rules, cwd, home, default_mode=mode, additional_dirs=list(extra_dirs), follow_symlinks=False)


@pytest.fixture
def pol():
    return make_policy
