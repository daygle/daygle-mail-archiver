"""The triggers offered in Alert Management must match the alerts the code raises."""

import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_TRIGGER_KEY_POSITION = 4  # create_alert(alert_type, title, message, details, trigger_key)


def _schema_triggers():
    schema = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    insert = re.search(r"INSERT INTO alert_triggers .*?ON CONFLICT", schema, re.DOTALL).group(0)
    return set(re.findall(r"^\s*\('(\w+)'", insert, re.MULTILINE))


def _raised_triggers():
    keys = set()
    for folder in ("api/src", "worker/src"):
        for path in (REPO_ROOT / folder).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call):
                    continue
                name = getattr(node.func, "id", getattr(node.func, "attr", ""))
                if name.lstrip("_") != "create_alert":
                    continue
                candidates = [k.value for k in node.keywords if k.arg == "trigger_key"]
                candidates += node.args[_TRIGGER_KEY_POSITION:_TRIGGER_KEY_POSITION + 1]
                keys.update(c.value for c in candidates if isinstance(c, ast.Constant) and c.value)
    return keys


def test_every_trigger_is_raised_and_every_raised_trigger_exists():
    assert _schema_triggers() == _raised_triggers()
