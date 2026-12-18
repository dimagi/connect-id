"""Only DeliveryChannel may call sms.send_sms. DeliveryChannel skips test numbers and checks the country and the send
limits first; a direct call would send without any of that."""

import ast
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOWED_CALLER = Path("delivery/channels.py")
SKIPPED_DIRS = {".git", ".venv", "node_modules", "migrations", "__pycache__"}


def test_only_delivery_channel_calls_send_sms():
    callers = [path for path in _python_files() if _uses_send_sms(path) and path != ALLOWED_CALLER]

    assert not callers, f"Send through delivery.channels.DeliveryChannel, not sms.send_sms. Found in: {callers}"


def test_the_check_finds_the_allowed_caller():
    """Guards the test above: if this fails, the check would pass without finding anything."""
    assert _uses_send_sms(ALLOWED_CALLER)


def _python_files():
    """Every .py file in the repo, relative to its root, except the sms package (which defines send_sms)."""
    for directory, subdirectories, files in os.walk(REPO_ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in SKIPPED_DIRS]
        relative_dir = Path(directory).relative_to(REPO_ROOT)
        if relative_dir.parts[:1] == ("sms",):
            continue
        yield from (relative_dir / name for name in files if name.endswith(".py"))


def _uses_send_sms(path: Path) -> bool:
    """True for `from ... import send_sms` and for `<anything>.send_sms`."""
    tree = ast.parse((REPO_ROOT / path).read_text(), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(alias.name == "send_sms" for alias in node.names):
            return True
        if isinstance(node, ast.Attribute) and node.attr == "send_sms":
            return True
    return False
