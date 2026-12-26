"""Configuration for the API process.

The loader lives in ``shared/config.py``. This is the first application module
every other API utility imports, so it also makes the repository-root ``shared``
package importable for all of them.
"""
import logging
import sys
from pathlib import Path


def _find_shared_root() -> Path:
    """Locate the directory holding ``shared/`` (checkout root, or /app in Docker)."""
    for directory in Path(__file__).resolve().parents:
        if (directory / "shared").is_dir():
            return directory
    raise ImportError(f"Cannot locate the shared/ package from {__file__}")


_shared_root = _find_shared_root()
if str(_shared_root) not in sys.path:
    sys.path.insert(0, str(_shared_root))

from shared.config import Config  # noqa: E402

try:
    from dotenv import load_dotenv
except ImportError:
    pass  # python-dotenv is optional and only used for local development
else:
    if load_dotenv(_shared_root / ".env-dev"):
        logging.debug("Loaded development environment from .env-dev")

_config = Config([Path("/app"), _shared_root])

get_config = _config.get
require_config = _config.require
