"""Keep the developer's server credentials out of test clients and processes."""

import pytest


def pytest_configure(config):
    # The server loads its token at import time, before fixtures are applied.
    env = pytest.MonkeyPatch()
    config.add_cleanup(env.undo)
    env.delenv("BEAR_API_TOKEN", raising=False)
    env.delenv("BEAR_TIMEOUT", raising=False)
