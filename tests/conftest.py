import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from fake_target import start_fake  # noqa: E402


@pytest.fixture(params=["vulnerable", "hardened"])
def fake_target(request):
    """Yields (mode, base_url) for a running fake target; parametrised over both modes."""
    url, stop = start_fake(request.param)
    yield request.param, url
    stop()


@pytest.fixture
def make_fake():
    """Factory: make_fake(mode) -> base_url. Servers stop at test teardown."""
    stops = []

    def make(mode):
        url, stop = start_fake(mode)
        stops.append(stop)
        return url

    yield make
    for s in stops:
        s()
