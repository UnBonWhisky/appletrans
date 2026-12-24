import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def pytest_addoption(parser):
    parser.addoption('--live', action='store_true', default=False,
                     help='run tests that call the real Apple service (needs a token)')


def pytest_configure(config):
    config.addinivalue_line('markers', 'live: calls the real Apple service (skipped by default)')


def pytest_collection_modifyitems(config, items):
    if config.getoption('--live'):
        return
    skip = pytest.mark.skip(reason='live test: run with --live and APPLE_TRANSLATE_TOKEN set')
    for item in items:
        if 'live' in item.keywords:
            item.add_marker(skip)
