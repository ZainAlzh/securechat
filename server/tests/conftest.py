# Test configuration for the SecureChat server suite.
#
# Task 2.1's only test used pytest's built-in `tmp_path` fixture. Task 2.5
# (membership API) is an INTEGRATION task and needs a wired FastAPI app; that app
# + the challenge-handshake Harness + the fake whois injector live in the bare
# sibling module `_securechat_testkit.py` (imported by name from the test files —
# we deliberately do NOT make `tests/` a package, since the venv already ships an
# unrelated top-level `tests` package that would shadow it).
#
# Only the `app_ctx` FIXTURE lives here, because pytest auto-discovers fixtures
# from conftest without an explicit import.

from __future__ import annotations

import os

import pytest

from _securechat_testkit import build_app  # type: ignore[import-not-found]


@pytest.fixture()
def app_ctx():
    """A freshly-wired SecureChat app + challenge store backed by a tmp sqlite DB.

    Yields (app, challenge_store); tears down the DB + temp file afterwards.
    """
    app, store, db, path = build_app()
    try:
        yield app, store
    finally:
        db.close()
        os.unlink(path)
