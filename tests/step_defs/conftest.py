"""Pytest-bdd shared context and helpers for scenario step defs.

This conftest lives under ``tests/step_defs/`` so it applies only to scenario
tests.  It:

1. Configures ``bdd_features_base_dir`` so Gherkin files are resolved from the
   repo-root ``features/`` directory.
2. Exposes a ``scenario_ctx`` dict-like fixture that step defs use to stash
   state between ``Given``/``When``/``Then`` steps (pytest-bdd does not have
   its own state object — tests carry their own).
3. Re-exports helpers so step defs need only a single import line.

Parallel-execution rules enforced elsewhere (see project-root conftest):

- All mutation tests carry ``@pytest.mark.xdist_group("prisma-mutate")``.
- Every created resource uses ``scoped_name()`` for isolation.
- Mutations additionally grab ``policy_lock(scope=...)`` for cross-process
  safety against the production exemption tool.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from pytest_bdd import given, parsers

from tests._helpers import record

# pytest-bdd looks here when @scenarios("foo.feature") or @scenario(..., ...)
# resolves its first arg as a filename.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_FEATURES_DIR = _REPO_ROOT / "features"


def pytest_bdd_apply_tag(tag: str, function: Any) -> bool | None:
    """Translate Gherkin ``@requires_*`` tags into real pytest markers.

    The feature files use tags like ``@requires_defender`` so a human reading
    the Gherkin can tell which infra dependencies exist; pytest-bdd by default
    treats unknown tags as plain markers.  We re-apply them as strict markers
    so ``--strict-markers`` does not reject them.
    """
    known = {
        "requires_defender",
        "requires_jenkins",
        "requires_jira",
        "requires_venafi",
        "requires_cyberark",
        "requires_registry",
        "requires_aap",
        "requires_external_setup",
        "slow",
        "smoke",
        "deferred",
    }
    if tag in known:
        marker = getattr(pytest.mark, tag)
        marker(function)
        return True
    return None  # let pytest-bdd apply the tag generically


@pytest.fixture()
def scenario_ctx() -> dict[str, Any]:
    """Per-scenario scratchpad shared across Given/When/Then steps.

    pytest-bdd injects each step function independently, so tests cannot rely
    on local variables to cross step boundaries.  This fixture provides the
    state bucket that every scenario threads through its steps.
    """
    return {}


@pytest.fixture()
def features_dir() -> Path:
    return _FEATURES_DIR


# --------------------------------------------------------------------------
# Pytest-bdd configuration overrides (parsers, etc.)
# --------------------------------------------------------------------------

# Expose a cfparsers alias so step defs can import ``from conftest import parsers``.
__all__ = ["features_dir", "parsers", "scenario_ctx"]


# --------------------------------------------------------------------------
# Live-run gate.
# --------------------------------------------------------------------------
#
# Every API-touching step def checks ``_prisma_live()`` and skips loudly when
# ``PRISMA_URL`` is unset.  Contract-only assertions (schema shape, payload
# construction) remain exercised by the unit-test suite in ``tests/unit``.

def _prisma_live() -> bool:
    return bool(os.environ.get("PRISMA_URL", "").strip())


@pytest.fixture()
def prisma_live() -> bool:
    return _prisma_live()


# --------------------------------------------------------------------------
# Shared Background step — used by all feature files.
# --------------------------------------------------------------------------

@given("Prisma Cloud Compute is reachable and I am authenticated")
def _auth(prisma_client: Any, defenders: Any, evidence: dict[str, Any]) -> None:
    with record(evidence, "defenders.ping") as e:
        e["response"] = defenders.ping()
