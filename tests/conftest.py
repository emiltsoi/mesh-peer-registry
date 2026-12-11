"""Test-suite environment isolation for registry security settings."""
from __future__ import annotations

import os

import pytest

REGISTRY_ENV_VARS = (
    "MESH_REGISTRY_BEHIND_PROXY",
    "MESH_REGISTRY_ALLOW_CIDRS",
    "MESH_REGISTRY_TRUSTED_PROXY_CIDRS",
    "MESH_REGISTRY_ADMIN_TOKEN",
    "MESH_REGISTRY_ALLOW_INSECURE",
    "MESH_REGISTRY_RATE_LIMIT",
)


@pytest.fixture(autouse=True)
def clear_registry_env():
    saved = {key: os.environ.get(key) for key in REGISTRY_ENV_VARS}
    for key in REGISTRY_ENV_VARS:
        os.environ.pop(key, None)
    yield
    for key in REGISTRY_ENV_VARS:
        os.environ.pop(key, None)
    for key, value in saved.items():
        if value is not None:
            os.environ[key] = value
