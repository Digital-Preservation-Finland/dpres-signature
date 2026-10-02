"""Utility functions."""

from __future__ import annotations

from collections.abc import Generator
import os
from contextlib import contextmanager


ENABLE_SHA1_ENV_VAR = "OPENSSL_ENABLE_SHA1_SIGNATURES"


# TODO: SHA1 and this function enabling it should be deprecated.
@contextmanager
def enable_insecure_sha1_crypto() -> Generator[None]:
    """
    Context manager for enabling SHA1 in Fedora-based distros.

    Sets the environment variable OPENSSL_ENABLE_SHA1_SIGNATURES to "1",
    enabling SHA1 although from from v.3.0 onward OpenSSL forbids SHA1 by
    default in osme contexts. The environment variable is set for the duration
    of the context manager, setting it back to the initial value when exiting
    the context manager. The environment variable is only available in
    Fedora-based distros, so this function might not work in other
    environments.
    """
    old_value = os.environ.get(ENABLE_SHA1_ENV_VAR)
    os.environ[ENABLE_SHA1_ENV_VAR] = "1"

    try:
        yield None
    finally:
        if old_value is None:
            del os.environ[ENABLE_SHA1_ENV_VAR]
        else:
            os.environ[ENABLE_SHA1_ENV_VAR] = old_value
