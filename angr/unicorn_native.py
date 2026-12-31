"""
Selects the native implementation of angr's unicorn support.

There are two implementations with the same API: the C++ extension module ``angr.unicornlib``, and its Rust port
``angr.rustylib.unicorn``. The C++ one is used unless the environment variable ``ANGR_UNICORN_BACKEND`` is set to
``rust``.
"""

from __future__ import annotations

import os

BACKEND = os.environ.get("ANGR_UNICORN_BACKEND", "cpp").strip().lower()

if BACKEND == "rust":
    from angr.rustylib import unicorn as unicornlib
elif BACKEND == "cpp":
    from angr import unicornlib
else:
    raise ImportError(f"ANGR_UNICORN_BACKEND is {BACKEND!r}; expected 'cpp' or 'rust'")

SimOSEnum = unicornlib.SimOSEnum
StopReason = unicornlib.StopReason

__all__ = ("BACKEND", "SimOSEnum", "StopReason", "unicornlib")
