# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Fixtures shared by the watcher suites in this directory.

``world`` -- a tenant, the M9, M10 and M3 fakes and the planting helpers -- is defined in
``test_watchers.py``, which is where it grew. ``test_connectors.py`` needs the same one, and a
fixture imported into a test module shadows every parameter named after it, so it is re-exported
here instead: a conftest is the one place pytest looks for a fixture by name.

The tidier shape is a ``watcher_support.py`` beside ``admin_support.py`` holding the harness, with
both suites importing it. That is a mechanical move of ~250 lines of a suite that only runs against
a full stack, so it is a follow-up rather than part of oaf-triggers#7 (named in that pull request).
"""

from tests.db.test_watchers import world

__all__ = ["world"]
