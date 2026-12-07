# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The database fixtures, visible to every test package.

They live in ``tests/dbfixtures.py`` and are imported here so ``tests/db`` and ``tests/contract``
share them. A fixture is only built when a test asks for it, so the tests that need no database are
untouched by this import.
"""

from tests.db.admin_support import wiring  # noqa: E402, F401  (re-exported as a fixture)
from tests.dbfixtures import (  # noqa: F401  (re-exported as fixtures)
    app,
    firing,
    rows,
    run_committed,
    su,
    worker,
)
