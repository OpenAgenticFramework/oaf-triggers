# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The image licence guard admits LGPL for psycopg by name, and for nothing else (#587).

`scripts/check_licences.py` had no test. It is a guard whose failure mode is silence: if the
`NAMED_ONLY` restriction were dropped, every LGPL dependency would pass and nothing would say so.
The second half of each pair below is the only reason this file is worth having.
"""

import importlib.util
import pathlib
import unittest

CHECKER = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "check_licences.py"
_spec = importlib.util.spec_from_file_location("image_check_licences", CHECKER)
lic = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lic)


class Allowed(unittest.TestCase):
    def test_permissive_licences_pass_for_any_package(self):
        for expr in ("Apache-2.0", "MIT", "BSD-3-Clause", "ISC", "MPL-2.0"):
            with self.subTest(expr=expr):
                self.assertTrue(lic.allowed(expr, "anything-at-all"))

    def test_lgpl_passes_for_psycopg_and_fails_for_anything_else(self):
        for expr in ("LGPL-3.0-only", "LGPL-3.0-or-later"):
            with self.subTest(expr=expr):
                self.assertTrue(lic.allowed(expr, "psycopg"))
                self.assertTrue(lic.allowed(expr, "psycopg-binary"))
                self.assertTrue(lic.allowed(expr, "psycopg_binary"))  # PEP 503 spelling
                self.assertTrue(lic.allowed(expr, "PSYCOPG"))
                self.assertFalse(lic.allowed(expr, "some-other-library"))

    def test_agpl_no_longer_passes(self):
        # Every repository is Apache-2.0 from #587, so the image must not carry an AGPL work.
        self.assertFalse(lic.allowed("AGPL-3.0-only", "oaf-kernel"))
        self.assertFalse(lic.allowed("AGPL-3.0-only", "psycopg"))

    def test_other_copyleft_is_refused_whatever_the_package(self):
        for expr in ("GPL-3.0-only", "LGPL-2.1-only", "SSPL-1.0"):
            with self.subTest(expr=expr):
                self.assertFalse(lic.allowed(expr, "psycopg"))
                self.assertFalse(lic.allowed(expr, "some-other-library"))

    def test_an_unparseable_expression_never_passes(self):
        for expr in ("Apache-2.0 WITH LLVM-exception", "(MIT OR Apache-2.0)", "MIT+"):
            with self.subTest(expr=expr):
                self.assertFalse(lic.allowed(expr, "anything"))

    def test_the_kernel_is_declared_apache(self):
        self.assertEqual(lic.DECLARED["oaf-kernel"], "Apache-2.0")


if __name__ == "__main__":
    unittest.main()
