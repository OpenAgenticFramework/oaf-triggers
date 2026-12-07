# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m11_triggers``' migrations, for ``oaf-migrate upgrade --module m11_triggers --migrations
oaf_triggers.migrations`` (ADR 0010). They run after ``oaf-api``'s and after ``m10_runner`` and
``m09_orchestrator`` (``EXTERNAL_MIGRATION_ORDER``), as ``oaf_owner``.

``oaf-api`` owns the guard for this schema, and ships none of this SQL: it pins every table,
policy and definer here by **digest**, generated from this package with
``scripts/gen_external_chain.py --module m11_triggers --source ../oaf-triggers``. So every definer
below is written in the one shape that generator can read -- ``RETURNS``, ``LANGUAGE``,
volatility, ``SECURITY DEFINER``, ``SET search_path``, then a dollar-quoted body whose tag holds
letters and underscores only -- and each definition is kept whole in one Python string literal.
Reformatting one moves its digest, which turns ``oaf-api`` red until the artefact is regenerated.
"""
