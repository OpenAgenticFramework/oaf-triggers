# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The actions M11 asks M1 to decide (contract M11 *Depends on*: ``M01.authorize``).

M11's section 3 has no actions table yet and the kernel's M11 contract declares none, so they are
derived here from the operations, the way M06's were before its table existed. M1 refuses an action
its registry does not know, whoever asks; ``oaf-api`` lists another image's actions beside its own
(as ``orchestrator_actions.py`` lists M9's), and needs these three to admit a trigger call.

* ``trigger.read`` -- ``getTrigger``, ``listTriggers``, ``listTriggerFirings``. Read-only, so it
  stays allowed in a suspended tenant (6.2).
* ``trigger.edit`` -- create, update, delete, enable, disable and rotate a secret: the same
  minimum role as editing what a trigger starts (``agent.edit``, builder).
* ``trigger.test`` -- the profile's test button starts a run, which needs the role that starts a
  published version (``agent.run``, operator).

A trigger whose target is the built-in diagnostic definition is **admin-only** to create, update,
enable, test and rotate a secret for, whatever the credential kind (P2-G2); each of those hands out
the capability to fire it. That is M9's ``run.start_diagnostic`` (min role admin), which
``oaf-api`` already registers; asking it is the same check M9 makes for a
person's own diagnostic start, so the two cannot drift apart.
"""

from oaf_kernel.contracts.m01_identity import ActionSpec

__all__ = ["DIAGNOSTIC_ADMIN", "EDIT", "READ", "TEST", "TRIGGER_ACTIONS"]

READ = "trigger.read"
EDIT = "trigger.edit"
TEST = "trigger.test"
#: M9's action (``oaf-api``'s ``orchestrator_actions.START_DIAGNOSTIC``): min role admin.
DIAGNOSTIC_ADMIN = "run.start_diagnostic"

TRIGGER_ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name=READ, min_role="viewer", reads_only=True),
    ActionSpec(name=EDIT, min_role="builder"),
    ActionSpec(name=TEST, min_role="operator"),
)
