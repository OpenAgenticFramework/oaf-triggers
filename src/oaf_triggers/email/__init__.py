# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Inbound email (contract M11 section 2 *Inbound email*, P4S-29): the SMTP listener and the intake
job. The listener holds no credential; every message it accepts becomes a firing and a firing job
through ``oaf.enqueue_email_intake``, and the job does the rest under its own bound credential."""
