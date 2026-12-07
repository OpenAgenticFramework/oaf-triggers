# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``OAF_*`` settings for ``oaf-triggers``.

Every value has a working default except the secrets, which are read from files (ADR 0020 point 3:
each service receives only its own token). The listeners run as ``oaf_app``; the webhook handler's
no-credential steps (``oaf.resolve_webhook_endpoint``, ``oaf.enqueue_webhook_firing``,
``oaf.firing_outcome``) are granted to ``oaf_worker``, which is the login the handler's own engine
uses (``OAF_WORKER_DATABASE_USER``). The schedule loop and the tenancy lifecycle consumer's apply
half run as the service's own two logins (oaf-triggers#24), ``oaf_triggers_worker`` and
``oaf_triggers_maintenance``, each from its own password file. Neither falls back to anything:
``oaf_maint``'s password is stored nowhere (ADR 0010 point 7a), so it is refused as either.
"""

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url


class SettingError(Exception):
    """A required setting is missing or unusable; the message names it and holds no secret."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OAF_")

    # "dev" allows a password typed into OAF_DATABASE_URL; anything else refuses one.
    env: str = "production"
    database_url: SecretStr | None = None
    database_host: str = "postgres"
    database_port: int = 5432
    database_name: str = "oaf"
    database_user: str = "oaf_app"
    database_password_file: Path | None = None
    # The login of the firing job's steps that ``oaf_app`` holds no grant for: recording a test
    # firing's outcome on its row, and ``oaf.firing_outcome`` when a start's answer is lost.
    worker_database_user: str = "oaf_worker"
    worker_database_password_file: Path | None = None
    # The schedule loop's login (oaf-triggers#24): A81, the firing-job dequeue and finish, and the
    # firing's reads and outcome write under its job's credential.
    triggers_worker_database_user: str = "oaf_triggers_worker"
    triggers_worker_database_password_file: Path | None = None
    # The tenancy lifecycle consumer's apply login (A89 and its cursor; oaf-triggers#24).
    maint_database_user: str = "oaf_triggers_maintenance"
    maint_database_password_file: Path | None = None
    # The schedule loop's pass (contract M11 section 2: every 15 s) and the consumer's poll.
    schedule_poll_s: float = Field(default=15.0, gt=0)
    consumer_poll_s: float = Field(default=2.0, gt=0)
    # This service's own token, for its calls to the internal listeners of oaf-api and
    # oaf-orchestrator.
    service_token_file: Path | None = None
    api_internal_url: str = "http://api-internal:9000"
    orchestrator_internal_url: str = "http://orchestrator:9000"
    # M10's internal listener, for ``proxy_fetch``: every watcher poll goes through it (R8).
    runner_internal_url: str = "http://runner:9000"
    # How often the watcher loop looks for due watchers and takes their poll jobs. A watcher's
    # own interval (at least 60 s) decides when it is due.
    watcher_poll_s: float = Field(default=15.0, gt=0, le=60)
    # ``oaf-triggers smtp`` (phase 4, P4S-29): where the SMTP listener binds inside the container,
    # the name it greets with, and how often the email intake loop looks for jobs when no message
    # woke it.
    smtp_host: str = "0.0.0.0"
    smtp_port: int = Field(default=2525, ge=1, le=65535)
    smtp_hostname: str | None = None
    intake_poll_s: float = Field(default=5.0, gt=0, le=60)
    # The public origin a webhook's URL is shown under (``Trigger.url``): the gateway's address as
    # an outside sender reaches it, never this process's.
    public_url: str = "http://localhost:8000"
    # The public trigger API the gateway forwards to (P2-G5), and the internal listener.
    port: int = Field(default=8004, ge=1, le=65535)
    # How long the public listener's shutdown waits for webhook firings still running (oaf-triggers
    # #65) before it closes the clients and engines they use. Bounded so a firing that never ends
    # cannot hold the process open; the default sits under Docker's 10 s stop grace period, so the
    # drain finishes (or logs its expiry) before the container is killed.
    webhook_drain_s: float = Field(default=8.0, gt=0, le=60)
    internal_port: int = Field(default=9000, ge=1, le=65535)

    def required_service_token(self) -> SecretStr:
        """This service's token, or ``SettingError``: every outward call needs it."""
        if self.service_token_file is None:
            raise SettingError("set OAF_SERVICE_TOKEN_FILE")
        try:
            token = self.service_token_file.read_text().strip()
        except OSError:
            raise SettingError("OAF_SERVICE_TOKEN_FILE cannot be read") from None
        if not token:
            raise SettingError("OAF_SERVICE_TOKEN_FILE is empty")
        return SecretStr(token)

    def database_conninfo_url(self) -> str:
        """The database URL for this process's login, or ``SettingError``.

        Either ``OAF_DATABASE_PASSWORD_FILE`` (with host, port, name and user, or completing an
        ``OAF_DATABASE_URL`` that carries no password), or ``OAF_DATABASE_URL`` alone; a password
        inside the URL is accepted only with ``OAF_ENV=dev``.
        """
        if self.database_url is not None:
            try:
                url = make_url(self.database_url.get_secret_value())
            except Exception:
                raise SettingError("OAF_DATABASE_URL is not a database URL") from None
            if url.password and self.env != "dev":
                raise SettingError(
                    "OAF_DATABASE_URL carries a password; use OAF_DATABASE_PASSWORD_FILE"
                )
            if self.database_password_file is not None:
                url = url.set(password=self._password())
            return url.render_as_string(hide_password=False)
        if self.database_password_file is None:
            raise SettingError("set OAF_DATABASE_PASSWORD_FILE or OAF_DATABASE_URL")
        return URL.create(
            "postgresql+psycopg",
            username=self.database_user,
            password=self._password(),
            host=self.database_host,
            port=self.database_port,
            database=self.database_name,
        ).render_as_string(hide_password=False)

    def worker_conninfo_url(self) -> str:
        """The database URL of the worker login, or ``SettingError``.

        The same host, port and database as ``database_conninfo_url``, as
        ``OAF_WORKER_DATABASE_USER`` with the password in ``OAF_WORKER_DATABASE_PASSWORD_FILE``;
        there is no URL form, so a worker password is never typed into an environment variable.
        """
        if self.worker_database_password_file is None:
            raise SettingError("set OAF_WORKER_DATABASE_PASSWORD_FILE")
        try:
            password = self.worker_database_password_file.read_text().strip()
        except OSError:
            raise SettingError("OAF_WORKER_DATABASE_PASSWORD_FILE cannot be read") from None
        base = make_url(self.database_conninfo_url())
        return base.set(username=self.worker_database_user, password=password).render_as_string(
            hide_password=False
        )

    def triggers_worker_conninfo_url(self) -> str:
        """The schedule loop's login URL, or ``SettingError``: the same host, port and database,
        as ``OAF_TRIGGERS_WORKER_DATABASE_USER`` with the password in
        ``OAF_TRIGGERS_WORKER_DATABASE_PASSWORD_FILE``.
        """
        return self._login_url(
            "OAF_TRIGGERS_WORKER_DATABASE",
            self.triggers_worker_database_user,
            self.triggers_worker_database_password_file,
        )

    def maint_conninfo_url(self) -> str:
        """The tenancy lifecycle consumer's apply login URL, or ``SettingError``.

        Required, as the schedule loop's is: a consumer that silently does not start leaves a
        suspended tenant's triggers on (oaf-triggers#24, where it never started on a real install).
        """
        return self._login_url(
            "OAF_MAINT_DATABASE", self.maint_database_user, self.maint_database_password_file
        )

    def _login_url(self, name: str, user: str, password_file: Path | None) -> str:
        if user == "oaf_maint":
            # The operator's login, whose password is stored nowhere (ADR 0010 point 7a).
            raise SettingError(f"{name}_USER may not be oaf_maint")
        if password_file is None:
            raise SettingError(f"set {name}_PASSWORD_FILE")
        try:
            password = password_file.read_text().strip()
        except OSError:
            raise SettingError(f"{name}_PASSWORD_FILE cannot be read") from None
        if not password:
            raise SettingError(f"{name}_PASSWORD_FILE is empty")
        base = make_url(self.database_conninfo_url())
        return base.set(username=user, password=password).render_as_string(hide_password=False)

    def _password(self) -> str:
        assert self.database_password_file is not None
        try:
            return self.database_password_file.read_text().strip()
        except OSError:
            raise SettingError("OAF_DATABASE_PASSWORD_FILE cannot be read") from None
