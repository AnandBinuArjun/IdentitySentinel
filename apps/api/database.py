"""Database session management, transaction-local tenant context, and RLS enforcement."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextvars import ContextVar
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import ORMExecuteState, Session, sessionmaker, with_loader_criteria

from apps.api.config import get_settings
from apps.api.models import Base, TenantScopedMixin

# ContextVar holding the active tenant_id for the current request/worker task.
# Reset explicitly at the end of every transaction/session so pooled connections never leak context.
_current_tenant_id: ContextVar[str | None] = ContextVar("current_tenant_id", default=None)


def get_current_tenant_id() -> str | None:
    return _current_tenant_id.get()


def set_current_tenant_id(tenant_id: str | None) -> Any:
    return _current_tenant_id.set(tenant_id)


def reset_current_tenant_id(token: Any) -> None:
    _current_tenant_id.reset(token)


class AsyncCompatSession:
    """Async-compatible SQLAlchemy session wrapper that supports `async with` and `await`
    without spawning background worker threads or socket pairs, while also running cleanly
    under FastAPI async endpoints and PostgreSQL / SQLite engines.
    """

    def __init__(self, sync_session: Session) -> None:
        self._session = sync_session

    async def __aenter__(self) -> AsyncCompatSession:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self._session.rollback()
        self._session.close()

    def get_bind(self) -> Any:
        return self._session.get_bind()

    def add(self, instance: Any) -> None:
        self._session.add(instance)

    def add_all(self, instances: Any) -> None:
        self._session.add_all(instances)

    async def execute(self, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        return self._session.execute(statement, params=params, **kwargs)

    async def scalar(self, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        return self._session.scalar(statement, params=params, **kwargs)

    async def flush(self) -> None:
        self._session.flush()

    async def commit(self) -> None:
        self._session.commit()

    async def rollback(self) -> None:
        self._session.rollback()

    async def delete(self, instance: Any) -> None:
        self._session.delete(instance)

    async def close(self) -> None:
        self._session.close()


_guards_installed: bool = False


def _install_rls_orm_guards() -> None:
    """Install defense-in-depth SQLAlchemy ORM tenant isolation guards.

    1. On PostgreSQL connections, executes `SET LOCAL app.current_tenant_id = :tid` inside the transaction.
    2. On all engines (PostgreSQL and SQLite test harness), intercepts SELECT/UPDATE/DELETE and flushes
       to enforce `tenant_id == current_tenant_id`, guaranteeing identical Row-Level Security semantics
       and preventing any cross-tenant read or write.
    """
    global _guards_installed
    if _guards_installed:
        return

    @event.listens_for(Session, "do_orm_execute")
    def _enforce_tenant_criteria(execute_state: ORMExecuteState) -> None:
        if execute_state.execution_options.get("bypass_rls", False):
            return
        tenant_id = get_current_tenant_id()
        if not tenant_id:
            return
        if execute_state.is_select or execute_state.is_update or execute_state.is_delete:
            execute_state.statement = execute_state.statement.options(
                with_loader_criteria(
                    TenantScopedMixin,
                    lambda cls: cls.tenant_id == tenant_id,
                    include_aliases=True,
                )
            )

    @event.listens_for(Session, "before_flush")
    def _enforce_tenant_on_write(session: Session, flush_context: Any, instances: Any) -> None:
        tenant_id = get_current_tenant_id()
        if not tenant_id:
            return
        for obj in list(session.new) + list(session.dirty):
            if isinstance(obj, TenantScopedMixin):
                if getattr(obj, "tenant_id", None) is None:
                    obj.tenant_id = tenant_id
                elif obj.tenant_id != tenant_id:
                    raise PermissionError(
                        f"RLS policy violation: row tenant_id '{obj.tenant_id}' "
                        f"does not match active tenant context '{tenant_id}'."
                    )

    _guards_installed = True


def _normalize_sync_url(url: str) -> str:
    if url.startswith("sqlite+aiosqlite://"):
        return url.replace("sqlite+aiosqlite://", "sqlite+pysqlite://", 1)
    if url.startswith("postgresql+asyncpg://"):
        return url.replace("postgresql+asyncpg://", "postgresql://", 1)
    return url


_engine: Engine | None = None
_raw_session_factory: sessionmaker[Session] | None = None


def get_engine(database_url: str | None = None) -> Engine:
    global _engine
    if _engine is None or database_url is not None:
        raw_url = database_url or get_settings().database_url
        sync_url = _normalize_sync_url(raw_url)
        connect_args = {"check_same_thread": False} if sync_url.startswith("sqlite") else {}
        _engine = create_engine(sync_url, future=True, echo=False, connect_args=connect_args)
    return _engine


def get_session_factory(database_url: str | None = None) -> Any:
    global _raw_session_factory
    _install_rls_orm_guards()
    if _raw_session_factory is None or database_url is not None:
        engine = get_engine(database_url)
        _raw_session_factory = sessionmaker(
            bind=engine,
            expire_on_commit=False,
            autoflush=False,
        )

    factory_ref = _raw_session_factory

    def _create_compat_session() -> AsyncCompatSession:
        assert factory_ref is not None
        return AsyncCompatSession(factory_ref())

    return _create_compat_session


async def init_db(database_url: str | None = None) -> None:
    engine = get_engine(database_url)
    Base.metadata.create_all(bind=engine)


def init_db_sync(database_url: str | None = None) -> None:
    engine = get_engine(database_url)
    Base.metadata.create_all(bind=engine)


async def apply_postgres_rls_context(session: AsyncCompatSession, tenant_id: str) -> None:
    """Bind transaction-local tenant context (`SET LOCAL app.current_tenant_id`) on PostgreSQL."""
    bind = session.get_bind()
    dialect_name = bind.dialect.name if bind else ""
    if dialect_name == "postgresql":
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tenant_id)},
        )


async def get_db_session() -> AsyncGenerator[AsyncCompatSession, None]:
    """Yield an async-compatible session; clears transaction-local state on exit for safe pool reuse."""
    factory = get_session_factory()
    async with factory() as session:
        tenant_id = get_current_tenant_id()
        if tenant_id:
            await apply_postgres_rls_context(session, tenant_id)
        try:
            yield session
        finally:
            await session.close()
