"""Shared API dependencies."""

from __future__ import annotations

from fastapi import Query, Request

from ..runtime import Runtime


def get_runtime(request: Request) -> Runtime:
    return request.app.state.runtime


class Pagination:
    def __init__(
        self,
        page: int = Query(1, ge=1, le=100_000, description="Page number (1-based)"),
        page_size: int = Query(25, ge=1, le=200, description="Items per page (max 200)"),
    ):
        self.page = page
        self.page_size = page_size


LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}


def is_loopback(request: Request) -> bool:
    host = request.client.host if request.client else ""
    return host in LOOPBACK_HOSTS or host.startswith("127.")
