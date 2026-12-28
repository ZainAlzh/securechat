"""Same-origin static serving of the VERIFIED signed client bundle (B5 + spec C1).

The server must deliver the browser app from the SAME origin as the API so the
origin guard (one expected origin) and `connect-src 'self'` hold. This module mounts
that serving on the SAME FastAPI app (so the B6 hardening middleware's security
headers ride on the HTML + assets too) and serves ONLY the in-memory verified bytes
from a `VerifiedRelease` (release.py) — never a path read fresh off disk.

Invariants:
  * Serve only manifest-listed relpaths (the verified allowlist). An unlisted path,
    a traversal attempt, or any path not in the verified set -> SPA fallback to
    index.html (a non-API GET) — never an arbitrary file off disk.
  * The API routes (/auth, /identity, /contacts, /conversations, /blobs, /ws, /me)
    are RESERVED: the catch-all never shadows them, so their auth + behavior are
    unchanged and take precedence (they are also registered BEFORE this catch-all).
  * Only safe methods (GET / HEAD) are served statically; anything else on a
    non-API path -> 405 (the static surface is read-only). Static GETs are EXEMPT
    from the auth session + challenge (B4 exempts static assets), so the app shell
    loads without a session — auth still gates every API/data route untouched.
  * No bytes outside the signed manifest are ever served (B5).
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from starlette.responses import Response

from .release import VerifiedRelease

__all__ = ["API_PREFIXES", "mount_static_release"]

# Reserved top-level API segments. A request whose first path segment is one of
# these is an API path: the static catch-all must NOT handle it (so the real router
# — or its real 404/405 — answers, behavior unchanged). Exact `/me` is covered by
# the "me" segment.
API_PREFIXES: frozenset[str] = frozenset(
    {"auth", "identity", "contacts", "conversations", "blobs", "ws", "me"}
)


def _first_segment(path: str) -> str:
    # path always starts with "/"; the first segment is between the first two slashes.
    stripped = path.lstrip("/")
    if not stripped:
        return ""
    return stripped.split("/", 1)[0]


def _normalize_relpath(path: str) -> str | None:
    """Map a request path to a candidate manifest relpath, or None if it is unsafe.

    `index.html` is served at `/` (handled by the caller). For any other path we
    strip the leading slash and reject any traversal / absolute / backslash / empty
    segment so a crafted path can never escape the verified allowlist. The result is
    only ever USED to look up the in-memory verified set (which is itself the
    allowlist), so this is defence-in-depth on top of the set membership check.
    """
    if not path.startswith("/"):
        return None
    rel = path[1:]
    if rel == "" or rel.endswith("/"):
        return None
    if "\\" in rel or "//" in rel or "\x00" in rel:
        return None
    parts = rel.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            return None
    return rel


def mount_static_release(app: FastAPI, release: VerifiedRelease) -> None:
    """Add the static-serving routes for the verified release to `app`.

    Registered AFTER the API routers, so the API routes win on every API path. The
    catch-all only ever serves verified, in-memory bytes (a listed asset) or the SPA
    shell (index.html); it never reads a path off disk and never serves an unlisted
    byte.
    """

    def _serve_bytes(relpath: str, *, head: bool) -> Response:
        data = release.get(relpath)
        assert data is not None  # caller checked membership
        body = b"" if head else data
        resp = Response(body, media_type=release.content_type(relpath))
        # Length must reflect the real asset even for a HEAD (no body).
        resp.headers["Content-Length"] = str(len(data))
        return resp

    def _serve_index(*, head: bool) -> Response:
        data = release.index_html
        body = b"" if head else data
        resp = Response(body, media_type=release.content_type("index.html"))
        resp.headers["Content-Length"] = str(len(data))
        return resp

    @app.get("/")
    async def _root(request: Request) -> Response:  # type: ignore[no-redef]
        return _serve_index(head=False)

    @app.head("/")
    async def _root_head(request: Request) -> Response:  # type: ignore[no-redef]
        return _serve_index(head=True)

    # The SPA catch-all: any non-API GET/HEAD path. Registered last so API routes,
    # the `/` index, and the mounted asset routes all take precedence. FastAPI
    # matches in registration order, so a real API path never reaches here.
    @app.api_route("/{full_path:path}", methods=["GET", "HEAD"])
    async def _catch_all(request: Request) -> Response:  # type: ignore[no-redef]
        path = request.url.path
        head = request.method == "HEAD"

        # Never shadow an API path: if the first segment is an API segment, this is
        # an API route the router did not match (a 404/405 from the API surface).
        # Return 404 so we never mask the API's own behavior with the SPA shell.
        seg = _first_segment(path)
        if seg in API_PREFIXES:
            return Response(status_code=404)

        # A known, verified asset -> serve its exact bytes.
        rel = _normalize_relpath(path)
        if rel is not None and release.has(rel):
            return _serve_bytes(rel, head=head)

        # Unknown non-API GET path -> SPA fallback to the app shell so the client
        # router can handle it. (Only verified index.html bytes are served.)
        return _serve_index(head=head)
