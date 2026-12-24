# -*- coding: utf-8 -*-
"""Providers of the `siri-absinthe-token-bin` header (analog of googletrans' gtoken.py).

The header carries a Mescal device-attestation token (Osprey `authenticationStrategyVersion=1`,
~379 bytes, base64 on the wire). Observed properties of a captured token:
  * reusable for many requests (accepted >= 32 days after capture), concurrently;
  * not bound to the request content nor to the machine that sends it.
So the simplest provider is a static token. The token is refreshed only when the server
rejects it (gRPC 7 PERMISSION_DENIED / 16 UNAUTHENTICATED -> AuthError).

Three providers:
  * StaticToken           -- a fixed token (string, file or environment variable);
  * CachedToken           -- wraps any token source, caches it, re-fetches it only after AuthError;
  * MescalToken           -- generates tokens in pure Python with no Apple device: full live
                             Mescal handshake (GetCertificate/CreateSession) + offline K=F(big2),
                             blob_a and signature (appletrans._auth + appletrans._mescal).
"""
import asyncio
import base64
import inspect
import os
from typing import Awaitable, Callable, Optional, Union

from appletrans import urls
from appletrans.constants import DEFAULT_USER_AGENT
from appletrans.models import AuthError

ENV_TOKEN = 'APPLE_TRANSLATE_TOKEN'            # base64 token, or a path to a file containing it
ENV_TOKEN_FILE = 'APPLE_TRANSLATE_TOKEN_FILE'  # path to a file containing the base64 token


def _check_b64(token: str) -> str:
    token = token.strip()
    try:
        raw = base64.b64decode(token, validate=True)
    except Exception:
        raise AuthError('token is not valid base64')
    if not raw:
        raise AuthError('empty token')
    return token


def read_token_file(path: str) -> str:
    with open(path, 'r', encoding='ascii') as fh:
        return _check_b64(fh.read())


class TokenProvider:
    """Interface: `await get()` returns the base64 token; `await invalidate()` is called by the
    client when the server rejected that token. `refreshable` tells the client whether a retry
    after invalidate() can yield a different token."""

    refreshable = False

    async def get(self) -> str:  # pragma: nocover - interface
        raise NotImplementedError

    async def invalidate(self, token: str) -> None:
        return None


class StaticToken(TokenProvider):
    """A fixed base64 token."""

    def __init__(self, token_b64: str):
        self._token = _check_b64(token_b64)

    @classmethod
    def from_file(cls, path: str) -> 'StaticToken':
        return cls(read_token_file(path))

    @classmethod
    def from_env(cls, name: str = ENV_TOKEN) -> 'StaticToken':
        value = os.environ.get(name)
        if not value:
            raise AuthError('environment variable {} is not set'.format(name))
        if os.path.isfile(value):
            return cls.from_file(value)
        return cls(value)

    async def get(self) -> str:
        return self._token


TokenSource = Union[TokenProvider, Callable[[], Union[str, Awaitable[str]]]]


class CachedToken(TokenProvider):
    """Caches the token returned by `source` (a TokenProvider or a sync/async callable returning
    base64) and asks `source` again only after the server rejected the cached one."""

    refreshable = True

    def __init__(self, source: TokenSource):
        self._source = source
        self._token = None  # type: Optional[str]
        self._lock_obj = None  # created lazily inside the running loop (Python 3.8/3.9)

    @property
    def _lock(self) -> asyncio.Lock:
        if self._lock_obj is None:
            self._lock_obj = asyncio.Lock()
        return self._lock_obj

    async def _fetch(self) -> str:
        if isinstance(self._source, TokenProvider):
            return await self._source.get()
        value = self._source()
        if inspect.isawaitable(value):
            value = await value
        return _check_b64(value)

    async def get(self) -> str:
        async with self._lock:
            if self._token is None:
                self._token = await self._fetch()
            return self._token

    async def invalidate(self, token: str) -> None:
        async with self._lock:
            if self._token == token:
                self._token = None
            if isinstance(self._source, TokenProvider):
                await self._source.invalidate(token)


class MescalToken(TokenProvider):
    """Generate `siri-absinthe-token-bin` tokens in pure Python, no Apple device, no emulation.

    Default (stateless) mode: each ``get()`` runs the full Mescal handshake live --
    GetCertificate -> build_handshake_request (``os.urandom``) -> CreateSession -> complete
    (K = F(big2)) -> blob_a -> sign -- through :mod:`appletrans._auth` and :mod:`appletrans._mescal`,
    and returns a fresh base64 token.

    Offline mode: pass ``session_state`` (dict(key, blob_a, blob_b, c, field_u32), e.g. from
    ``appletrans._mescal.session_state_from_token(token_bytes, key)``) to only re-sign a known
    session with a new nonce, without any network call.

    :param user_agent: UA for the AuthSession calls (defaults to the library UA).
    :param service_url: base URL of the service (defaults to the production ring).
    :param proxy/ssl/timeout: as for :class:`appletrans.Translator`, for the handshake client.
    :param http_client: reuse an existing ``httpx.AsyncClient`` instead of creating one.
    """

    refreshable = True

    def __init__(self, session_state: Optional[dict] = None, *, user_agent: str = DEFAULT_USER_AGENT,
                 service_url: str = urls.BASE, proxy: Optional[str] = None, ssl=True,
                 timeout: float = 60.0, http_client=None):
        self.session_state = session_state
        self.user_agent = user_agent
        self.service_url = service_url
        self.proxy = proxy
        self.ssl = ssl
        self.timeout = timeout
        self._client = http_client

    def _new_client(self):
        import httpx
        kwargs = dict(http2=True, timeout=self.timeout, verify=self.ssl)
        if self.proxy:
            try:
                return httpx.AsyncClient(proxy=self.proxy, **kwargs)      # httpx >= 0.26
            except TypeError:  # pragma: nocover
                return httpx.AsyncClient(proxies=self.proxy, **kwargs)    # httpx < 0.26
        return httpx.AsyncClient(**kwargs)

    async def get(self) -> str:
        from appletrans import _mescal as mescal
        if self.session_state is not None:
            # offline: re-sign a known session (new nonce), no network
            raw = mescal.sign(dict(self.session_state))
            return base64.b64encode(raw).decode('ascii')
        from appletrans import _auth
        client = self._client
        own = client is None
        if own:
            client = self._new_client()
        try:
            cert = await _auth.get_certificate(client, self.user_agent, self.service_url)
            req, state = mescal.build_handshake_request(cert)
            session_info = await _auth.create_session(client, req, self.user_agent, self.service_url)
            raw = mescal.build_token_from_session(state, session_info)
            return base64.b64encode(raw).decode('ascii')
        finally:
            if own:
                await client.aclose()


def default_provider() -> Optional[TokenProvider]:
    """Token from the environment: APPLE_TRANSLATE_TOKEN (base64 or file path), then
    APPLE_TRANSLATE_TOKEN_FILE. Returns None when nothing is configured."""
    if os.environ.get(ENV_TOKEN):
        return CachedToken(StaticToken.from_env(ENV_TOKEN))
    path = os.environ.get(ENV_TOKEN_FILE)
    if path:
        return CachedToken(StaticToken.from_file(path))
    return None


def as_provider(token) -> Optional[TokenProvider]:
    """Accepts a TokenProvider, a base64 string, a path to a token file, a callable, or None."""
    if token is None:
        return default_provider()
    if isinstance(token, TokenProvider):
        return token
    if callable(token):
        return CachedToken(token)
    if isinstance(token, (bytes, bytearray)):
        return StaticToken(base64.b64encode(bytes(token)).decode('ascii'))
    if isinstance(token, str):
        if os.path.isfile(token):
            return StaticToken.from_file(token)
        return StaticToken(token)
    raise TypeError('unsupported token type: {!r}'.format(type(token)))
