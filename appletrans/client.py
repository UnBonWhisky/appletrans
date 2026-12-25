# -*- coding: utf-8 -*-
"""
A Translation module.

You can translate text using this module (Apple Translate online service, Blazar RPC).
"""
import asyncio
import uuid
from typing import List, Optional, Sequence, Tuple, Union

import httpx

from appletrans import schema, urls, utils
from appletrans.constants import (
    APP_ID, DEFAULT_AUTH_VERSION, DEFAULT_DEVICE_LOCALE, DEFAULT_RAISE_EXCEPTION, DEFAULT_TASK,
    DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, RETURN_CODE_SUCCESS, RETURN_CODE_UNSUPPORTED,
)
from appletrans.models import (AuthError, Detected, RateLimitError, TranslateError, Translated,
                               TranslatedPart)
from appletrans.token import TokenProvider, as_provider

# On-device language identification (Apple's own model, byte-faithful pure-Python port).
# Imported lazily so a normal `import appletrans` / explicit-source translate never loads the
# model files nor runs the libm self-check in appletrans._langid.
_LANGID = None


def _langid_identifier():
    global _LANGID
    if _LANGID is None:
        from appletrans import _langid
        _LANGID = _langid.LanguageIdentifier()
    return _LANGID


class Translator:
    """Apple Translate (Blazar BatchTranslation) API implementation class

    :param token: the `siri-absinthe-token-bin` source: a :class:`appletrans.token.TokenProvider`,
                  a base64 string, a path to a file containing it, a callable returning it, or
                  ``None`` to read ``APPLE_TRANSLATE_TOKEN`` / ``APPLE_TRANSLATE_TOKEN_FILE``.
    :param user_agent: the User-Agent header to send when making requests.
    :param proxy: proxy URL, e.g. ``http://foo.bar:3128`` or ``socks5://foo.bar:1080``
                  (socks needs ``pip install httpx[socks]``).
    :param timeout: timeout in seconds (or an :class:`httpx.Timeout`).
    :param ssl: verify TLS certificates (or an :class:`ssl.SSLContext`).
    :param device_locale: locale sent in ``x-sequoia-client``.
    :param strict_languages: when False, well-formed locales outside :data:`LANGUAGES`
                             are sent as-is and the server decides.
    :param raise_exception: when False, a failed translation returns a :class:`Translated`
                            whose ``text`` is ``None`` and ``extra_data['error']`` holds the error.
    """

    def __init__(self, token=None, user_agent: str = DEFAULT_USER_AGENT,
                 proxy: Optional[str] = None,
                 timeout: Union[float, httpx.Timeout, None] = DEFAULT_TIMEOUT,
                 ssl=True,
                 service_url: str = urls.BASE,
                 device_locale: str = DEFAULT_DEVICE_LOCALE,
                 task: str = DEFAULT_TASK,
                 auth_version: int = DEFAULT_AUTH_VERSION,
                 strict_languages: bool = True,
                 raise_exception: bool = DEFAULT_RAISE_EXCEPTION,
                 http_client: Optional[httpx.AsyncClient] = None):
        self.token_provider = as_provider(token)  # type: Optional[TokenProvider]
        self.user_agent = user_agent
        self.proxy = proxy
        self.timeout = timeout if isinstance(timeout, httpx.Timeout) else httpx.Timeout(
            timeout, connect=15.0 if timeout is None else min(15.0, timeout))
        self.ssl = ssl
        self.service_url = service_url.rstrip('/')
        self.device_locale = device_locale
        self.task = task
        self.auth_version = auth_version
        self.strict_languages = strict_languages
        self.raise_exception = raise_exception
        self.session_id = str(uuid.uuid4()).upper()
        self._counter = 0
        self._client = http_client
        self._owns_client = http_client is None
        self._lock_obj = None  # created lazily inside the running loop (Python 3.8/3.9)

    @property
    def _lock(self) -> asyncio.Lock:
        if self._lock_obj is None:
            self._lock_obj = asyncio.Lock()
        return self._lock_obj

    # ------------------------------------------------------------------ session management
    def _new_client(self) -> httpx.AsyncClient:
        kwargs = dict(http2=True, timeout=self.timeout, verify=self.ssl)
        if self.proxy:
            try:
                return httpx.AsyncClient(proxy=self.proxy, **kwargs)      # httpx >= 0.26
            except TypeError:  # pragma: nocover
                return httpx.AsyncClient(proxies=self.proxy, **kwargs)    # httpx < 0.26
        return httpx.AsyncClient(**kwargs)

    async def _get_client(self) -> httpx.AsyncClient:
        async with self._lock:
            if self._client is None or self._client.is_closed:
                self._client = self._new_client()
                self._owns_client = True
            return self._client

    async def close(self):
        """Close the underlying HTTP/2 connection pool."""
        async with self._lock:
            client, self._client = self._client, None
            if client is not None and self._owns_client and not client.is_closed:
                await client.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

    async def change_proxy(self, proxy: Optional[str] = None):
        """Switch proxy (or remove it with ``None``); the connection pool is recreated."""
        await self.close()
        self.proxy = proxy

    # ------------------------------------------------------------------ helpers
    def _normalize_lang(self, lang, kind):
        return utils.normalize_lang(lang, kind, strict=self.strict_languages)

    def _next_request_id(self) -> str:
        # -[_LTOnlineTranslationEngine _createOrUpdateBatchTranslationRequest...]: "%@/%08zd"
        rid = '{}/{:08d}'.format(self.session_id, self._counter)
        self._counter += 1
        return rid

    def _headers(self, token: Optional[str]) -> dict:
        # exactly the headers set by -[OspreyRequest grpcRequestWithBaseURL:]
        h = {
            'content-type': 'application/grpc',
            'grpc-timeout': '60S',
            'te': 'trailers',
            'siri-osprey': '1',
            'user-agent': self.user_agent,
            'grpc-accept-encoding': 'gzip,identity',
            'accept-encoding': 'gzip,identity',
            'grpc-encoding': 'gzip',
            'x-sequoia-client': '{}; {}'.format(APP_ID, self.device_locale),
            'siri-osprey-trace-id': str(uuid.uuid4()).upper(),
        }
        if token is None:
            raise AuthError('no token: pass Translator(token=...) or set APPLE_TRANSLATE_TOKEN')
        h['siri-absinthe-token-bin'] = token
        h['siri-device-auth-version'] = str(self.auth_version)
        return h

    async def _call_once(self, body: bytes, token: Optional[str]) -> list:
        client = await self._get_client()
        headers = self._headers(token)
        msgs, buf = [], b''
        async with client.stream('POST', self.service_url + urls.BATCH_TRANSLATION,
                                 headers=headers, content=utils.grpc_frame(body)) as r:
            async for chunk in r.aiter_bytes():
                buf += chunk
                frames, buf = utils.grpc_unframe(buf)
                msgs.extend(schema.parse_streaming_response(f) for f in frames)
            # grpc-status arrives in the headers for "trailers-only" error replies
            status = r.headers.get('grpc-status')
            gmsg = r.headers.get('grpc-message', '')
            if r.status_code == 429:
                raise RateLimitError(grpc_status=status)
            if r.status_code != 200:
                raise TranslateError('HTTP {}'.format(r.status_code))
        if status not in (None, '0'):
            err = 'gRPC status {}: {}'.format(status, gmsg)
            if status in ('7', '16'):  # PERMISSION_DENIED / UNAUTHENTICATED
                raise AuthError(err + ' -- token rejected or expired', grpc_status=status)
            if status == '8':  # RESOURCE_EXHAUSTED
                raise RateLimitError(err, grpc_status=status)
            raise TranslateError(err, grpc_status=status)
        return msgs

    async def _call(self, body: bytes) -> list:
        provider = self.token_provider
        token = await provider.get() if provider is not None else None
        try:
            return await self._call_once(body, token)
        except AuthError:
            # refresh only on rejection, and only if the provider can yield another token
            if provider is None or not provider.refreshable:
                raise
            await provider.invalidate(token)
            return await self._call_once(body, await provider.get())

    async def _batch(self, texts: Sequence[str], dest: str, src: str) -> List[Translated]:
        """One BatchTranslation request for all texts (one Paragraph per line)."""
        paragraphs = []  # type: List[Tuple[str, str]]
        layout = []      # per text: list of paragraph ids
        for i, text in enumerate(texts):
            ids = []
            for j, line in enumerate(utils.split_paragraphs(text)):
                pid = '{}.{}'.format(i, j) if len(texts) > 1 else str(j)
                paragraphs.append((pid, line))
                ids.append(pid)
            layout.append(ids)
        body = schema.build_batch_translation_request(
            request_id=self._next_request_id(), task=self.task,
            source_language=src, target_language=dest, paragraphs=paragraphs,
            app_id=APP_ID, session_id=self.session_id, disable_payload_logging=True)
        msgs = await self._call(body)

        by_pid, errors, final = {}, {}, None
        for m in msgs:
            if isinstance(m, schema.BatchTranslationResponse):
                if m.return_code == RETURN_CODE_SUCCESS:
                    by_pid[m.paragraph_id] = m
                else:
                    errors[m.paragraph_id] = m
            elif isinstance(m, schema.FinalResponse):
                final = m
        if not by_pid:
            if errors:
                e = next(iter(errors.values()))
                hint = ''
                if e.return_code == RETURN_CODE_UNSUPPORTED:
                    hint = ' (unsupported language pair {} -> {}?)'.format(src, dest)
                raise TranslateError('return_code {}: {}{}'.format(e.return_code, e.return_string,
                                                                     hint),
                                     return_code=e.return_code)
            raise TranslateError('no translation in reply ({} message(s))'.format(len(msgs)))

        results = []
        for text, ids in zip(texts, layout):
            out, rom, parts, errs = [], [], [], []
            for pid in ids:
                m = by_pid.get(pid)
                out.append((m.translated_text or '') if m else '')
                rom.append((m.translated_text_romanized or '') if m else '')
                if m is None and pid in errors:
                    errs.append('{}: {}'.format(errors[pid].return_code, errors[pid].return_string))
                if m:
                    for s in m.sentences:
                        parts.append(TranslatedPart(
                            s.engine_input, [p.translation_phrase for p in s.n_best],
                            s.alternative_descriptions))
            romanization = '\n'.join(rom).strip() or None
            translated = '\n'.join(out)
            extra = {'paragraph_errors': errs,
                     'final': (final.return_code, final.return_str) if final else None}
            results.append(Translated(src=src, dest=dest, origin=text, text=translated,
                                      romanization=romanization, parts=parts,
                                      extra_data=extra, response=msgs))
        return results

    # ------------------------------------------------------------------ public API
    async def translate(self, text, dest='en_US', src=None, **kwargs):
        """Translate text from source language to destination language

        :param text: the source text, or a list/tuple of texts (sent in ONE batch request).
        :param dest: destination language: Apple locale (``de_DE``), short code (``de``)
                     or name (``german``).
        :param src: source language (``de_DE`` / ``de`` / ``german``). ``None`` (default) or
                    ``"auto"`` detects it on-device with Apple's own model (pure Python, offline,
                    byte-faithful); the server has no auto-detection (it answers ``auto`` with 1304).
                    Each text's detection is reported in ``Translated.extra_data['detected']``.
        :rtype: Translated, or a list of Translated when a list is passed

        Basic usage:
            >>> async with Translator() as t:
            ...     r = await t.translate('Bonjour le monde', dest='de_DE', src='fr_FR')
            >>> r.text
            'Hallo Welt'
        """
        dest = self._normalize_lang(dest, 'destination')
        single = isinstance(text, str)
        texts = [text] if single else list(text)
        if not texts:
            return []

        auto = src is None or (isinstance(src, str) and src.strip().lower() in ('', 'auto'))
        if auto:
            results = await self._translate_auto(texts, dest)
            return results[0] if single else results

        src = self._normalize_lang(src, 'source')
        try:
            results = await self._batch(texts, dest, src)
        except (TranslateError, httpx.HTTPError) as e:
            if self.raise_exception:
                raise
            results = [Translated(src=src, dest=dest, origin=t, text=None,
                                  extra_data={'error': repr(e)}) for t in texts]
        return results[0] if single else results

    async def _translate_auto(self, texts, dest) -> List[Translated]:
        """Detect each text's source language on-device, then translate, batching texts that
        share a detected source. Detection is attached to ``extra_data['detected']``."""
        dets = await self.detect(texts)
        if isinstance(dets, Detected):
            dets = [dets]
        srcs = [self._resolve_detected(d) for d in dets]
        results = [None] * len(texts)  # type: List[Optional[Translated]]

        groups = {}  # resolved src -> list of indices (preserves batching for same-language texts)
        for i, s in enumerate(srcs):
            groups.setdefault(s, []).append(i)

        async def do_group(s, idxs):
            try:
                part = await self._batch([texts[i] for i in idxs], dest, s)
                err = None
            except (TranslateError, httpx.HTTPError) as e:
                if self.raise_exception:
                    raise
                part, err = None, e
            for k, i in enumerate(idxs):
                det = {'lang': dets[i].lang, 'confidence': dets[i].confidence}
                if part is not None:
                    part[k].extra_data['detected'] = det
                    results[i] = part[k]
                else:
                    results[i] = Translated(src=s, dest=dest, origin=texts[i], text=None,
                                            extra_data={'error': repr(err), 'detected': det})

        await asyncio.gather(*(do_group(s, idxs) for s, idxs in groups.items()))
        return results

    def _resolve_detected(self, d: Detected) -> str:
        """Map a detected language (Apple code, e.g. ``fr`` / ``zh-Hans``) to a translate locale."""
        if d.lang is None:
            raise TranslateError('could not detect the source language of the text')
        try:
            return utils.normalize_lang(d.lang, 'source', strict=False)
        except ValueError:
            raise TranslateError(
                'detected source language {!r} is not supported by Apple Translate'.format(d.lang),
                return_code=RETURN_CODE_UNSUPPORTED)

    async def translate_many(self, texts, dest='en_US', src=None, concurrency: int = 8):
        """Translate many texts with several concurrent requests (multiplexed on one HTTP/2
        connection). Each element of ``texts`` may itself be a list (one batch request)."""
        sem = asyncio.Semaphore(concurrency)

        async def one(t):
            async with sem:
                return await self.translate(t, dest=dest, src=src)
        return await asyncio.gather(*(one(t) for t in texts))

    async def detect(self, text):
        """Detect the language of ``text`` on-device, with Apple's own model.

        This is a byte-faithful pure-Python port of Apple's ``NLLanguageRecognizer`` (a Unicode
        script detector followed by a small quantized neural net per script group) -- the same
        detection Apple's Translate app runs locally before calling the service. It is fully
        offline: no network, no token, works on any OS.

        :param text: a string, or a list/tuple of strings.
        :rtype: :class:`appletrans.models.Detected` (``lang`` is Apple's language code, e.g.
                ``fr`` or ``zh-Hans``; ``confidence`` is Apple's probability), or a list of them
                when a list is passed.
        """
        single = isinstance(text, str)
        texts = [text] if single else list(text)
        ident = _langid_identifier()

        def _run():
            return [ident.detect(t) for t in texts]

        loop = asyncio.get_running_loop()
        pairs = await loop.run_in_executor(None, _run)  # to_thread is 3.9+; this works on 3.7+
        results = [Detected(lang=lang, confidence=conf) for lang, conf in pairs]
        return results[0] if single else results
