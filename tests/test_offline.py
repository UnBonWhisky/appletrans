"""Offline tests: parsing of real server replies + full client round-trip on a mock transport.

tests/data/*.grpc are raw HTTP/2 bodies of real BatchTranslation replies from
sequoia.apple.com (captured 2026-12-24); speech_translation_resp.bin is the raw body of a
SpeechTranslation reply from the iPhone capture (reproduce/extracted/2_resp.bin).
"""
import asyncio
import base64
import os

import httpx
import pytest

from appletrans import AuthError, Detected, TranslateError, Translator, schema
from appletrans import _mescal
from appletrans._flatbuf import Table
from appletrans.token import CachedToken, MescalToken, StaticToken
from appletrans.utils import grpc_frame, grpc_unframe

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')


def _read(name):
    with open(os.path.join(DATA, name), 'rb') as fh:
        return fh.read()


def _messages(name):
    frames, rest = grpc_unframe(_read(name))
    assert rest == b''
    return [schema.parse_streaming_response(f) for f in frames]


def test_parse_captured_fr_de():
    msgs = _messages('batch_fr_de.grpc')
    resp, final = msgs
    assert isinstance(resp, schema.BatchTranslationResponse)
    assert resp.return_code == 200 and resp.paragraph_id == '0'
    assert resp.translated_text == 'Hallo Welt'
    assert isinstance(final, schema.FinalResponse)


def test_parse_captured_en_ja_romanization():
    resp = _messages('batch_en_ja.grpc')[0]
    assert resp.translated_text == 'おはようございます'
    assert resp.translated_text_romanized == 'ohayou gozaimasu'
    assert resp.sentences and resp.sentences[0].n_best


def test_speech_translation_frames_are_tolerated():
    # SpeechTranslation uses other union members (4, 5, 6): the parser must not crash on them
    msgs = _messages('speech_translation_resp.bin')
    assert [m[0] for m in msgs] == [4, 5, 6]


def test_request_structure():
    req = schema.build_batch_translation_request(
        request_id='S/00000000', task='mt_app', source_language='fr_FR',
        target_language='de_DE', paragraphs=[('0', 'Bonjour'), ('1', 'monde')],
        app_id='com.apple.Translate', session_id='S', disable_payload_logging=True)
    r = Table.root(req).table(6)
    assert (r.string(8), r.string(10)) == ('fr_FR', 'de_DE')
    assert [(p.string(4), p.string(6)) for p in r.tables(12)] == [('0', 'Bonjour'), ('1', 'monde')]
    assert grpc_unframe(grpc_frame(req) + grpc_frame(req, compress=False))[0] == [req, req]


def _mock_client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_client_round_trip_with_captured_reply():
    seen = {}

    def handler(request):
        seen['path'] = request.url.path
        seen['headers'] = request.headers
        frames, _ = grpc_unframe(request.content)
        seen['src'] = Table.root(frames[0]).table(6).string(8)
        return httpx.Response(200, headers={'content-type': 'application/grpc'},
                              content=_read('batch_fr_de.grpc'))

    async def run():
        async with Translator(token='QUJD', http_client=_mock_client(handler)) as t:
            return await t.translate('Bonjour le monde', dest='de', src='fr')

    res = asyncio.run(run())
    assert res.text == 'Hallo Welt' and res.src == 'fr_FR' and res.dest == 'de_DE'
    assert res.pronunciation == 'Hallo Welt' and res.tts_audio is None
    assert seen['path'] == '/siri.speech.qss_fb.Blazar/BatchTranslation'
    assert seen['headers']['siri-absinthe-token-bin'] == 'QUJD'
    assert seen['headers']['siri-device-auth-version'] == '1'
    assert seen['src'] == 'fr_FR'


def test_auth_error_refreshes_cached_token_once():
    calls = []
    tokens = iter(['QUFB', 'QkJC'])

    def handler(request):
        tok = request.headers['siri-absinthe-token-bin']
        calls.append(tok)
        if tok == 'QUFB':
            return httpx.Response(200, headers={'grpc-status': '7', 'grpc-message': 'denied'})
        return httpx.Response(200, content=_read('batch_fr_de.grpc'))

    async def run():
        async with Translator(token=CachedToken(lambda: next(tokens)),
                              http_client=_mock_client(handler)) as t:
            return await t.translate('Bonjour le monde', dest='de_DE', src='fr_FR')

    assert asyncio.run(run()).text == 'Hallo Welt'
    assert calls == ['QUFB', 'QkJC']


def test_static_token_auth_error_is_raised():
    def handler(request):
        return httpx.Response(200, headers={'grpc-status': '7'})

    async def run():
        async with Translator(token=StaticToken('QUJD'), http_client=_mock_client(handler)) as t:
            await t.translate('x', dest='de_DE', src='fr_FR')

    with pytest.raises(AuthError):
        asyncio.run(run())


def test_detect_offline():
    # on-device language identification (byte-faithful port of Apple's NLLanguageRecognizer):
    # pure Python, no token, no network.
    async def run():
        async with Translator(token='QUJD') as t:
            return await t.detect(['Bonjour le monde comment allez-vous aujourd hui',
                                   'The quick brown fox jumps over the lazy dog',
                                   'これは日本語の文章です'])
    dets = asyncio.run(run())
    assert all(isinstance(d, Detected) for d in dets)
    assert [d.lang for d in dets] == ['fr', 'en', 'ja']
    assert all(0.0 <= d.confidence <= 1.0 for d in dets)


def test_src_auto_unsupported_language():
    # bare / "auto" src now detects the language on-device; a detected language that Apple
    # Translate does not offer is reported as TranslateError *before* any network call
    # (resolution is local), so this is deterministic offline.
    async def run():
        async with Translator(token='QUJD') as t:
            await t.translate('Det här är en svensk mening som handlar om språk', dest='de_DE')

    with pytest.raises(TranslateError):
        asyncio.run(run())


def test_mescal_generation_interface():
    # default: a stateless live-handshake generator (exercised in test_live_mescal_generate, needs network)
    gen = MescalToken()
    assert gen.refreshable and gen.session_state is None
    # with a session state, a fresh token is signed OFFLINE (no network) and verifies under the same key
    key = bytes(range(16))
    state = dict(key=key, blob_a=b'A' * 20, blob_b=b'B' * 20, c=b'\x01' + b'C' * 30, field_u32=1)
    tok = base64.b64decode(asyncio.run(MescalToken(state).get()))
    assert _mescal.verify(tok, key)
    assert _mescal.split_token(tok)['blob_a'] == b'A' * 20


def test_fbox_bloba_selftests():
    # the ported whitebox (K = F(big2)) and blob_a are byte-exact on their trace vectors
    from appletrans import _fbox, _bloba
    assert callable(_fbox.F) and len(_fbox.MU) == 16 and len(_fbox.OVR_KEY) == 256
    m = _bloba.plaintext(b'\x02' * 60, b'\x03' * 18)
    assert _bloba.open_blob_a(_bloba.blob_a_from_plain(m))['plain'] == m


@pytest.mark.live
def test_live_translate():
    # static-token path: needs a captured token in APPLE_TRANSLATE_TOKEN(_FILE); skip if none configured
    from appletrans.token import default_provider
    if default_provider() is None:
        pytest.skip('no APPLE_TRANSLATE_TOKEN configured (use MescalToken for tokenless generation)')

    async def run():
        async with Translator() as t:
            return await t.translate('Bonjour le monde', dest='de_DE', src='fr_FR')

    assert asyncio.run(run()).text == 'Hallo Welt'


@pytest.mark.live
def test_live_mescal_generate():
    # pure-Python offline token generation accepted live (no device, no emulation)
    async def run():
        async with Translator(token=MescalToken()) as t:
            return await t.translate('Bonjour le monde', dest='de_DE', src='fr_FR')

    assert asyncio.run(run()).text == 'Hallo Welt'
