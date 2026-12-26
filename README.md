# appletrans

Asynchronous Python client for Apple's online translation service (the `Blazar` RPC used by
the Translate app on iOS 27 / macOS). Pure Python, any OS, one dependency: `httpx[http2]`.

The architecture and public API follow
[UnBonWhisky/googletrans](https://github.com/UnBonWhisky/googletrans) (`Translator`,
`Translated`, `LANGUAGES`, `LANGCODES`, async `translate`, `close`, `async with`), so
switching from one to the other is mostly a matter of language codes.

## Installation

```shell
pip install git+https://github.com/UnBonWhisky/appletrans.git
# SOCKS proxies: pip install "appletrans[socks]"
```

## Usage

```py
import asyncio
from appletrans import Translator

async def main():
    async with Translator(token="token.txt") as t:   # or APPLE_TRANSLATE_TOKEN in the env
        r = await t.translate("Bonjour le monde", dest="de_DE", src="fr_FR")
        print(r.text)                 # Hallo Welt

        r = await t.translate("Good morning", dest="ja", src="en")
        print(r.text, r.romanization) # おはようございます ohayou gozaimasu

        # a list is sent as ONE batch request
        rs = await t.translate(["Je fais un test", "Merci"], dest="german", src="french")
        print([x.text for x in rs])   # ['Ich mache einen Test', 'Danke']

        # don't know the source? omit src (or pass src="auto") to detect it on-device
        r = await t.translate("Bonjour le monde", dest="de")
        print(r.text, r.src, r.extra_data["detected"])
        # Hallo Welt fr_FR {'lang': 'fr', 'confidence': 0.9998}

        # detect without translating (fully offline, no token, no network)
        d = await t.detect("Это предложение на русском языке")
        print(d.lang, d.confidence)   # ru 0.99...
        ds = await t.detect(["Hello world", "Bonjour le monde", "こんにちは"])
        print([x.lang for x in ds])   # ['en', 'fr', 'ja']

        # many requests multiplexed on one HTTP/2 connection
        rs = await t.translate_many(["un", "deux", "trois"], dest="en", src="fr")

asyncio.run(main())
```

With auto-detection a mixed-language list is split by detected language and still sent as the
minimum number of batch requests; each result carries its detected source in
`extra_data["detected"]`.

Command line:

```shell
export APPLE_TRANSLATE_TOKEN=/path/to/token.txt
appletrans "Bonjour le monde" -s fr -d ko
```

### Languages

`LANGUAGES` holds the 21 locales of the device configuration `mt_app.online.plist`
(`ar_AE de_DE en_GB en_US es_ES fr_FR hi_IN id_ID it_IT ja_JP ko_KR nl_NL pl_PL pt_BR ru_RU
th_TH tr_TR uk_UA vi_VN zh_CN zh_TW`); every ordered pair is offered except
`en_US<->en_GB` and `zh_CN<->zh_TW`. Codes are normalised like googletrans does:
`fr`, `FR`, `fr-fr`, `french` all become `fr_FR`. Pass `strict_languages=False` to send other
well-formed locales and let the server decide.

Apple's service itself has no auto-detection (`auto`, empty and `und` sources are answered with
return code 1304). appletrans fills the gap **on-device**: when `src` is omitted or `"auto"`, it
identifies the language locally first, then translates with that source. A detected language that
Apple does not offer raises `TranslateError` before any request is sent.

### Language detection

`detect(text)` returns `Detected(lang, confidence)` (or a list, for a list of texts). It is a
byte-faithful pure-Python port of Apple's on-device `NLLanguageRecognizer`: Unicode script
detection followed by a small per-script quantized neural net. It runs fully offline — no token,
no network — and reproduces Apple's probabilities bit-for-bit on the reference build.

`lang` is a plain language code (`fr`, `ru`, `ja`, ...), not a locale, and the set is wider than
the 21 translation locales. Pass the result straight to `translate(src=...)`, or just use
`src="auto"` to let `translate()` do it for you.

The ~1 MB of trained model data is **not** bundled in the package. It is downloaded once from
this project's GitHub release at install time and verified by SHA-256, with a lazy first-use
fallback for wheel installs that skip the setup step. Fetch it manually with
`python -m appletrans._langid_fetch` (or the `appletrans-fetch-langid` command), and point
`APPLETRANS_LANGID_BASE_URL` at a mirror if you host the files yourself.

### Result object

`Translated(src, dest, origin, text, pronunciation, romanization, parts, tts_audio, extra_data)`.
`pronunciation` is the romanization when Apple returns one, else the translated text (the
googletrans convention). `parts` holds per-sentence n-best alternatives. `tts_audio` is always
`None` for now: speech is only returned by the `SpeechTranslation` RPC, whose request carries a
session binding that cannot be forged yet.

## About the token

Every request carries a `siri-absinthe-token-bin` header: a Mescal device-attestation token
(~379 bytes, base64). Observed so far:

* a captured token is **reusable**: many requests, concurrently, for weeks (accepted 32 days
  after capture), from a machine other than the device it was captured on;
* it is refreshed only when the server rejects it (gRPC 7/16 -> `AuthError`).

`appletrans.token` provides pluggable sources:

| Provider | Use |
|---|---|
| `StaticToken(b64)`, `StaticToken.from_file(path)`, `StaticToken.from_env()` | a captured token |
| `CachedToken(source)` | caches any source (provider or sync/async callable) and re-fetches only after `AuthError` |
| `MescalToken(session_state)` | offline signing through `appletrans._mescal.generate_token` |

No token ships with this library: bring your own (`Translator(token=...)` or the environment
variables `APPLE_TRANSLATE_TOKEN` / `APPLE_TRANSLATE_TOKEN_FILE`).

**Offline generation is work in progress.** `appletrans/_mescal.py` (pure Python) can already
sign a fresh token when given a session state (session AES key + the constant fields of a token
of that session). Generating a session from scratch needs the Mescal handshake, which is not
ported yet: `MescalToken()` without a state raises `NotImplementedError`.

## Tests

```shell
pytest                      # offline tests (real captured replies, mock transport)
pytest --live               # + real request (needs APPLE_TRANSLATE_TOKEN)
```

## License

MIT. Architecture credit: [UnBonWhisky/googletrans](https://github.com/UnBonWhisky/googletrans)
(itself a fork of [ssut/py-googletrans](https://github.com/ssut/py-googletrans)).
This project is not affiliated with Apple.
