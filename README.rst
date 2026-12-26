appletrans
==========

Asynchronous Python client for Apple's online translation service (``Blazar`` RPC used by the
Translate app). Pure Python, any OS, one dependency: ``httpx[http2]``. Architecture and API
modelled on `UnBonWhisky/googletrans <https://github.com/UnBonWhisky/googletrans>`_.

Usage
-----

.. code-block:: python

    import asyncio
    from appletrans import Translator

    async def main():
        async with Translator(token="token.txt") as t:
            r = await t.translate("Bonjour le monde", dest="de_DE", src="fr_FR")
            print(r.text)  # Hallo Welt

            # omit src (or src="auto") to detect the language on-device, then translate
            r = await t.translate("Bonjour le monde", dest="de")
            print(r.text, r.src)  # Hallo Welt fr_FR

            # detect only (offline, no token, no network)
            d = await t.detect("こんにちは")
            print(d.lang, d.confidence)  # ja 0.99...

    asyncio.run(main())

Apple's service has no auto-detection, so appletrans detects the source on-device
(``detect()`` / ``src="auto"``): a byte-faithful pure-Python port of Apple's
``NLLanguageRecognizer``. Its ~1 MB of model data is downloaded from this project's GitHub
release at install time and verified by SHA-256 (fetch manually with
``python -m appletrans._langid_fetch``). A ``siri-absinthe-token-bin`` token must be provided
for translation (``token=`` or the ``APPLE_TRANSLATE_TOKEN`` environment variable); a captured
token is reusable. Offline token generation is in progress (``appletrans._mescal``). See
README.md for details.

License
-------

MIT. Not affiliated with Apple.
