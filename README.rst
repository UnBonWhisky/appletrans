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

    asyncio.run(main())

The source language is required (the service has no auto-detection). A
``siri-absinthe-token-bin`` token must be provided (``token=`` or the ``APPLE_TRANSLATE_TOKEN``
environment variable); a captured token is reusable. Offline token generation is in progress
(``appletrans._mescal``). See README.md for details.

License
-------

MIT. Not affiliated with Apple.
