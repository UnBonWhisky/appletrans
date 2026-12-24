#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Command-line interface for Apple Translator."""
import argparse
import asyncio
import json
import sys

from appletrans import Translator
from appletrans.models import AuthError, TranslateError


async def async_main(argv=None):
    """Async main function for translation."""
    parser = argparse.ArgumentParser(
        description='Python Apple Translator as a command-line tool')
    parser.add_argument('text', help='The text you want to translate.')
    parser.add_argument('-d', '--dest', default='en_US',
                        help='The destination language (Default: en_US)')
    parser.add_argument('-s', '--src', required=True,
                        help='The source language (required, no auto-detection)')
    parser.add_argument('-t', '--token', default=None,
                        help='base64 token or token file (default: $APPLE_TRANSLATE_TOKEN)')
    parser.add_argument('--proxy', default=None)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    async with Translator(token=args.token, proxy=args.proxy) as translator:
        try:
            result = await translator.translate(args.text, dest=args.dest, src=args.src)
        except AuthError as e:
            print('AUTH:', e, file=sys.stderr)
            return 2
        except (TranslateError, ValueError) as e:
            print('ERROR:', e, file=sys.stderr)
            return 1
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False))
        return 0
    print(u"""
[{src}] {original}
    ->
[{dest}] {text}
[pron.] {pronunciation}
    """.strip().format(src=result.src, dest=result.dest, original=result.origin,
                       text=result.text, pronunciation=result.pronunciation))
    return 0


def main():
    """Entry point for the appletrans command."""
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:  # pragma: nocover
        pass
    sys.exit(asyncio.run(async_main()))


if __name__ == '__main__':
    main()
