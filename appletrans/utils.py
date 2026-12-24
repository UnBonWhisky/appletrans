# -*- coding: utf-8 -*-
"""Helpers: gRPC framing and language normalisation."""
import gzip
import re
import struct
from typing import List, Tuple

from appletrans.constants import LANGCODES, LANGUAGES_LOWER, SPECIAL_CASES

_LOCALE_RE = re.compile(r'^([a-z]{2,3})[_-]([a-z]{2,4})$')


def grpc_frame(payload: bytes, compress: bool = True) -> bytes:
    """[1 byte compressed flag][4 bytes BE length][message]; Osprey compresses by default."""
    if compress:
        payload = gzip.compress(payload)
    return bytes([1 if compress else 0]) + struct.pack('>I', len(payload)) + payload


def grpc_unframe(data: bytes) -> Tuple[List[bytes], bytes]:
    """Split a gRPC body into decoded messages; returns (messages, unconsumed tail)."""
    out, pos = [], 0
    while pos + 5 <= len(data):
        flag = data[pos]
        n = struct.unpack_from('>I', data, pos + 1)[0]
        msg = data[pos + 5:pos + 5 + n]
        if len(msg) < n:
            break
        if flag & 1:
            msg = gzip.decompress(msg)
        out.append(msg)
        pos += 5 + n
    return out, data[pos:]


def normalize_lang(lang, kind: str = 'destination', strict: bool = True) -> str:
    """Return the Apple locale (``xx_YY``) of a language, whatever the spelling.

    Accepts an Apple locale in any case/separator (``fr_FR``, ``fr-fr``), a short code
    (``fr``, ``zh-tw``) or a language name (``french``). With ``strict=False`` an unknown but
    well-formed locale (``sv_SE``) is passed through so the server decides.
    """
    try:
        key = lang.strip().lower()
    except AttributeError:
        raise ValueError('invalid {} language: {!r}'.format(kind, lang))
    key_us = key.replace('-', '_')
    if key_us in LANGUAGES_LOWER:
        return LANGUAGES_LOWER[key_us]
    if key in SPECIAL_CASES:
        return SPECIAL_CASES[key]
    if key in LANGCODES:
        return LANGCODES[key]
    if not strict:
        m = _LOCALE_RE.match(key)
        if m:
            return '{}_{}'.format(m.group(1), m.group(2).upper())
    raise ValueError('invalid {} language: {!r}'.format(kind, lang))


def split_paragraphs(text: str) -> List[str]:
    """The daemon sends one Paragraph per line."""
    return text.split('\n')
