# -*- coding: utf-8 -*-
from typing import Any, List, Optional


class Base:
    def __init__(self, response: Any = None):
        # raw decoded gRPC messages (list of appletrans.schema objects)
        self._response = response


class TranslatedPart:
    """One sentence of a translation, with Apple's n-best alternatives.

    :param text: engine input (source sentence)
    :param candidates: alternative translations (n-best), best first
    :param descriptions: alternative descriptions (gender disambiguation, ...)
    """

    def __init__(self, text: Optional[str], candidates: List[str],
                 descriptions: Optional[List[str]] = None):
        self.text = text
        self.candidates = candidates
        self.descriptions = descriptions or []

    def __str__(self):
        return self.text if self.text is not None else ''

    def __repr__(self):
        return 'TranslatedPart(text={!r}, candidates={!r})'.format(self.text, self.candidates)

    def to_dict(self):
        return {'text': self.text, 'candidates': self.candidates,
                'descriptions': self.descriptions}


class Translated(Base):
    """Translate result object

    :param src: source locale (e.g. ``fr_FR``)
    :param dest: destination locale (e.g. ``de_DE``)
    :param origin: original text
    :param text: translated text
    :param pronunciation: romanization of the translation when Apple provides one
                          (ja/zh/ko/ru/...), else the translated text (googletrans convention)
    :param romanization: raw romanization from Apple, ``None`` when absent
    :param parts: per-sentence alternatives
    :param tts_audio: synthesized speech; always ``None`` with the BatchTranslation RPC
                      (TTS is only returned by SpeechTranslation, whose request cannot be forged yet)
    """

    def __init__(self, src, dest, origin, text, pronunciation=None, romanization=None,
                 parts: Optional[List[TranslatedPart]] = None, tts_audio: Optional[bytes] = None,
                 extra_data=None, **kwargs):
        super().__init__(**kwargs)
        self.src = src
        self.dest = dest
        self.origin = origin
        self.text = text
        self.romanization = romanization
        self.pronunciation = pronunciation if pronunciation is not None else (romanization or text)
        self.parts = parts or []
        self.tts_audio = tts_audio
        self.extra_data = extra_data or {}

    def __str__(self):  # pragma: nocover
        return self.__unicode__()

    def __unicode__(self):  # pragma: nocover
        return (u'Translated(src={src}, dest={dest}, text={text}, pronunciation={pronunciation})'
                .format(src=self.src, dest=self.dest, text=self.text,
                        pronunciation=self.pronunciation))

    __repr__ = __unicode__

    def to_dict(self):
        return {
            'src': self.src,
            'dest': self.dest,
            'origin': self.origin,
            'text': self.text,
            'pronunciation': self.pronunciation,
            'romanization': self.romanization,
            'parts': [p.to_dict() for p in self.parts],
            'extra_data': self.extra_data,
        }


class Detected(Base):
    """Language detection result object

    :param lang: detected language
    :param confidence: the confidence of detection result (0.00 to 1.00)
    """

    def __init__(self, lang, confidence, **kwargs):
        super().__init__(**kwargs)
        self.lang = lang
        self.confidence = confidence

    def __str__(self):  # pragma: nocover
        return self.__unicode__()

    def __unicode__(self):  # pragma: nocover
        return u'Detected(lang={lang}, confidence={confidence})'.format(
            lang=self.lang, confidence=self.confidence)


class TranslateError(Exception):
    """The service answered with an error (gRPC status != 0, return_code != 200, ...)."""

    def __init__(self, message, return_code=None, grpc_status=None):
        self.message = message
        self.return_code = return_code
        self.grpc_status = grpc_status
        super().__init__(message)


class AuthError(TranslateError):
    """The `siri-absinthe-token-bin` token is missing, rejected or expired (gRPC 7 / 16)."""


class RateLimitError(TranslateError):
    def __init__(self, message="The connection to the server has been rate-limited.", **kwargs):
        super().__init__(message, **kwargs)
