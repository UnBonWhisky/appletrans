"""BatchTranslation FlatBuffers schema — iOS 27 b5 (24A5408d), TranslationDaemon.framework.

Every vtable offset (VT) below was read from the generated accessor in the binary
(`ldrh wN, [vtable, #VT]` in -[FT<Table> <field>]; vector fields from the accessor's
block_invoke). Union discriminants come from `-[FT... contentAsFT<Member>]`
(`cmp x0, #N`). Scalar widths come from the load following the vtable read
(ldrb = bool/u8, ldr w = int32, ldrsw = int32 widened to long long, ldr s = float).
See docs/PROTOCOL.md for the address of each fact.
"""
from dataclasses import dataclass, field
from typing import List, Optional

from appletrans._flatbuf import T, Table, serialize

# --- union BatchTranslationStreamingRequest.content (wire request of /Blazar/BatchTranslation)
REQ_BATCH_TRANSLATION = 1          # BatchTranslationRequest
REQ_FEEDBACK = 2                   # BatchTranslationFeedbackRequest
REQ_LOGGING = 3                    # BatchTranslationLoggingRequest
REQ_SUPPORTED_LANGUAGES = 4        # TranslationSupportedLanguagesRequest
# --- union BatchTranslationStreamingResponse.content
RESP_BATCH_TRANSLATION = 1         # BatchTranslationResponse
RESP_FINAL = 2                     # FinalBlazarResponse
RESP_SUPPORTED_LANGUAGES = 3       # TranslationSupportedLanguagesResponse


def _streaming(content_type: int, content: T) -> bytes:
    # FTBatchTranslationStreamingRequest: content_type u8 @4, content @6
    return serialize(T().set(4, "u8", content_type).set(6, "table", content))


def build_batch_translation_request(*, request_id: str, task: str, source_language: str,
                                    target_language: str, paragraphs, app_id: str,
                                    session_id: str, url: Optional[str] = None,
                                    opt_in_status: int = 0, is_partial: bool = False,
                                    enable_disambiguation_alternatives: bool = False,
                                    mask_profanity: bool = False,
                                    disable_payload_logging: bool = False) -> bytes:
    """paragraphs: iterable of (paragraph_id, text)."""
    paras = [T().set(4, "str", pid).set(6, "str", text) for pid, text in paragraphs]
    options = (T().set(4, "bool", enable_disambiguation_alternatives)
                  .set(6, "bool", mask_profanity)
                  .set(8, "bool", disable_payload_logging))
    req = (T().set(4, "str", request_id)          # request_id
              .set(6, "str", task)                # task
              .set(8, "str", source_language)     # source_language
              .set(10, "str", target_language)    # target_language
              .set(12, "vec_table", paras)        # paragraphs [Paragraph]
              .set(14, "str", app_id)             # app_id
              .set(16, "str", session_id)         # session_id
              .set(18, "str", url)                # url
              .set(20, "i32", opt_in_status)      # opt_in_status (ldrsw)
              .set(22, "table", options)          # options TranslationOptions
              .set(24, "bool", is_partial))       # is_partial
    return _streaming(REQ_BATCH_TRANSLATION, req)


def build_supported_languages_request(*, request_id: str, task: str) -> bytes:
    req = T().set(4, "str", request_id).set(6, "str", task)
    return _streaming(REQ_SUPPORTED_LANGUAGES, req)


# ------------------------------------------------------------------ parsing

@dataclass
class Span:
    start_index: int
    end_index: int
    do_not_translate: bool
    meta_info: Optional[str]


@dataclass
class Phrase:
    translation_phrase: Optional[str]
    confidence: float
    low_confidence: bool
    meta_info: Optional[str]
    romanization: Optional[str]


@dataclass
class Sentence:
    engine_input: Optional[str]
    source_span: Optional[Span]
    target_span: Optional[Span]
    n_best: List[Phrase]
    alternative_descriptions: List[str]


@dataclass
class BatchTranslationResponse:
    request_id: Optional[str]
    return_code: int
    return_string: Optional[str]
    paragraph_id: Optional[str]
    translated_text: Optional[str]
    translated_text_romanized: Optional[str]
    contains_masked_profanity: bool
    spans: List[Span] = field(default_factory=list)
    sentences: List[Sentence] = field(default_factory=list)


@dataclass
class FinalResponse:
    return_code: int
    return_str: Optional[str]


@dataclass
class SupportedLanguagesResponse:
    request_id: Optional[str]
    return_code: int
    return_string: Optional[str]
    language_pairs: List[tuple]


def _span(t: Optional[Table]) -> Optional[Span]:
    if t is None:
        return None
    return Span(t.scalar(4, "i32"), t.scalar(6, "i32"), t.scalar(8, "bool"), t.string(10))


def _phrase(t: Table) -> Phrase:
    meta = t.table(14)  # meta_info_data: TranslationPhraseMetaInfo{romanization @4, selection_spans @6}
    return Phrase(translation_phrase=t.string(6), confidence=t.scalar(4, "f32", 0.0),
                  low_confidence=t.scalar(10, "bool"), meta_info=t.string(8),
                  romanization=meta.string(4) if meta else None)


def _sentence(t: Table) -> Sentence:
    return Sentence(engine_input=t.string(6), source_span=_span(t.table(4)),
                    target_span=_span(t.table(8)),
                    n_best=[_phrase(p) for p in t.tables(10)],
                    alternative_descriptions=t.strings(12))


def parse_streaming_response(buf: bytes):
    """Return one of BatchTranslationResponse / FinalResponse / SupportedLanguagesResponse,
    or (content_type, None) for an unknown member."""
    root = Table.root(buf)
    ctype = root.scalar(4, "u8")
    c = root.table(6)
    if c is None:
        return (ctype, None)
    if ctype == RESP_BATCH_TRANSLATION:
        return BatchTranslationResponse(
            request_id=c.string(4), return_code=c.scalar(6, "i32"), return_string=c.string(8),
            paragraph_id=c.string(10), translated_text=c.string(12),
            spans=[_span(s) for s in c.tables(14)],
            sentences=[_sentence(s) for s in c.tables(16)],
            translated_text_romanized=c.string(18),
            contains_masked_profanity=c.scalar(20, "bool"))
    if ctype == RESP_FINAL:
        return FinalResponse(return_code=c.scalar(4, "i32"), return_str=c.string(6))
    if ctype == RESP_SUPPORTED_LANGUAGES:
        return SupportedLanguagesResponse(
            request_id=c.string(4), return_code=c.scalar(6, "i32"), return_string=c.string(8),
            language_pairs=[(p.string(4), p.string(6)) for p in c.tables(10)])
    return (ctype, c)


# ---- test helpers: encode server-side messages (used by the self-test only)

def _build_response_for_test(resp: BatchTranslationResponse) -> bytes:
    body = (T().set(4, "str", resp.request_id).set(6, "i32", resp.return_code)
               .set(8, "str", resp.return_string).set(10, "str", resp.paragraph_id)
               .set(12, "str", resp.translated_text).set(18, "str", resp.translated_text_romanized)
               .set(20, "bool", resp.contains_masked_profanity))
    return serialize(T().set(4, "u8", RESP_BATCH_TRANSLATION).set(6, "table", body))
