import pytest

from appletrans import LANGCODES, LANGUAGES
from appletrans.constants import UNSUPPORTED_PAIRS
from appletrans.utils import normalize_lang


@pytest.mark.parametrize('given, expected', [
    ('fr', 'fr_FR'), ('FR', 'fr_FR'), ('fr_FR', 'fr_FR'), ('fr-fr', 'fr_FR'), ('french', 'fr_FR'),
    ('de', 'de_DE'), ('en', 'en_US'), ('en-GB', 'en_GB'), ('ja', 'ja_JP'), ('zh', 'zh_CN'),
    ('zh-TW', 'zh_TW'), ('zh-Hant', 'zh_TW'), ('pt', 'pt_BR'), ('ar', 'ar_AE'),
    ('chinese (traditional)', 'zh_TW'), ('  German ', 'de_DE'),
])
def test_normalize(given, expected):
    assert normalize_lang(given) == expected


def test_unknown_language_strict_and_passthrough():
    with pytest.raises(ValueError):
        normalize_lang('klingon')
    with pytest.raises(ValueError):
        normalize_lang('sv_SE')
    assert normalize_lang('sv-se', strict=False) == 'sv_SE'
    with pytest.raises(ValueError):
        normalize_lang(None)


def test_tables_consistent():
    assert len(LANGUAGES) == 21
    assert all(LANGCODES[name] == code for code, name in LANGUAGES.items())
    # 21 * 20 ordered pairs - 4 = the 416 pairs of mt_app.online.plist
    assert 21 * 20 - len(UNSUPPORTED_PAIRS) == 416
