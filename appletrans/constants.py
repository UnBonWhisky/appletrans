# -*- coding: utf-8 -*-
"""Constants of the Apple Translate online service (Blazar / Osprey, iOS 27 protocol).

Sources (see the reverse-engineering notes this library was built from):
  * user agent / headers: `OspreyCreateGlobalUserAgentString` and the iOS 27.0.1 (24A446)
    traffic of com.apple.translationd;
  * languages: the device configuration `mt_app.online.plist` (key `LanguagePairs`,
    CFBundleVersion 1.0) -- 21 locales, 416 ordered pairs.
"""

# OspreyCreateGlobalUserAgentString: "bundle (device/productType; productName/productVersion/build;
# Osprey/<CFBundleVersion>)" -- value seen on an iOS 27.0.1 release device.
DEFAULT_USER_AGENT = 'com.apple.translationd (iPhone/iPhone17,2; iPhone OS/27.0.1/24A446; Osprey/1)'

# -[_LTOnlineTranslationEngine _blazarService]
APP_ID = 'com.apple.Translate'

# _LTTranslationModelTaskString(): 1=mt_app 2=web 3=app_review 4=siri 5=system 6=camera ...
DEFAULT_TASK = 'mt_app'

# Locale sent in `x-sequoia-client: <app>; <NSLocale.currentLocale>`
DEFAULT_DEVICE_LOCALE = 'en_US'

# `siri-device-auth-version`: 1 = Mescal (required on iOS 27; 0/Absinthe -> gRPC 7)
DEFAULT_AUTH_VERSION = 1

# BatchTranslationResponse.return_code success value (daemon `cmp w0, #0xc8`)
RETURN_CODE_SUCCESS = 200
# return_code observed for a pair the service does not support
RETURN_CODE_UNSUPPORTED = 1304

DEFAULT_TIMEOUT = 30.0
DEFAULT_RAISE_EXCEPTION = True

# Apple locale code -> English language name (googletrans-style table)
LANGUAGES = {
    'ar_AE': 'arabic',
    'de_DE': 'german',
    'en_GB': 'english (uk)',
    'en_US': 'english',
    'es_ES': 'spanish',
    'fr_FR': 'french',
    'hi_IN': 'hindi',
    'id_ID': 'indonesian',
    'it_IT': 'italian',
    'ja_JP': 'japanese',
    'ko_KR': 'korean',
    'nl_NL': 'dutch',
    'pl_PL': 'polish',
    'pt_BR': 'portuguese',
    'ru_RU': 'russian',
    'th_TH': 'thai',
    'tr_TR': 'turkish',
    'uk_UA': 'ukrainian',
    'vi_VN': 'vietnamese',
    'zh_CN': 'chinese (simplified)',
    'zh_TW': 'chinese (traditional)',
}

LANGKEYS = list(LANGUAGES.keys())
LANGNAMES = list(LANGUAGES.values())
# language name -> Apple locale code
LANGCODES = dict(map(reversed, LANGUAGES.items()))

# Every ordered pair of LANGUAGES is offered by mt_app.online.plist except these four.
UNSUPPORTED_PAIRS = frozenset({
    ('en_GB', 'en_US'), ('en_US', 'en_GB'),
    ('zh_CN', 'zh_TW'), ('zh_TW', 'zh_CN'),
})

# Short / googletrans-style codes -> Apple locale (normalisation like googletrans' SPECIAL_CASES)
SPECIAL_CASES = {
    'ar': 'ar_AE',
    'de': 'de_DE',
    'en': 'en_US',
    'en-us': 'en_US',
    'en-gb': 'en_GB',
    'uk-en': 'en_GB',
    'es': 'es_ES',
    'fr': 'fr_FR',
    'hi': 'hi_IN',
    'id': 'id_ID',
    'it': 'it_IT',
    'ja': 'ja_JP',
    'jp': 'ja_JP',
    'ko': 'ko_KR',
    'nl': 'nl_NL',
    'pl': 'pl_PL',
    'pt': 'pt_BR',
    'pt-br': 'pt_BR',
    'ru': 'ru_RU',
    'th': 'th_TH',
    'tr': 'tr_TR',
    'uk': 'uk_UA',
    'vi': 'vi_VN',
    'zh': 'zh_CN',
    'zh-cn': 'zh_CN',
    'zh-hans': 'zh_CN',
    'zh-tw': 'zh_TW',
    'zh-hant': 'zh_TW',
    'chinese': 'zh_CN',
}

LANGUAGES_LOWER = {code.lower(): code for code in LANGUAGES}
