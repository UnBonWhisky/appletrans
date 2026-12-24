"""Free Apple Translate (Blazar) API for Python. Asynchronous, pure Python, any OS."""
__all__ = ('Translator', 'LANGUAGES', 'LANGCODES', 'Translated', 'Detected',
           'TranslatedPart', 'AuthError', 'RateLimitError', 'TranslateError')
__version__ = '0.1.0'


from appletrans.client import Translator
from appletrans.constants import LANGCODES, LANGUAGES, LANGKEYS, LANGNAMES  # noqa
from appletrans.models import (Translated, Detected, TranslatedPart,  # noqa
                               AuthError, RateLimitError, TranslateError)
