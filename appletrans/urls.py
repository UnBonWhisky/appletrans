# -*- coding: utf-8 -*-
"""
Predefined URLs used to make Apple Translate (Blazar) requests.
"""
# Production ring (OspreyEndpointURL default)
BASE = 'https://sequoia.apple.com'
# -[FTBlazarService performBatchTranslation...]  (gRPC over HTTP/2, FlatBuffers payload)
BATCH_TRANSLATION = '/siri.speech.qss_fb.Blazar/BatchTranslation'
# Translation + TTS in one call. Its request carries a session binding (CreateSession ticket + MAC)
# that cannot be forged yet: only listed for reference, not used by the client.
SPEECH_TRANSLATION = '/siri.speech.qss_fb.Blazar/SpeechTranslation'
