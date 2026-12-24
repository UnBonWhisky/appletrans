# -*- coding: utf-8 -*-
"""Live Mescal handshake transport: GetCertificate + CreateSession (AuthSession gRPC service).

Used by :class:`appletrans.token.MescalToken` to obtain a fresh session so a token can be
generated fully offline by :mod:`appletrans._mescal` (no Apple device, no emulation).

The two calls are unary gRPC over HTTP/2 with tiny FlatBuffer messages. The FlatBuffer helpers
are the minimal hand-rolled encoders proven against the live service.
"""
import struct
import uuid

from appletrans import urls, utils
from appletrans.models import AuthError

AUTH_SERVICE = '/siri.sidecars.auth.AuthSession'
GET_CERTIFICATE = AUTH_SERVICE + '/GetCertificate'
CREATE_SESSION = AUTH_SERVICE + '/CreateSession'
# GetCertificateRequest: a one-default-table FlatBuffer root, as the client sends it.
GET_CERT_MSG = bytes([0x08, 0, 0, 0, 0x04, 0, 0x04, 0, 0x04, 0, 0, 0])


def _auth_headers(user_agent: str) -> dict:
    # headers of -[OspreyRequest grpcRequestWithBaseURL:] for the AuthSession service (identity encoding)
    return {'content-type': 'application/grpc', 'siri-osprey': '1', 'accept': '*/*',
            'siri-device-auth-version': '1', 'grpc-timeout': '60S', 'grpc-accept-encoding': 'identity',
            'accept-encoding': 'identity', 'cache-control': 'no-cache',
            'siri-osprey-trace-id': str(uuid.uuid4()).upper(), 'user-agent': user_agent, 'te': 'trailers'}


def _fb_vec(b: bytes, field: int) -> bytes:
    """Read the byte-vector of `field` (vtable index) from a single-table FlatBuffer root."""
    u32 = lambda o: struct.unpack_from('<I', b, o)[0]
    u16 = lambda o: struct.unpack_from('<H', b, o)[0]
    t = u32(0)
    vt = t - struct.unpack_from('<i', b, t)[0]
    fo = u16(vt + 4 + 2 * field)
    p = t + fo
    v = p + u32(p)
    return b[v + 4:v + 4 + u32(v)]


def _fb_one_vec(v: bytes) -> bytes:
    """Wrap `v` as the single byte-vector field of a CreateSessionRequest FlatBuffer."""
    hdr = bytes([0x0C, 0, 0, 0, 0, 0, 0x06, 0, 0x08, 0, 0x04, 0, 0x06, 0, 0, 0, 0x04, 0, 0, 0])
    b = hdr + struct.pack('<I', len(v)) + v
    return b + b'\0' * (-len(b) % 4)


async def _unary(client, base_url: str, method: str, msg: bytes, user_agent: str):
    r = await client.post(base_url + method, content=utils.grpc_frame(msg, compress=False),
                          headers=_auth_headers(user_agent))
    frames, _ = utils.grpc_unframe(r.content)
    return r.status_code, r.headers.get('grpc-status'), (frames[0] if frames else b'')


async def get_certificate(client, user_agent: str, base_url: str = urls.BASE) -> bytes:
    """Live GetCertificate -> DRM certificate blob (input of mescal.build_handshake_request)."""
    code, st, body = await _unary(client, base_url.rstrip('/'), GET_CERTIFICATE, GET_CERT_MSG, user_agent)
    if code != 200 or not body:
        raise AuthError('GetCertificate failed: http={} grpc-status={}'.format(code, st))
    return _fb_vec(body, 0)


async def create_session(client, handshake_req: bytes, user_agent: str, base_url: str = urls.BASE) -> bytes:
    """Live CreateSession(handshake request) -> sessionInfo (input of mescal.complete)."""
    code, st, body = await _unary(client, base_url.rstrip('/'), CREATE_SESSION,
                                  _fb_one_vec(handshake_req), user_agent)
    if code != 200 or not body:
        raise AuthError('CreateSession failed: http={} grpc-status={}'.format(code, st))
    return _fb_vec(body, 1)
