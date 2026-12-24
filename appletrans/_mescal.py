"""mescal.py -- portage Python pur (stdlib) du format Mescal (Osprey, authenticationStrategyVersion=1).

ETAT : PARTIEL. Seules les couches dont la structure est prouvee sur captures sont implementees :
  - parse_handshake_request(req)     : 01 | 08 | serie DRM (8) | X (272) | BE32 L | Y (L) | queue (20)
  - parse_session_info(si)           : 02 | sid (16) | BE32 L | body (L) | queue C
  - split_token / assemble_token     : 02 | tag32 | BE32 n | 03 | BE32 1 | BE32 |A| | A | BE32 |B| | B
                                       | BE32 |C| | C | 0 * (32 - |B|)
  - sign(session_state, rng)         : tag32 = nonce16 | CBC_{AES128-DEC,K,IV=nonce}(SHA1(payload)|0^12)
                                       (analysis/MESCAL_SIGN.md) ; session_state = cle K + A, B, C, field.
  - build_handshake_request(cert, rng) / handshake_from_secrets : X = RSA-OAEP-SHA1_DRM(K_enc|K_mac) | IV,
                                       Y = AES-128-CBC(K_enc, IV, 02000000 01 A B C), queue = HMAC-SHA1(K_mac, Y)
                                       (analysis/MESCAL_HANDSHAKE.md ; rejeu octet-exact : capture/hs_extract.py)
  - complete(session_state, si)      : corps = IV | AES-128-CBC_A(clair), A = cle "A" du clair P de la requete ;
                                       clair = hdr | f0 | f1 | big1(576) | big2(576) | echo de B (MESCAL_COMPLETE.md)
NON porte : K = F(big2) (F fixe, boite blanche de signData:) et blob_a du jeton (256 o, verifie par le serveur)
(K s'obtient aujourd'hui du moteur par DFA : analysis/mescal_keyextract.py).

  python mescal.py            # auto-test contre capture/traces/session*
"""
import os
import struct

OUTER_VERSION = 0x02
PAYLOAD_VERSION = 0x03
B_AREA = 32          # |B| + bourrage nul final = 32 (4 sessions Mac + tokens iOS)


class NotPortedError(NotImplementedError):
    pass


# ------------------------------------------------------------------ requete de handshake
def parse_handshake_request(req: bytes) -> dict:
    if len(req) < 10 + 272 + 4 or req[0] != 0x01 or req[1] != 0x08:
        raise ValueError("requete Mescal : entete 01 08 attendu")
    serial = req[2:10]
    x = req[10:282]
    ln = struct.unpack(">I", req[282:286])[0]
    y = req[286:286 + ln]
    tail = req[286 + ln:]
    return dict(serial=serial, x=x, y=y, tail=tail)


def assemble_handshake_request(serial: bytes, x: bytes, y: bytes, tail: bytes) -> bytes:
    assert len(serial) == 8 and len(x) == 272
    return b"\x01\x08" + serial + x + struct.pack(">I", len(y)) + y + tail


# --- handshake (_Mib5yocT), releve dynamique : analysis/MESCAL_HANDSHAKE.md -------------------------------
#   X[0:256]  = RSA-OAEP(SHA-1, MGF1-SHA1, label vide)  sous la cle RSA du certificat DRM (dernier de la chaine)
#               du message K_enc(16) || K_mac(20)
#   X[256:272]= IV (16)
#   Y (48)    = AES-128-CBC(K_enc, IV, P)   P = LE32(2) | 01 | A(16) | B(16) | C(11)   (pas de bourrage)
#   queue(20) = HMAC-SHA1(K_mac, Y)
# Constantes de format relevees dans le binaire de reference (immediats) :
#   P[0:5] : `mov dword [rax], 0x55555557 ; mov byte [rax+4], 0x54` @0x7ffa02c254c7, tampon masque XOR 0x55.
_P_HEAD = struct.pack("<I", 0x55555557 ^ 0x55555555) + bytes([0x54 ^ 0x55])
_REQ_HEAD = b"\x01\x08"


def _der(b: bytes, i: int):
    """(tag, debut contenu, fin contenu) de l'element DER en b[i]."""
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, i, i + ln


def _der_children(b: bytes, start: int, end: int):
    out = []
    while start < end:
        t, s, e = _der(b, start)
        out.append((t, s, e))
        start = e
    return out


def cert_chain(cert_blob: bytes) -> list:
    """blob GetCertificate : u8 version(=1) | u8 n | n x (BE32 len | DER)."""
    if cert_blob[0] != 1:
        raise ValueError("blob certificat : version 1 attendue")
    out, o = [], 2
    for _ in range(cert_blob[1]):
        ln = struct.unpack(">I", cert_blob[o:o + 4])[0]
        out.append(cert_blob[o + 4:o + 4 + ln])
        o += 4 + ln
    return out


def cert_info(der: bytes) -> dict:
    """serie, (n, e) RSA, TBS et signature d'un certificat X.509 (DER), sans dependance."""
    _, cs, ce = _der(der, 0)
    tbs_t, tbs_s, tbs_e = _der(der, cs)
    kids = _der_children(der, cs, ce)
    sig_t, sig_s, sig_e = kids[2]
    f = _der_children(der, tbs_s, tbs_e)
    if f[0][0] == 0xA0:
        f = f[1:]
    serial = int.from_bytes(der[f[0][1]:f[0][2]], "big")
    spki = f[5]
    alg, bits = _der_children(der, spki[1], spki[2])
    rsa = _der(der, bits[1] + 1)                       # BIT STRING : 1 octet de bits inutilises
    n_t, e_t = _der_children(der, rsa[1], rsa[2])
    return dict(serial=serial, n=int.from_bytes(der[n_t[1]:n_t[2]], "big"),
                e=int.from_bytes(der[e_t[1]:e_t[2]], "big"),
                tbs=der[cs:tbs_e], signature=der[sig_s + 1:sig_e])


def _pkcs1_sha1_verify(n: int, e: int, sig: bytes, msg: bytes) -> bool:
    import hashlib
    k = (n.bit_length() + 7) // 8
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    # DigestInfo SHA-1 = SEQ{ SEQ{ OID 1.3.14.3.2.26, NULL }, OCTET STRING(20) }
    oid = bytes([0x2B, 0x0E, 0x03, 0x02, 0x1A])
    alg = bytes([0x06, len(oid)]) + oid + b"\x05\x00"
    alg = bytes([0x30, len(alg)]) + alg
    dig = hashlib.sha1(msg).digest()
    di = alg + bytes([0x04, len(dig)]) + dig
    di = bytes([0x30, len(di)]) + di
    return em == b"\x00\x01" + b"\xff" * (k - 3 - len(di)) + b"\x00" + di


def _mgf1_sha1(seed: bytes, n: int) -> bytes:
    import hashlib
    out, c = b"", 0
    while len(out) < n:
        out += hashlib.sha1(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:n]


def rsa_oaep_sha1_encrypt(n: int, e: int, msg: bytes, seed: bytes, label: bytes = b"") -> bytes:
    """RSAES-OAEP (PKCS#1 v2.1) SHA-1 / MGF1-SHA1 ; exponentiation par pow() (le moteur : Montgomery 2048 b,
    limbes 32 b masques XOR 0x57a262dd)."""
    import hashlib
    k = (n.bit_length() + 7) // 8
    if len(seed) != 20 or len(msg) > k - 42:
        raise ValueError("OAEP : graine 20 o / message trop long")
    db = hashlib.sha1(label).digest() + b"\0" * (k - len(msg) - 42) + b"\x01" + msg
    mdb = bytes(a ^ b for a, b in zip(db, _mgf1_sha1(seed, k - 21)))
    ms = bytes(a ^ b for a, b in zip(seed, _mgf1_sha1(mdb, 20)))
    return pow(int.from_bytes(b"\0" + ms + mdb, "big"), e, n).to_bytes(k, "big")


def _aes128_encrypt_py(key, block):
    global _SBOX, _ISBOX
    if _SBOX is None:
        _SBOX, _ISBOX = _aes_tables()
    rk = _expand128(key)
    s = [a ^ b for a, b in zip(block, rk[0])]
    for r in range(1, 11):
        t = [0] * 16
        for c in range(4):                               # SubBytes + ShiftRows
            for row in range(4):
                t[4 * c + row] = _SBOX[s[4 * ((c + row) % 4) + row]]
        if r < 10:                                       # MixColumns
            o = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = t[4 * c:4 * c + 4]
                o[4 * c + 0] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
                o[4 * c + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
                o[4 * c + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
                o[4 * c + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
            t = o
        s = [a ^ b for a, b in zip(t, rk[r])]
    return bytes(s)


def aes128_encrypt_block(key: bytes, block: bytes, backend="auto") -> bytes:
    assert len(key) == 16 and len(block) == 16
    if backend in ("auto", "cryptography"):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            c = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            return c.update(block) + c.finalize()
        except ImportError:
            if backend == "cryptography":
                raise
    return _aes128_encrypt_py(key, block)


def aes128_cbc_encrypt(key: bytes, iv: bytes, data: bytes, backend="auto") -> bytes:
    assert len(data) % 16 == 0
    out, prev = b"", iv
    for i in range(0, len(data), 16):
        prev = aes128_encrypt_block(key, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)), backend)
        out += prev
    return out


# tailles des secrets tires de l'alea (ordre de consommation de `rng` dans build_handshake_request)
HS_SECRETS = (("k_enc", 16), ("k_mac", 20), ("iv", 16), ("oaep_seed", 20), ("a", 16), ("b", 16), ("c", 11))


def handshake_from_secrets(cert_blob: bytes, secrets: dict, verify_chain=True, backend="auto"):
    """requete de handshake (354 o) DETERMINISTE a partir des secrets ; renvoie (req, session_state).
    verify_chain : verifie sig(cert[i]) par cert[i-1] comme le moteur (groupes RSA 1-2) ; la verification
    de cert[0] par l'Apple Root CA (embarquee dans Osprey) n'est pas refaite (aucune donnee ajoutee)."""
    import hashlib
    import hmac
    chain = [cert_info(d) for d in cert_chain(cert_blob)]
    if verify_chain:
        for i in range(1, len(chain)):
            if not _pkcs1_sha1_verify(chain[i - 1]["n"], chain[i - 1]["e"], chain[i]["signature"],
                                      chain[i]["tbs"]):
                raise ValueError("chaine de certificats : signature de cert[%d] invalide" % i)
    leaf = chain[-1]
    s = secrets
    x = rsa_oaep_sha1_encrypt(leaf["n"], leaf["e"], s["k_enc"] + s["k_mac"], s["oaep_seed"]) + s["iv"]
    p = _P_HEAD + s["a"] + s["b"] + s["c"]
    y = aes128_cbc_encrypt(s["k_enc"], s["iv"], p, backend)
    tail = hmac.new(s["k_mac"], y, hashlib.sha1).digest()
    req = assemble_handshake_request(leaf["serial"].to_bytes(8, "big"), x, y, tail)
    state = dict(s, serial=leaf["serial"], plain_y=p, request=req)
    return req, state


def build_handshake_request(cert_blob: bytes, rng=os.urandom, backend="auto"):
    """(requete 354 o, session_state). Les secrets sont tires de `rng` dans l'ordre HS_SECRETS
    (le moteur produit des octets non nuls -- MT19937 + masquage par adresses ; non requis ici)."""
    return handshake_from_secrets(cert_blob, {k: rng(n) for k, n in HS_SECRETS}, backend=backend)


# ------------------------------------------------------------------ sessionInfo
def parse_session_info(si: bytes) -> dict:
    if not si or si[0] != 0x02 or len(si) < 0x2E:
        raise ValueError("sessionInfo : version 02 attendue")
    sid = si[1:17]
    ln = struct.unpack(">I", si[17:21])[0]
    if ln + 46 > len(si):
        raise ValueError("sessionInfo : longueur de corps incoherente")
    body = si[21:21 + ln]
    c = si[21 + ln:]
    if c[0] != 0x01 or struct.unpack(">I", c[21:25])[0] != len(c) - 25:
        raise ValueError("sessionInfo : queue mal formee")
    return dict(sid=sid, body=body, c=c, c_tag20=c[1:21], c_blob=c[25:])


# ------------------------------------------------------------------ complete (completeWithHandshakeResponse:)
# Releve dynamique (analysis/MESCAL_COMPLETE.md ; capture/complete_trace.c, analysis/ct_*.py) :
#   corps de la sessionInfo = IV(16) | AES-128-CBC(cle = A, IV)(clair), 77 blocs, sans bourrage PKCS
#     A = les 16 octets "A" du clair P de la requete de handshake (P = 02000000 01 | A | B | C) : cle prouvee par
#     DFA (2 tours) sur la fonction de bloc de complete puis inversion du key schedule (ct1) ; valide sur ct1,
#     ct2 et la session 100 % Python py_live1 (structure + echo de B).
#   clair = hdr(4) | BE32 16 | f0 | BE32 16 | f1 | BE32 576 | big1 | BE32 576 | big2 | BE32 16 | B | zeros
#     B = echo du B de P (verifie ici). hdr : non identifie (ni CRC32/Adler32 ni SHA*).
#   Cle de signature K : K = F(big2), F FIXE (independante de la session et du contexte : big2 de ct1 injecte
#     dans la signature de ct2 -> K de ct1 exactement). F est calculee dans signData: (boite blanche, pas dans
#     complete) : NON PORTEE (cf. MESCAL_COMPLETE.md section 4).
SI_FIELDS = ("f0", "f1", "big1", "big2", "b_echo")


def aes128_cbc_decrypt(key: bytes, iv: bytes, data: bytes, backend="auto") -> bytes:
    assert len(data) % 16 == 0
    out, prev = b"", iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(aes128_decrypt_block(key, blk, backend), prev))
        prev = blk
    return out


def decrypt_session_body(a_key: bytes, body: bytes, backend="auto") -> bytes:
    """clair du corps de sessionInfo : body = IV(16) | AES-128-CBC_A(clair)."""
    if len(body) < 32 or len(body) % 16:
        raise ValueError("sessionInfo : corps non multiple de 16")
    return aes128_cbc_decrypt(a_key, body[:16], body[16:], backend)


def parse_session_plain(pt: bytes) -> dict:
    """hdr(4) | (BE32 L | champ)* | zeros -> dict(hdr, f0, f1, big1, big2, b_echo)."""
    o, f = 4, []
    while o + 4 <= len(pt):
        ln = struct.unpack(">I", pt[o:o + 4])[0]
        if ln == 0 or o + 4 + ln > len(pt):
            break
        f.append(pt[o + 4:o + 4 + ln])
        o += 4 + ln
    if len(f) != len(SI_FIELDS) or any(pt[o:]):
        raise ValueError("sessionInfo : clair mal forme (%d champs)" % len(f))
    out = dict(zip(SI_FIELDS, f))
    out["hdr"] = pt[:4]
    return out


def _analysis_mod(name):
    """charge fbox / bloba (portage pur-Python de F et blob_a). Fonctionne empaquete (appletrans._fbox /
    appletrans._bloba) comme en autonome (module `fbox`/`bloba`, p.ex. dans analysis/)."""
    import importlib
    pkg = __package__ or ""
    for mod in ([pkg + "._" + name] if pkg else []) + [name]:
        try:
            return importlib.import_module(mod)
        except ImportError:
            pass
    import os as _os, sys as _sys
    d = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "analysis")
    if d not in _sys.path:
        _sys.path.insert(0, d)
    return importlib.import_module(name)


def signing_key_from_big2(big2: bytes) -> bytes:
    """K = F(big2) : boite blanche de signData: (Osprey), PORTEE pur-Python dans analysis/fbox.py
    (cf. analysis/MESCAL_COMPLETE.md ; verifiee byte-exacte vs K extraite par DFA sur ct1/ct2/py_live1)."""
    return _analysis_mod("fbox").F(big2)


def complete(session_state: dict, session_info: bytes, backend="auto", key_fn=signing_key_from_big2) -> dict:
    """equivalent de -[OspreyMescalSession completeWithHandshakeResponse:] : dechiffre et verifie la sessionInfo
    avec les secrets du handshake (session_state de build_handshake_request). Renvoie un nouvel etat contenant
    les champs du clair, C (queue = billet serveur repris dans chaque jeton) et K = key_fn(big2).
    key_fn par defaut leve NotPortedError (F non portee) : passer key_fn=None pour obtenir l'etat sans K."""
    p = parse_session_info(session_info)
    fields = parse_session_plain(decrypt_session_body(session_state["a"], p["body"], backend))
    if fields["b_echo"] != session_state["b"]:
        raise ValueError("sessionInfo : echo de B different du B de la requete")
    st = dict(session_state, session_info=session_info, sid=p["sid"], c=p["c"], field_u32=1, **fields)
    if key_fn is not None:
        st["key"] = key_fn(fields["big2"])
    return st


def generate_token(cert_blob: bytes, http_post_fn, rng=os.urandom, backend="auto") -> bytes:
    """enchainement 100 % Python : GetCertificate (cert_blob) -> build_handshake_request ->
    http_post_fn(req) = sessionInfo (CreateSession) -> complete (K = F(big2)) -> blob_a (porte) -> sign.
    K (analysis/fbox.py) et blob_a (analysis/bloba.py) sont desormais portes : generation hors appareil,
    sans moteur ni emulation. blob_b n'est pas verifie par le serveur (temoin live)."""
    req, st = build_handshake_request(cert_blob, rng, backend)
    return build_token_from_session(st, http_post_fn(req), rng, backend)


def build_token_from_session(session_state: dict, session_info: bytes, rng=os.urandom, backend="auto") -> bytes:
    """Partie post-CreateSession (pure, sans reseau) : complete (K = F(big2)) -> blob_a -> sign.
    `session_state` vient de build_handshake_request ; `session_info` de CreateSession. Utilisable tel
    quel depuis un transport asynchrone (le reseau reste a l'appelant)."""
    st = complete(session_state, session_info, backend)        # st["key"] = F(big2)
    st["blob_a"] = _analysis_mod("bloba").blob_a(rng=rng)      # 256 o, verifie par le serveur
    st.setdefault("blob_b", rng(24))                           # non verifie par le serveur
    return sign(st, rng, backend)


# ------------------------------------------------------------------ token
def assemble_token(session_info: bytes, tag32: bytes, blob_a: bytes, blob_b: bytes, field_u32: int = 1) -> bytes:
    assert len(tag32) == 32 and len(blob_b) <= B_AREA
    c = parse_session_info(session_info)["c"]
    payload = (bytes([PAYLOAD_VERSION]) + struct.pack(">I", field_u32)
               + struct.pack(">I", len(blob_a)) + blob_a
               + struct.pack(">I", len(blob_b)) + blob_b
               + struct.pack(">I", len(c)) + c
               + b"\0" * (B_AREA - len(blob_b)))
    return bytes([OUTER_VERSION]) + tag32 + struct.pack(">I", len(payload)) + payload


def split_token(tok: bytes) -> dict:
    if tok[0] != OUTER_VERSION:
        raise ValueError("token : version 02 attendue")
    n = struct.unpack(">I", tok[33:37])[0]
    p = tok[37:37 + n]
    if p[0] != PAYLOAD_VERSION:
        raise ValueError("token : payload 03 attendu")
    q = 9
    na = struct.unpack(">I", p[5:9])[0]
    a = p[q:q + na]; q += na
    nb = struct.unpack(">I", p[q:q + 4])[0]; q += 4
    b = p[q:q + nb]; q += nb
    nc = struct.unpack(">I", p[q:q + 4])[0]; q += 4
    c = p[q:q + nc]; q += nc
    return dict(tag32=tok[1:33], field_u32=struct.unpack(">I", p[1:5])[0], blob_a=a, blob_b=b, c=c,
                pad=p[q:], outer_suffix=tok[37 + n:])


# ------------------------------------------------------------------ AES-128 (dechiffrement de bloc)
# Tables CALCULEES (FIPS-197), aucune constante recopiee. Si le paquet `cryptography` est present, il est
# utilise (AES-ECB, primitive standard : la boite blanche d'Osprey est un AES-128 standard, cf. MESCAL_SIGN.md).
def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r


def _aes_tables():
    inv = [0] * 256
    for x in range(1, 256):
        inv[x] = next(y for y in range(1, 256) if _gmul(x, y) == 1)
    sbox = []
    for x in range(256):
        b = inv[x]
        v = b
        for k in range(1, 5):
            v ^= ((b << k) | (b >> (8 - k))) & 0xFF
        sbox.append(v ^ 0x63)
    isbox = [0] * 256
    for i, v in enumerate(sbox):
        isbox[v] = i
    return sbox, isbox


_SBOX = _ISBOX = None


def _expand128(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _gmul(rcon, 2)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def _aes128_decrypt_py(key, block):
    global _SBOX, _ISBOX
    if _SBOX is None:
        _SBOX, _ISBOX = _aes_tables()
    rk = _expand128(key)
    s = [a ^ b for a, b in zip(block, rk[10])]
    for r in range(10, 0, -1):
        t = [0] * 16
        for c in range(4):                       # InvShiftRows + InvSubBytes
            for row in range(4):
                t[4 * ((c + row) % 4) + row] = _ISBOX[s[4 * c + row]]
        s = [a ^ b for a, b in zip(t, rk[r - 1])]
        if r > 1:                                # InvMixColumns
            o = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                o[4 * c + 0] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                o[4 * c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                o[4 * c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                o[4 * c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
            s = o
    return bytes(s)


def aes128_decrypt_block(key: bytes, block: bytes, backend="auto") -> bytes:
    assert len(key) == 16 and len(block) == 16
    if backend in ("auto", "cryptography"):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
            return d.update(block) + d.finalize()
        except ImportError:
            if backend == "cryptography":
                raise
    return _aes128_decrypt_py(key, block)


# ------------------------------------------------------------------ signature (tag32)
def build_payload(blob_a: bytes, blob_b: bytes, c: bytes, field_u32: int = 1) -> bytes:
    """charge utile signee = token[37:] : 03 | BE32 field | BE32 |A| A | BE32 |B| B | BE32 |C| C | 0*(32-|B|)"""
    assert len(blob_b) <= B_AREA
    return (bytes([PAYLOAD_VERSION]) + struct.pack(">I", field_u32)
            + struct.pack(">I", len(blob_a)) + blob_a
            + struct.pack(">I", len(blob_b)) + blob_b
            + struct.pack(">I", len(c)) + c
            + b"\0" * (B_AREA - len(blob_b)))


def mac_tag(key: bytes, payload: bytes, nonce: bytes, backend="auto") -> bytes:
    """tag32 = nonce(16) | hi16, hi16 = CBC a primitive AES-128-DECHIFFREMENT, IV = nonce, sur
    SHA1(payload) complete par des zeros a 32 o :  z = D_K(nonce ^ h[0:16]) ^ h[16:32] ; hi16 = D_K(z).
    (releve sur _Fc3vhtJDvr : DFA + oracle, cf. analysis/MESCAL_SIGN.md)"""
    import hashlib
    assert len(nonce) == 16
    h = hashlib.sha1(payload).digest() + bytes(12)
    x = lambda a, b: bytes(p ^ q for p, q in zip(a, b))
    z = x(aes128_decrypt_block(key, x(nonce, h[:16]), backend), h[16:])
    return nonce + aes128_decrypt_block(key, z, backend)


def session_state_from_token(token: bytes, key: bytes) -> dict:
    """etat de session SIGNABLE = cle AES K + champs constants de la session (A, B, C, field) relus d'un
    token de cette session. K n'est PAS derivable des champs publics : elle vient du moteur (DFA,
    analysis/mescal_keyextract.py) ou d'une future implementation du handshake."""
    f = split_token(token)
    return dict(key=key, blob_a=f["blob_a"], blob_b=f["blob_b"], c=f["c"], field_u32=f["field_u32"])


def sign(session_state: dict, rng=os.urandom, backend="auto") -> bytes:
    """token siri-absinthe-token-bin (octets). session_state : dict(key, blob_a, blob_b, c, field_u32).
    Le nonce (16 o) est tire de `rng` (dans Osprey : MT19937 masque en __DATA ; le serveur ne peut que
    verifier le MAC, cf. MESCAL_SIGN.md)."""
    payload = build_payload(session_state["blob_a"], session_state["blob_b"], session_state["c"],
                            session_state.get("field_u32", 1))
    tag32 = mac_tag(session_state["key"], payload, rng(16), backend)
    return bytes([OUTER_VERSION]) + tag32 + struct.pack(">I", len(payload)) + payload


def verify(token: bytes, key: bytes, backend="auto") -> bool:
    n = struct.unpack(">I", token[33:37])[0]
    return mac_tag(key, token[37:37 + n], token[1:17], backend) == token[1:33]


# ------------------------------------------------------------------ auto-test
def _selftest():
    tr = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture", "traces")
    ok = True
    for s in sorted(d for d in os.listdir(tr) if d.startswith("session")):
        rd = lambda n: open(os.path.join(tr, s, n), "rb").read()
        req, si, t1, t2 = rd("req.bin"), rd("si.bin"), rd("token1.bin"), rd("token2.bin")
        r = parse_handshake_request(req)
        r_ok = assemble_handshake_request(r["serial"], r["x"], r["y"], r["tail"]) == req
        f1, f2 = split_token(t1), split_token(t2)
        t_ok = all(assemble_token(si, f["tag32"], f["blob_a"], f["blob_b"], f["field_u32"]) == t
                   for f, t in ((f1, t1), (f2, t2)))
        c_ok = f1["c"] == parse_session_info(si)["c"]
        diff = [k for k in ("tag32", "field_u32", "blob_a", "blob_b", "c") if f1[k] != f2[k]]
        print(f"[{s}] req roundtrip={r_ok} token roundtrip={t_ok} C=queue(si)={c_ok} "
              f"|B|={len(f1['blob_b'])} champs differents sign1/sign2={diff}")
        ok &= r_ok and t_ok and c_ok and diff == ["tag32"]
    # signature : sessions dont la cle K a ete extraite du moteur (session_key.hex, mescal_keyextract.py)
    for s in sorted(os.listdir(tr)):
        kp = os.path.join(tr, s, "session_key.hex")
        if not os.path.exists(kp):
            continue
        key = bytes.fromhex(open(kp).read().strip())
        toks = sorted(f for f in os.listdir(os.path.join(tr, s)) if f.startswith("token") and f.endswith(".bin"))
        for f in toks:
            t = open(os.path.join(tr, s, f), "rb").read()
            st = session_state_from_token(t, key)
            res = {}
            for be in ("python", "auto"):
                res[be] = sign(st, rng=lambda n, t=t: t[1:1 + n], backend=be) == t
            print(f"[{s}] {f} sign(nonce capture) == token capture : {res}")
            ok &= all(res.values())
    # handshake : secrets relus dans le moteur (capture/hs_extract.py) -> requete rejouee en Python pur
    import json
    for s in sorted(os.listdir(tr)):
        sp = os.path.join(tr, s, "hs_secrets.json")
        if not os.path.exists(sp):
            continue
        sec = {k: bytes.fromhex(v) for k, v in json.load(open(sp)).items()}
        cert = open(os.path.join(tr, s, "cert_blob.bin"), "rb").read()
        req = open(os.path.join(tr, s, "req.bin"), "rb").read()
        res = {be: handshake_from_secrets(cert, sec, backend=be)[0] == req for be in ("python", "auto")}
        print(f"[{s}] handshake_from_secrets == requete du moteur (354 o) : {res}")
        ok &= all(res.values())
    # complete : secrets du handshake (ct_secrets.py / hs_live.py) -> dechiffrement de la sessionInfo, echo de B
    for s in sorted(os.listdir(tr)):
        sp, sip = os.path.join(tr, s, "secrets.json"), os.path.join(tr, s, "si.bin")
        if not (os.path.exists(sp) and os.path.exists(sip)):
            continue
        sec = {k: bytes.fromhex(v) for k, v in json.load(open(sp)).items() if k in ("a", "b")}
        kp = os.path.join(tr, s, "session_key.hex")
        kref = bytes.fromhex(open(kp).read().strip()) if os.path.exists(kp) else None
        res = {}
        for be in ("python", "auto"):
            try:
                st = complete(sec, open(sip, "rb").read(), backend=be, key_fn=None)
                good = len(st["big2"]) == 576
                if kref is not None:
                    good = good and signing_key_from_big2(st["big2"]) == kref
                res[be] = good
            except (ValueError, NotImplementedError):
                res[be] = False
        tag = " + K=F(big2)==moteur" if kref is not None else ""
        print(f"[{s}] complete : corps dechiffre par A, structure + echo de B{tag} : {res}")
        ok &= all(res.values())
    print("SELFTEST", "OK" if ok else "ECHEC")
    return ok


if __name__ == "__main__":
    _selftest()
