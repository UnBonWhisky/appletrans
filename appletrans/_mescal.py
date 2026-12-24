"""mescal.py -- portage Python pur (stdlib) du format Mescal (Osprey, authenticationStrategyVersion=1).

[appletrans] Copie FIGEE de reproduce/windows_standalone/mescal.py
(sha256 97780f640457b39e8407fd03e2461811a09f369489f9d2db089e1cd016a35915, 2026-12-24).
Seul ajout : `generate_token()` en fin de fichier (interface stable pour appletrans.token).
Mettre a jour en recopiant le fichier amont puis en re-ajoutant ce point d'entree.

ETAT : PARTIEL. Seules les couches dont la structure est prouvee sur captures sont implementees :
  - parse_handshake_request(req)     : 01 | 08 | serie DRM (8) | X (272) | BE32 L | Y (L) | queue (20)
  - parse_session_info(si)           : 02 | sid (16) | BE32 L | body (L) | queue C
  - split_token / assemble_token     : 02 | tag32 | BE32 n | 03 | BE32 1 | BE32 |A| | A | BE32 |B| | B
                                       | BE32 |C| | C | 0 * (32 - |B|)
  - sign(session_state, rng)         : tag32 = nonce16 | CBC_{AES128-DEC,K,IV=nonce}(SHA1(payload)|0^12)
                                       (analysis/MESCAL_SIGN.md) ; session_state = cle K + A, B, C, field.
NON portes : X, Y, queue20 de la requete (_Mib5yocT) ; la DERIVATION de K, A, B a partir du handshake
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


def build_handshake_request(cert_blob: bytes, rng=os.urandom) -> bytes:
    raise NotPortedError("X/Y/queue20 calcules par la boite blanche _Mib5yocT (71 M pas, aucun appel crypto "
                         "externe) : algorithme non extrait -- cf. analysis/MESCAL_ALGO.md")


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
    print("SELFTEST", "OK" if ok else "ECHEC")
    return ok


# ------------------------------------------------------------------ [appletrans] point d'entree
def generate_token(session_state=None, rng=os.urandom, backend="auto") -> bytes:
    """Fabrique un token `siri-absinthe-token-bin` (octets bruts, a encoder en base64).

    - `session_state` fourni (dict key/blob_a/blob_b/c/field_u32, cf. session_state_from_token) :
      signe un token NEUF (nonce frais) pour cette session -- implementation reelle (`sign`).
    - sans `session_state` : il faudrait executer le handshake Mescal (CreateSession) a partir de
      rien ; X/Y/queue20 de la requete et la derivation de K ne sont pas encore portes
      -> NotImplementedError.
    """
    if session_state is None:
        raise NotPortedError("generation offline complete non portee : le handshake Mescal "
                             "(X/Y/queue20 + derivation de K) n'est pas encore implemente ; "
                             "fournir un session_state (cle K + token de la session) ou un token "
                             "statique")
    return sign(session_state, rng=rng, backend=backend)


if __name__ == "__main__":
    _selftest()
