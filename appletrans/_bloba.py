"""bloba.py -- champ "A" (blob_a, 256 o) du jeton Mescal `siri-absinthe-token-bin`, porte en Python pur (stdlib).

Releve dynamique (analysis/MESCAL_SIGN.md, section BLOB_A ; traces capture/traces/ct1, ct2, signtrace_r1) :

    M      = T1(68) | R1(60) | T2(110) | R2(18)                     (256 o, clair)
    blob_a = E(M[0:128]) | E(M[128:256])
    E      = reseau de Feistel a 7 tours sur des moities de 64 o, SANS cle de tour :
             (L, R) -> (R, L xor F(R))   ; sortie = (L7, R7) concatenes
    F(b)   : w = (b[j] + j)_{j<64} | TAIL(16)                            (80 o, arithmetique mod 256)
             passe 0  : w[i] = T0[w[i]] + i + 0xdc                       i = 0..79, en place
             passes 1-4 (k = 0x74, 0xc5, 0x16, 0x67) :
                        w[i] ^= TA[w[i-5 mod 80]] + TB[w[i-25 mod 80]] + i + k   (en place, sequentiel)
             passe 5  : w[i] = T5[w[i]] + i + 0xbc
             F(b) = w[0:64]

Entrees consommees : AUCUNE donnee de session. T1, T2, TAIL, T0, TA, TB, T5 sont des constantes de l'image Osprey
(adresses statiques ci-dessous, verifiables par `check_constants(<Osprey>)`) ; R1, R2 = 78 octets aleatoires, chacun
different de 0x1a (le generateur du moteur -- MT19937 du processus, `cmp al,0x1a` @0x7ffa02bd2d40 -- retire 0x1a).
Le moteur calcule blob_a UNE fois par session (premiere signData:) puis le met en cache : d'ou la constance
observee entre signatures d'une meme session (trace2 de signtrace_r1 n'execute pas ce calcul).

    python analysis/bloba.py            # auto-test (vecteurs de trace + 28 jetons captures)
"""
import os

OSPREY_TEXT_BASE = 0x7FFA02B33000      # vmaddr de __TEXT d'Osprey (offset fichier 0)

# ---- constantes de l'image Osprey (macOS 15.0.1 24A348), lues aux adresses statiques indiquees ----------------
# gabarits du clair M (copies verbatim par signData: dans le tampon de 256 o)
T1 = bytes.fromhex(                     # @0x7ffa02d53830, 68 o
    "3e0869466f6f312c3100eaeaeaeaeaea0d585858583939585858585858002531313131313131312d323232322d333333"
    "332d343434342d35353535353535353535353500")
T2 = bytes.fromhex(                     # @0x7ffa02d70270, 110 o
    "6e2532323232323232322d333333332d343434342d353535352d3636363636363636363636360015466f6f2d33333333"
    "333333333333333333333333000639395a3939002531313131313131312d323232322d333333332d343434342d353535"
    "3535353535353535350000000001")
# 16 derniers octets de l'etat de F : `movdqa xmm0,[rip+0x13eb10]` @0x7ffa02bc68f8 -> @0x7ffa02d05410, stocke XOR 0x21
TAIL_ENC = bytes.fromhex("3b30f298ff6a442a8ea6a37eb350b1c8")
TAIL = bytes(c ^ 0x21 for c in TAIL_ENC)
# permutations d'octets (indexees par la valeur vraie ; l'etat est stocke XOR 0x21 dans le moteur)
T0 = bytes.fromhex(                     # @0x7ffa02d0c590 (passe 0)
    "7527d9d1e2d789e0a5fa0caf307cb77f2bde8ab35e1a346578221ea72e2a311628e75a9e97b5473acf38cb4d76567a3948648d24a498d86981aa726b5bc6b0ea"
    "820d01ff6cf37e1f0ee4b155a0358406b962965ce68b6e07d50f234e4f61b63c87a6b245548febf1a86dd0c7c2f5d604ddd271053237acf8b86600f6aedfa285"
    "8e3e139349eda3fbbdc55f579102b415264c10197033da794af9ca12a14641803de32f189fa90b21dc0388c0206a7d9a2c99c8c417e1867711593bfc3f6f6795"
    "d35074bbec0a681443ab36fd1be87325bfbef0fe5229909d7be9db5163582def4bee09e54260ccf41df79bf240bcd4c1925d08839cba53cec9c38c1c44cdad94")
TA = bytes.fromhex(                     # @0x7ffa02d74ff0 (passes 1-4, terme w[i-5])
    "8594a30adcc6d853e3c94696d54ebeb5f84bed0982641ed61f45f4bbe662e1fee8e728f22954c592e99b51fb7a83f73552d3db9e0cf63e6aab632560ea3b2d73"
    "b936ceca013f9f907911265b7767bd6f03653a37a9c7410b2306e28a6c42bca556303912337299fc194c14cc50c1a26168989313f5491bc3cde57f8724913dde"
    "d4050d715f341ab670da202207b88dc4b08f4db4977ef1eb75aacfd21de40e0084d986c08bf00f7817fd5843815766e015a42721f37647a8ee187db15dc2108e"
    "6e4a2e95baae69faaca16b74d07becb2ef2ac87cddbf5c4f5ad755cb80a0599c082bb38c3c886d5e449aaf482c3840312f9dd1f9ff0402891cadb716a632a7df")
TB = bytes.fromhex(                     # @0x7ffa02d4d5b0 (passes 1-4, terme w[i-25])
    "4a67e021000716bcaf708fb63a02bae791e9b75b01817eae24037ff2cdc52b337665054f38341c87d583addda9ecffc7f90f8d971d08ab516b8a10da78304cf1"
    "808bc21760ee2d2e1b5dd1c849bf6957d8045cfa642941c0e1130958a6ebb199c13e8c2af87182cb9b84b43b7c0c37313ce4b2d0f753b95e442fb02c89620be5"
    "a4d3ce0a7aa1194e1f061e1a0e95681277505245473f6315256d206cfc9d93ea48d794887b14b8d4a05ac936e2d96f9ab5aa8523ca8e18556aa766c639bb3da8"
    "def5567986cc27d226acbdcf11be43fd6e0ddc61efed72fb74f690a39fc3fe549ce822a5dff34b4292739e4df0e628d6595fc47da2b3759646f432e3403598db")
T5 = bytes.fromhex(                     # @0x7ffa02d3e260 (passe 5)
    "20c38a492a634c667bbadb6cf0287043d941730729a9a474fe5fab38959df7efacbd5d1bf2ee46e38ddf758581362ba3315bd5d345627719b7e05a90b2fa1639"
    "aad768530a34f5f4470599a2216bc113925e0630be01e96a894f61127c3779d169e4d60032b9a897c7de6ee7a656f3f9e63e789a330f71041efb7af6e108573d"
    "7e8f9460b0c951144b5c445054cdc258b31a181d23ebbf4dfdb54ab626c5cf402293cee2a74e728eca10a1ec8891bbd06d80ddffa0d4520dc083bc9cf167e582"
    "842d0cb1dc960398fc76659b59641f25b45586093b35b827ae2cda7fcb9f240ec642487d8b2f17e8d8afc4153a3c028c110b9ea5c86fadcc1c2ef83feaedd287")
# constantes additives des passes : compteur d'octet du moteur (dl/sil/r15b = 0x40 + 80*p + i) + immediat de la boucle
#   p0 @0x7ffa02bc6910 (MBA -> +0x9c), p1 @0x7ffa02bdf540 (+0xe4), p2 @0x7ffa02bc87c0 (+0xe5), p3 @0x7ffa02bbddd0 (+0xe6),
#   p4 @0x7ffa02bb6910 (+0xe7), p5 @0x7ffa02bdb7d0 (MBA -> +0xec)
PASS_K = (0xDC, 0x74, 0xC5, 0x16, 0x67, 0xBC)
ROUNDS = 7                              # 7 iterations de la boucle de tour par moitie (trace ct1 : 14 tours / 2 moities)
REJECT = 0x1A                           # valeur d'octet aleatoire rejetee par le generateur

_CONST_ADDRS = {"T1": (0x7FFA02D53830, T1), "T2": (0x7FFA02D70270, T2), "TAIL_ENC": (0x7FFA02D05410, TAIL_ENC),
                "T0": (0x7FFA02D0C590, T0), "TA": (0x7FFA02D74FF0, TA), "TB": (0x7FFA02D4D5B0, TB),
                "T5": (0x7FFA02D3E260, T5)}


def check_constants(osprey_path):
    """verifie chaque constante contre le binaire de reference (offset fichier = vmaddr - base __TEXT)."""
    img = open(osprey_path, "rb").read()
    return {k: img[a - OSPREY_TEXT_BASE:a - OSPREY_TEXT_BASE + len(v)] == v for k, (a, v) in _CONST_ADDRS.items()}


def round_function(b: bytes) -> bytes:
    """F : 64 o -> 64 o (fixe, sans cle de session)."""
    w = bytearray((b[j] + j) & 0xFF for j in range(64)) + bytearray(TAIL)
    for i in range(80):
        w[i] = (T0[w[i]] + i + PASS_K[0]) & 0xFF
    for k in PASS_K[1:5]:
        for i in range(80):
            w[i] ^= (TA[w[(i - 5) % 80]] + TB[w[(i - 25) % 80]] + i + k) & 0xFF
    for i in range(80):
        w[i] = (T5[w[i]] + i + PASS_K[5]) & 0xFF
    return bytes(w[:64])


def _xor(a, b):
    return bytes(p ^ q for p, q in zip(a, b))


def encrypt_half(m: bytes) -> bytes:
    assert len(m) == 128
    left, right = m[:64], m[64:]
    for _ in range(ROUNDS):
        left, right = right, _xor(left, round_function(right))
    return left + right


def decrypt_half(c: bytes) -> bytes:
    assert len(c) == 128
    left, right = c[:64], c[64:]
    for _ in range(ROUNDS):
        left, right = _xor(right, round_function(left)), left
    return left + right


def random_bytes(n: int, rng=os.urandom) -> bytes:
    out = bytearray()
    while len(out) < n:
        out += bytes(c for c in rng(n - len(out)) if c != REJECT)
    return bytes(out)


def plaintext(r1: bytes, r2: bytes) -> bytes:
    assert len(r1) == 60 and len(r2) == 18
    return T1 + r1 + T2 + r2


def blob_a_from_plain(m: bytes) -> bytes:
    assert len(m) == 256
    return encrypt_half(m[:128]) + encrypt_half(m[128:])


def blob_a(session_state=None, rng=os.urandom) -> bytes:
    """blob_a (256 o) pour une session. `session_state` n'est PAS consomme (aucune entree de session dans le
    calcul du moteur) ; il est accepte pour l'interface et, s'il contient deja "blob_a", ce blob est renvoye
    (le moteur reutilise le meme blob_a pour toutes les signatures d'une session)."""
    if session_state and session_state.get("blob_a"):
        return session_state["blob_a"]
    return blob_a_from_plain(plaintext(random_bytes(60, rng), random_bytes(18, rng)))


def open_blob_a(a: bytes) -> dict:
    """inverse (analyse/controle) : clair M, conformite du gabarit, alea R1|R2."""
    m = decrypt_half(a[:128]) + decrypt_half(a[128:])
    r = m[68:128] + m[238:256]
    return dict(plain=m, template_ok=(m[:68] == T1 and m[128:238] == T2), random=r, reject_ok=REJECT not in r)


# ---- auto-test --------------------------------------------------------------------------------------------------
# vecteurs releves dans la memoire du moteur (tampon de 256 o de signData:, capture/traces/ct1 et ct2, sign1) :
#   ct1 : R1 = tampon 0x600001df0044 au pas 163 700 ; R2 = 0x600001df00ee au pas 493 000
#   ct2 : R1 = tampon 0x600000618844 au pas 174 000 ; R2 = 0x6000006188ee au pas 502 700
_VECTORS = {
    "ct1": ("3abf9a46a69bdcc8bc614f98f30e6badcb6b803ef6c286fc5fb9c304bf4002bf30f59f137e64628088d283446e11a8e0"
            "716083a72b945079031bbf6a", "d491dfd8d7292dbc8165a1a5f5a2d32a3042"),
    "ct2": ("fa4f9d12b06d855ae535d7ca6f5ad25a4360fb61349984fe66be99dce151219924fcf20ef14996b519cb2f3198698cd5"
            "a36e162e4ffc83d59bc8a82d", "0464c2b8773e26228073c3e7736f3a1f3675"),
}


def _selftest():
    import glob
    import struct
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    tr = os.path.join(root, "capture", "traces")

    def blob_of(tok):
        lb = struct.unpack(">I", tok[42:46])[0]
        return tok[46:46 + lb]
    ok = True
    for s, (r1, r2) in _VECTORS.items():
        tok = open(os.path.join(tr, s, "token1.bin"), "rb").read()
        got = blob_a_from_plain(plaintext(bytes.fromhex(r1), bytes.fromhex(r2)))
        print(f"[{s}] blob_a recalcule (alea du moteur) == jeton : {got == blob_of(tok)}")
        ok &= got == blob_of(tok)
    n = 0
    for f in sorted(glob.glob(os.path.join(tr, "*", "token*.bin"))):
        o = open_blob_a(blob_of(open(f, "rb").read()))
        n += 1
        if not (o["template_ok"] and o["reject_ok"]):
            print("  gabarit NON conforme :", f)
            ok = False
    print(f"jetons captures ouverts : {n}, gabarit conforme partout : {ok}")
    a = blob_a()
    o = open_blob_a(a)
    print("blob_a neuf : 256 o, gabarit", o["template_ok"], len(a) == 256)
    osp = os.path.join(root, "dylibs", "Osprey")
    if os.path.exists(osp):
        c = check_constants(osp)
        print("constantes == binaire Osprey :", c)
        ok &= all(c.values())
    print("SELFTEST", "OK" if ok and o["template_ok"] else "ECHEC")


if __name__ == "__main__":
    _selftest()
