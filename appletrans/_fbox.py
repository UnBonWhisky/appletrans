"""fbox.py -- K = F(big2): whitebox signing-key derivation of signData: (Osprey), full port (stdlib only).

Decomposition (see MESCAL_COMPLETE.md, section "F DECOMPOSITION"), byte t = 0..15:

    K[t] = MU[t] ^ A(c_t ^ 0x62) ^ A(op_t) ^ d0_t ^ mask_t,   op_t = op_init_t ^ upd_t

  A        GF(2)-linear byte map (same in ct1/ct2), basis A(1<<k) = A_BASIS[k]; read from the final-round
           decode dec(G[i] ^ kappa_t) = A(i) ^ const (trace ct1 step 3780524, ct2 step 3989899).
  MU[t]    unique m such that AES_S[A(S_t[x]) ^ m] is affine in x; S_t = fixed __TEXT tables at runtime
           0x7ffa1376d564 ... (list S_T_RUNTIME, iteration i builds table t = T_OF_ITER[i]); same in ct1/ct2.
  c_t      share 1 (ported)  : c_t  = cf(b[224+t], b[48+t], b[240+t])            (writer static 0x7ffa02bb008a)
  op_init  share 2 (ported)  : ((b[224+j1]^b[192+j1]) - (b[224+j2]^b[240+j2])) ^ 0x55, j1=(3t+7)%16, j2=(11t+2)%16
                                                                                   (writer static 0x7ffa02bbe26e)
  upd_t    share 3 (ported)  : see share_upd.
  mask_t   (ported)          : see mask_t (post-final-round byte VM reduced to sec[idx_t] ^ 0x7e).
  d0_t     (ported)          : raw-word path (d0_raw) + override path (grid column 0 automaton, override_u).
"""


class NotPortedError(NotImplementedError):
    pass


A_BASIS = (0x86, 0xFA, 0xE7, 0x6D, 0x0B, 0x9E, 0xD2, 0xAF)
MU = bytes.fromhex("4058a77873 84d93b4192c1ac94328221".replace(" ", ""))
S_T_RUNTIME = (0x7ffa1376d564, 0x7ffa1376f164, 0x7ffa13770d64, 0x7ffa13772964, 0x7ffa13772464, 0x7ffa13774064,
               0x7ffa13775c64, 0x7ffa1376e864, 0x7ffa1376e364, 0x7ffa1376ff64, 0x7ffa13771b64, 0x7ffa13773764,
               0x7ffa13773264, 0x7ffa13774e64, 0x7ffa1376da64, 0x7ffa1376f664)   # slide 0x10a52000
T_OF_ITER = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)


def A(v: int) -> int:
    r = 0
    for k in range(8):
        if v >> k & 1:
            r ^= A_BASIS[k]
    return r


def cf(x: int, y: int, z: int) -> int:
    """share-1 combiner as executed (MBA form kept literally)."""
    s = ((z ^ x) + (y ^ x)) & 0xFF
    cl = (((2 * s) & 0xFC) + (s ^ 0xFE)) & 0xFF
    return (cl - ((2 * cl + 4) & 0xC4) + 0x64) & 0xFF


def share_c(b: bytes) -> bytes:
    return bytes(cf(b[224 + t], b[48 + t], b[240 + t]) for t in range(16))


def share_op_init(b: bytes) -> bytes:
    out = bytearray(16)
    for t in range(16):
        j1, j2 = (3 * t + 7) % 16, (11 * t + 2) % 16
        out[t] = (((b[224 + j1] ^ b[192 + j1]) - (b[224 + j2] ^ b[240 + j2])) & 0xFF) ^ 0x55
    return bytes(out)


# share 3 tables: fixed bytes of the reference binary (identical in ct1/ct2), copied by signData: to the stack
# (ct1 0x7ff7b9b7d980/da70/db60/dc60). Source runtime addresses (slide 0x10a52000): 0x7ffa137a9d90 (233),
# 0x7ffa137ba170 (239), 0x7ffa1378aa70 (241), 0x7ffa137693b0 (251).
CRT_Q = (233, 239, 241, 251)
CRT_C = (0x1F, 0x52, 0x4F, 0x78)
CRT_T = tuple(bytes.fromhex(h) for h in (
    "fe05f9ae1515992bf5900b42e671806ed3f34aee1d333be7a5ba0b9235c641d19d3ece501edd6f8aa4ef53dd7ff292f4c8f6e6eaf1"
    "c71fcb416c17d0ef08082da7b0b6aa5f6ceffef6968b9df20c698ac60eef5a6f18fad2789ab79efc032ad017bc4bce296fdc629b88"
    "0cc1087d83d478a35c4706b7aeaf13aac314ac69241c9c31c7113a1e0cd61e25f7d88667c79d0399cdd4c588ffb1e38fce1146d2a3"
    "76bb20e4717fb68e8b800329d80abe8b58665976b6d187c37c6ce07a4ff331c26c856adf9aab092977ed565f4f245ddd5747f44e74"
    "17b0a8d4fc2ce923c001603d65c3dd8d52b4c6e48a",
    "ceaafddb37ec6b938bb931f46ce08b04cc666f0a0a492db805dcd0267c7e665e81dc2ab2404e7a18118eafc9629babb40a696ab455"
    "eed95d966790a53f64b02d76850801a3980e03cdf05e9f2e02d13e5bb2d0344faea002998bdf550776073e8dcc438f72cb8c273437"
    "84d26c2c85eca127c83ffdbb421c11b7027dc508ad2c826496829a90ade898ff0ee6597e04cc89795f724ab149107ac520cc2809b8"
    "a1e0577d27eff7aeb36057f1798c9031f7e5eeeb95acd405cf97ea8b68d414f719a68da26d6431bbf7ca8e4ad0b886b90fe101ed98"
    "d0b861cef613253565e29e08aaf7bd570f50fa7ab77efdb3281e20",
    "e77b992dcf7f485f25dd6e1780daca15acf884f635515965595ac8d8386e56c96c03b93f35a3d38d04b37e392ff26951a53eafbbd1"
    "e5caf4dd5e5213e881d839d5c32d3f815fe6ca83b25f212c19db0c8f9aa65caa6c58d0104c117a73b805afd67de921833018a79f3e"
    "17dd5e86797024e58b223f3b08b0b689cf3d4bc175b561258fa9cfec19036b9d7b6021cdd83761788b1c7de3585085fd381fb70186"
    "45d9a82668fa37e897b45ef35b72be332cb66c5313cd434d1a969c5ff3421764c0dda62ede4daef6d2ae85c8749f66d1d664b5630f"
    "d8f67352e20bc08554c1261033a0d8650bc4a21cebe78b5a1c0fec8bcc",
    "2fc4097b23c464f11953c34228f440925d4c3145e01bfe4be004f7f065de0f5e436b10b85f740dd26b00618b759a12a820616bcb96"
    "8f8a141c3f40df2e4323677ed290c0d10fd7c5cf838c1a7a1c172ff1b7a631d9d96b02c4986781df8a454765ecf7d590852390f9ce"
    "66ab122b73f5151c1d2d1d80cce934d15f29ffba1592222c20eab1a7f70a0580f8c9dc4e8a645cec41384c4ff860bb4497cdf89fee"
    "9098604fbca5711e8745e0865c13356c1776fd8d35b17255991fcc0719bb72f351da99a8ef12b32ee8d72e3bd59971e5f55f894bb9"
    "b0072747206f211a34589dc93fdc3f51e9a9b7dd58cc9a09aa253a29a85804af3cb4b6665f1665"))
UPD_P = (276, 136, 44, 560)      # column c, byte k: b[UPD_P[c]+k] ^ b[UPD_Q[c]+k]
UPD_Q = (212, 216, 220, 208)


def share_upd(b: bytes) -> bytes:
    """share 3: column dword w_c = LE(b[P_c:P_c+4] ^ b[Q_c:Q_c+4]) (the engine stores w_c ^ 0x62028037 at
    heap ct1 0x7fbd76009c68+4c, writer static 0x7ffa02bce268, and xors 0x62028037 back before reducing);
    upd[4c+k] = CRT_T[k][w_c mod CRT_Q[k]] ^ CRT_C[k]   (code static 0x7ffa02bb556f.., pass 1)."""
    out = bytearray(16)
    for c in range(4):
        w = int.from_bytes(bytes(b[UPD_P[c] + k] ^ b[UPD_Q[c] + k] for k in range(4)), "little")
        for k in range(4):
            out[4 * c + k] = CRT_T[k][w % CRT_Q[k]] ^ CRT_C[k]
    return bytes(out)


def partial3(b: bytes) -> bytes:
    """MU ^ A(c^0x62) ^ A(op): everything but the residual d0_t ^ mask_t."""
    p, u = partial(b), share_upd(b)
    return bytes(p[t] ^ A(u[t]) for t in range(16))


# ---------------------------------------------------------------------------- mask_t (sub-port A, PORTED)
# The post-final-round byte VM (static 0x7ffa02be1c28..) xors each output byte with a value that depends only on
# a 7-entry per-session "secret" list sec[] and a per-byte index idx_t in 0..6:
#   sec[i] = b[p_i] ^ b[q_i] ^ 0x2b for i in MASK_PQ (writer static 0x7ffa02bc2322.. rbp-0xeaf..-0xea9, ct1 steps
#   3669866..3670029), sec[2] = 0x0f and sec[5] = 0x3a are immediates of the same block (mov byte [rbp-0xead],0xf;
#   [rbp-0xeaa]=0x3a); the per-index heap tables of the VM are filled from sec[i] (static 0x7ffa02bbc950).
#   idx: v_i = b[224+i] ^ b[240+i] (i=0..7), idx_{2i} = v_i % 7, idx_{2i+1} = (v_i // 7) % 7 (index bytes written
#   to stack +0x690.. at static 0x7ffa02bb7998.., ct1 steps 1051474..1052026, then copied to the heap list).
#   mask_t = sec[idx_t] ^ 0x7e.
MASK_PQ = {0: (50, 226), 1: (55, 199), 3: (203, 251), 4: (229, 53), 6: (227, 243)}
MASK_IMM = {2: 0x0F, 5: 0x3A}


def mask_t(b: bytes) -> bytes:
    sec = dict(MASK_IMM)
    for i, (p, q) in MASK_PQ.items():
        sec[i] = b[p] ^ b[q] ^ 0x2B
    idx = []
    for i in range(8):
        v = b[224 + i] ^ b[240 + i]
        idx += [v % 7, (v // 7) % 7]
    return bytes(sec[idx[t]] ^ 0x7E for t in range(16))


# ------------------------------------------------------------------- d0_t (sub-port B, PARTIALLY ported)
# d0_t = dec(G[0] ^ G[0x55] ^ E_t ^ 0x5097b9d9).  Structure (all from the ct1 trace, checked on ct2):
#  * PRNG x_{n+1} = (x_n^2 + 1) mod 4294967291 (static 0x7ffa02bbeb4c..), seed x_0 = LE32(b[230]^b[246],
#    b[237]^b[253], b[228]^b[244], b[234]^b[250])  (assembled at ct1 step 670226, static 0x7ffa02bc4226).
#  * msk = ~(1<<(x0&7) | 1<<(8+(x1&7)) | 1<<(16+(x2&7)) | 1<<(24+(x3&7)))   (rbp-0xe23..-0xe24, step 935685..)
#  * N   = (b[202]^b[250])<<8 | (b[195]^b[243])                            (rbp-0xe66, step 670330)
#  * Gs[i] = x12 ^ XOR_{k in bits(i)} x_{4+k}  (mod msk)  (stack table, ct1 0x7ff7b9b7dab0, steps 935991..)
#  * G[pi(i)] = Gs[i] ^ 0x5583ad34 with pi GF(2)-linear (fixed binary bytes 0x7ffa137aa0a1 / 0x7ffa137a07a1,
#    G writer static 0x7ffa02bc47ae); basis read from the ct1 tabs phase: PI_BASIS.
#  * dec(G[v] ^ 0x5583ad34) = A(v) ^ 0x55 for every v (both sessions)  =>  if E_t ^ 0x5097b9d9 == Gs[u] (mod msk)
#    then d0_t = A(0x55 ^ pi(u)) ^ 0x55.
#  * E_t ^ 0x5097b9d9 is either a RAW word LE32(b[p:p+4]^b[q:q+4]) (pre-AES writers, statics 0x7ffa02bb3f52,
#    0x7ffa02bdc578, 0x7ffa02bb53df; pairs D0_RAW) or, for an OVERRIDE t (p3 writers), Gs[x_t] with
#    x_t = XOR of 3 or 5 consecutive bytes of b[65..94] ^ a key-chain constant (binary table 0x7ffa13766044+off).
#    Which t are overridden, the byte group and the chain offset come from a 6x11 grid automaton of 2-bit cells
#    (cells from b[222..255,192..201] ^ b[48..63], stack ct1 0x7ff7b9b7d9c0, p3 steps 1052093..1082000):
#    NOT PORTED.  For an overridden t the raw word is not in the Gs coset, so the raw path reports None.
PI_BASIS = (0x3C, 0x44, 0x73, 0xCC, 0x50, 0xBA, 0x9E, 0xEE)
D0_RAW = {0: (208, 544), 1: (212, 548), 2: (216, 552), 3: (220, 556), 4: (208, 272), 5: (216, 280),
          6: (220, 284), 7: (208, 256), 8: (212, 260), 9: (216, 264), 10: (220, 268), 11: (128, 208),
          12: (132, 212), 13: (140, 220), 14: (208, 288), 15: (212, 292)}
# t3 (220,556): read from a reference run of ct1 with b[193] set so that pass 2 starts at row 3 (E_3 full 32-bit
# match, unique pair); t8 (212,260): reference run of py_live1 big2 (E_8 full 32-bit match, unique pair).
PRNG_P = 4294967291


def _lin(basis, v):
    r = 0
    for k in range(8):
        if v >> k & 1:
            r ^= basis[k]
    return r


def tabs_encoding(b: bytes):
    """(msk, N, Gs[256] mod msk) as built by the engine from big2."""
    x = ((b[234] ^ b[250]) << 24) | ((b[228] ^ b[244]) << 16) | ((b[237] ^ b[253]) << 8) | (b[230] ^ b[246])
    s = [x]
    for _ in range(12):
        x = (x * x + 1) % PRNG_P
        s.append(x)
    holes = (1 << (s[0] & 7)) | (1 << (8 + (s[1] & 7))) | (1 << (16 + (s[2] & 7))) | (1 << (24 + (s[3] & 7)))
    msk = 0xFFFFFFFF ^ holes
    gs = [(s[12] ^ _lin(s[4:12], i)) & msk for i in range(256)]
    n = ((b[202] ^ b[250]) << 8) | (b[195] ^ b[243])
    return msk, n, gs


def d0_from_u(u: int) -> int:
    return A(0x55 ^ _lin(PI_BASIS, u)) ^ 0x55


def d0_raw(b: bytes):
    """per-t d0 via the raw-word path; None where t is overridden (or has no known raw pair)."""
    msk, _, gs = tabs_encoding(b)
    inv = {v: i for i, v in enumerate(gs)}
    le = lambda p: int.from_bytes(bytes(b[p:p + 4]), "little")
    out = []
    for t in range(16):
        u = inv.get((le(D0_RAW[t][0]) ^ le(D0_RAW[t][1])) & msk) if t in D0_RAW else None
        out.append(None if u is None else d0_from_u(u))
    return out


# override path (phase p3).  Grid automaton, only column 0 decides d0 (cell c + 11*t, stack ct1 0x7ff7b9b7d9c0):
#  * fill: byte j=0..3 of column 0 is v = b[224+j] ^ b[48+j]; it gives rows 4j..4j+3 through GRID_CELLS (code
#    static 0x7ffa02bb8236.., ct1 steps 1052083..);
#  * pass 1: 0,1 -> 0x0a ; 2 -> 0x03 ; 3 -> 0x20 ;
#  * pass 2: rows (s+5j) mod 16, j = 0,1,.., s = (b[49]^b[193]) & 15 (static 0x7ffa02bb211e..0x7ffa02bb21cc,
#    ct1 steps 1056447..1056491, s=6) are forced to 0x20 while the column "cost" (0x0a:3, 0x03:5, 0x20:1 byte)
#    exceeds 32 (the 32-byte stream b[64..95]);
#  * readout: stream position p starts at 64; row t consumes 3 (0x0a), 5 (0x03) or 1 (0x20) bytes; an override
#    row sets u_t = XOR_k (b[p+k] ^ 0x1a ^ KEY[t][(p+k-64) & 15]) (E1 writer static 0x7ffa02baec61..), i.e.
#    E_t ^ 0x5097b9d9 = Gs[u_t].
#  KEY[t] = 16 bytes at runtime 0x7ffa13766024 + 32*t (per-t pointer slots [rbp-0xcc8]+8*(t+1), written at static
#  0x7ffa02bec163..; bytes identical in the ct1 and ct2 images, slide 0x10a52000).
OVR_KEY = bytes.fromhex(
    "57792e37f34517fa7582f815e61e2c591b35627bbf095bb639ceb459aa526015e7c99e8743f5a74ac53248a556ae9ce9"
    "052b7c65a11745a827d0aa47b44c7e0ba789dec703b5e70a857208e516eedca9af81d6cf0bbdef028d7a00ed1ee6d4a1"
    "cae4b3aa6ed88a67e81f65887b83b1c4def0a7be7acc9e73fc0b719c6f97a5d0e8c691884cfaa845ca3d47aa59a193e6"
    "e5cb9c8541f7a548c7304aa754ac9eeb86a8ffe62294c62ba45329c437cffd88456b3c25e15705e86790ea07f40c3e4b"
    "17396e77b30557ba35c2b855a65e6c1995bbecf53187d538b7403ad724dcee9b5d73243df94f1df07f88f21fec142653"
    "7b55021bdf693bd659aed439ca320075")


def _grid_cells(v: int):
    """the 4 two-bit cells of a fill byte, as executed (division-by-constant forms kept literally)."""
    t = (v * 37) >> 8
    q7 = ((((v - t) & 0xFF) >> 1) + t) >> 2
    return [(q7 + v) & 3, (((v * 19) >> 9) + v) & 3, (((v * 0xAF) >> 13) + v) & 3,
            (v - ((v * 0xD5) >> 14) * 0x4D) & 3]


def grid_col0(b: bytes):
    col = []
    for j in range(4):
        col += _grid_cells(b[224 + j] ^ b[48 + j])
    col = [{0: 0x0A, 1: 0x0A, 2: 0x03, 3: 0x20}[c] for c in col]
    cost = {0x0A: 3, 0x03: 5, 0x20: 1}
    j, start = 0, (b[49] ^ b[193]) & 0xF
    while sum(cost[c] for c in col) > 32 and j < 16:
        col[(start + 5 * j) % 16] = 0x20
        j += 1
    return col


def override_u(b: bytes):
    """{t: u_t} for the overridden bytes."""
    col = grid_col0(b)
    p, out = 64, {}
    for t in range(16):
        n = {0x0A: 3, 0x03: 5, 0x20: 1}[col[t]]
        if col[t] != 0x20:
            u = 0
            for k in range(n):
                u ^= b[p + k] ^ 0x1A ^ OVR_KEY[16 * t + ((p + k - 64) & 15)]
            out[t] = u
        p += n
    return out


def d0_t(b: bytes) -> bytes:
    raw, ov = d0_raw(b), override_u(b)
    return bytes(d0_from_u(ov[t]) if t in ov else raw[t] for t in range(16))


def K_known(b: bytes):
    """K bytes computable without the override automaton (None elsewhere)."""
    p, m, d = partial3(b), mask_t(b), d0_raw(b)
    return [None if d[t] is None else p[t] ^ m[t] ^ d[t] for t in range(16)]


def residual_d0_mask(b: bytes) -> bytes:
    raw, ov = d0_raw(b), override_u(b)
    miss = [t for t in range(16) if t not in ov and raw[t] is None]
    if miss:   # a non-overridden t whose raw word is outside the Gs coset: inconsistent big2
        raise ValueError("raw word of t=%s not in the session encoding" % miss)
    d = d0_t(b)
    m = mask_t(b)
    return bytes(d[t] ^ m[t] for t in range(16))


def partial(b: bytes) -> bytes:
    """MU ^ A(c^0x62) ^ A(op_init): the ported part of K (K = partial ^ A(upd) ^ residual)."""
    c, oi = share_c(b), share_op_init(b)
    return bytes(MU[t] ^ A(c[t] ^ 0x62) ^ A(oi[t]) for t in range(16))


def F(big2: bytes) -> bytes:
    if len(big2) != 576:
        raise ValueError("big2 must be 576 bytes")
    p = partial3(big2)
    r = residual_d0_mask(big2)
    return bytes(p[t] ^ r[t] for t in range(16))


# ---------------------------------------------------------------------------------------------- self-test
# trace-read vectors (registers/memory of the reference run), used only to check the ported shares
_VEC = {
    "ct1": dict(K="a34cb809701fa0f35dcbaaedac8cc1e5", c="1e0a74beadfb76402dbc656ee276e681",
                op_init="d07fe8341f1fcf27239b3db1e6bbe856", upd="f99758565e53aa27c28e85b7506592b3",
                mask="b529b52944b544b571714444b5b5b515", d0="ee9286129839fc192c44e39205e16ecc"),
    "ct2": dict(K="ce54842387dc405185ad9688b6b560d1", c="a47772a1dd9b8e362e59b0bae2781ccd",
                op_init="881347e6ae85e2eeeb332c881b9f53c2", upd="a92803e2ec6d158f8f8286ccb4af5686",
                mask="970f97970f440f7197c6c60f0fcaca0f", d0="61ed8a2a1f918cefa0c1bb0545447e0d"),
    "py_live1": dict(K="a2ad6d9cfd18387809e503452b3ad80d"),   # DFA, big2 injected into the ct2 sign
}


def _load_big2(d):
    import json, os, sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import mescal
    a = bytes.fromhex(json.load(open(os.path.join(d, "secrets.json")))["a"])
    body = mescal.parse_session_info(open(os.path.join(d, "si.bin"), "rb").read())["body"]
    return mescal.parse_session_plain(mescal.decrypt_session_body(a, body, backend="py"))["big2"]


if __name__ == "__main__":
    import os
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "capture", "traces")
    ok = True
    for s, v in _VEC.items():
        b = _load_big2(os.path.join(root, s))
        line = [s]
        if "c" in v:
            g1 = share_c(b).hex() == v["c"]; g2 = share_op_init(b).hex() == v["op_init"]
            g3 = share_upd(b).hex() == v["upd"]
            ok &= g1 and g2 and g3
            line += ["c_t %s" % ("OK" if g1 else "FAIL"), "op_init %s" % ("OK" if g2 else "FAIL"),
                     "upd %s" % ("OK" if g3 else "FAIL")]
        try:
            k = F(b).hex()
            g = k == v["K"]; ok &= g
            line.append("K %s %s target %s" % ("OK" if g else "FAIL", k, v["K"]))
        except NotPortedError as e:
            kk = K_known(b); tk = bytes.fromhex(v["K"])
            good = all(kk[t] is None or kk[t] == tk[t] for t in range(16)); ok &= good
            line.append("K partial %s: %s target %s (%s)" % (
                "OK" if good else "FAIL", "".join("--" if x is None else "%02x" % x for x in kk), v["K"], e))
        if "mask" in v:
            g = mask_t(b).hex() == v["mask"]; ok &= g
            line.append("mask %s" % ("OK" if g else "FAIL"))
        if "d0" in v:
            g = d0_t(b).hex() == v["d0"]; ok &= g
            line.append("d0 %s (overrides t=%s)" % ("OK" if g else "FAIL", sorted(override_u(b))))
        print("  ".join(line))
    print("SHARES OK" if ok else "FAIL")
