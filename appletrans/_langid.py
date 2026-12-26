"""langid.py - byte-faithful, pure-Python (stdlib only) port of Apple's on-device language identification.

Reference: macOS x86_64 (Haswell, AVX2/FMA, no AVX-512), NLLanguageRecognizer -> CoreNLP NLLanguageIdentifier ->
Montreal -> Espresso CPU/BNNS kernels on the quantized models {latin,cyrl,ar,devn,cj}_quant.espresso.* + *_vocab.dat.
Every numeric step reproduces the instruction sequence of the reference kernels (see ALGO.md for the addresses).

API:
    detect(text)        -> (language, probability) or (None, 0.0)
    probabilities(text) -> {language: probability}   (same set/order/values as languageHypothesesWithMaximum:)
    LanguageIdentifier(model_dir) for an explicit model directory (default: ./data next to this file).
Probabilities are float32 values (returned as Python floats), exactly as NLLanguageRecognizer reports them.
"""
import array
import bisect
import hashlib
import json
import math
import os
import struct
import sys
import unicodedata
from decimal import Decimal

__all__ = ["detect", "probabilities", "LanguageIdentifier"]

# ----------------------------------------------------------------------------------------------------------
# float32 helpers
# ----------------------------------------------------------------------------------------------------------
_PF = struct.Struct("<f")
_PI = struct.Struct("<I")
_PD = struct.Struct("<d")
_PQ = struct.Struct("<Q")
_INF = float("inf")


def f32(x):
    """Round a Python float (double) to the nearest float32 (ties to even), keeping it as a Python float."""
    try:
        return _PF.unpack(_PF.pack(x))[0]
    except OverflowError:
        return _INF if x > 0 else -_INF


def fbits(u):
    return _PF.unpack(_PI.pack(u & 0xFFFFFFFF))[0]


def bitsf(x):
    return _PI.unpack(_PF.pack(x))[0]


def dbits(u):
    return _PD.unpack(_PQ.pack(u & 0xFFFFFFFFFFFFFFFF))[0]


def bitsd(x):
    return _PQ.unpack(_PD.pack(x))[0]


def _next32(r, toward_up):
    b = bitsf(r)
    if r == 0.0:
        return fbits(1) if toward_up else fbits(0x80000001)
    if (r > 0) == toward_up:
        return fbits(b + 1)
    return fbits(b - 1)


def fma32(a, b, c):
    """Single-precision fused multiply-add (vfmadd*ps / vDSP_vma), correctly rounded, ties to even.
    a*b of two float32 is exact in double; s = round64(a*b + c) can only mislead float32 rounding when s is an
    exact float32 midpoint, which is resolved with the exact TwoSum residual."""
    p = a * b
    s = p + c
    r = f32(s)
    if r == s:
        return r
    n = _next32(r, s > r)
    if (r + n) * 0.5 != s:  # not a midpoint: round32(s) is the correctly rounded result
        return r
    t = s - p
    err = (p - (s - t)) + (c - t)
    if err == 0.0:
        return r  # true tie, f32 already rounded to even
    return n if (err > 0) == (n > r) else r


# ----------------------------------------------------------------------------------------------------------
# libvMisc vvexpf, AVX2 variant (resolver -> ___lldb_unnamed_symbol996 @ static 0x7FF8206E0400)
# ----------------------------------------------------------------------------------------------------------
VV_LO, VV_HI, L2E = fbits(0xC2CFF1B5), fbits(0x42B17218), fbits(0x3FB8AA3B)
VV_C1, VV_C2 = fbits(0xBF318000), fbits(0x395E8083)
VV_A, VV_B, VV_C, VV_D, VV_E = (fbits(0x3AEA6BC0), fbits(0x3C045BFB), fbits(0x3D2AEE9A), fbits(0x3E2AA92B),
                                fbits(0x3F000001))
VV_DENORM = fbits(0x00400000)


def vvexpf(x):
    if x < VV_LO:  # maxps(LO, x)
        x = VV_LO
    if x > VV_HI:  # minps(HI, x)
        x = VV_HI
    k = math.floor(f32(x * L2E))
    r = fma32(k, VV_C1, x)
    r = fma32(k, VV_C2, r)
    p = fma32(r, VV_A, VV_B)
    p = fma32(r, p, VV_C)
    p = fma32(r, p, VV_D)
    p = fma32(r, p, VV_E)
    p = fma32(r, p, 1.0)
    p = fma32(r, p, 1.0)
    e = k + 127
    if e < 1:
        return f32(f32(p * fbits((k + 254) << 23)) * VV_DENORM)
    return f32(p * fbits(e << 23))


def sigmoid(x):
    # Espresso apply_nonlinearity2 sigmoid: vneg -> vvexpf -> +1 -> vvrecf (vvrecf == correctly rounded 1/x)
    return f32(1.0 / f32(1.0 + vvexpf(-x)))


def tanh_(x):
    # scaled tanh (alpha=beta=1): vsmul(-2) -> vvexpf -> +1 -> vvrecf -> vsmsa(r*2 + -1); r*2 is exact
    r = f32(1.0 / f32(1.0 + vvexpf(f32(x * -2.0))))
    return f32(r * 2.0 - 1.0)


# ----------------------------------------------------------------------------------------------------------
# libsystem_m expf / log10f / __exp10f (x86_64), constants read from the process image (see ALGO.md)
# ----------------------------------------------------------------------------------------------------------
_EXP2_32 = [2.0 ** (j / 32) for j in range(32)]  # 2^(j/32) table; verified bit-identical to the binary's table
# log10(1+j/256) via Decimal (correctly rounded) instead of the platform's math.log10:
# glibc's log10f differs by 1 ulp on ~1/3 of the entries, which breaks the bit-exact table
# below. The argument 1+j/256 is exact in binary and IEEE division is correctly rounded, so
# this reproduces the reference libm table on every platform.
_L10_TAB = [(float(Decimal(1 + j / 256).log10()), 1 / (1 + j / 256)) for j in range(256)]
# sha256 of the reference tables as dumped from libsystem_m (__exp10f/expf table @0x7FF81EE20158 / 0x..20028,
# log10f table @0x7FF81EE10B30): the generated tables must reproduce them bit for bit.
_TAB_SHA = "209671e316e6646592a513b9fc05003f3a55f54c41187dafd4d09d3ac566cade"
FLT_MAX = fbits(0x7F7FFFFF)
FLT_EPS = fbits(0x34000000)

LM_EXP_K = fbits(0x43B8AA3B)            # 256*log2(e)
LM_EXP_D = dbits(0x3F662E42FEFA39EF)    # ln2/256
LM_EXP_P = (dbits(0x3FC581F10F30AC6B), dbits(0x3FDFFFD1836C82C5), dbits(0x3FF0000003962515))
LM_X10_K = fbits(0x44549A78)            # 256*log2(10)
LM_X10_D = dbits(0x3F534413509F79FF)    # log10(2)/256
LM_X10_P = (dbits(0x4000692155A48850), dbits(0x40053505D6E95E31), dbits(0x40026BB1BFDD102E))
LM_X10_SMALL = fbits(0x40135D8E)        # ln(10) for |x| < 2^-17
LM_L10_LOG2 = dbits(0x3FD34413509F79FF)  # log10(2)
LM_L10_C = (dbits(0x3FF0000000000000), dbits(0x3FE0000000000000), dbits(0x3FD5555555555555),
            dbits(0x3FD0000000000000), dbits(0x3FC999999999999A), dbits(0x3FDBCB7B1526E50D))


def _tbl_scaled(e):
    """table entry 2^((e>>3 & 31)/32) with (e>>8) added to the double exponent (paddq of (e & ~0xff) << 44)."""
    tb = bitsd(_EXP2_32[(e & 0xF8) >> 3])
    return dbits(tb + (((e & 0xFFFFFF00) & 0xFFFFFFFF) << 44))


def libm_expf(x):
    ax = bitsf(x) & 0x7FFFFFFF
    d = ax - 0x37000000
    if (d & 0xFFFFFFFF) > 0x0C000000:
        if d < 0:
            return f32(x + 1.0)
        if x > 0 or x != x:
            return f32(x * FLT_MAX)
        return 0.0
    e = int(f32(x * LM_EXP_K)) & -8  # cvttss2si then and $-8
    if e >= 0x8000:
        return f32(x * FLT_MAX)
    r = x - e * LM_EXP_D
    T = _tbl_scaled(e)
    p = (LM_EXP_P[0] * r + LM_EXP_P[1]) * r + LM_EXP_P[2]
    return f32((r * T) * p + T)


def libm_exp10f(x):
    ax = bitsf(x) & 0x7FFFFFFF
    d = ax - 0x37000000
    if (d & 0xFFFFFFFF) > 0x0C000000:
        if d < 0:
            return f32(f32(x * LM_X10_SMALL) + 1.0)
        if x > 0 or x != x:
            return f32(f32(x * -FLT_MAX) * -FLT_MAX)
        return 0.0
    e = int(f32(x * LM_X10_K)) & -8
    if e >= 0x8000:
        return f32(f32(x * -FLT_MAX) * -FLT_MAX)
    r = x - e * LM_X10_D
    T = _tbl_scaled(e)
    p = (LM_X10_P[0] * r + LM_X10_P[1]) * r + LM_X10_P[2]
    return f32((r * T) * p + T)


def libm_log10f(x):
    b = bitsf(x)
    v = (b + 0x800000) & 0xFFFFFFFF
    if (v - 0x100000000 if v >= 0x80000000 else v) <= 0x800000:  # signed compare: zero, negative, inf, NaN
        if x != x:
            return x + x
        if x < 0:
            return float("nan")
        if x > 0:
            return x  # +inf
        return -_INF
    ex = -127
    if b < 0x800000:  # subnormal
        ex -= 126
        b = bitsf(f32(fbits(b | 0x3F800000) - 1.0))
    ex += b >> 23
    xe = ex * LM_L10_LOG2
    j = (b & 0x7F8000) >> 15
    m = fbits((b & 0x7FFF) | 0x3F800000)
    lg, rc = _L10_TAB[j]
    r = (m - LM_L10_C[0]) * rc
    r2 = r * r
    a = (LM_L10_C[4] * r2 + LM_L10_C[2]) * r2 * r
    c = (LM_L10_C[3] * r2 + LM_L10_C[1]) * r2
    y = ((r - c) + a) * LM_L10_C[5] + lg + xe
    return f32(y)


def _check_tables():
    h = hashlib.sha256()
    for v in _EXP2_32:
        h.update(_PD.pack(v))
    for a, b in _L10_TAB:
        h.update(_PD.pack(a) + _PD.pack(b))
    if h.hexdigest() != _TAB_SHA:
        raise RuntimeError("this platform's math.log10/pow do not reproduce the reference libm tables")


_check_tables()


# ----------------------------------------------------------------------------------------------------------
# BNNS softmax (libBNNS ___lldb_unnamed_symbol1090, BNNSFilterApplyBatch on a vector activation)
# ----------------------------------------------------------------------------------------------------------
BX_LO, BX_HI = fbits(0xC2CE8ED0), fbits(0x42B17218)
BX_P = [fbits(u) for u in (0x39506967, 0x3AB743CE, 0x3C088908, 0x3D2AA9C1, 0x3E2AAAAA, 0x3F000000)]
BX_NEGSCALE, BX_POSSCALE = fbits(0x2F000000), 2.0


def _bnns_vexp1(x):
    if (bitsf(x) & 0x7F800000) == 0:  # exponent field zero (0 / subnormal) -> 0
        x = 0.0
    x = min(BX_HI, max(BX_LO, x))
    k = round(f32(x * L2E))  # cvtps2dq: round half to even (Python round() is half-even)
    neg = not (0.0 < x)
    r = fma32(k, VV_C1, x)
    r = fma32(k, VV_C2, r)
    p = fma32(r, BX_P[0], BX_P[1])
    for c in BX_P[2:]:
        p = fma32(r, p, c)
    E = fbits((k + (160 if neg else 126)) << 23)
    q = fma32(p, f32(r * r), r)
    q = fma32(E, q, E)
    return f32(q * (BX_NEGSCALE if neg else BX_POSSCALE))


def softmax_bnns(x):
    """Output buffer is 32-byte aligned in Espresso (no scalar head): blocks of 8 use the vector polynomial,
    the tail uses libm expf; sum = head(seq) + hsum(8 lane accumulators) + tail(seq); out = e * (1/sum)."""
    n = len(x)
    m = -FLT_MAX
    for v in x:
        m = max(m, v)
    z = [f32(v - m) for v in x]
    e = [0.0] * n
    s = 0.0
    i = 0
    if n >= 8:
        acc = [0.0] * 8
        while i + 8 <= n:
            for j in range(8):
                v = _bnns_vexp1(z[i + j])
                e[i + j] = v
                acc[j] = f32(acc[j] + v)
            i += 8
        a = [f32(acc[j] + acc[j + 4]) for j in range(4)]
        s = f32(s + f32(f32(a[0] + a[2]) + f32(a[1] + a[3])))
    while i < n:
        e[i] = libm_expf(z[i])
        s = f32(s + e[i])
        i += 1
    inv = f32(1.0 / s)
    return [f32(v * inv) for v in e]


# ----------------------------------------------------------------------------------------------------------
# Espresso quantized primitives
# ----------------------------------------------------------------------------------------------------------
def dyn_quant(x, K):
    """dynamic_quantize_kernel_cpu::__launch_simple_mode: maxmgv, scale=min(127/m, 2^31/(K*127)),
    q = vDSP_vfixr8(x*scale) (round half to even, wraps)."""
    m = 0.0
    for v in x:
        a = abs(v)
        if a > m:
            m = a
    if not (fbits(0x2EDBE6FF) < m):  # 1e-10f
        m = 1.0
    lim = f32(2147483648.0 / f32(float(K) * 127.0))
    s0 = f32(127.0 / m)
    scale = s0 if s0 < lim else lim
    q = []
    for v in x:
        t = round(f32(v * scale))
        q.append(((t + 128) & 255) - 128)
    return q, scale


class _QMat:
    """int8 matrix W[R][C] (row-major as stored), product W@q (q int8) computed exactly with packed big ints."""

    def __init__(self, raw, R, C):
        w = array.array("b", raw[:R * C])
        self.R, self.C = R, C
        self.rowsum = [sum(w[i * C:(i + 1) * C]) for i in range(R)]
        self.cols = []
        for j in range(C):
            col = bytearray(4 * R)
            for i in range(R):
                col[4 * i] = w[i * C + j] + 128
            self.cols.append(int.from_bytes(col, "little"))
        self.wT = w  # kept for column lookups (embedding)

    def matvec(self, q):
        t = 0
        sq = 0
        for j, qj in enumerate(q):
            t += (qj + 128) * self.cols[j]
            sq += qj
        out = array.array("I")
        out.frombytes(t.to_bytes(4 * self.R, "little"))
        if sys.byteorder != "little":
            out.byteswap()
        k = 128 * sq + 16384 * self.C
        rs = self.rowsum
        return [out[i] - 128 * rs[i] - k for i in range(self.R)]


def dequant(acc, wscale, qs, bias, relu=False):
    """dynamic_dequantize_kernel_cpu::__launch_simple_mode: f = 1/(wscale*Qs); y = float(acc)*f; + bias (vadd)."""
    f = f32(1.0 / f32(wscale * qs))
    out = []
    for i, a in enumerate(acc):
        y = f32(f32(float(a)) * f)
        if bias is not None:
            y = f32(y + bias[i])
        if relu and not (y > 0.0):
            y = 0.0
        out.append(y)
    return out


def sve_strided(v):
    """libvDSP vDSP_sve with non-unit stride (x86_64 AVX2): n<=96 -> 3 accumulators; n>96 -> 4 accumulators x2."""
    n = len(v)
    if n <= 96:
        a0 = 0.0
        i = 0
        if n >= 3:
            a1 = a2 = 0.0
            while i + 3 <= n:
                a0 = f32(a0 + v[i]); a1 = f32(a1 + v[i + 1]); a2 = f32(a2 + v[i + 2])
                i += 3
            a0 = f32(f32(a0 + a1) + a2)
        while i < n:
            a0 = f32(a0 + v[i]); i += 1
        return a0
    i = 0
    if ((n - 4) & 4) == 0:
        acc = [f32(0.0 + v[0]), f32(0.0 + v[1]), f32(0.0 + v[2]), f32(0.0 + v[3])]
        i, rc = 4, n - 4
    else:
        acc = [0.0] * 4
        rc = n
    while rc >= 4:
        for j in range(8):
            acc[j % 4] = f32(acc[j % 4] + v[i + j])
        i += 8
        rc -= 8
    s = f32(f32(acc[0] + acc[1]) + f32(acc[2] + acc[3]))
    while i < n:
        s = f32(s + v[i]); i += 1
    return s


# ----------------------------------------------------------------------------------------------------------
# Model
# ----------------------------------------------------------------------------------------------------------
def _load_weights(path):
    b = open(path, "rb").read()
    n = struct.unpack_from("<Q", b, 0)[0]
    off = 8 + 16 * n
    blobs = {}
    for i in range(n):
        bid, sz = struct.unpack_from("<QQ", b, 8 + 16 * i)
        blobs[bid] = b[off:off + sz]
        off += sz
    return blobs


def _floats(raw):
    a = array.array("f")
    a.frombytes(raw)
    if sys.byteorder != "little":
        a.byteswap()
    return list(a)


class _Model:
    def __init__(self, d, name):
        net = json.load(open(os.path.join(d, name + "_quant.espresso.net"), encoding="utf-8"))
        bl = _load_weights(os.path.join(d, name + "_quant.espresso.weights"))
        vb = open(os.path.join(d, name + "_vocab.dat"), "rb").read()
        self.vocab = list(struct.unpack("<%dH" % (len(vb) // 2), vb))
        self.name = name
        L = net["layers"]
        by_type = lambda t: [l for l in L if l["type"] == t]
        emb = L[0]
        assert emb["type"] == "inner_product" and emb.get("is_lookup") == 1
        q = _floats(bl[emb["weights"]["Q"]])
        self.emb_nC, self.emb_nB = emb["nC"], emb["nB"]
        self.emb_W = array.array("b", bl[emb["weights"]["W_int8"]])
        A = f32(fbits(0x3C000000) * q[1])           # 0.0078125 * Q[1]
        rr = f32(1.0 / A)
        self.emb_rr = float(math.trunc(f32(rr + math.copysign(fbits(0x3EFFFFFF), rr))))
        self.emb_A2 = f32(A * A)
        bid = emb.get("blob_biases") if emb.get("has_biases") else None
        self.emb_bias = _floats(bl[bid]) if bid in bl and len(bl[bid]) >= 4 * self.emb_nC else None
        rnn = by_type("rnn_arch")
        if rnn:
            l = rnn[0]
            self.kind = "lstm"
            self.H, self.I = l["hidden_size"], l["input_size"]
            self.Wx = _QMat(bl[l["weights"]["W_x_int8"]], 4 * self.H, self.I)
            self.Wh = _QMat(bl[l["weights"]["W_h_int8"]], 4 * self.H, self.H)
            self.b = _floats(bl[l["weights"]["b"]])
            self.sx, self.sh = l["quantization_scale_x"], l["quantization_scale_h"]
            self.clip = f32(l["cell_clip_threshold"])
            ip = [x for x in by_type("inner_product") if not x.get("is_lookup")][0]
            dq = by_type("dynamic_dequantize")[0]
            self.Wd = _QMat(bl[ip["weights"]["W_int8"]], ip["nC"], ip["nB"])
            self.bd = _floats(bl[dq["weights"]["biases"]])
            self.sd = dq["w_quantization_scale"]
        else:
            self.kind = "ff"
            ips = [x for x in by_type("inner_product") if not x.get("is_lookup")]
            dqs = by_type("dynamic_dequantize")
            self.W1 = _QMat(bl[ips[0]["weights"]["W_int8"]], ips[0]["nC"], ips[0]["nB"])
            self.b1, self.s1, self.relu1 = _floats(bl[dqs[0]["weights"]["biases"]]), dqs[0]["w_quantization_scale"], \
                dqs[0].get("has_relu", 0) == 1
            self.W2 = _QMat(bl[ips[1]["weights"]["W_int8"]], ips[1]["nC"], ips[1]["nB"])
            self.b2, self.s2 = _floats(bl[dqs[1]["weights"]["biases"]]), dqs[1]["w_quantization_scale"]

    # embedding lookup (inner_product_kernel_cpu::__launch_quantized_8bit_clipinput)
    def embed(self, tok):
        idx = int(f32(float(tok)))
        if idx <= 0:
            idx = 0
        if idx >= self.emb_nB:
            idx = self.emb_nC - 1
        nB, W, rr, A2, b = self.emb_nB, self.emb_W, self.emb_rr, self.emb_A2, self.emb_bias
        if b is None:
            return [f32(f32(W[c * nB + idx] * rr) * A2) for c in range(self.emb_nC)]
        return [f32(f32(f32(W[c * nB + idx] * rr) + b[c]) * A2) for c in range(self.emb_nC)]

    def forward(self, toks):
        xs = [self.embed(t) for t in toks]
        if self.kind == "lstm":
            H = self.H
            h = [0.0] * H
            c = [0.0] * H
            b, clip = self.b, self.clip
            for x in xs:
                qx, sx = dyn_quant(x, self.I)
                zx = dequant(self.Wx.matvec(qx), self.sx, sx, b)
                qh, sh = dyn_quant(h, H)
                zh = dequant(self.Wh.matvec(qh), self.sh, sh, None)
                z = [f32(zx[i] + zh[i]) for i in range(4 * H)]
                nc = [0.0] * H
                nh = [0.0] * H
                for k in range(H):
                    ig = sigmoid(z[k])
                    fg = sigmoid(z[H + k])
                    gg = tanh_(z[3 * H + k])
                    ck = fma32(ig, gg, f32(fg * c[k]))
                    if ck < -clip:
                        ck = -clip
                    elif ck > clip:
                        ck = clip
                    og = sigmoid(z[2 * H + k])
                    nc[k] = ck
                    nh[k] = f32(tanh_(ck) * og)
                c, h = nc, nh
            q, s = dyn_quant(h, H)
            logits = dequant(self.Wd.matvec(q), self.sd, s, self.bd)
        else:
            T = len(xs)
            flat = [v for x in xs for v in x]
            q, s = dyn_quant(flat, len(xs[0]))
            nB = len(xs[0])
            ys = [dequant(self.W1.matvec(q[t * nB:(t + 1) * nB]), self.s1, s, self.b1, self.relu1) for t in range(T)]
            inv = f32(1.0 / f32(float(T)))
            avg = [f32(sve_strided([ys[t][j] for t in range(T)]) * inv) for j in range(len(ys[0]))]
            q2, s2 = dyn_quant(avg, len(avg))
            logits = dequant(self.W2.matvec(q2), self.s2, s2, self.b2)
        return softmax_bnns(logits)


# ----------------------------------------------------------------------------------------------------------
# Script detection (CoreNLP NLScriptDetector::getDominantScript), measured over all 65536 UTF-16 units
# ----------------------------------------------------------------------------------------------------------
SCRIPT_COMMON = 28
_SCRIPT_RUNS = [
    (0x0000, 28), (0x0041, 4), (0x005B, 28), (0x0061, 4), (0x007B, 28), (0x00C0, 4), (0x00D7, 28), (0x00D8, 4),
    (0x00F7, 28), (0x00F8, 4), (0x02B0, 28), (0x0370, 6), (0x0400, 1), (0x0530, 9), (0x0590, 5), (0x0600, 0),
    (0x0700, 28), (0x0900, 2), (0x0964, 28), (0x0966, 2), (0x0980, 10), (0x0A00, 11), (0x0A80, 12), (0x0B00, 13),
    (0x0B80, 14), (0x0C00, 15), (0x0C80, 16), (0x0D00, 17), (0x0D80, 18), (0x0E00, 7), (0x0E80, 19), (0x0F00, 20),
    (0x1000, 21), (0x10A0, 22), (0x1100, 8), (0x1200, 23), (0x13A0, 24), (0x1400, 25), (0x1680, 28), (0x1780, 26),
    (0x1800, 27), (0x18B0, 28), (0x1D00, 4), (0x1D26, 6), (0x1D2B, 1), (0x1D2C, 28), (0x1D6B, 4), (0x1D9B, 28),
    (0x1E00, 4), (0x1F00, 6), (0x2000, 28), (0x2C60, 4), (0x2C80, 28), (0x2E80, 3), (0x3131, 8), (0x318F, 3),
    (0xA000, 28), (0xA720, 4), (0xA800, 28), (0xAC00, 8), (0xD800, 28), (0xF900, 3), (0xFB00, 4), (0xFB07, 28),
    (0xFB13, 9), (0xFB18, 28), (0xFB1D, 5), (0xFB50, 0), (0xFE00, 28), (0xFE10, 3), (0xFE70, 0), (0xFEFF, 28),
    (0xFF00, 3), (0xFFFC, 28)]
_SCRIPT_STARTS = [r[0] for r in _SCRIPT_RUNS]

# script id -> model name (CoreNLP setString loads a model only for ids 0..4)
MODEL_FOR_SCRIPT = {0: "ar", 1: "cyrl", 2: "devn", 3: "cj", 4: "latin"}
# trailing-space flag passed to setStringForModelWithTokenMap (measured)
FLAG_FOR_SCRIPT = {0: 0, 1: 1, 2: 0, 3: 0, 4: 1}
# output index -> language, per model (CoreNLP tables)
LANGUAGES = {
    "ar": ["ar", "ur"],
    "cyrl": ["bg", "ru", "uk", "kk"],
    "devn": ["hi", "mr"],
    "cj": ["zh-Hans", "zh-Hant", "ja"],
    "latin": ["cs", "da", "de", "en", "es", "fi", "fr", "hr", "hu", "is", "it", "nb", "nl", "pl", "pt", "ro", "sk",
              "sv", "tr", "vi", "id"],
}
# getFixedLanguageForScript, measured through NLLanguageRecognizer (23 = Ethiopic and 28 = common: no language)
FIXED_LANGUAGE = {5: "he", 6: "el", 7: "th", 8: "ko", 9: "hy", 10: "bn", 11: "pa-Guru", 12: "gu", 13: "or", 14: "ta",
                  15: "te", 16: "kn", 17: "ml", 18: "si", 19: "lo", 20: "bo", 21: "my", 22: "ka", 24: "chr",
                  25: "iu-Cans", 26: "km", 27: "mn-Mong"}
MAX_HYPOTHESES = 58


def _utf16_units(s):
    b = s.encode("utf-16-le", "surrogatepass")
    return list(struct.unpack("<%dH" % (len(b) // 2), b))


def dominant_script(text):
    units = _utf16_units(text)
    counts = [0] * 29
    i, n = 0, len(units)
    while i < n:
        u = units[i]
        if (u & 0xFC00) == 0xD800 and i + 1 < n and 0xDC00 <= units[i + 1] <= 0xDFFF:
            v = (u * 1025 - 0x35FDC00) & 0xFFFFFFFF  # the reference reads the high unit twice (hi<<10)+hi
            if (v & 0xFFFF0000) == 0x10000:
                counts[SCRIPT_COMMON] += 1
            elif ((v - 0x20000) & 0xFFFFFFFF) <= 0xFFFF:
                counts[3] += 1
            i += 2
            continue
        counts[_SCRIPT_RUNS[bisect.bisect_right(_SCRIPT_STARTS, u) - 1][1]] += 1
        i += 1
    best, bc = SCRIPT_COMMON, 0
    for sid in range(28, -1, -1):  # unordered_map iteration order: highest id first, strict '>'
        if sid != SCRIPT_COMMON and counts[sid] > bc:
            best, bc = sid, counts[sid]
    return best


# ----------------------------------------------------------------------------------------------------------
# Input preparation and tokenization (prepareInputCFStringToUTF8String + setStringForModelWithTokenMap)
# ----------------------------------------------------------------------------------------------------------
def prepare(text):
    units = _utf16_units(text)
    if len(units) >= 101:
        text = struct.pack("<100H", *units[:100]).decode("utf-16-le", "surrogatepass")
    text = text.lower()                          # CFStringLowercase(NULL locale)
    text = unicodedata.normalize("NFC", text)    # CFStringNormalize(kCFStringNormalizationFormC)
    try:
        text.encode("utf-8")                     # UTF-8 conversion is all-or-nothing: a lone surrogate (e.g. a pair
    except UnicodeEncodeError:                   # split by the 100-unit truncation) yields an empty string
        return []
    return [ord(ch) for ch in text]              # utf82uni: one 32-bit code point per character


def tokenize(cps, vocab, flag):
    """prepareUTF8StringToTokens (CoreNLP static 0x7FF80C7255C9). tokenToID(uint16 low bits of the code point) is a
    lower_bound over the sorted UTF-16 vocabulary; ids are index+1."""
    def lookup(cp):
        key = cp & 0xFFFF
        j = bisect.bisect_left(vocab, key)
        return j + 1 if j < len(vocab) and vocab[j] == key else 0

    out = []
    if 0x20 not in vocab:  # space not representable: keep in-vocabulary characters only (cj)
        for cp in cps:
            t = lookup(cp)
            if t:
                out.append(t)
        return out or [1]
    space = vocab.index(0x20) + 1
    for cp in cps:
        t = lookup(cp) or space  # out-of-vocabulary -> space
        if t == space and (not out or out[-1] == space):
            continue  # no leading space, no repeated spaces
        out.append(t)
    while out and out[-1] == space:
        out.pop()
    if not out:
        return [space]  # empty: single space, returned before the trailing-space flag is considered
    if flag:
        out.append(space)
    return out


# ----------------------------------------------------------------------------------------------------------
# Post-processing (NLLanguageIdentifierGetTopHypotheses, no hints / constraints)
# ----------------------------------------------------------------------------------------------------------
def postprocess(raw, langs, maximum=MAX_HYPOTHESES):
    lp = [libm_log10f(p) for p in raw]
    e = [libm_exp10f(v) for v in lp]
    s = 0.0
    for v in e:
        s = f32(s + v)
    lp = [libm_log10f(f32(v / s)) for v in e]
    hyp = [(langs[i], libm_exp10f(v)) for i, v in enumerate(lp) if abs(f32(v + FLT_MAX)) > FLT_EPS]
    hyp.sort(key=lambda t: -t[1])
    return hyp[:maximum]


class LanguageIdentifier:
    def __init__(self, model_dir=None):
        # When no explicit directory is given we use the package data dir and,
        # if the model files are missing (e.g. the install-time download did not
        # run), fetch them once on demand. An explicit model_dir is used as-is.
        self._auto = model_dir is None
        self.dir = model_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "_langid_data")
        self._models = {}
        self._ensured = False

    def _ensure_data(self):
        if self._ensured or not self._auto:
            return
        from appletrans import _langid_fetch
        _langid_fetch.ensure_models(self.dir)
        self._ensured = True

    def model(self, name):
        m = self._models.get(name)
        if m is None:
            self._ensure_data()
            m = self._models[name] = _Model(self.dir, name)
        return m

    def analyze(self, text):
        """returns dict(script, model, tokens, raw, hypotheses)"""
        sid = dominant_script(text)
        info = {"script": sid, "model": None, "tokens": None, "raw": None, "hypotheses": []}
        if sid in MODEL_FOR_SCRIPT:
            name = MODEL_FOR_SCRIPT[sid]
            m = self.model(name)
            toks = tokenize(prepare(text), m.vocab, FLAG_FOR_SCRIPT[sid])
            raw = m.forward(toks)
            info.update(model=name, tokens=toks, raw=raw, hypotheses=postprocess(raw, LANGUAGES[name]))
        elif sid in FIXED_LANGUAGE:
            info["hypotheses"] = [(FIXED_LANGUAGE[sid], 1.0)]
        return info

    def probabilities(self, text, maximum=MAX_HYPOTHESES):
        return dict(self.analyze(text)["hypotheses"][:maximum])

    def detect(self, text):
        h = self.analyze(text)["hypotheses"]
        return h[0] if h else (None, 0.0)


_default = None


def _ident():
    global _default
    if _default is None:
        _default = LanguageIdentifier()
    return _default


def detect(text):
    return _ident().detect(text)


def probabilities(text):
    return _ident().probabilities(text)


if __name__ == "__main__":
    for arg in sys.argv[1:] or ["Bonjour, je voudrais un café s'il vous plaît"]:
        print(detect(arg), probabilities(arg))
