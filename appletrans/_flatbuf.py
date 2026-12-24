"""Minimal, dependency-free FlatBuffers writer/reader.

Writer: forward layout (root offset at 0, every child placed *after* the field that
references it, so all uoffsets are positive). Every object is aligned to its natural
size (strings/vectors/tables 4, scalars their own width, tables containing 8-byte
scalars 8) so the result passes a standard flatbuffers::Verifier.

Reader: generic vtable access (`Table.field(voff)`), which is exactly what the
generated iOS accessors do (`ldrh wN, [vtable, #voff]`).
"""
import struct

# ---------------------------------------------------------------- writer

_SCALAR = {  # kind -> (struct fmt, size)
    "bool": ("<B", 1), "u8": ("<B", 1), "i32": ("<i", 4), "u32": ("<I", 4),
    "i64": ("<q", 8), "f32": ("<f", 4),
}
_OFFSET_KINDS = ("str", "table", "vec_table", "vec_str")


class T:
    """A table to serialize. fields: {voff: (kind, value)}; voff = 4 + 2*field_index."""

    def __init__(self, **_):
        self.fields = {}

    def set(self, voff, kind, value):
        if value is None:
            return self
        if kind in _SCALAR and not value and kind != "f32":
            return self  # default value -> omitted, like FlatBufferBuilder (force_defaults=false)
        self.fields[voff] = (kind, value)
        return self


class _Buf:
    def __init__(self):
        self.b = bytearray()

    def align(self, n):
        while len(self.b) % n:
            self.b.append(0)

    def u32_at(self, pos, v):
        struct.pack_into("<I", self.b, pos, v)


def serialize(root: T) -> bytes:
    w = _Buf()
    w.b += b"\0" * 4                     # root uoffset placeholder
    pos = _emit_table(w, root)
    w.u32_at(0, pos - 0)
    w.align(4)
    return bytes(w.b)


def _emit_string(w, s):
    data = s.encode("utf-8") if isinstance(s, str) else bytes(s)
    w.align(4)
    pos = len(w.b)
    w.b += struct.pack("<I", len(data)) + data + b"\0"
    return pos


def _emit_child(w, kind, value):
    if kind == "str":
        return _emit_string(w, value)
    if kind == "table":
        return _emit_table(w, value)
    # vectors of offsets
    w.align(4)
    pos = len(w.b)
    w.b += struct.pack("<I", len(value))
    slots = []
    for _ in value:
        slots.append(len(w.b))
        w.b += b"\0" * 4
    for slot, item in zip(slots, value):
        cpos = _emit_string(w, item) if kind == "vec_str" else _emit_table(w, item)
        w.u32_at(slot, cpos - slot)
    return pos


def _emit_table(w, t: T):
    items = sorted(t.fields.items())
    n_slots = (max(items)[0] - 4) // 2 + 1 if items else 0
    # inline layout: soffset (4) then fields, largest first, each aligned to its size
    def size(kind):
        return 4 if kind in _OFFSET_KINDS else _SCALAR[kind][1]
    order = sorted(items, key=lambda kv: -size(kv[1][0]))
    rel, cur = {}, 4
    for voff, (kind, _) in order:
        s = size(kind)
        cur = (cur + s - 1) // s * s
        rel[voff] = cur
        cur += s
    obj_size = (cur + 3) // 4 * 4
    table_align = 8 if any(size(k) == 8 for _, (k, _) in items) else 4

    # vtable first (before the table: soffset = table - vtable > 0)
    w.align(2)
    vt = struct.pack("<HH", 4 + 2 * n_slots, obj_size)
    vt += b"".join(struct.pack("<H", rel.get(4 + 2 * i, 0)) for i in range(n_slots))
    # pad so the table that follows the vtable lands on table_align
    vpos = len(w.b)
    pad = (-(vpos + len(vt))) % table_align
    w.b += b"\0" * pad
    vpos = len(w.b)
    w.b += vt
    tpos = len(w.b)
    assert tpos % table_align == 0
    body = bytearray(obj_size)
    struct.pack_into("<i", body, 0, tpos - vpos)
    for voff, (kind, value) in items:
        if kind in _SCALAR:
            fmt, _s = _SCALAR[kind]
            struct.pack_into(fmt, body, rel[voff], int(value) if kind != "f32" else float(value))
    w.b += body
    for voff, (kind, value) in items:
        if kind in _OFFSET_KINDS:
            slot = tpos + rel[voff]
            cpos = _emit_child(w, kind, value)
            w.u32_at(slot, cpos - slot)
    return tpos


# ---------------------------------------------------------------- reader

class Table:
    __slots__ = ("buf", "pos")

    def __init__(self, buf, pos):
        self.buf, self.pos = buf, pos

    @classmethod
    def root(cls, buf):
        return cls(buf, struct.unpack_from("<I", buf, 0)[0])

    def _field(self, voff):
        vt = self.pos - struct.unpack_from("<i", self.buf, self.pos)[0]
        vt_size = struct.unpack_from("<H", self.buf, vt)[0]
        if voff >= vt_size:
            return 0
        return struct.unpack_from("<H", self.buf, vt + voff)[0]

    def scalar(self, voff, kind, default=0):
        o = self._field(voff)
        if not o:
            return bool(default) if kind == "bool" else default
        v = struct.unpack_from(_SCALAR[kind][0], self.buf, self.pos + o)[0]
        return bool(v) if kind == "bool" else v

    def _deref(self, voff):
        o = self._field(voff)
        if not o:
            return None
        p = self.pos + o
        return p + struct.unpack_from("<I", self.buf, p)[0]

    def string(self, voff):
        p = self._deref(voff)
        if p is None:
            return None
        n = struct.unpack_from("<I", self.buf, p)[0]
        return self.buf[p + 4:p + 4 + n].decode("utf-8", "replace")

    def table(self, voff):
        p = self._deref(voff)
        return None if p is None else Table(self.buf, p)

    def _vec(self, voff):
        p = self._deref(voff)
        if p is None:
            return []
        n = struct.unpack_from("<I", self.buf, p)[0]
        out = []
        for i in range(n):
            e = p + 4 + 4 * i
            out.append(e + struct.unpack_from("<I", self.buf, e)[0])
        return out

    def tables(self, voff):
        return [Table(self.buf, p) for p in self._vec(voff)]

    def strings(self, voff):
        out = []
        for p in self._vec(voff):
            n = struct.unpack_from("<I", self.buf, p)[0]
            out.append(self.buf[p + 4:p + 4 + n].decode("utf-8", "replace"))
        return out
