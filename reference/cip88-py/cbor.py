"""Minimal CBOR parser that keeps byte spans (RFC 8949), plus an encoder for tests."""
import sys

sys.setrecursionlimit(1_000_000)


class CborError(Exception):
    pass


class Node:
    __slots__ = ("kind", "val", "start", "end", "items", "chunks", "indef", "ns")

    def __init__(self, kind, start):
        self.kind = kind      # uint nint bytes text array map tag simple float
        self.val = None       # int | bytes content | tag number | simple/float marker
        self.start = start
        self.end = start
        self.items = None     # array elements, map [(k, v)], tag [inner]
        self.chunks = None    # string chunk contents
        self.indef = False
        self.ns = False       # some head of this item (or a chunk head) is not shortest

    def is_int(self):
        return self.kind in ("uint", "nint")

    def __repr__(self):
        return "<%s %r %d-%d>" % (self.kind, self.val if self.kind not in ("array", "map") else len(self.items), self.start, self.end)


def _arg(data, pos, ai):
    """Return (value, newpos) for additional info ai in 0..27."""
    if ai < 24:
        return ai, pos
    width = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
    if pos + width > len(data):
        raise CborError("truncated argument")
    return int.from_bytes(data[pos:pos + width], "big"), pos + width


def _wide(ai, v):
    """True when argument v was written with additional info ai wider than needed."""
    if ai < 24:
        return False
    need = 0 if v < 24 else 24 if v < 256 else 25 if v < 65536 else 26 if v < 2 ** 32 else 27
    return ai != need


def _parse(data, pos):
    if pos >= len(data):
        raise CborError("truncated")
    start = pos
    ib = data[pos]
    pos += 1
    major, ai = ib >> 5, ib & 31
    if ai in (28, 29, 30):
        raise CborError("reserved additional info")
    if major == 7:
        if ai == 31:
            raise CborError("unexpected break")
        n = Node("simple" if ai < 25 else "float", start)
        if ai == 24:
            if pos >= len(data):
                raise CborError("truncated")
            pos += 1
        elif ai >= 25:
            w = {25: 2, 26: 4, 27: 8}[ai]
            if pos + w > len(data):
                raise CborError("truncated")
            pos += w
        n.val = ai
        n.end = pos
        return n, pos
    if ai == 31:
        if major in (0, 1, 6):
            raise CborError("indefinite length on major %d" % major)
        n = Node(("bytes", "text", "array", "map")[major - 2], start)
        n.indef = True
        if major in (2, 3):
            n.chunks = []
            while True:
                if pos >= len(data):
                    raise CborError("truncated")
                if data[pos] == 0xFF:
                    pos += 1
                    break
                cib = data[pos]
                if cib >> 5 != major or cib & 31 == 31 or cib & 31 > 27:
                    raise CborError("bad string chunk")
                cl, p2 = _arg(data, pos + 1, cib & 31)
                if _wide(cib & 31, cl):
                    n.ns = True
                if p2 + cl > len(data):
                    raise CborError("truncated chunk")
                n.chunks.append(bytes(data[p2:p2 + cl]))
                pos = p2 + cl
            n.val = b"".join(n.chunks)
        elif major == 4:
            n.items = []
            while True:
                if pos >= len(data):
                    raise CborError("truncated")
                if data[pos] == 0xFF:
                    pos += 1
                    break
                c, pos = _parse(data, pos)
                n.items.append(c)
        else:
            n.items = []
            while True:
                if pos >= len(data):
                    raise CborError("truncated")
                if data[pos] == 0xFF:
                    pos += 1
                    break
                k, pos = _parse(data, pos)
                if pos >= len(data) or data[pos] == 0xFF:
                    raise CborError("map key without value")
                v, pos = _parse(data, pos)
                n.items.append((k, v))
        n.end = pos
        return n, pos
    arg, pos = _arg(data, pos, ai)
    wide = _wide(ai, arg)
    if major == 0:
        n = Node("uint", start)
        n.val = arg
    elif major == 1:
        n = Node("nint", start)
        n.val = -1 - arg
    elif major in (2, 3):
        n = Node("bytes" if major == 2 else "text", start)
        if pos + arg > len(data):
            raise CborError("truncated string")
        n.val = bytes(data[pos:pos + arg])
        n.chunks = [n.val]
        pos += arg
    elif major == 4:
        n = Node("array", start)
        if arg > len(data) - pos:
            raise CborError("array longer than input")
        n.items = []
        for _ in range(arg):
            c, pos = _parse(data, pos)
            n.items.append(c)
    elif major == 5:
        n = Node("map", start)
        if arg > len(data) - pos:
            raise CborError("map longer than input")
        n.items = []
        for _ in range(arg):
            k, pos = _parse(data, pos)
            v, pos = _parse(data, pos)
            n.items.append((k, v))
    else:
        n = Node("tag", start)
        n.val = arg
        c, pos = _parse(data, pos)
        n.items = [c]
    n.end = pos
    n.ns = n.ns or wide
    return n, pos


def decode(data):
    """Decode exactly one well-formed item, no trailing bytes. Raises CborError."""
    data = bytes(data)
    n, pos = _parse(data, 0)
    if pos != len(data):
        raise CborError("trailing bytes")
    return n


def text_valid(n):
    """Every chunk of a text string is valid UTF-8 on its own."""
    for c in n.chunks:
        try:
            c.decode("utf-8")
        except UnicodeDecodeError:
            return False
    return True


def eq(a, b):
    """Value equality (rules.md, Value equality). Plain recursion, no builtin in the recursive path."""
    if a.is_int() and b.is_int():
        return a.val == b.val
    if a.kind != b.kind:
        return False
    k = a.kind
    if k == "bytes" or k == "text":
        return a.val == b.val
    if k == "array":
        if len(a.items) != len(b.items):
            return False
        for i in range(len(a.items)):
            if not eq(a.items[i], b.items[i]):
                return False
        return True
    if k == "map":
        if len(a.items) != len(b.items):
            return False
        for ka, va in a.items:
            found = False
            for kb, vb in b.items:
                if eq(ka, kb) and eq(va, vb):
                    found = True
                    break
            if not found:
                return False
        for kb, vb in b.items:
            found = False
            for ka, va in a.items:
                if eq(ka, kb) and eq(va, vb):
                    found = True
                    break
            if not found:
                return False
        return True
    if k == "tag":
        return a.val == b.val and eq(a.items[0], b.items[0])
    return a.val == b.val


def walk(root):
    """Every node below and including root, iteratively (map keys and values)."""
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        if n.kind == "array" or n.kind == "tag":
            stack.extend(n.items)
        elif n.kind == "map":
            for k, v in n.items:
                stack.append(k)
                stack.append(v)


def _sig(n):
    if n.is_int():
        return ("i", n.val)
    if n.kind in ("bytes", "text"):
        return (n.kind, n.val)
    if n.kind in ("array", "map"):
        return (n.kind, len(n.items))
    return (n.kind,)


def has_dup_key(m):
    """True when the map node has two keys equal under value equality."""
    buckets = {}
    for k, _ in m.items:
        s = _sig(k)
        b = buckets.setdefault(s, [])
        for other in b:
            if eq(k, other):
                return True
        b.append(k)
    return False


# ---------------------------------------------------------------- encoder (tests)

def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    if n < 65536:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    if n < 2 ** 32:
        return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
    return bytes([major << 5 | 27]) + n.to_bytes(8, "big")


def enc(v):
    """Encode int, bytes, str, list, and dict (insertion order) with shortest heads."""
    if isinstance(v, bool):
        raise TypeError("bool")
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode()
        return _head(3, len(b)) + b
    if isinstance(v, list):
        parts = [_head(4, len(v))]
        for x in v:
            parts.append(enc(x))
        return b"".join(parts)
    if isinstance(v, dict):
        return _head(5, len(v)) + b"".join(enc(k) + enc(x) for k, x in v.items())
    raise TypeError(type(v))
