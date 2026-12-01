# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A cursor over Core's serialization formats, and the magic framed records of a blk or rev file."""


class Reader(object):
    """Cursor over a bytes buffer, in the serialization formats Core writes."""

    def __init__(self, buf, pos=0):
        self.buf = buf
        self.pos = pos

    def take(self, n):
        if self.pos + n > len(self.buf):
            raise EOFError('short read')
        b = self.buf[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return int.from_bytes(self.take(2), 'little')

    def u32(self):
        return int.from_bytes(self.take(4), 'little')

    def i32(self):
        return int.from_bytes(self.take(4), 'little', signed=True)

    def u64(self):
        return int.from_bytes(self.take(8), 'little')

    def compact_size(self):
        n = self.u8()
        if n < 253:
            return n
        if n == 253:
            return self.u16()
        if n == 254:
            return self.u32()
        return self.u64()

    def var_int(self):
        """Core's VARINT, which is not CompactSize: base-128, MSB first, minus-one adjusted."""
        n = 0
        while True:
            ch = self.u8()
            n = (n << 7) | (ch & 0x7F)
            if ch & 0x80:
                n += 1
            else:
                return n

    def var_bytes(self):
        return self.take(self.compact_size())


def records(path, magic, trailer=0):
    """Yield (payload, trailing_bytes) for each magic-framed record in a blk or rev file."""
    with open(path, 'rb') as f:
        data = f.read()
    pos = 0
    n = len(data)
    while pos + 8 <= n:
        if data[pos:pos + 4] != magic:
            pos += 1                          # zero padding between records, resync
            continue
        size = int.from_bytes(data[pos + 4:pos + 8], 'little')
        pos += 8
        if size == 0 or pos + size + trailer > n:
            break
        yield data[pos:pos + size], data[pos + size:pos + size + trailer]
        pos += size + trailer
