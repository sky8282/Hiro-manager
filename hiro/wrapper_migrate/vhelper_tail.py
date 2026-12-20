"""两轮收尾语义；已通过阶段对照与完整流水线回归。"""
def _rol(x, k):
    return ((x << k) | (x >> (8-k))) & 255

def tail_output(buffer, block_d0, block_80, expanded):
    """Execute the tail output operation."""
    out = bytearray(buffer)
    n = len(out)
    for source in (block_d0, block_80, expanded):
        for i, x in enumerate(source):
            out[i % n] ^= (x + 0xb2) & 255
    for i in range(256):
        a, b, c = (out[((i-k) & 0xffffffff) % n] for k in (7, 37, 177))
        out[i % n] ^= _rol(a, 1) ^ _rol(b, 6) ^ _rol(c, 5)
    return bytes(out)

def tail_work(buffer, block_d0, block_80, expanded):
    """Execute the tail work operation."""
    out = bytearray((x + 0xb2) & 255 for x in buffer)
    n = len(out)
    for source in (block_80, block_d0, expanded):
        for i, x in enumerate(source):
            out[i % n] ^= x ^ 0x78
    for i in range(256):
        a, b, c = (out[(i % n + n - k % n) % n] for k in (7, 37, 177))
        out[i % n] ^= _rol(a, 1) ^ _rol(b, 6) ^ _rol(c, 5)
    return bytes((x + 0x4e) & 255 for x in out)
