"""Verified partial stages of v1 flow (pure Python research helpers).

Verified against dynamic captures (not a complete flow):
- diffuse_byte/diffuse_state: 1276/1276 diffusion writes exact (captures.json 15400->163330).
- fold_tables / fold_state_plus83: table-fold 128B and state-fold 319B exact.
- init_state: formula exact for latest L=59 when supplied live A/B/C tables.
"""

def _wrap(step, offset, size):
    return ((step - offset) & 0xFFFFFFFF) % size

def init_state(prepared, length, A, B, C, size=319):
    """319B state init (0x5ce20): L=26+len(prefix), j=i%L, c=j&15.
    Latest verified: length=59. A/B/C are libZ local tables.
    """
    out = bytearray(size)
    for i in range(size):
        j = i % length
        c = j & 15
        v = A[c] ^ prepared[j] ^ ((c * 81) & 0xFF) ^ B[c + 1] ^ C[c]
        out[i] = (2 * v + (v ^ 0x7F) + 0xFE) & 0xFF
    return out

def diffuse_byte(a, b, c, d):
    """Execute the diffuse byte operation."""
    M = 0xFF; M32 = 0xFFFFFFFF
    def setb(reg, val):
        """Execute the setb operation."""
        return (reg & ~0xFF) | (val & 0xFF)
    edi = a & 0xFF; edx = b & 0xFF; ebx = 0
    ebx = (edx - 0x7D) & M32
    ecx = ebx
    ecx = setb(ecx, (ecx & 0xFF) >> 5)
    ebx = setb(ebx, (ebx & 0xFF) >> 4)
    ebx = setb(ebx, (~ebx) & 0xFF)
    ebx = setb(ebx, (ebx & 0xFF) | 0xFD)
    ebx = setb(ebx, (ebx & 0xFF) + (ecx & 0xFF))
    edx = setb(edx, (edx & 0xFF) << 3)
    ebx = setb(ebx, (ebx & 0xFF) + 0x12)
    edx = setb(edx, (edx & 0xFF) + 0x18)
    ebx = setb(ebx, (ebx & 0xFF) ^ 0x11)
    ebx = setb(ebx, (ebx & 0xFF) | (edx & 0xFF))
    edx = (ebx * 2) & M32
    edi = setb(edi, (edi & 0xFF) + 0x83)
    edx = setb(edx, (edx & 0xFF) & 0x68)
    ebx = setb(ebx, (ebx & 0xFF) - (edx & 0xFF))
    ecx = c & 0xFF
    edx = (ecx - 0x7D) & M32
    ebx = setb(ebx, (ebx & 0xFF) + 0x34)
    ecx = (ecx << 5) & M32
    ecx = (ecx * 3) & M32
    ecx = setb(ecx, (ecx & 0xFF) | 7)
    edi = setb(edi, (edi & 0xFF) ^ (ebx & 0xFF))
    ebx = ecx & 0xFF
    ecx = edx
    ecx = setb(ecx, (ecx & 0xFF) >> 3)
    edx = setb(edx, (edx & 0xFF) >> 2)
    edi = setb(edi, (edi & 0xFF) ^ 0x34)
    edx = setb(edx, (edx & 0xFF) & 0x32)
    ecx = setb(ecx, (ecx & 0xFF) - (edx & 0xFF))
    ecx = setb(ecx, (ecx & 0xFF) + 0x19)
    edx = (edi * 2) & M32
    ebx = (ebx * (-0xD)) & M32
    ebx = setb(ebx, (ebx & 0xFF) + 0xBB)
    ebx = setb(ebx, (ebx & 0xFF) | (ecx & 0xFF))
    ecx = ebx
    edx = setb(edx, (edx & 0xFF) & 0x14)
    ecx = setb(ecx, (ecx & 0xFF) ^ 0x66)
    ebx = setb(ebx, (ebx & 0xFF) * 2)
    ebx = setb(ebx, (ebx & 0xFF) ^ 0x32)
    edi = setb(edi, (edi & 0xFF) - (edx & 0xFF))
    ebx = setb(ebx, (ebx & 0xFF) + (ecx & 0xFF))
    edi = setb(edi, (edi & 0xFF) + 0x0A)
    edi = setb(edi, (edi & 0xFF) ^ 0x0A)
    eax = d & 0xFF
    edx = eax
    edx = setb(edx, (~edx) & 0xFF)
    edi = setb(edi, (edi & 0xFF) + (ebx & 0xFF))
    edx = setb(edx, (edx & 0xFF) << 7)
    edx = setb(edx, (edx & 0xFF) | 0x28)
    edx = edx & 0xFF
    edi = setb(edi, (edi & 0xFF) + 0x81)
    ebx = edi
    eax = setb(eax, (eax & 0xFF) + 0x83)
    ecx = eax
    ecx = setb(ecx, (ecx & 0xFF) >> 1)
    eax = setb(eax, (eax & 0xFF) & 0xA0)
    ebx = setb(ebx, (ebx & 0xFF) ^ 0x7D)
    ecx = setb(ecx, (ecx & 0xFF) - (eax & 0xFF))
    ecx = setb(ecx, (ecx & 0xFF) + 0x50)
    eax = (edx * (-0x2B)) & M32
    edi = setb(edi, (edi & 0xFF) * 2)
    eax = setb(eax, (eax & 0xFF) + 0xB8)
    eax = setb(eax, (eax & 0xFF) | (ecx & 0xFF))
    ecx = (eax * 2) & M32
    edi = setb(edi, (edi & 0xFF) & 0xFA)
    ecx = setb(ecx, (ecx & 0xFF) ^ 0xA0)
    eax = setb(eax, (eax & 0xFF) ^ 0x50)
    eax = setb(eax, (eax & 0xFF) - (ecx & 0xFF))
    eax = setb(eax, (eax & 0xFF) + (ebx & 0xFF))
    eax = setb(eax, (eax & 0xFF) + (edi & 0xFF))
    return eax & 0xFF

def diffuse_state(state, steps=1276):
    """Execute the diffuse state operation."""
    st = bytearray(state)
    for step in range(steps):
        slot = step % 319
        st[slot] = diffuse_byte(st[slot], st[_wrap(step,13,319)], st[_wrap(step,57,319)], st[_wrap(step,155,319)])
    return st

def fold_tables(buf16, tables):
    """Execute the fold tables operation."""
    out = bytearray(buf16)
    for i, v in enumerate(tables): out[i % len(out)] ^= v
    return out

def fold_state_plus83(buf16, state):
    """Execute the fold state plus83 operation."""
    out = bytearray(buf16)
    for i, v in enumerate(state): out[i % len(out)] ^= (v + 0x83) & 0xFF
    return out
