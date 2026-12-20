'''V 派生：长度折叠、两轮字节扩散、非线性混合与输出折叠。'''
from .vhelper_unroll import mix_first, mix_second
from .vhelper_ring import seed_work, seed_output
from .vhelper_tail import tail_work, tail_output

STATE_SIZE = 328

def _rol8(value, count):
    return ((value << count) | (value >> (8-count))) & 255

def work_length(data):
    '''371 次循环读取等于 23 个完整 aid 加前 3 字节，递推为减法模 121。'''
    return 80 + (5 - 23 * sum(data) - sum(data[:3])) % 121

def diffuse(stored, first):
    '''三延迟项的字节旋转扩散；两轮使用不同编码及负下标规则。'''
    state = bytearray(value ^ 0x78 if first else (value + 0xb2) & 255 for value in stored)
    for step in range(4 * STATE_SIZE):
        slot = step % STATE_SIZE
        indexes = [(slot-delay) % STATE_SIZE if first else ((step-delay) & 0xffffffff) % STATE_SIZE for delay in (13,57,155)]
        state[slot] = ((state[slot] ^ _rol8(state[indexes[0]],3)) + _rol8(state[indexes[1]],5) - _rol8(state[indexes[2]],7)) & 255
    return bytes(value ^ 0x78 if first else (value + 0x4e) & 255 for value in state)

def v_from_aid(aid: str) -> bytes:
    '''保持 aid 字符大小写，返回 20 字节；拒绝非 16 位十六进制输入。'''
    if not isinstance(aid,str) or len(aid)!=16 or any(c not in '0123456789abcdefABCDEF' for c in aid):
        raise ValueError('aid must contain exactly 16 hexadecimal characters')
    data = aid.encode('ascii')
    length = work_length(data)
    expanded = bytes(data[i % 16] ^ 0x78 for i in range(STATE_SIZE))
    state, table_a, table_b, seed = mix_first(diffuse(expanded, True))
    work = bytearray([0x83] * length)
    seed_work(seed, work)
    work = tail_work(work, table_a, table_b, state)
    expanded = bytes(work[i % length] for i in range(STATE_SIZE))
    state, table_a, table_b, seed = mix_second(diffuse(expanded, False))
    output = bytearray([0xc5] * 20)
    seed_output(seed, output)
    return tail_output(output, table_a, table_b, state)
