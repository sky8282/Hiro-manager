"""Pure-Python IC-Info.sids / h3 record decoder and account-field extractor.

Supports CoreFP snapshot format ``0x000a0002``. Snapshots are authenticated
with HMAC-SHA1 before AES-128-CBC decryption and TLV record parsing.
"""
from __future__ import annotations

import hmac as _hmac
from functools import lru_cache as _lru_cache
from hashlib import md5

from . import crypto as _crypto

PREFIX = bytes.fromhex('ceb5c3ef68ba6117ddc28facbeca1469')
SUFFIX = bytes.fromhex('48a329d5170240a2c73ba08c3f6f58ab')
PRE_CIPHER_XOR = bytes(
    v ^ 0x28 for v in bytes.fromhex('1086fb3639d04dc75b1662c56c05c634')
)
POST_CIPHER_XOR = bytes.fromhex('ff0a68d8764f393421f4639d71a03201')

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF
_HDR_XOR = 0xA06D8D50D48250F2
_HDR_MUL = 0xB07141D9DCE065A1
_HDR_ADD = (0x1EAEDF5EEEF9BFD7 + 0x7359D66DEF3DF332) & _M64
_AFFINE_INV = tuple(pow(2 * i + 1, -1, 256) for i in range(128))

_KS_SBOX = bytes.fromhex(
    '8ea8caaa54854da39fe27c31caae34a0283e814571a98f0f0893af634c719d97'
    '3f4da957ade4a1a483f96e008cf01db1c8dcb75a0f4c4cac9f97d1ea071d8e03'
    '35932b96e653159b2e35f4c8ad3146aad78d73d8128e56e2853b843b8e9b6eb3'
    'cb146ace5f9a8136a8dc87f1392b47c14f691aa5c728fcacdef76ef5a4010670'
    'c5c99f2a193675529cf489f6e8e4b5e34dc3a720b0efc4c78ecf72621b6adf3d'
    '2bd8834214b60a005ca368f8b4066242b6ff14f1929c8be67aa278821be04f5f'
    'c4b21723bd5f0fa9183878867f94e2a5b98c5d8fa61001b3e49325f7ffc66c63'
    '081732743351fcb3c9b7a00f856d3278123de24886636a1d26a7a6c2305ea336'
)
_KS_KEY = bytes.fromhex('f4cf9c2bdbe3915a7162980d19664be3')
_KS_IV = bytes.fromhex('173ee5060a017c7344b4fa8c54a41937')
_KS_INIT_4B0 = bytes.fromhex('7545f6c94c9f487a97a82945e835b4b1')
_KS_INIT_ED0 = bytes.fromhex('ddcf075b8f7a8a2d32dab8fd282cdcf5')
_KS_CONST_630 = bytes.fromhex('2077e03d3729a51f850cea97f992bdd1')


def decode(data: bytes | bytearray) -> bytes:
    """Decode bytes from the CoreFP affine byte domain ``23*v + 98 (mod 256)``."""
    return bytes((167 * v + 18) & 0xFF for v in data)


def encode(data: bytes | bytearray) -> bytes:
    """Encode bytes into the CoreFP affine byte domain ``23*v + 98 (mod 256)``."""
    return bytes((23 * v + 98) & 0xFF for v in data)


def rol8(x: int, n: int) -> int:
    """Rotate unsigned 8-bit integer ``x`` left by ``n`` bits."""
    return ((x << n) | (x >> (8 - n))) & 0xFF


def ror8(x: int, n: int) -> int:
    """Rotate unsigned 8-bit integer ``x`` right by ``n`` bits."""
    return ((x >> n) | (x << (8 - n))) & 0xFF


_PRE_POST_XOR = bytes.fromhex('c7a4bbc667b75cdb52ca2970358ddc1d')

_S1_RSI1 = bytes.fromhex(
    '7e43d45852cf751b2c431a45c3cdffdf848e25d4869ba335b3f8386a38a8c289'
    '5bc200e22b3932863354794bcc8e96a934da6ce2cc31ed86804d615c02a8db50'
)
_S1_R9_1 = bytes.fromhex(
    'caae80e9915a7fa62759c4cd2e34fe6c29ed0ce0d425280a79fc5c292da46adb'
    'ba2fa65d0280e9ec19f10c1feb6c7dfaafec9887cf09aad3a7e204f36829810a'
)
_S1_T60_DEC = bytes(
    b ^ 0x54
    for b in bytes.fromhex(
        'aa55a033ff98e7f19ae04381623b1c90b2e911a8bc705be1aeaf0425d62a7d3d'
        '6742df1cd8f8d11ec9d123c7ed0e1806b61d8b0914a1e328911a9ce890e37146'
        '3ca361fe0a9557c8d6498b14e07fbd226cf331ae5ac507988619db44b02fed72'
    )
)
_S1_RSI2_DEC = bytes(
    b ^ 0x47
    for b in bytes.fromhex(
        '131109fcd6ee6e5ae5f876c7ce37b6031ae5055ddfa31ccca2b40e1aec33d66a'
        '405ed53fe9e80dd0cd66408e91c7ba32747a0f44e9afeff9a10b5fe3e4fd0dc1'
    )
)
_S1_R9_2_DEC = bytes(
    b ^ 0x47
    for b in bytes.fromhex(
        'b7692226932fcb35be34d72f2b54270ed1f207e67b4ea13ad10979bcff905825'
        '633fc6c121e4d59e81bbe5999653b2f995f89c45ad5d2e99e54475d0ee9ab166'
    )
)
_S1_T64_DEC = bytes(
    b ^ 0x47
    for b in bytes.fromhex(
        '5ca385c65029e7915d933bce7d2a8590a4b862a73a547d0770e5413fe4df19ad'
        'c9b7b83974eddbef28cbbb62aae965e78c88b17e8c7bde94fa15567f2830e9f0'
    )
)

_S2_M_BASE = bytes.fromhex(
    '3794003e28205ead749462c715ac5e8854d4745f692e9c185b69d4b24a0df89e'
    '7bb071d98001cdb1cd5fdd4b2b386b5cc5130c35f82a24fa8f605b4d30cc691f'
    'bd55020c5c05b6214f444f933391b820abc65163bec08a7cf8272dd3153e2200'
    'c1890efc5c83df319eebabf9fd01fe4d21365c21c67a3f7e3a8b3ca53d57cd8a'
    '8699300873426515c0c156b8bfa076ff6b6ceec4fc7f4752a625ccc133994b8f'
    'eebc072afa56e9968696a20e06c8af53d5a92632382fdaadae8438d4778ab433'
    'c1587f889c0b436a7205e694beffc15b496f8c8a97631ade311540d78cf2bfe7'
    '5d514f944e51856ce775c17728f1b4d58f68192a2e59235d38de782ea95c54'
)
_S2_RSI_INIT = bytes.fromhex(
    'af20a30384d12da7b45996ca241306c49e6ad45472aaa3d27936031f0b8742f3'
    'fe64b4e30dc765654a5ee34f0cc8fce30ebef29c853d29299317c3fc07cd121e'
)
_S2_R9_INIT = bytes.fromhex(
    'b50f236275b2b816520cd522d8d94e99602ce7acc85612655e54f32e56cd5a95'
    'a135485a1c7eb88975e7da540af4e5da79c7328105efac655674242c6fca4401'
)
_S2_T64_DEC = bytes(
    b ^ 0x1C
    for b in bytes.fromhex(
        '5ae8e8f590aa2c84641a98259769ce2b1b27e0785227a69c2ef0acf7e9736dd0'
        'adbe8807672082d10d76959853806ea02123db89710f2c2592f78f55ac07cae7'
    )
)

_S3_K_ENC1 = bytes.fromhex('49bcd5b03926634d6b963b0e5b61bc3c')
_S3_CBC_IV = bytes.fromhex('0c40c79618641cbbe9142c2953448ce9')

def _rol8z(x: int, r: int) -> int:
    r &= 7
    return ((x << r) | (x >> (8 - r))) & 0xFF if r else 0


def _ror8z(x: int, r: int) -> int:
    r &= 7
    return ((x >> r) | (x << (8 - r))) & 0xFF if r else 0


def _mix_ring_328(seed: bytes | bytearray) -> bytearray:
    p = len(seed)
    ring = bytearray(seed[i % p] for i in range(328))
    for i in range(1312):
        j = i % 328
        ring[j] = (
            (ring[j] ^ rol8(ring[(j - 13) % 328], 3))
            + ror8(ring[(j - 57) % 328], 3)
            - ror8(ring[(j - 155) % 328], 1)
        ) & 0xFF
    return ring


def _s1_mba1(ring: bytearray, rsi: bytearray, r9: bytearray, dst: bytearray) -> bytearray:
    t60 = _S1_T60_DEC
    v0 = r9[42]
    v1 = r9[3]
    v2 = r9[32]
    v3 = ring[106]
    v4 = ring[63]
    v5 = rsi[(v4 & 63)]
    v6 = r9[54]
    v7 = rsi[28]
    ring[69] = ((3 * (v7 & 89) + 108) & 255)
    v8 = ring[92]
    v9 = ring[114]
    v10 = r9[(v9 & 63)]
    rsi[58] = (((3 * v10) & 255) ^ ((v8 >> 1) ^ 97))
    v12 = ring[247]
    v13 = rsi[(v12 & 63)]
    v14 = r9[40]
    v15 = r9[30]
    r9[30] = pow(v13, 3, 256) * v14 & 255 ^ 110 ^ (v15 ^ 84) ^ 58
    v17 = r9[3]
    v18 = r9[6]
    v19 = ring[17]
    v20 = t60[(v19 & 63)]
    v21 = r9[34]
    v22 = rsi[5]
    v23 = rsi[34]
    v24 = ring[235]
    v25 = t60[(v24 & 63)]
    v26 = rsi[50]
    v27 = r9[20]
    v28 = r9[4]
    v29 = ((v22 ^ 255) & v23 | v21 & v22) * ((v22 ^ 255) & v23 | v21 & v22) & 255
    v33 = v27 // 3 & (v29 + 201 & 255) | 54 - v29 & 172
    r9[4] = ((v28 + v33) & 255)
    v35 = r9[17]
    v38 = (v20 & 3 ^ 12) & (v18 ^ 108) | (v20 & 3 ^ 12 | v18 ^ 108) & v17
    v40 = (((v25 // 5) + ((v38 + 78) & 255)) & 255)
    v41 = rsi[((v40 + 50) & 63)]
    v42 = ring[78]
    v43 = rsi[(v42 & 63)]
    v45 = (v1 & 179 ^ 4) & ror8(v3, 2) | ((v1 & 179 ^ 4) & v0 | v0 & ror8(v3, 2))
    v48 = (((23 - v45) & 63) ^ 1)
    v55 = t60[v48 ^ 33]
    v56 = ring[147]
    v57 = r9[(v56 & 63)]
    v58 = ring[138]
    v59 = t60[(v58 & 63)]
    r9[21] = (((v57 & 66) + ((103 * v59) & 177)) & 255)
    v64 = ring[92]
    v65 = rsi[(v64 & 63)]
    v66 = ring[208]
    v67 = t60[(v66 & 63)]
    v68 = rsi[60]
    rsi[60] = v68 ^ _rol8z(_ror8z(206, v65), v67)
    v83 = r9[43]
    v84 = ring[43]
    v85 = r9[(v84 & 63)]
    v86 = rsi[17]
    v87 = ring[59]
    v88 = rsi[(v87 & 63)]
    v89 = ring[176]
    v90 = t60[(v89 & 63)]
    v91 = rsi[2]
    v92 = rsi[26]
    v93 = (v86 ^ 255) & v90 | v88 & v86
    v94 = (66 ^ (v83 & 66) ^ (v83 & v85))
    v95 = v93 & v94 | (v93 | v94) & v91
    rsi[26] = ((v92 - v95) & 255)
    v97 = ring[44]
    v98 = ring[105]
    v99 = rsi[55]
    v101 = (((v97 & 11) + ((v99 >> 1) & 116)) & 255)
    ring[105] = ((v98 - v101) & 255)
    v103 = ring[109]
    v104 = ring[160]
    ring[109] = ((v103 - v104) & 255)
    rsi[48] = 0
    v105 = ring[119]
    v106 = ring[223]
    v107 = ring[247]
    v108 = r9[(v107 & 63)]
    v109 = (v106 | v108)
    ring[119] = ((v105 + pow(v109, 3, 256)) & 255)
    v112 = ring[219]
    v113 = r9[(v112 & 63)]
    v114 = t60[(v113 & 23)]
    v115 = rsi[21]
    rsi[21] = (v114 ^ v115)
    v116 = ring[176]
    v118 = r9[v48 ^ 33]
    rsi[25] = (((v116 & 244) + ((2 - v118) & 255)) & 255)
    v120 = rsi[57]
    v121 = rsi[62]
    ring[248] = ((v120 & 40) ^ (v121 & 40) ^ (v120 & v121))
    v122 = (((v29 + 41) & 63) ^ 2)
    v123 = t60[(v122 ^ 29)]
    v124 = ring[149]
    ring[149] = ((v123 + ((v124 + 1) & 255)) & 255)
    v127 = r9[21]
    v128 = ring[158]
    v129 = t60[(v128 & 63)]
    v132 = v129 & v127 >> 1
    v135 = v129 | v127 >> 1
    rsi[18] = v132 | 183 - v45 & 255 & v135
    v137 = ring[120]
    v138 = r9[(v137 & 63)]
    v139 = r9[43]
    v140 = ring[184]
    v141 = ring[108]
    v142 = ((v139 & 38) ^ (v138 & v139 & 217))
    ring[108] = v141 ^ 84 ^ (v142 >> 7 | 2 * (v138 & 38 | v142) + 0 & 255) ^ 84
    v144 = ring[168]
    v145 = rsi[(v144 & 63)]
    v146 = rsi[(v26 & 241 ^ 130) + 179 & 51 ^ 50]
    v147 = rsi[12]
    v148 = rsi[v48 ^ 33]
    v149 = r9[(v140 & 63)]
    v150 = ring[180]
    v151 = v148 >> 1 & (v45 + 72 & 255) | (v147 & 116 | v146 & 139) & (183 - v45 & 255)
    ring[180] = ((v150 - v151) & 255)
    v153 = ring[32]
    v154 = t60[(v153 & 63)]
    v155 = r9[45]
    v156 = rsi[44]
    r9[45] = (v154 ^ v155)
    v157 = rsi[36]
    v158 = ring[187]
    v159 = t60[((v157 & v158 & 63))]
    ring[222] = v159
    v160 = ring[105]
    v161 = rsi[20]
    v162 = rsi[63]
    rsi[63] = ((v161 + v162) & 255)
    v163 = r9[55]
    v164 = ring[63]
    v165 = t60[(v164 & 63)]
    v166 = r9[10]
    v169 = (v2 ^ 255) & (v6 & v5 | (v6 | v5) & 184) | v2 & 114
    v180p = (98 - (((188 - v169) & 255) ** 3 >> 1)) & 255
    r9[10] = (v166 - (v180p ^ ((v123 & 196) | (v165 & 59)))) & 255
    v183 = ring[130]
    v184 = rsi[(v183 & 63)]
    ring[177] = v184
    v185 = ((v43 * v55) & 255)
    v186 = (v41 & 142 ^ 17) & v185 | ((v41 & 142 ^ 17) & v35 | v35 & v185)
    v187 = t60[(((63 - v186) & 63) ^ 10)]
    r9[36] = (v187 ^ 255)
    v188 = ring[73]
    v189 = t60[(v188 & 63)]
    v190 = ring[147]
    v191 = r9[(v190 & 63)]
    v192 = rsi[53]
    v196 = (((v189 & 51) + ((v191 // 5) & 12)) & 255)
    rsi[53] = ((v192 + v196) & 255)
    v198 = rsi[9]
    v199 = ring[241]
    v200 = r9[(v199 & 63)]
    v202 = t60[(v200 & (188 - v169 & 255) | (v200 | 188 - v169 & 255) & v198) & 63]
    v203 = r9[56]
    v204 = r9[0]
    r9[0] = (v55 & 55 ^ 48 | v203 & 200) ^ 76 ^ (v204 ^ 84) ^ 40
    r9[62] = v187
    v206 = ring[109]
    v207 = ring[149]
    v208 = r9[20]
    r9[20] = (v206 ^ v208)
    v209 = ring[94]
    v210 = r9[(v209 & 63)]
    ring[238] = pow(ror8(v210, 2), 3, 256)
    v219 = r9[55]
    v220 = ring[192]
    v221 = r9[(v220 & 63)]
    v222 = r9[27]
    v223 = r9[57]
    v224 = rsi[(v122 ^ 29)]
    v225 = rsi[21]
    v229 = v224 & v207 | (v224 | v207) & v223
    rsi[21] = ((v225 + v229) & 255)
    v231 = ring[46]
    v232 = rsi[(v231 & 63)]
    v233 = ring[234]
    v234 = 2 * (v221 & 33) + 0 & 255 | v219 & (v221 << 1 & 188 ^ 33 ^ 99)
    r9[27] = ((v222 + v234) & 255)
    ring[234] = (v232 ^ v233)
    v236 = rsi[37]
    v237 = ring[58]
    v239 = r9[((v149 & 63) ^ 13)]
    v240 = ring[221]
    v241 = rsi[(v240 & 63)]
    v242 = ring[224]
    v243 = r9[(v242 & 63)]
    v244 = r9[63]
    v245 = ring[104]
    v246 = t60[(v245 & 63)]
    v247 = ring[41]
    v248 = ring[113]
    v249 = t60[(v248 & 63)]
    v250 = ring[103]
    v251 = ring[171]
    v252 = rsi[31]
    v253 = (v249 ^ ((54 - v29) & 255))
    rsi[31] = ((rol8(v253, (v250 & 3 ^ 3) + 1 & 7) ^ 255) + v252 & 255) + 1 & 255
    v256 = ring[12]
    v257 = t60[(v256 & 63)]
    v258 = r9[7]
    v259 = ring[33]
    v260 = r9[(v259 & 63)]
    v261 = rsi[44]
    v262 = r9[31]
    v263 = ring[162]
    v264 = t60[(v263 & 63)]
    v265 = r9[((v149 & 63) ^ 13)]
    v266 = ((v156 + (v257 ^ 128)) & 255)
    v269 = ((v266 & 112 ^ 64 | (v266 + 64 & 255 & 143 ^ 112) & (v40 + 178 & 255)) ^ 80) + 1 & 255
    v272 = ((v262 + ((v269 + 126) & 255)) & 255)
    r9[31] = ((v272 + 130) & 255)
    v273 = r9[60]
    ring[115] = ((v273 & 200) ^ 23)
    v274 = ring[238]
    v275 = r9[16]
    v276 = ring[171]
    v277 = r9[(v276 & 63)]
    v278 = rsi[24]
    r9[26] = ((4 * v272**2 + 16 * v272 + 16) & 255)
    v279 = r9[((v149 & 63) ^ 13)]
    v280 = ring[23]
    v281 = r9[(v280 & 63)]
    v282 = r9[17]
    v283 = ring[200]
    ring[200] = (((v282 ^ 255) & ((v281 * v281) & 255)) | (v282 & ((121 * v279) & 255))) ^ v283
    v285 = ring[81]
    v286 = r9[5]
    r9[5] = ((v285 + v286) & 255)
    dst[0] = ((dst[0] + 131) & 255)
    dst[1] = ((v266 + ((dst[1] + 64) & 255)) & 255)
    dst[2] = ((dst[2] + 55) & 255)
    dst[3] = ((dst[3] + 20) & 255)
    dst[4] = (((((v149 ^ 13) + 243) & 255) + ((dst[4] + 13) & 255)) & 255)
    dst[5] = ((((dst[5] + 54) & 255) - v29) & 255)
    dst[6] = ((v265 + dst[6]) & 255)
    dst[7] = ((dst[7] + ((v40 + 178) & 255)) & 255)
    v296 = dst[8]
    v298 = (v274 & 24 | (v274 | 24) & v275) * (v278 & v277) & 255
    dst[8] = ((v296 + v298) & 255)
    dst[9] = (dst[9] + v180p) & 255
    dst[10] = ((dst[10] + 108) & 255)
    dst[11] = ((dst[11] + 184) & 255)
    dst[12] = ((((7 - (v202 ^ 7)) & 255) + ((dst[12] + 120) & 255)) & 255)
    dst[13] = ((dst[13] + 168) & 255)
    dst[14] = ((dst[14] + 133) & 255)
    dst[15] = (((v163 // 15) + dst[15]) & 255)
    dst[16] = ((dst[16] + 34) & 255)
    dst[17] = ((dst[17] + 228) & 255)
    dst[18] = (dst[18] + 127 * v145**3 + 125 * v145**2 + 253 * v145 + 184) & 255
    v323 = dst[19]
    v326 = (v160 ^ 188 - v169 & 255) + 22 & 255
    v330 = (v236 ^ 255) & (v243 & v241 | (v243 | v241) & v223) | (v239 & 66 | v237 & 189) & v236
    dst[19] = (v323 + v326 - v330) & 255
    v332 = dst[20]
    v333 = (v261 ^ 255) & (v264 * v262 & 255) | v261 & ((v258 ^ 255) & v260 | v258 & 250)
    dst[20] = ((v332 + v333) & 255)
    dst[21] = ((((dst[21] + 188) & 255) - v169) & 255)
    dst[22] = ((dst[22] + 31) & 255)
    dst[23] = ((((((v26 & 241) + 49) & 255) ^ 242) + dst[23]) & 255)
    dst[24] = ((dst[24] + 113) & 255)
    v339 = dst[25]
    v340 = (((v45 + 200) & 255) ^ 49)
    dst[25] = ((v339 + (v340 ^ 78)) & 255)
    dst[26] = ((dst[26] + 254) & 255)
    dst[27] = ((dst[27] + 24) & 255)
    dst[28] = ((dst[28] + 208) & 255)
    dst[29] = (((v251 >> 1) + ((dst[29] + 21) & 255)) & 255)
    v347 = dst[30]
    v348 = (v244 ^ 255) & (v149 ^ 13) | v244 & (v247 + v246 & 255)
    dst[30] = ((v347 + ((134 - v348) & 255)) & 255)
    dst[31] = ((((10 - (v186 ^ 10)) & 255) + ((dst[31] + 117) & 255)) & 255)
    return dst


def _s1_mba2(ring: bytearray, rsi: bytearray, r9: bytearray, dst: bytearray) -> bytearray:
    t64 = _S1_T64_DEC
    v0 = r9[49]
    v1 = ring[250]
    v2 = t64[(v1 & 63)]
    v3 = t64[(v2 & 63)]
    v4 = r9[0]
    v5 = ring[233]
    v6 = ring[249]
    v7 = (v0 ^ 255) & (v4 & 81 ^ 81 | v6 & v4) | v3 & v0
    ring[233] = ((v5 + v7) & 255)
    v9 = ring[168]
    v10 = t64[(v9 & 63)]
    v11 = ring[38]
    v12 = t64[(v11 & 63)]
    v13 = ring[103]
    ring[103] = (v10 >> 1) + (v12 ^ 255) & 255 ^ 63 ^ (v13 ^ 71) ^ 120
    v15 = r9[58]
    r9[58] = ((v15 + 153) & 255)
    v17 = ring[46]
    v18 = r9[(v17 & 63)]
    v19 = rsi[19]
    v20 = rsi[51]
    v21 = ring[153]
    v22 = rsi[(v21 & 63)]
    v23 = ring[151]
    v24 = t64[(v23 & 63)]
    v25 = ring[251]
    v26 = t64[((63 - v25) & 63)]
    v27 = ring[154]
    ring[154] = (v26 ^ v27)
    v28 = ring[114]
    v29 = rsi[(v28 & 63)]
    ring[34] = v29
    v30 = rsi[18]
    v31 = r9[8]
    r9[8] = (v30 ^ v31)
    v32 = rsi[46]
    v33 = rsi[37]
    v34 = r9[28]
    v35 = r9[34]
    v36 = rsi[(v29 & 63)]
    v37 = ring[108]
    v38 = t64[(v37 & 63)]
    v41 = v38 & v36 | (v38 | v36) & v35
    v42 = ((v33 & 191) ^ (v41 & 191) ^ (v33 & v41))
    r9[28] = ((v34 + v42) & 255)
    v44 = r9[23]
    v45 = r9[61]
    r9[61] = (v44 ^ v45)
    v46 = ring[124]
    v47 = rsi[49]
    v50 = v24 & v22 | (v24 | v22) & v20 | v19 & 204 ^ 230
    v52 = ((v46 & 246) ^ (v46 & v50))
    rsi[49] = ((v47 - v52) & 255)
    v54 = rsi[48]
    v55 = r9[31]
    v56 = ring[61]
    v57 = t64[(v56 & 63)]
    v58 = ring[3]
    v59 = ((213 * v57) & 255)
    v60 = v55 & 189 & v59 | (v55 & 189 & v54 | v54 & v59)
    ring[3] = ((v58 - v60) & 255)
    v62 = ring[164]
    v63 = r9[(v62 & 63)]
    v64 = ring[71]
    v65 = ring[107]
    v66 = (v55 ^ 255) & v64 | v63 & v55
    ring[107] = ((v65 + ((192 - (v66 & 47)) & 255)) & 255)
    v68 = rsi[8]
    v69 = ring[111]
    v70 = ring[214]
    ring[214] = ((v68 ^ 255) & v69 | v68 & 242) ^ 55 ^ (v70 ^ 71) ^ 112
    v72 = t64[(((63 - v50) & 63) ^ 9)]
    v73 = r9[16]
    r9[16] = ((v72 + v73) & 255)
    v74 = ring[75]
    v75 = ring[70]
    v76 = rsi[(v75 & 63)]
    v77 = ring[7]
    v78 = rsi[(v77 & 63)]
    v79 = rsi[6]
    v80 = t64[(v74 & 63)]
    r9[4] = v80
    v81 = r9[40]
    v83 = ((v78 & 2) ^ (v79 & 2) ^ (v78 & v79 & 7))
    r9[40] = (v81 + _ror8z((v76 & 173) ^ 66, v83)) & 255
    v86 = rsi[23]
    v87 = ring[111]
    v88 = t64[(v87 & 63)]
    v89 = r9[35]
    r9[35] = v89 - (v88 & 224 | (v88 | 224) & v86) & 255 ^ 71 ^ 71
    v91 = r9[54]
    v92 = r9[11]
    v93 = r9[39]
    v94 = ring[202]
    v95 = rsi[(v94 & 63)]
    v96 = v91 & 42 ^ 42 | (v93 & 77 ^ 77 | v95 & v93) & v91
    r9[11] = ((v92 - v96) & 255)
    v98 = ring[131]
    v99 = rsi[3]
    v100 = ring[101]
    v101 = rsi[(v100 & 63)]
    v102 = ring[164]
    v103 = r9[(v102 & 63)]
    v104 = ring[102]
    r9[21] = v104
    v105 = ring[226]
    v106 = ring[83]
    v107 = r9[(v106 & 63)]
    v108 = rsi[51]
    rsi[51] = ((((0 - (v107 & 85)) & 255) + ((v108 + 86) & 255)) & 255)
    v110 = ring[188]
    v111 = rsi[(v110 & 63)]
    v112 = r9[12]
    r9[12] = ((v111 + v112) & 255)
    v113 = ring[17]
    v114 = ring[148]
    ring[17] = ((v113 + v114) & 255)
    v115 = r9[42]
    v116 = ring[243]
    v117 = r9[(v116 & 63)]
    v125 = pow(v115, 3, 256)
    v129 = (((v117 // 3) & 7) ^ 28)
    rsi[6] = _rol8z(v125, v129 ^ 28)
    v133 = rsi[18]
    v134 = rsi[46]
    v135 = ring[142]
    ring[142] = v135 ^ _rol8z(v134, v133)
    v139 = ring[23]
    v140 = r9[(v139 & 63)]
    v141 = ring[176]
    ring[176] = ((((0 - (v140 & 40)) & 255) + ((v141 + 172) & 255)) & 255)
    v143 = rsi[58]
    ring[147] = v143
    v146 = v103 & v101 >> 1
    v148 = v103 | v101 >> 1
    v151 = t64[(((v146 | v148 & v99) ^ 31) + 226 & 255) + 20 & 63]
    v152 = r9[59]
    v153 = rsi[31]
    v154 = ring[103]
    v155 = ring[115]
    ring[242] = v153
    v156 = t64[(v154 & 63)]
    v159 = (((146 * v151 + 126) & 255) ^ 62)
    r9[59] = ((v152 + (v159 | 97)) & 255)
    v161 = r9[57]
    v165 = _ror8z(v156, v155) ^ 180
    v167 = (v153 | 130) >> (v165 & 7 ^ 4)
    v169 = (v153 | 130) << ((v165 ^ 75) + 1 & 4294967295 & 7 & 63) & 255 ^ 36 ^ (v167 ^ 77)
    r9[57] = ((v161 + (v169 ^ 105)) & 255)
    v171 = ring[151]
    v172 = rsi[(v171 & 63)]
    v173 = rsi[15]
    rsi[15] = (v172 ^ v173)
    v174 = rsi[31]
    v175 = r9[17]
    r9[17] = ((v175 - v174) & 255)
    v177 = ring[173]
    v178 = r9[15]
    r9[15] = ((((-(v177 * v177)) & 255) + v178) & 255)
    v180 = ring[67]
    v181 = rsi[(v180 & 63)]
    v182 = r9[42]
    v183 = ring[0]
    v184 = t64[(v183 & 63)]
    v185 = ring[119]
    ring[119] = (v184 ^ v185)
    v186 = r9[54]
    v187 = ring[125]
    v188 = r9[46]
    r9[46] = (v187 & 198 | (v187 | 206) & v186) ^ 2 ^ (v188 ^ 71) ^ 2 ^ 71
    v190 = r9[57]
    r9[57] = ((v190 + 16) & 255)
    ring[171] = 162
    v192 = ((((2 * (v181 & 69)) & 255) + ((2 * (v182 & 58) + 59) & 255)) & 255)
    v193 = t64[v192 + 23 & 62]
    v194 = r9[40]
    r9[40] = (v193 ^ v194)
    v197 = r9[((v98 & 132 ^ 213) + (v98 >> 1 & 98 ^ 10 ^ 63) & 255) + 58 & 38]
    v198 = r9[29]
    r9[29] = ((((2 * v197) & 255) + v198) & 255)
    v200 = ring[61]
    v201 = ring[51]
    v202 = t64[(v201 & 63)]
    v203 = ring[108]
    v204 = t64[(v203 & 63)]
    v205 = r9[15]
    v206 = v204 // 3 & (v202 & 230 | v200 & 25)
    r9[15] = ((v205 + v206) & 255)
    v208 = r9[23]
    v209 = r9[41]
    r9[41] = ((v209 - v208) & 255)
    v211 = ring[45]
    v212 = r9[(v211 & 63)]
    v213 = ring[46]
    v214 = r9[(v213 & 63)]
    r9[5] = (v212 + 231 & 255) * (v214 >> 1) & 255 ^ 71 ^ 71
    v216 = r9[6]
    v217 = r9[31]
    v218 = r9[40]
    v219 = rsi[33]
    v220 = ring[193]
    v221 = r9[(v220 & 63)]
    v222 = rsi[46]
    v224 = ((v219 - v221) & 255)
    v225 = (((v216 & 249) + (v218 & 6)) & 255)
    v226 = ((v224 & 246) ^ (v225 & 246) ^ (v224 & v225))
    r9[36] = ((v222 & 132 | v217 & 3 ^ 89) ^ 89 | v226 & 120 ^ 80) ^ 71 ^ 71
    v228 = ring[97]
    v229 = rsi[(v228 & 63)]
    ring[73] = ((252 * (v229 // 3)) & 255)
    v233 = ring[32]
    rsi[59] = v233
    v234 = ring[29]
    v235 = ring[248]
    v236 = ring[100]
    v237 = t64[(v236 & 63)]
    v238 = rsi[50]
    v242 = ((v235 & 1) ^ 104) & _ror8z(v234, v237)
    rsi[50] = ((v238 + ((122 - (v242 & 121)) & 255)) & 255)
    v244 = ring[229]
    v245 = t64[(v244 & 63)]
    v246 = r9[39]
    r9[39] = (v245 ^ v246)
    v247 = ring[237]
    v248 = rsi[(v247 & 63)]
    v249 = ring[35]
    v250 = rsi[(v249 & 63)]
    v251 = ring[61]
    ring[61] = 96 ^ v248 & 30 ^ v250 & 24 ^ v248 & v250 & 153 ^ 68 ^ (v251 ^ 71) ^ 3
    v253 = ring[248]
    v254 = rsi[16]
    v255 = rsi[18]
    v256 = rsi[8]
    rsi[8] = (v256 ^ 200)
    v257 = r9[6]
    v261 = _ror8z(169, v18 // 5) ^ 14
    v262 = ((238 - v254) * ((v261 & 82) ^ 253)) & 255
    r9[6] = ((v257 + v262) & 255)
    v265 = ((v254 & 203) ^ (v255 & 203) ^ (v254 & v255))
    v266 = (130 ^ (v253 & 24) ^ (v265 & 56) ^ (v253 & v265 & 93))
    v267 = rsi[(v266 & 63)]
    v268 = ring[63]
    v269 = ring[88]
    v270 = r9[23]
    v271 = r9[33]
    v272 = ring[120]
    v273 = t64[(v272 & 63)]
    v274 = rsi[52]
    v277 = (v270 ^ 255) & ((v271 ^ 255) & v268 | v273 & v271) | v270 & (v267 - v269 & 255)
    rsi[52] = ((v274 - v277) & 255)
    v279 = ring[27]
    r9[43] = ((v279 & 16) ^ 192)
    v280 = ring[6]
    v281 = dst[0]
    v290 = pow((v261 ^ 212) - v280, 3, 256)
    dst[0] = (v281 + (v32 & 25) + v290 + 243) & 255
    dst[1] = ((dst[1] + 194) & 255)
    dst[2] = (dst[2] + (v261 ^ 212)) & 255
    dst[3] = ((dst[3] + 208) & 255)
    dst[4] = ((dst[4] + 20) & 255)
    dst[5] = ((dst[5] + 48) & 255)
    dst[6] = ((dst[6] + 162) & 255)
    dst[7] = ((dst[7] + 139) & 255)
    dst[8] = (dst[8] + ((v98 & 132) ^ 213) + (((v98 >> 1) & 98) ^ 53) + 122) & 255
    dst[9] = ((v192 + ((dst[9] + 215) & 255)) & 255)
    dst[10] = ((dst[10] + 186) & 255)
    dst[11] = ((dst[11] + (v50 ^ 246)) & 255)
    dst[12] = ((dst[12] + 211) & 255)
    dst[13] = ((dst[13] + 25) & 255)
    dst[14] = ((dst[14] + 249) & 255)
    dst[15] = ((dst[15] + 148) & 255)
    dst[16] = ((dst[16] + 252) & 255)
    dst[17] = ((dst[17] + 67) & 255)
    dst[18] = ((dst[18] + 244) & 255)
    dst[19] = ((dst[19] + 95) & 255)
    dst[0] = ((dst[0] + 134) & 255)
    dst[1] = ((dst[1] + 89) & 255)
    dst[2] = ((dst[2] + 110) & 255)
    dst[3] = ((dst[3] + 170) & 255)
    dst[4] = ((dst[4] + 238) & 255)
    dst[5] = ((v266 + dst[5]) & 255)
    dst[6] = ((dst[6] + 111) & 255)
    dst[7] = ((dst[7] + 97) & 255)
    dst[8] = ((((0 - (v105 & 27)) & 255) + ((dst[8] + 218) & 255)) & 255)
    dst[9] = ((dst[9] + 42) & 255)
    dst[10] = ((((40 - (v226 ^ 40)) & 255) + ((dst[10] + 215) & 255)) & 255)
    dst[11] = ((dst[11] + 104) & 255)
    return dst


def _s2_mba(ring: bytearray, rsi: bytearray, r9: bytearray) -> bytearray:
    dst = bytearray(16)
    t64 = _S2_T64_DEC
    v0 = ring[209]
    v1 = ring[30]
    v2 = r9[(v1 & 63)]
    v3 = r9[54]
    v8 = (((v2 // 5) & 7) ^ 2)
    v10 = _rol8z((2 * v0) & 255, v8 ^ 2) ^ 129
    r9[54] = ((((1 - (v10 ^ 1)) & 255) + ((v3 + 127) & 255)) & 255)
    v12 = ring[50]
    v13 = r9[(v12 & 63)]
    rsi[27] = (((v13 >> 1) & 101) ^ 154)
    v14 = rsi[30]
    v15 = r9[13]
    v16 = t64[(((31 - v14) & 63) ^ 15)]
    r9[13] = ((v15 + v16) & 255)
    v17 = ring[206]
    v18 = ring[235]
    v19 = rsi[(v18 & 63)]
    v20 = ring[165]
    v25 = ((v17 + v19) >> 1) ^ 25
    ring[165] = ((v20 + ((0 - (v25 ^ 25)) & 255)) & 255)
    v27 = ring[86]
    v28 = rsi[39]
    v29 = rsi[54]
    rsi[39] = v28 - (v29 & 57 | v27 + 222 & 198) & 255
    v32 = ring[23]
    ring[23] = ((v32 + 115) & 255)
    v33 = r9[62]
    r9[62] = ((v33 - v29) & 255)
    v34 = ring[85]
    v35 = rsi[(v34 & 63)]
    v36 = ring[45]
    v37 = r9[(v36 & 63)]
    v38 = ring[200]
    ring[200] = v38 ^ (((3 << ((-v37) & 7)) & 40) | ((v35 & 215) ^ 67)) ^ 67
    v40 = ring[126]
    v41 = rsi[(v40 & 63)]
    v42 = r9[50]
    v43 = rsi[30]
    v44 = ring[202]
    v45 = t64[(v44 & 63)]
    v46 = rsi[12]
    v48 = ((v43 ^ v45) + ((v42 & v41) + 253 & 255) & 255) + 3 & 255
    rsi[12] = ((v46 + v48) & 255)
    v50 = ring[201]
    v51 = rsi[(v50 & 63)]
    v52 = ring[239]
    v53 = t64[(v52 & 63)]
    v54 = r9[45]
    r9[45] = ((v54 - v53) & 255)
    v55 = ring[182]
    v56 = t64[(v55 & 63)]
    v57 = ring[225]
    v58 = ring[113]
    v59 = r9[(v58 & 63)]
    v60 = r9[47]
    r9[47] = ((((254 * v59) & 255) + ((v60 + 254) & 255)) & 255)
    v62 = ring[106]
    v63 = rsi[(v62 & 63)]
    v64 = r9[6]
    r9[6] = (((v63 >> 1) + v64) & 255)
    v66 = rsi[26]
    rsi[26] = (v66 ^ 114)
    v67 = ring[93]
    v68 = t64[(v67 & 63)]
    v76 = ((214 * v68) & 255)
    r9[49] = (((pow(v76, 2, 256) + 3) & 255) ^ 3)
    v78 = rsi[11]
    v79 = ring[54]
    v80 = ring[27]
    v81 = t64[(v80 & 63)]
    v82 = r9[9]
    r9[9] = (v81 & (v79 & 30 ^ 192) | (v79 & 30 ^ 192 | v81) & v78) ^ 88 ^ (v82 ^ 8) ^ 80
    v86 = ring[130]
    v87 = r9[(v86 & 63)]
    v88 = ring[146]
    v89 = t64[(v88 & 63)]
    v90 = ring[124]
    v92 = (((3 * v87) & 255) ^ (v89 ^ 10))
    ring[124] = ((v90 + (((v92 ^ 43) + 1) & 255)) & 255)
    v95 = ring[71]
    v96 = rsi[(v95 & 63)]
    v97 = ring[228]
    v101 = _ror8z(178, v96)
    v98 = (v97 * v97) & 255
    ring[164] = (v98 & v101) | ((v98 | v101) & 198)
    v102 = r9[17]
    v103 = ring[8]
    v104 = r9[(v103 & 63)]
    v105 = r9[46]
    v111 = (65 * v51**3 + 22 * v51**2 + 76 * v51 + 72) & 255
    v112 = (v104 & v111) | (v102 & (v104 | v111))
    r9[46] = ((v105 + v112) & 255)
    v114 = ring[57]
    v115 = r9[(v114 & 63)]
    v116 = ring[168]
    v117 = rsi[29]
    v118 = rsi[16]
    v121 = (((199 * v56) & 255) ^ ((v57 & 93) ^ 249))
    v122 = r9[((v121 & 63) ^ 13)]
    v123 = rsi[54]
    ring[169] = 46
    rsi[23] = 178
    v124 = ring[74]
    rsi[29] = ((v117 + ((((v124 & 26) ^ 32) // 5 + 33) & 255)) & 255)
    v129 = r9[60]
    v130 = rsi[61]
    v131 = r9[50]
    v132 = ring[121]
    v133 = t64[(v132 & 63)]
    v134 = (v129 ^ 255) & v133 | v131 & v129
    rsi[61] = ((v130 + (v134 >> 1)) & 255)
    v136 = ring[193]
    ring[193] = (v136 ^ 16)
    v140 = (v122 & v118 | (v122 | v118) & v117) * (2 * v123 + 0 & 255) & 255
    v141 = rsi[((v140 & 62) ^ 50)]
    r9[37] = v141
    v142 = rsi[20]
    v143 = rsi[30]
    v144 = ring[206]
    v145 = r9[(v144 & 63)]
    v146 = ring[69]
    v147 = r9[50]
    v148 = ring[177]
    v149 = t64[(v148 & 63)]
    ring[92] = 58
    v150 = rsi[37]
    v151 = rsi[54]
    v152 = ring[188]
    v153 = ((v150 + ((18 - v152) & 255)) & 255)
    rsi[37] = ((v153 + 238) & 255)
    v155 = r9[43]
    v156 = rsi[3]
    rsi[3] = (v156 ^ 177)
    v157 = rsi[16]
    v158 = ring[150]
    v159 = r9[(v158 & 63)]
    v160 = ring[80]
    ring[80] = (v160 + 2 * v159 - (v157 & 145) + 178) & 255
    v164 = ring[210]
    v165 = t64[(v164 & 63)]
    v166 = rsi[63]
    v168 = ((v142 * v149) & 255)
    v170 = ((v147 + ((17 - v168) & 255)) & 255)
    rsi[63] = (v166 + _rol8z(v165 >> 1, (v170 + 239) & 5)) & 255
    v174 = r9[((v140 & 62) ^ 50)]
    r9[46] = 250
    v175 = rsi[50]
    v176 = r9[63]
    r9[63] = (((2 * v175) & 255) ^ (v176 ^ 188))
    v177 = ring[155]
    v178 = rsi[(v177 & 63)]
    v179 = ring[62]
    v180 = ring[235]
    v181 = t64[(v180 & 63)]
    v182 = ring[226]
    v183 = t64[(v182 & 63)]
    v184 = ring[90]
    v185 = rsi[40]
    v186 = ring[48]
    v187 = rsi[49]
    v189 = (((v178 & 121) + (v179 & 134)) & 255)
    v190 = (v181 & v189 | (v189 | v181) & 244) + 119 & 255
    v191 = rsi[((11 - v190) & 63)]
    v192 = r9[41]
    v193 = rsi[41]
    v194 = ring[215]
    v195 = rsi[39]
    v196 = r9[61]
    v197 = ((v195 & 69) ^ (v194 & v195 & 186))
    v198 = ((v194 & 69) | v197)
    v200 = (v198 - (2 * (v197 & 2 ^ v198 & 103) + 0 & 255) & 255) + 101 & 255 ^ 101
    v201 = (v196 ^ (pow(v200, 3, 256) ^ 96))
    r9[61] = (v201 ^ 96)
    v202 = r9[39]
    v205 = ((pow(v146, 3, 256) + 126) & 255)
    v209 = _rol8z(v145 | 222, v205 + 2) ^ 181
    r9[39] = (v202 ^ ((3 * (v209 ^ 3) + 128) & 255))
    v212 = r9[50]
    rsi[36] = v212
    v213 = rsi[16]
    v214 = r9[33]
    v216 = pow(v213, 3, 256) & 222 | (v201 ^ 96) & (pow(v213, 3, 256) & 33 ^ 222)
    r9[33] = ((v214 + v216) & 255)
    v220 = _ror8z(v115 ^ 255, v116) ^ 112
    v221 = rsi[((v220 & 63) ^ 6)]
    v222 = r9[16]
    v223 = rsi[8]
    v225 = v221 & (v170 + 239 & 255)
    v226 = ((v222 & 235) ^ (v225 & 235) ^ (v222 & v225))
    rsi[8] = ((v223 + v226) & 255)
    v228 = ring[131]
    rsi[46] = 186
    v229 = ring[21]
    v230 = r9[57]
    v245 = pow(v229, 9, 256)
    r9[57] = ((v230 - v245) & 255)
    v247 = ring[67]
    v248 = r9[(v247 & 63)]
    rsi[59] = (((v248 // 3) ** 2) & 255)
    v249 = ring[237]
    v250 = r9[0]
    r9[0] = ((((250 * v249) & 255) + v250) & 255)
    v252 = rsi[58]
    v253 = ring[254]
    rsi[58] = ((v252 - v253) & 255)
    v254 = ring[1]
    v255 = t64[(v254 & 63)]
    v256 = t64[(v228 & 63)]
    v257 = rsi[30]
    v258 = ring[176]
    v259 = r9[(v258 & 63)]
    v260 = rsi[53]
    v261 = (v259 & 79 | v257 & 176) & (v255 + 54 & 255)
    rsi[53] = ((v260 + v261) & 255)
    v263 = r9[16]
    v264 = ring[28]
    v265 = ring[218]
    v266 = r9[((v220 & 63) ^ 6)]
    v270 = ((((((v155 & 229) ^ 16) // 5 + 253) & 255) + ((193 * v51 + 61) & 255)) & 255)
    v267 = pow(v266, 3, 256)
    v268 = (v265 * v265) & 255
    r9[5] = (v267 & v268) | (((v270 + 120) & 255) & (v267 | v268))
    v271 = rsi[50]
    rsi[15] = ((248 - v271) & 255)
    dst[0] = 87
    dst[1] = 87
    dst[2] = 87
    dst[3] = 87
    dst[4] = 87
    dst[5] = 87
    dst[6] = 87
    dst[7] = 87
    dst[8] = 87
    dst[9] = 87
    dst[10] = 87
    dst[11] = 87
    dst[12] = 87
    dst[13] = 87
    dst[14] = 87
    dst[15] = 87
    dst[0] = ((dst[0] + 178) & 255)
    dst[1] = (((((v140 ^ 50) + 206) & 255) + ((dst[1] + 178) & 255)) & 255)
    v275 = dst[2]
    v278 = (v184 & v183) | ((v184 | v183) & v185)
    dst[2] = (v275 + v278 * v278 + 178) & 255
    dst[3] = ((dst[3] + 178) & 255)
    dst[4] = ((dst[4] + 178) & 255)
    dst[5] = ((dst[5] + 178) & 255)
    dst[6] = (dst[6] + (((v147 & 243) ^ 4) * (-2 * v151)) + 178) & 255
    dst[7] = ((v270 + ((dst[7] + 120) & 255)) & 255)
    dst[8] = ((((0 - (v256 & 140)) & 255) + ((dst[8] + 238) & 255)) & 255)
    dst[9] = ((dst[9] + 80) & 255)
    dst[10] = ((dst[10] + 80) & 255)
    dst[11] = (((((v193 & 206) ^ 1) // 5) + ((dst[11] + 3) & 255)) & 255)
    dst[12] = ((dst[12] + 114) & 255)
    dst[13] = ((dst[13] + 80) & 255)
    dst[14] = ((dst[14] + 80) & 255)
    dst[15] = ((dst[15] + 80) & 255)
    dst[0] = (((((v209 ^ 3) + 253) & 255) + ((dst[0] + 131) & 255)) & 255)
    dst[1] = ((dst[1] + 54) & 255)
    dst[2] = ((v170 + ((dst[2] + 239) & 255)) & 255)
    dst[3] = ((dst[3] + 54) & 255)
    dst[4] = ((dst[4] + 54) & 255)
    dst[5] = ((((57 - (v220 ^ 57)) & 255) + ((dst[5] + 70) & 255)) & 255)
    v305 = dst[6]
    v307 = ((v186 & 199) ^ (v187 & 199) ^ (v186 & v187))
    dst[6] = (v305 + ((v191 & 220 & v307) | (v192 & (v307 | (v191 & 220))))) & 255
    dst[7] = ((((50 - (v121 ^ 50)) & 255) + ((dst[7] + 77) & 255)) & 255)
    dst[8] = (dst[8] + (((v153 & 2) | ((v174 & ((v153 + 238) & 255)) ^ 124)) ^ 173)) & 255
    dst[9] = ((((dst[9] + 139) & 255) - v190) & 255)
    dst[10] = (((((v143 >> 1) ** 2) & 255) + dst[10]) & 255)
    dst[11] = ((dst[11] + 222) & 255)
    dst[12] = ((dst[12] + 222) & 255)
    dst[13] = ((dst[13] + 222) & 255)
    dst[14] = ((dst[14] + 222) & 255)
    dst[15] = (dst[15] + 222 - (v264 | v263) ** 2) & 255
    return dst

def _compute_h1(salt: bytes, src18: bytes) -> bytes:
    n = len(salt) + 1
    md5_in = bytearray(_S2_M_BASE)
    for i in range(18):
        md5_in[i] ^= src18[i]
    md5_in[18] ^= n
    for i, b in enumerate(salt):
        md5_in[19 + i] ^= b

    period = 27 + len(salt)
    ring = bytearray(md5_in[i % period] for i in range(319))
    for i in range(1276):
        j = i % 319
        a = ring[j]
        b = ring[((i - 13) & 0xFFFFFFFF) % 319]
        c = ring[((i - 57) & 0xFFFFFFFF) % 319]
        d = ring[((i - 155) & 0xFFFFFFFF) % 319]
        ring[j] = ((a ^ rol8(b, 3)) + ror8(c, 3) - ror8(d, 1)) & 0xFF

    rsi = bytearray(_S2_RSI_INIT)
    r9 = bytearray(_S2_R9_INIT)
    dst = _s2_mba(ring, rsi, r9)

    for i in range(64):
        dst[i & 15] ^= rsi[i]
    for i in range(64):
        dst[i & 15] ^= r9[i]
    for i in range(319):
        dst[i & 15] ^= ring[i]

    for i in range(256):
        j = i & 15
        a = dst[j]
        b = dst[((i - 7) & 0xFFFFFFFF) & 15]
        c = dst[((i - 37) & 0xFFFFFFFF) & 15]
        d = dst[((i - 177) & 0xFFFFFFFF) & 15]
        dst[j] = (a ^ rol8(b, 1) ^ ror8(c, 2) ^ ror8(d, 3)) & 0xFF

    md5_in[0:16] = dst
    return md5(bytes(md5_in)).digest()


def _derive_hmac_key_from_h1(h1: bytes) -> bytes:
    mid = bytes(a ^ b for a, b in zip(h1, _PRE_POST_XOR))
    return md5(PREFIX + mid + SUFFIX).digest()


def _derive_hmac_key(salt: bytes, src18: bytes) -> bytes:
    return _derive_hmac_key_from_h1(_compute_h1(salt, src18))


@_lru_cache(maxsize=16)
def _device_source(android_id: str) -> bytes:
    data = android_id.encode('ascii')
    if len(data) not in (16, 40) or any(c not in b'0123456789abcdefABCDEF' for c in data):
        raise ValueError('android_id must contain 16 or 40 hexadecimal ASCII characters')

    l1 = 80 + ((5 - sum(data[i % len(data)] for i in range(355 + len(data)))) % 121)

    ring1 = _mix_ring_328(data)
    rsi1 = bytearray(_S1_RSI1)
    r9_1 = bytearray(_S1_R9_1)
    dst1 = bytearray([0x35] * l1)
    _s1_mba1(ring1, rsi1, r9_1, dst1)
    for i in range(64):
        dst1[i % l1] ^= rsi1[i]
    for i in range(64):
        dst1[i % l1] ^= r9_1[i]
    for i in range(328):
        dst1[i % l1] ^= ring1[i]
    for i in range(256):
        j = i % l1
        dst1[j] = (
            dst1[j]
            ^ rol8(dst1[(j - 7) % l1], 1)
            ^ ror8(dst1[(j - 37) % l1], 2)
            ^ ror8(dst1[(j - 177) % l1], 3)
        ) & 0xFF

    ring2 = _mix_ring_328(dst1)
    rsi2 = bytearray(_S1_RSI2_DEC)
    r9_2 = bytearray(_S1_R9_2_DEC)
    dst2 = bytearray([0xC5] * 20)
    _s1_mba2(ring2, rsi2, r9_2, dst2)
    for i in range(64):
        dst2[i % 20] ^= rsi2[i] ^ r9_2[i]
    for i in range(328):
        dst2[i % 20] ^= ring2[i]
    for i in range(256):
        j = i % 20
        dst2[j] = (
            dst2[j]
            ^ rol8(dst2[((i + 20 - 7) & 0xFFFFFFFF) % 20], 1)
            ^ ror8(dst2[((i + 20 - 37) & 0xFFFFFFFF) % 20], 2)
            ^ ror8(dst2[((i + 20 - 177) & 0xFFFFFFFF) % 20], 3)
        ) & 0xFF
    return bytes(dst2[:18])


def _decrypt_sids_plaintext(ciphertext: bytes, h1: bytes) -> bytes:
    h1_pre = bytes(a ^ b for a, b in zip(h1, PRE_CIPHER_XOR))
    k_aes = _crypto.ecb_encrypt(_S3_K_ENC1, h1_pre)
    return _crypto.cbc_decrypt(k_aes, _S3_CBC_IV, ciphertext)


def _derive_parser_keystream(src18: bytes, salt: bytes, stride: int) -> bytes:
    hdr_salt = bytes([len(salt) + 1]) + salt
    b4 = bytearray(_KS_INIT_4B0)
    be = bytearray(_KS_INIT_ED0)
    sbox = _KS_SBOX
    for i in range(246):
        edx_loop = (0xEBB20E39 + 0x93AB * i) & _M32
        choice = (((sbox[i] ^ 1) * edx_loop + 0xA0295871) & _M32) % 5
        j = (9 * i + 15) & 0xF
        if choice == 0:
            a = src18[(8 + 5 * i) % 18]
            b = be[j]
            poly = (
                ((11 * a * a * a * b * b + a * a + 0x75 * b * b) * b + 0xE7 * a * a)
                * b
                + (a % (b | 1))
            ) & _M32
            be[j] = sbox[(129 * (poly % 0x31D) + 0xC9) & 0xFF] ^ 1
        elif choice == 1:
            x = (be[j] << 8) | be[(j + 3) & 0xF]
            y = (src18[(j + 5) % 18] << 8) | be[(j + 9) & 0xF]
            esi = (0xF707 * pow(y, 5, 1 << 32) * x) & _M32
            edi = (0xA14B * pow(x, 5, 1 << 32) * y) & _M32
            be[j] = (((edi + esi + 0x7E0D) & _M32) % 0xF6EB) & 0xFF
        else:
            if choice == 2:
                c = ((-3 * (sbox[be[j]] ^ 1) + 0x1D) & 0xFF) ^ src18[(i + j + 11) % 18]
                be[j] = c
                b4[j] = (c + 1) & 0xFF
            if choice in (2, 3):
                b4[j] = (b4[j] + 1) & 0xFF
            u32 = (
                (be[j] << 24)
                | (src18[(j + 17) % 18] << 16)
                | (be[(2 * j) & 0xF] << 8)
                | be[(j * j + 1) & 0xF]
            )
            base = ((u32 + 0x5B94D2DD) * 0xED120A) & _M32
            sb = hdr_salt[((base + 0xC79C4148) & _M32) % hdr_salt[0]]
            z = (base + sb + 0x479C4148) & _M32
            u0 = z & 0xFF
            u1 = (z >> 8) & 0xFF
            u2 = (z >> 16) & 0xFF
            be[j] = (pow(u0, 3, 256) + pow(u1, 5, 256) + pow(u2, 7, 256) + u2) & 0xFF

    in48 = bytes(b4) + bytes(be) + _KS_CONST_630
    out48 = _crypto.cbc_encrypt(_KS_KEY, _KS_IV, in48)
    ks_len = 662 + 10 * stride * stride
    ks = bytearray(ks_len)
    ks[:48] = out48
    for i in range(48, ks_len):
        ks[i] = ks[i - 28] ^ (((ks[i - 48] + 1) * i + 1) & 0xFF)
    return bytes(ks)


def _decode_affine_bytes(data: bytes) -> bytes:
    inv = _AFFINE_INV
    return bytes(((b - i) * inv[i & 127]) & 0xFF for i, b in enumerate(data))


def _decode_sids_records(
    sids: bytes, android_id: str
) -> tuple[tuple[tuple[bytes, bytes], ...], ...]:
    if len(sids) < 42 or len(sids) > 0x100000:
        raise ValueError('invalid sids length')
    if sids[:4] != b'\x00\x0a\x00\x02':
        raise ValueError('unsupported sids format; expected 0x000a0002')
    n = sids[4]
    if not 1 <= n <= 16:
        raise ValueError('sids header length must be between 1 and 16')
    cipher_length = len(sids) - 20 - (4 + n) - 1
    pad_byte = sids[-21]
    if cipher_length <= 0 or cipher_length % 16 or not 1 <= pad_byte <= 16:
        raise ValueError('invalid sids ciphertext framing')

    source = _device_source(android_id)
    salt = sids[5 : 4 + n]
    h1 = _compute_h1(salt, source)
    key = _derive_hmac_key_from_h1(h1)
    if not _hmac.compare_digest(_hmac.digest(key, sids[:-20], 'sha1'), sids[-20:]):
        raise ValueError('sids authentication failed: wrong Android ID or modified snapshot')

    raw_pt = _decrypt_sids_plaintext(sids[4 + n : -21], h1)
    pt_end = len(raw_pt) - pad_byte
    if pt_end < 12:
        raise ValueError('authenticated sids record decoding failed')

    hdr_x = int.from_bytes(raw_pt[0:8], 'big')
    hdr_h = ((hdr_x ^ _HDR_XOR) * _HDR_MUL + _HDR_ADD) & _M64
    version = (((hdr_h >> 48) & 0xFF) << 8) | ((hdr_h >> 24) & 0xFF)
    if not 0x0201 <= version <= 0x0206:
        raise ValueError('authenticated sids record decoding failed')

    v_raw = int.from_bytes(raw_pt[8:12], 'big')
    shift = (-(v_raw >> 27)) & 31
    stride = ((v_raw << shift) & _M32) >> shift
    if 48 * (8 + 10 * stride * stride) > 0x100000:
        raise ValueError('decoded allocation exceeds the supported format bound')

    ks = _derive_parser_keystream(source, salt, stride)
    ks_len = len(ks)
    div_ks = ks_len - 5

    def ks_u32(offset: int) -> int:
        pos = offset % div_ks
        return int.from_bytes(ks[pos : pos + 4], 'big')

    inv_mul_len = pow(ks_u32(0x14) | 1, -1, 1 << 32)
    add_len = ks_u32(0x226)
    xor_len = ks_u32(0x1BBC)

    inv_mul_c384 = pow(ks_u32(0x0C) | 1, -1, 1 << 32)
    add_c384 = ks_u32(0x14A)
    xor_c384 = ks_u32(0x9FC)

    inv_mul_id = pow(ks_u32(0x11E3) | 1, -1, 1 << 32)
    add_id_base = ks_u32(0x2746)
    xor_id = ks_u32(0x193D)

    perm = list(range(8))
    for k in range(15, -1, -1):
        a = ks[(k + 17) % ks_len] & 7
        b = ks[(2 * k + 15) % ks_len] & 7
        if a != b:
            perm[a], perm[b] = perm[b], perm[a]

    pt_base = 4 + n

    def read_tlv(off: int, limit: int) -> tuple[int | None, int, int]:
        pos = pt_base + off
        tag_len = 4 + (ks[pos % ks_len] % 5)
        pad2 = ks[(0x137 * pos) % ks_len] % 13
        pad3 = (ks[(0xD3 * pos) % ks_len] ^ 0x77) % 13
        hdr_off = off + tag_len + pad2
        hdr_size = tag_len + pad2 + 8 + pad3
        if hdr_off + 8 > limit:
            raise ValueError('authenticated sids record decoding failed')
        hdr_src = raw_pt[hdr_off : hdr_off + 8]
        hdr_unshuf = bytes(hdr_src[p] for p in perm)
        raw_len = int.from_bytes(hdr_unshuf[4:8], 'big')
        body_len = (((raw_len - add_len) * inv_mul_len) & _M32) ^ xor_len
        total = hdr_size + body_len
        if total == 0 or off + total > limit or stride == 0:
            raise ValueError('authenticated sids record decoding failed')
        tag_bytes = raw_pt[off : off + tag_len]
        row = stride * (pos % (10 * stride))
        tid: int | None = None
        for cand in range(17):
            toff = cand + row
            if toff + tag_len <= ks_len and ks[toff : toff + tag_len] == tag_bytes:
                tid = cand
                break
        return tid, off + hdr_size, off + total

    def decode_rec_id(body_off: int) -> int:
        pos_body = pt_base + body_off
        add_id = (add_id_base * ((2 * pos_body + 1) & _M32)) & _M32
        hi_in = int.from_bytes(raw_pt[body_off : body_off + 4], 'big')
        lo_in = int.from_bytes(raw_pt[body_off + 4 : body_off + 8], 'big')
        lo = (((lo_in - add_id) * inv_mul_id) & _M32) ^ xor_id
        hi = (((hi_in - xor_id) * inv_mul_id) & _M32) ^ add_id
        return (hi << 32) | lo

    default_x16 = encode(bytes(16))
    off = 12 + (ks[0] % 35)
    records: list[tuple[tuple[bytes, bytes], ...]] = []
    seen_rec_ids: set[int] = set()
    while off < pt_end:
        tid, bs, be = read_tlv(off, pt_end)
        if tid == 0:
            rec_id = 0
            fields: list[tuple[bytes, bytes]] = []
            r_off = bs
            while r_off < be:
                rtid, rbs, rbe = read_tlv(r_off, be)
                if rtid == 1:
                    if rbe - rbs < 8:
                        raise ValueError('authenticated sids record decoding failed')
                    rec_id = decode_rec_id(rbs)
                elif rtid == 2:
                    x16 = default_x16
                    c384: bytes | None = None
                    d_off = rbs
                    while d_off < rbe:
                        dtid, dbs, dbe = read_tlv(d_off, rbe)
                        if dtid == 12:
                            if dbe - dbs < 4:
                                raise ValueError('authenticated sids record decoding failed')
                            raw_clen = int.from_bytes(raw_pt[dbs : dbs + 4], 'big')
                            clen = (((raw_clen - add_c384) * inv_mul_c384) & _M32) ^ xor_c384
                            if clen + 4 > dbe - dbs:
                                raise ValueError('authenticated sids record decoding failed')
                            if clen != 384:
                                raise ValueError('expect 384 context bytes')
                            c384 = _decode_affine_bytes(raw_pt[dbs + 4 : dbs + 4 + clen])
                        elif dtid == 13:
                            if dbe - dbs < 16:
                                raise ValueError('authenticated sids record decoding failed')
                            x16 = encode(_decode_affine_bytes(raw_pt[dbs : dbs + 16]))
                        d_off = dbe
                    if c384 is None:
                        raise ValueError('authenticated sids record decoding failed')
                    fields.insert(0, (x16, c384))
                r_off = rbe
            if rec_id not in seen_rec_ids:
                seen_rec_ids.add(rec_id)
                records.insert(0, tuple(fields))
        off = be
    return tuple(records)


@_lru_cache(maxsize=8)
def _derive_account_records_cached(
    sids: bytes, android_id: str
) -> tuple[tuple[tuple[bytes, bytes], ...], ...]:
    return _decode_sids_records(sids, android_id)


def derive_account_records(
    ic_info_sids: bytes, android_id: str
) -> list[list[tuple[bytes, bytes]]]:
    """Return per-record descriptor field lists from a sids-format snapshot."""
    if not isinstance(ic_info_sids, (bytes, bytearray, memoryview)):
        raise TypeError('ic_info_sids must be bytes-like')
    if not isinstance(android_id, str):
        raise TypeError('android_id must be str')
    records = _derive_account_records_cached(bytes(ic_info_sids), android_id)
    return [list(record) for record in records]


def derive_h3_account_fields(h3: bytes, android_id: str) -> tuple[bytes, bytes] | None:
    """Return record2 ``(x16, C384)`` from a decrypted h3 payload, or ``None``.

    Full keybags carry the new account fields in their second record; partial
    keybags leave that record empty so callers keep the existing snapshot.
    """
    records = derive_account_records(h3, android_id)
    if len(records) < 2:
        selected = records[0] if records else []
    else:
        selected = records[1]
    if not selected:
        return None
    if len(selected) != 1:
        raise ValueError(
            f'expected one field set in h3 record2, found {len(selected)}'
        )
    return selected[0]


def derive_account_fields(ic_info_sids: bytes, android_id: str) -> tuple[bytes, bytes]:
    """Return (x16, context384) derived from an IC-Info.sids snapshot and Android ID."""
    if not isinstance(ic_info_sids, (bytes, bytearray, memoryview)):
        raise TypeError('ic_info_sids must be bytes-like')
    if not isinstance(android_id, str):
        raise TypeError('android_id must be str')
    records = _derive_account_records_cached(bytes(ic_info_sids), android_id)
    results = {field for record in records for field in record}
    if len(results) != 1:
        raise ValueError(f'expected one account field set, found {len(results)}')
    return next(iter(results))


def derive_x16(ic_info_sids: bytes, adi_pb: bytes, android_id: str) -> bytes:
    """Derive the account's encoded 16-byte x16 from a stable sids snapshot.

    Supports CoreFP format 0x000a0002. The record is authenticated before
    decryption and parsing. ``adi_pb`` is retained for API compatibility.
    """
    if not isinstance(adi_pb, (bytes, bytearray, memoryview)):
        raise TypeError('adi_pb must be bytes-like')
    x16, _context384 = derive_account_fields(ic_info_sids, android_id)
    return x16
