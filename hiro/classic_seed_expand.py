"""Pure-Python Classic media seed expander.

Expands ``(x16, context384, key60, meta10_raw, meta18_raw)`` into the 384-byte
per-account Classic media VM seed without loading any native library or IR
archive:

1. Key-derivation & matrix-mixing pipeline (S1..S8): derives the 16-byte
   intermediate key from ``(x16, key60, meta10_raw, meta18_raw)``.
2. Wrapped AES-128 key unwrapping + 24-block AES-128-ECB decryption (via
   ``hiro.crypto.ecb_decrypt``) with stateful nonlinear output mixing to
   produce the 384-byte seed.
"""
from __future__ import annotations

from typing import Any

from . import crypto

_MASK64 = 0xFFFFFFFFFFFFFFFF
_M32 = 0xFFFFFFFF
_M16 = 0xFFFF
_INV_A7 = 0x17  # pow(0xA7, -1, 256)

_RSI16 = bytes.fromhex("45197e322a912e5429bd1d38cad4c4a9")
_C_TAIL = bytes.fromhex("fd1236f09bff2529d0a28ab06e7af53e")
_S8_TAIL = bytes(a ^ b ^ 0x4A for a, b in zip(_RSI16, _C_TAIL))
_K_WRAP = bytes.fromhex("27054d79ae15323e73132a677f8e5129")

_P0_BASE = bytes.fromhex(
    "eb816cabf3e86db3e2f519a2f38964b3ec756dacea6a86aae39964a335de6575"
    "ba0af67aeba13cab993265d9c24cb082fb913cbbc2777d82b2759972039934c3"
    "f8417d38baa8447af36934b389a27549caec708afb714cbb141d75d4d2a23e92"
    "cb614c8b8d764d4dc2da7682d36944938f944d4fcacb678ac379448335de4575"
)
_T_980 = bytes.fromhex(
    "4471c7df05ed13519f0fbeeb9b661b672bcfe9b893ddaef05d768fc127c97ee1"
    "c03e8d0cafb915bb0b4a06245bea20c333926948a1b17fd02997d58622b0a25f"
    "7cec7a18bafec52596214c5423fd04f74d6f505660344601ca8b72bd773830dc"
    "d7b7e719f453cc6c1db62fa602eecedb0da5fc581fd1166428b3abc8d387c22d"
    "3214e85e553f7d4ffb6e8145686d949d8eb4982a61a8b52cbc9c6b1c37e5a9d9"
    "de74e28ca3627b47a7f50e1e2e5a9ed41aef8803da89909a75fa5912bfc69542"
    "112678d2f25cac84b2f182e443910acd85e052ff3580e609a48ad6c43daa4b36"
    "08f9706599730757493ae3103c41a063396acbd8003b40f631f3ad174ef87983"
)
_T_40A90 = bytes.fromhex(
    "122cdb56bf3875600fb84b9830ad8de34208f897f077ceeeae0d7ddf252070ed"
    "1d86ccd23a503b824935dc63807a59172e1cd364a54389f2fd51e1310ea06ffc"
    "782d189440b3d8452b5d0527092484b1ca9a6ef30255cff79b818a32c5742ac1"
    "76f48c68cba44c5ab2dd1a87a6fb62e92214889f0b0385d7d15fc2e8a28b9267"
    "36fe5c1ec848651341abe0f1a1e566d5c9c75b57af11c33dea610ad9999ca3ba"
    "26de07b95e3e714d4ae41b00346928471fb610b08fbdf615be79bbff7eb5b78e"
    "334ed4a9445373012f3f2152f99e23bc543793834fa7c09d7febd0e66cc4cd0c"
    "dad695e704f591fa6a6b966d197caa72b429c6e23c06169046ac587bef39eca8"
)
_T_770 = bytes.fromhex(
    "eb9fb4ef89abe3263ef9ccdbb99dddf3863713a26997e25a3d92fbf772de5965"
    "9ad62528ec216dee79cb81733307d91b246c8ab11cd12b5c1fce9582341766c7"
    "714698834a8ce69e0e5b506bbf763ba00a312c7bb20fedd394b3a615ac019952"
    "9003e5fd6862427a417f6493560b3ffebbe1b878048e70bdb736b6541dd7dabc"
    "c69167396a40e753aef67712512fc81196b5437c4ba32220f51902742d55ead8"
    "f4c3d2cdc49c45a97dbefce8e98ba710c94d584f3a300cff88a43c7e639b8732"
    "08c1badff0c0854c2ea544c25f5d2738d000dcb0cff1ad610623a8fa8f4780e4"
    "8448d5f875a1e02a6e144eaac5495e0d1a6035ca096fd41eaf052957188df216"
)
_T_1160 = bytes.fromhex(
    "82c10a02a344f6286e61cbb23351c21f7d568f775276907e1341dd68a14b00bc"
    "0f30a2e81474789d8332a722b05fb80872ada5e9477ba9069e8a9817191c8bf5"
    "ee953cc650f7fc6d4555402dce3fcd1a39cf04fe0c7966c3cc2b154c5c3df8de"
    "07d9595bd4e7f9e0edf24da8af3e5712d36f42d6ef26d22f970e0523485ee129"
    "7cbd730999164eaa2c3b87ea384f60ebec8c7084a069810dba37bb643a5ddfac"
    "9b75b453c4364a858d93f36bfa92c71167f11e105494f0012186d7fbdb9603ca"
    "586235e5258ec90bdac8b6b92aff6cf42e63e6b171c0315ae2b3a624ae4320e3"
    "ab9f80fdbebf1d34d57a657fd16a279149b7d89a1b46dc9cb5a4c5e418d08889"
)
_T_98F10 = bytes.fromhex(
    "807b0c201e14fc6e6cbd8e2b7467b592c0f2fe2a4a42f855c448d4a0d07156ae"
    "221045a5f45dcfcb7c1dc716baea247a349f38de63d9fab3ed3adbccd3e78699"
    "522c5ca470dd5fe8f600e329a6945947b76afb4e286f9cf3b06db96ba88d9684"
    "9d0bec730a57bfb8b462820e7d31abff8753f04cd1b1bbc12f401fc504ca3d3e"
    "afa9e67fad23ce915e185078368926d21be944779751d7394bee61dcd6f93303"
    "27c8493ceb132d098bd59b75214d79b29e4f06f7e1cdc646b62e7e8a15e5c3f1"
    "8330051a8f0d3f41253b938869be351caa68a207bc76da43aca1e48c64953281"
    "9a1285585465721998665a0fd8e2c9dfe0c237fd9011eff5025b01a360a71708"
)
_T_CC8F0 = bytes.fromhex(
    "1e4c5d99b7c058c465c22d7eba021a2a10b55919531cec5efe6866c60522f8c7"
    "f22ed27262a2aaa97b9b4e0e5f523b42a4610845d780bb37822688e6f3356bf5"
    "6ded69af14234d29db8f013a94344f9dc8dc0421eb17a079eaa3be609f1f4ac3"
    "32768d00393d4787f65777c591d4816ab4ca92bc78cb2bf99ee2b249360c7131"
    "ceb946a87598541d7d1667e8ff6f0badcdf055bda103a73fb3075c12aca6903c"
    "cc442ceeda13b6ddd54b649584fc403043d04815ae115a6c737fd883c9f4d6ef"
    "e08bfd9a18e970e7d17ae47438b820d9f7e124978ee327d31b967c9c41c18906"
    "b00ab1cfdeabfb6e6385500d28df5ba551fa3325f12f09863e930f8c8ae5bf56"
)
_T_44240 = bytes.fromhex(
    "9d7baec022c28eb438bc1135f52862b290d2ca1286963e60fa66d9cdeeb18b4d"
    "bed636bf5448c5f8755d99a3a9d1c1adc31bcf230a7af9de2485f3b90e1955b3"
    "8717723165f4e50743eb0df6bdcbcc5e0c49ac1678f2e3abaa13469c3c269fb6"
    "b04182e2087d05844745d39452a76e2d10a6e99a40535f8c763aec5b2e302097"
    "4bb82a7101c414731cd7d0f021ed1abb6329e1dc58f1e627eafd066b344e4aff"
    "038a9b001d6f8318df2ba0817c88a59e0fc9a8a2337761745a3237fe93e41f44"
    "a4a12551098970dae76c4cb55c2f02423d397ff7e86dd58dce59d40b1e561550"
    "ddef958ffbe0922caf79bafc6480d8c77edb6a696768c83f4f9804c6573bb791"
)
_T_B64A0 = bytes.fromhex(
    "78d70d40f5e9674b15353d51c741c4c600a52575c1593b89d9e4ceb1ead2a2ef"
    "65b6ad243fb906100a11a486cb531f7f12dd7619e5dffafd8db2a03e3a4d6f2e"
    "38f6daffbe0bf45b022bbdb0a8904c60431699fe91b318a182e89fd49d72969a"
    "016caf144e28b7e73620db1ac95585626b931c225204e28a641dfc9cbc0546f2"
    "77ee304fc58cd55c2f4a2cd6c361aeec806a8f7bb4297e5083c09868dc0c2a8b"
    "c85723568ed8ca8833c2def1792d0eb8970fd1cdb5e008f9585de3ac6d39bf94"
    "eb7d21aa13e18466ba7c7445bb73a77131e6d0a3176995fb8770449ecf7a9b37"
    "1b423c3203923454811e6307f7ab5f262709d348f3a6cc49eda95af05e6e47f8"
)
_T0 = bytes.fromhex(
    "0987eca3b977dc68ca99029c8508de52aad6892e7ffba064da7cc2959a4f307b"
    "929326ce8bdbb31542f6705bdd6ea510c96d29c8390d9e540e7d94feb7c0f360"
    "5775344098d1d572e53fa61c65d237206a1b3388550080cded1953173d696248"
    "8e81f901cf4b71e2d8077a8f13e4d0fdb8145e5d2a7847e81ea9903bbb06510c"
    "59ae86eb5cf57e73a2fa6f239b1fc7d4a466adccc5bf6738f22f91bef4abe3b1"
    "5861f1af279dea50dfb5364d184546cb221663f7c30b126bacba43f80feeb674"
    "8483b4b244fc24054a5a82d7d3e62b4c793103ef35a1493e1ab09f5f2104c1f0"
    "11d98d96ff3a76250ae7bce91d2c418ce1563c8ac4a86cbd97e02832c6a72d4e"
)
_T1 = bytes.fromhex(
    "d5a15f498ac560cbbff97d91fec62493942a36756d5b611d52e1fcc2c1aa8f25"
    "4169de426cc4babb673a3ead7316e6cc821068457ccdd45a0ed3b2f283d040f6"
    "eb17f4f5dae266e3db9d9aca063f02281f3172dceeff89bd7eb7128897a09011"
    "3250fd9b2215808e46c8a9219eb8d6005119e805f134ac86430f032eb3c38c87"
    "0a2308584d1471efc7983ba8a509f32d3920480bbcb94ca644be1c334a388b56"
    "a3e7ecc9b0d2d101fb74f7cf27536f92df138d2f702cfa7ba40454e9af4f7f99"
    "6e0d7a59075d5c301b18ce3776e577c062f8b6b1ab63d796356a3c1eb4a7edb5"
    "26e085791a652995813d4edd6b9f6447a2e49cea2b5eae4b840c78d9d8f05755"
)
_T2 = bytes.fromhex(
    "46646862c19cb6b44c4a8c0643d6880797eb5ca752320093f4d578b1607c11b8"
    "1cc455bfec9a94b20ad74d6f7950ceaee959e8e2ab3a206ac97a3e858116fe08"
    "f217fd044738953154ddf749f8ff42e1b3d8f93919a6ba15bc1e5672c32b803c"
    "3fd15bc8e70f92c79109188735dacf7ec2402f14d0ea7b6665211a3b71036975"
    "3674982501d2b5fbf3a02dc602b9d49d7dcd6d8245050ddca9443722eedfccbb"
    "245f0caf77e351e41d2ebe5da81fe66ed38a7fd9ca34635e8458a4de895ab74b"
    "262796efa14f76f0c5a3a2122a8f9e90992c578d9f0b8b41db13108ec03d61e5"
    "e0f128a54e1b86f630edbdb06bfacbadf5aa48298370679b23fcac73536c330e"
)
_T3 = bytes.fromhex(
    "206a58a03445e2ad4ed3af3844b15a0a8fdf76424099236d03c56fe1642ad984"
    "809c16bf79ed24f65604a8c8192d0083c670c1c2cf4a75fc90bb0cb3dab51813"
    "b6ae662f7ec493951792f9a1e46b09a326e05c3eba2e02cb01b4416c714d35e5"
    "12732b9afaa7d00ecc8b77882149323a4bb92829975fd674517c37153f7a4f1d"
    "9da678855bdbcde8b0c3698c1c070ba4916e399bf1334c52628e1e1bc9a5f85d"
    "9fecde6008f5caa982b861e6ee94d2d78ab7fb653b43e706463c11ac2c556327"
    "ab59ce3614d19ef44857d58df325dde9f09868d4eaa222c70f7ff2aa6754bcd8"
    "89867d7b53fd47bef75030e3810dfedcebef961abd3d8731c072ff05b2105e1f"
)
_CT_MASK = bytes.fromhex("507ecb24507ecb24507ecb24507ecb24")
_D0 = bytes.fromhex(
    "15705e204872068a9d0152f53626f260021c4456c796d640b7673c683219cf34"
    "a60c05079cff4b2ddda53fc9f0caf4852564c033659f4f7e7184379ec6abc3b2"
    "5386a22c6aecd980b17dc5a7d403972992bde5faa9b349eaacba8c76e355a487"
    "1bdcb4df5f12f9e75a6e389b0ae64c8d5c1e221081ceaf88ae43d189c4a82439"
    "d263182850bc7fbbf1d04e51fc0ffd46c12709c86c2335778b3eccb0a12aad90"
    "4d411f6983a078eddbc26db962573b8fb866bfd80bcdd3fb7461947a007c0499"
    "2fda6b5d584a982e82e81495ee11aa1a7b6f3d752130e40efeb69a7354de0d17"
    "e23a1d42e0f35b8eeb13cbd5a393591679474531f8ef2be908f6f7beb5e1d791"
)
_D1 = bytes.fromhex(
    "1295c83a48fce2b91b3dbd668eb4966333b60320cea39f6be6908b56d06c28f0"
    "f11c4fe783045d92cd6116a1721db106d2de7fa567764dc11a0ec78251e3ec65"
    "372b210c4a5f08d4fa442d94bccf35d7a6143219c5f52cc481ebd3a0f75b3b93"
    "4eea0f78398a69f84b25777dc9d5bb297cbee9f3131747f46e42e89d4c23fbff"
    "07d1857e7187ee62d8ab3184dae549f2df9e15fe26c6cb50b78679435cefa724"
    "530518a2bf01302e75a91eb28cdd026f3410aa0b590d00b5acad6497542afd22"
    "604655741fb3ed9acc406aa4b04536af737af611093e8041a8e19be46d7b91d9"
    "c0c39888f968e0b8dbca27c2899c0a3f2fae52d63c5abadc708f8d58575e9938"
)
_D2 = bytes.fromhex(
    "003691bb642170f4e6831c1a9fdd26e86eedf001ad196b7c0a574681b0c4d354"
    "b333051f3e79037a55156196f82b9e78d98f3ca9230cb188d43489d00dde3810"
    "eb95318718c611167dfbaea62e86e4a47e935e996f40e3a29a6614f12f52f5ce"
    "539cd502e7bfec2a5b209b4f71606a4763e1bda0c58b76aa25e2ee85515984ff"
    "32cbdfa51eccf222c70bef4830d12807975ddba317da92e9423bf9f34190cd72"
    "68e537dc6dc34caf7f0f6c445c5a49fd77a14a981dac13121be08dcafea843f6"
    "eac009be65c1357b625fd282803f2d5004d8274d8e8c73fc3974f7b94bb8bac8"
    "06d73d9d29ab243a6758b7c9564e2cb694c28ab5d608b4fa45bc0eb269cf75a7"
)
_D3 = bytes.fromhex(
    "969926bea09810914ee562dcc206a3455c79ca28b42f41abbb0b0d3ed29b4257"
    "c06e03d415f2fe7f6727a5390776cc11db22652e1338360f972abca9f6f0df29"
    "bdd96b511f05b356609aee3ce78c3dd85a64c8580e30f7ff6f33858334cea8ac"
    "c76ae370ea4a694424715b432b1de9b68aeda1939ea67b5daff48d726c54eb48"
    "4b7e0135de553174b7ecae94203f781e043ae6d35f1716c18f7c02404d4cb2c3"
    "1bd582facde863fc4721cf5046521a23499d86b5c52cf1d1199f5395ba7ae2f3"
    "778761c632b88489ef6daae08ecb3725fdb080fb3b12815e180ac9887d1cc4f9"
    "080c8bf875dad79c14dd90bf09e1e46800b9ada4b1f5732dd659a2a7924f66d0"
)
_D8 = bytes.fromhex(
    "5c391769013b4fc3d4481bbc7f6fbb294b550d1f8edf9f09fe2e75217b50867d"
    "ef454c4ed5b6026494ec7680b983bdcc6c2d897a2cd6063738cd7ed78fe28afb"
    "1acfeb6523a590c9f8348cee9d4ade60dbf4acb3e0fa00a3e5f3c53faa1cedce"
    "5295fd96165bb0ae132771d243af05c415576b59c887e6c1e70a98c08de16d70"
    "9b2a516119f536f2b8990718b546b40f886e4081256a7c3ec27785f9e863e4d9"
    "04085620cae931a4928b24f02b1e72c6f12ff69142849ab23d28dd3349354dd0"
    "669322141103d167cba15ddca758e3533226743c6879ad47b7ffd33a1d97445e"
    "ab73540ba9ba12c7a25a829ceada105f300e0c78b1a662a041bfbef7fca89ed8"
)
_D_XOR = bytes.fromhex("0000000000a08db1008ccde60a0000e5")

_T_BASE = (_T0, _T1, _T2, _T3)
_D_MAP = (_D0, _D1, _D2, _D3, _D0, _D1, _D2, _D3, _D8, _D1, _D2, _D3, _D8, _D1, _D2, _D3)
_D_TAB = tuple(bytes(b ^ _D_XOR[i] for b in _D_MAP[i]) for i in range(16))


def _rotl32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & _M32


def _rotr32(value: int, shift: int) -> int:
    return ((value >> shift) | (value << (32 - shift))) & _M32


def _derive_key16(u_in16: bytes, key60: bytes, tag_a: int, tag_b: int) -> bytes:
    """Derive the 16-byte intermediate key via the S1..S8 matrix-mixing pipeline."""
    m32 = _M32
    m16 = _M16
    t980 = _T_980
    t40a = _T_40A90
    t770 = _T_770
    t116 = _T_1160
    t98f = _T_98F10
    tcc8 = _T_CC8F0
    t442 = _T_44240
    tb64 = _T_B64A0

    # S1: derive 128-byte expanded parameter buffer
    p0 = _P0_BASE
    plain128 = bytearray(128)
    for i in range(128):
        x = p0[i]
        if i % 3 == 2:
            x = (x - 0x2F) & 0xFF
        if i % 4 == 1:
            x ^= (tag_b >> (i >> 2)) & 0xFF
        if i % 3 == 1:
            x ^= (tag_a >> (i >> 2)) & 0xFF
        if i % 3 == 2:
            x = (x + 0x2F) & 0xFF
        plain128[i] = x ^ key60[i % 60]
    p128 = bytes(plain128)
    p128_raw = bytes((_INV_A7 * ((b - 0x12) & 0xFF)) & 0xFF for b in p128)

    # S2: initial 16-byte key state (stored without the 0x4A XOR mask; 0x6A ^ 0x4A == 0x20)
    k16 = bytearray(t980[u_in16[i]] ^ t40a[p128[i]] ^ 0x20 for i in range(16))

    # S3: populate 20x19 matrix (stored XORed with 0x495B1272 for downstream stages)
    r11 = 0xCEB0
    m50 = 0xABE3
    di = 0xA2C4
    r9 = 0xD61F
    mat = [[0] * 19 for _ in range(20)]
    for c in range(19):
        c_prev = (c - 1) % 19
        for r in range(20):
            di_u = (di ^ 0x5362) & m16
            b0 = u_in16[(((di_u ^ 7) + 2 * di_u) + 9) & 0xF]
            b1 = u_in16[(r11 + 4) & 0xF]
            b2 = p128[(r9 + 5) & 0x7F]
            b3 = p128[(m50 & 0x7F) ^ 0x14]
            s = b0 | (b2 << 8) | (b1 << 16) | (b3 << 24)
            if r > 1 and c > 1:
                prev_raw = mat[(r - 1) % 20][c_prev] ^ 0x495B1272
                s = (s + _rotl32(prev_raw, 17) + 0x0E2FE5D9) & m32
            mat[r][c] = s ^ 0x495B1272

            a_idx = (m50 ^ 0x896E) & m16
            b_a = u_in16[(((a_idx ^ 0xB) + 2 * (a_idx & 3)) + 5) & 0xF]
            b_c = p128[(r11 + 0x73) & 0x7F]
            r9 = (r9 + 0x0C00 * s + 0x95D9 * b_a + 0xF194) & m16
            r11 = (r11 + 0x235F) & m16
            m50 = (m50 ^ 0xF1FA) & m16
            di = ((di_u + 0x5C96 * s + 0x5D84 * b_c + 0xE8D4) & m16) ^ 0x5362

    # S4: 19x20 matrix diffusion + conditional k16 updates
    for col in range(19):
        rcx_outer = 0x728D + col
        edx_outer = (rcx_outer + 0xA0EDB992) & m32
        for row in range(20):
            r15_loop = 0x4BFE + row
            m_40 = r9
            di_x = (di ^ 0x5362) & m16
            src_r = ((row ^ di_x) & m16) % 20
            r12 = r9 & m16
            src_c = ((r12 + (0x10000 if r12 < 0x25FB else 0) + edx_outer + 0x5F11ADE6) & m32) % 19
            rot_val = _rotr32(mat[src_r][src_c] ^ 0x495B1272, 17)
            net_rot = (0x39C273B6 - rot_val) & m32

            r11_w = r11 & m16
            r15_flag = 0x10000 if r11_w < 0x4BEC else 0
            b_t980 = t980[u_in16[(r11_w + 4) & 0xF]]
            eax_n = (
                (mat[row][col] ^ 0x495B1272)
                + (b_t980 ^ 0xE28808CB)
                - 2 * ((b_t980 ^ 0x42) & 0x56)
                + net_rot
            ) & m32
            r11_val = (eax_n + 0x1D33B549) & m32
            r13 = r11_val ^ 0x495B1272
            mat[row][col] = r13

            r8 = r11
            b_u1 = u_in16[(r12 + 0x5F11ADE5) & 0xF]
            edx_u1 = ((b_u1 ^ 0xFEBFBD77) + 2 * (b_u1 & 0x77)) & m32

            si_50 = (m50 ^ 0x7894) & m16
            r12_50 = (si_50 ^ 0xDA947F37) & m32
            r10_50m = si_50 & 0x7F37
            b_u2 = t770[u_in16[(r12_50 + 2 * r10_50m + 9) & 0xF]]
            ecx_u2 = ((b_u2 ^ 0x76DFED76) + 2 * ((b_u2 ^ 8) & 0x3C)) & m32
            ecx_s = (
                0x2FDD * ecx_u2
                + 0x2656 * edx_u1
                + ((0x1F3B0 * r11_val) & 0xFC0)
                + ((0xF9D8 * r11_val) ^ 0x87E6)
                + 0x5754
            ) & m32
            esi_s = (((ecx_s ^ 0x6BEF) + di_x) + 2 * (ecx_s & 0xFFFFEBEF)) & m32
            di = ((esi_s + 0x1142) & m16) ^ 0x5362

            cx_di = (di ^ 0x5362) & m16
            m_98 = cx_di & 0xAB57
            m_58 = (cx_di ^ 0x1FCBAB57) & m32
            b_p1 = p128[(m_58 + 2 * m_98 + 0x29) & 0x7F]
            ecx_p1 = ((b_p1 ^ 0x79F33DFD) + 2 * (b_p1 & 0xFFFFFFFD)) & m32

            b_p2 = t116[p128[(r12_50 + 2 * r10_50m + 0x49) & 0x7F]]
            edx_p2 = ((b_p2 ^ 0xB6F8) + 2 * ((b_p2 ^ 6) & 0xFFFFFFEE)) & m32
            r14_n = (
                0xC06B * edx_p2
                + 0xC686 * ecx_p1
                + ((0x4E72 * r11_val) & 0x9F9C)
                + ((0x2739 * r11_val) ^ 0xCFCE)
                + 0x1A4A
            ) & m32
            r11_n = ((r14_n ^ 0x7D7F) + m_40) & m32

            t_in = (r11_w + r15_flag + 0x3163914) & m32
            b_t116 = t116[(((t_in & 0xFF) - ((2 * t_in) & 0x16E) + 0x4D7E04B7) ^ 0x4D7E04B7) & 0xFF]
            r8 = (r8 - r15_loop + ((b_t116 ^ 0xFFFFC207) & m32) - ((2 * (b_t116 ^ 6)) & 0xFFFFFFDC) + 0xFFFFB686) & m16

            b_t98f = t98f[(r12_50 + 2 * r10_50m + 0xC9) & 0xFF]
            edi_98 = (((b_t98f ^ 0x7A17) + rcx_outer) + 2 * ((b_t98f ^ 0x60) & 0x73)) & m32
            ecx_98 = (((edi_98 + 0xFFFFEFC0) - ((2 * edi_98 + 0xFFFF6222) & 0xFFFF9422) + 0xB62) ^ m50) & m32
            m50 = (ecx_98 ^ 0x4A11) & m16
            cx_cmp = (ecx_98 ^ 0x3285) & m16
            r14_nm = r14_n & 0xFFFFFD7F
            dx_cmp = (r11_n + 2 * r14_nm + 0x2840) & m16

            if dx_cmp >= cx_cmp:
                k_idx = (m_58 + 2 * m_98 + 9) & 0xF
                c_b = (r13 & 0xFF) ^ 0x94
                c_b = ((c_b - ((2 * c_b) & 0xFFFFFFF2) + 0x36F9) ^ 0x14DF) & m32
                c_b = ((c_b - ((2 * c_b) & 0x42B8) + 0x91E755C) ^ 0x91E579C) & 0xFF
                k16[k_idx] = (k16[k_idx] + (tcc8[c_b] ^ 0x16)) & 0xFF

            r9 = (r11_n + 2 * r14_nm + 0x4E3B) & m16
            r11 = r8

    # S5: 98 iterations of matrix-drop random walks
    for it in range(98):
        r12 = 0x3B79 + it
        b_p1 = p128[(r11 + 0x14) & 0x7F]
        r8 = (m50 ^ 0x7894) & m16
        r10d = ((r8 ^ 0x4B7FB7E7) + 2 * (r8 & 0xB7E7)) & m32
        r15d = (r10d + 0x19) & m32
        dl = b_p1 ^ t442[p128[r15d & 0x7F]]
        dl = (((((2 * dl) & 0x7A) ^ 0xED) + (dl ^ 9) + 0x3E) ^ 0x3D) & 0xFF
        di = (di ^ ((dl - ((2 * dl) & 0x74) + 0x3E3A) & m32)) & m32
        m_b0 = di

        b_u1 = u_in16[(di & 0xF) ^ 8]
        t_b6 = tb64[u_in16[(r9 + 5) & 0xF]]
        edx = (((b_u1 ^ 0x17F6) + 2 * (b_u1 & 0xF6)) + (t_b6 ^ 0x509B) - 2 * ((t_b6 ^ 0x1B) & 0x5F)) & m32
        edx = (edx + 0xFFFF976A - ((2 * edx + 0xFFFF2ED4) & 0xFFFFE192) + 0x70C9) & m32
        r9d = ((r9 + 0xFFFFDA05) ^ edx) & m32
        edx = (r9d ^ 0x70C9) & m32
        edi = (edx - 2 * ((r9d & 2) ^ (edx & 0x5E7F)) + 0x5E7D) & m32
        m_40 = edi

        t_770 = t770[(((r15d & 0xFF) - ((2 * r10d + 0x32) & 0x192) + 0x5B7F38C9) ^ 0x5B7F38C9) & 0xFF]
        d_sq = (it * it) & m32
        edx = ((d_sq ^ 0x6FFF) + r11 + 2 * (d_sq & 0xFFFFEFFF) + (t_770 ^ 0xFFFFFD24) + 2 * ((t_770 ^ 0x4A) & 0x6E)) & m32
        r15_s = (edx - ((2 * edx + 0xFFFF8D50) & 0xFFFFF218) + 0xFFFFBFB4) & m32

        ax = ((((r12 + 0x87) & 0xFF) - ((2 * r12 + 0x10E) & 0x1B8) + 0x3CDC) ^ 0x3CDC) & m16
        t_44 = t442[ax & 0xFF]
        eax = ((t_44 ^ 0xFFFFA23B) + r8 - ((2 * (t_44 ^ 9)) & 0xFFFFFF9A)) & m32
        r8_n = (eax + 0x5DCE - ((2 * eax + 0xBB9C) & 0xFFFFC598) + 0x62CC) & m32

        r8_u = (r8_n ^ 0x62CC) & m16
        r12_r = (r8_u ^ 0xFDFF4FEF) & m32
        a_r = r8_u & 0x4FEF
        row = ((r12_r + 2 * a_r + 0x200B011) & m32) % 20

        edi_u = (edi ^ 0x5E7D) & m16
        edx_c = (edi_u ^ 0x53FDFD5D) & m32
        edi_cm = edi_u & 0xFD5D
        col = ((edx_c + 2 * edi_cm + 0xAC0202A3) & m32) % 19

        c_tmp = (edx_c + 2 * edi_cm) & m32
        cx = t770[((((c_tmp + 0xA3) & 0xFF) - ((2 * c_tmp + 0x146) & 0x1F0) + 0x16243AF8) ^ 0x16243AF8) & 0xFF] ^ 0x4A
        m_b0 = (m_b0 ^ ((cx - ((2 * cx) & 0xFFFFFFF6) + 0x48FB) & m32)) & m32

        cx = (r15_s & 0xFF) ^ 0xDA
        cx = ((cx - ((2 * cx) & 0x170) + 0x51B8) ^ 0xFFFFB168) & m32
        cx = ((cx - ((2 * cx) & 0x7332) + 0xFFFFB999) ^ 0x599F) & m16
        ax_1 = t116[cx & 0xFF] ^ 0x16
        r12_k = (ax_1 - 2 * (ax_1 & 0x6C) + 0x146C) & m32

        c_r = (r12_r + 2 * a_r) & m32
        cx_2 = t98f[((((c_r + 0x11) & 0xFF) - ((2 * c_r + 0x22) & 0x30) + 0x51B04F18) ^ 0x51B04F18) & 0xFF] ^ 0x64
        edi_2 = ((cx_2 - 2 * (cx_2 & 0x4D) + 0x264D) ^ r15_s) & m32

        cx = (m_b0 & 0xFF) ^ 0xE5
        cx = ((cx - ((2 * cx) & 0xFFFFFFEA) + 0xFFFFBDF5) ^ 0x3CF7) & m32
        cx = ((cx - ((2 * cx) & 0xC3A) + 0xFFFFEE1D) ^ 0x6F59) & m16
        cx = t442[cx & 0xFF] ^ 9
        edx_m50 = (cx - 2 * (cx & 0x4F) + 0xE4F) & m32

        m_88 = mat[row][col]

        cx = (edi_2 & 0xFF) ^ 0x6A
        cx = ((cx - ((2 * cx) & 0xFFFFFFFA) + 0xFFFFB9FD) ^ 0x6BFD) & m32
        cx = ((cx - ((2 * cx) & 0x2056) + 0xFFFFB02B) ^ 0x6200) & m16
        t_cc = tcc8[cx & 0xFF]
        eax = ((t_cc ^ 0x42E2) - r12 - ((2 * (t_cc ^ 2)) & 0x16) + (edi_2 ^ 0x5F41) + 0xFFFFF885) & m32
        edi_3 = ((eax ^ 0x5BFF) + 2 * (eax & 0xFFFFDBFF)) & m32
        r11_new = (edi_3 + 0xFFFFEFED) & m32

        t_b6_2 = tb64[ax & 0xFF]
        eax_2 = (((edx_m50 ^ r8_n) ^ 0x6C83) + (t_b6_2 ^ 0x5BC8) + 2 * ((t_b6_2 ^ 0x33) & 0xFFFFFFF3)) & m32
        m50_new = ((eax_2 + 0xFFFFA40D) & m16) ^ 0x7894
        edx_k = (m50_new ^ m_b0) & m32
        di_new = (edx_k ^ 0xC6E1) & m32

        m50_u = (m50_new ^ 0x7894) & m16
        r11_w = r11_new & m16
        r12_val = (((r12_k ^ m_40) ^ 0x4A11) - edi_3 + 0x7A32) & m32
        eax_mod = (
            (m50_u ^ 0x5FBFDFFF)
            + r11_w
            + (0x10000 if r11_w < 0x4BEC else 0)
            + 2 * (m50_u & 0xDFFF)
            + 0xA03FD415
        ) & m32
        r9_new = ((r12_val ^ 0xFFFFE7FF) + 2 * (r12_val & 0xFFFFE7FF) + 0x3DFC) & m32

        if eax_mod % 22 == 0:
            al = ((r12_val ^ 0xFFFFE7FF) + 2 * (r12_val & 0xFFFFE7FF)) & 0xFF
            al = (al - ((2 * al + 2) & 0xD2) + 0x6A) & 0xFF
            k_idx = (edx_k & 0xF) ^ 3
            k16[k_idx] ^= al ^ 0x69

        di = di_new & m16
        r9 = r9_new & m16
        r11 = r11_new & m16
        m50 = m50_new & m16

        if row < 19:
            cur_r = row
            cur_c = col
            m_60 = m_88 ^ 0x495B1272
            ax_t = (m_88 & 0x1F) ^ 0xF
            ax_t = ((ax_t - ((2 * ax_t) & 0xFFFFFFF4) + 0x339AF5A) ^ 0x139ED5B) & m32
            r13_flag = (ax_t - ((2 * ax_t) & 0x8436) + 0x61DCDE1B) & m32
            while cur_r < 19:
                old_c = cur_c
                if cur_c == 0:
                    ax_c = (m_60 + 1) & m32
                    ax_c = ((ax_c ^ 0x4D9B37FF) + 2 * (ax_c & 0xCD9B37FF) + 0x367F19C6) & m32
                    di_u = (di ^ 0x5362) & m16
                    bp = p128[(((di_u ^ 0x47) + 2 * (di_u & 7)) + 0x39) & 0x7F]
                    ax_c = ((bp ^ 0x7BE5AE3B) + ax_c + 2 * (bp & 0x3B)) & m32
                    new_c = 1 if ((ax_c * 0xAAAAAAAB) & m32) < 0x55555556 else 0
                elif cur_c == 18:
                    m50_u = (m50 ^ 0x7894) & m16
                    al_c = ((m_88 + 1) - p128_raw[(((m50_u ^ 0x5F) + 2 * (m50_u & 0x1F)) + 0x21) & 0x7F]) & 1
                    new_c = 17 if al_c == 0 else 18
                else:
                    if m_60 % 12 == 0:
                        cl = ((((2 * m_88) & 0x4E) ^ 0x44) + ((m_88 & 0xFF) ^ 0xD5) + 0x57) & 0xFF
                        m50_u = (m50 ^ 0x7894) & m16
                        k_idx = (((m50_u ^ 0xE) + 2 * (m50_u & 6)) + 2) & 0xF
                        k16[k_idx] = (k16[k_idx] + cl) & 0xFF
                    bu = u_in16[(r11 + 4) & 0xF]
                    ax_c = ((bu ^ 0xEFEFFBFB) + ((m_60 + 0x10100405) & m32) + 2 * (bu & 0xFFFFFFFB)) & m32
                    ax_c = ((ax_c ^ 0x5B3FF7BE) + 2 * (ax_c & 0xDB3FF7BE) + 0xA4C00842) & m32
                    new_c = cur_c + (ax_c % 3) - 1

                v_cur = mat[cur_r][old_c]
                v_nxt = mat[cur_r + 1][new_c]
                r8_new = (r11 + (v_cur ^ 0x6C9D) + (((2 * v_cur) & 0xFFFFFDDE) ^ 0x24C4) + 0x58BA) & m32
                r11_t = ((m50 ^ 0x7894) + (v_nxt ^ 0xFFFFCF4F) + (((2 * v_nxt) & 0xFFFFBA7A) ^ 0x2060)) & m32
                r10_t = (r11_t + 0xFFFFA77F - ((2 * r11_t + 0xFFFF4EFE) & 0xFFFFF128)) & m32
                m50_next = (r10_t + 0x7894) & m32
                di_t = ((di ^ 0x5362) + (v_cur ^ 0x616D) + (((2 * v_cur) & 0xFFFFE63E) ^ 0x2424)) & m32
                di_next = ((di_t + 0xFFFFE656) & m16) ^ 0x5362
                r9_next = (r9 + (v_nxt ^ 0xF19) + (((2 * v_nxt) & 0x3AD6) ^ 0x20C4) + 0xFFFFAE33) & m32

                if r13_flag == 0x63DC9C07:
                    k_idx = ((r10_t + 0xFFFF9114) & 0xF) ^ 4
                    dl_k = ((((2 * di_next) & 6) ^ 0xFB) + ((di_next & 0xFF) ^ 0x1E)) & 0xFF
                    k16[k_idx] = (k16[k_idx] + dl_k + 0x85) & 0xFF

                mat[cur_r][old_c] = v_nxt
                di = di_next & m16
                r9 = r9_next & m16
                r11 = r8_new & m16
                m50 = m50_next & m16
                cur_r += 1
                cur_c = new_c
            mat[19][cur_c] = m_88
        else:
            mat[19][col] = m_88

    # S6: 32 random cell swaps
    for _ in range(32):
        di_u = (di ^ 0x5362) & m16
        ax = u_in16[(((di_u ^ 9) + 2 * (di_u & 1)) + 7) & 0xF]
        ax = (((ax - 2 * (ax & 0x6C) + 0x4A6C) ^ 0xFFFFF081) + 1) & m32
        r9 = (r9 + (ax ^ 0x5BE9) + 2 * (ax & 0xFFFFDBE9) + 0xFFFFA417) & m16
        r8_flag = 0x10000 if r9 < 0x25FB else 0

        p1 = p128[(r9 + 0x639A6F85) & 0x7F]
        r15 = ((di_u - p1) & m16) ^ 0x5362

        u2 = u_in16[(r11 + 4) & 0xF]
        ax = ((u2 ^ 0x6CBE) + 2 * (u2 & 0xBE)) & m32
        ax = (ax - ((2 * ax + 0x21F4) & 0xFFFF8D18) + 0x5786) & m32
        m50 = (m50 ^ ax) & m16

        si_50 = (m50 ^ 0x3E18) & m16
        bx_50 = (si_50 ^ 0x7EAEFFF7) & m32
        si_50m = si_50 & 0xFFFFFFF7
        p2 = p128[(bx_50 + 2 * si_50m + 9) & 0x7F]
        ax = (p2 - 2 * (p2 & 0x4B) + 0x1F4B) & m32
        r11_t = ((r11 + 0xFFFFB414) ^ ax) & m32
        r12_t = (r11_t ^ 0xFFFFF4B4) & m32
        r11_m = (((2 * r11_t) & 0xFFFFD7FE) ^ 0x1696) & m32

        r1 = ((r11_m + r12_t + 0x1401) & m16) % 20
        esi_c1 = (bx_50 + 2 * si_50m + 0x81510009) & m32
        c1 = esi_c1 % 19
        r2 = ((r15 ^ 0x5362) & m16) % 20
        c2 = ((r9 + r8_flag + 0xFFFFDA05) & m32) % 19

        v1 = mat[r1][c1]
        mat[r1][c1] = mat[r2][c2]
        mat[r2][c2] = v1
        m50 = (m50 ^ 0x468C) & m16

        if esi_c1 % 12 == 0:
            k_idx = (v1 & 0xF) ^ 2
            sil = ((((2 * r15) & 0xB4) ^ 0x84) + ((r15 & 0xFF) ^ 0x38)) & 0xFF
            k16[k_idx] = (k16[k_idx] + sil + 0x1E) & 0xFF

        di = r15
        r11 = (r11_m + r12_t + 0x5FED) & m16

    # S7: 48 rounds of matrix extraction into k16
    rsi_s7 = 0x38CA8BB5
    m_68 = 0x461DE85D
    m_38 = 0x39A47953
    for it in range(48):
        r8_0 = (it + 0xDEB97DEE) & m32
        r12_0 = (it + 0x4CB15CA4) & m32
        if ((r12_0 - m50) & 1) == 0:
            t1 = t980[u_in16[(m_38 + r12_0 + 9) & 0xF]]
            rdi_90 = ((t1 ^ 0xBFFFEFDF) + 2 * ((t1 ^ 0x20) & 0xFFFFFFBD) + 0x6EFFF668) & m32
            t2 = t40a[u_in16[(m_38 + r12_0 + m_68 + 0xC) & 0xF]]
            ax_t2 = ((t2 ^ 0x39EEF91D) + 2 * ((t2 ^ 0x42) & 0x5F)) & m32
            m_38 = (ax_t2 + 0xFFB57FF4) & m32
            t3 = t770[p128[(rsi_s7 + r12_0 + m_38 + 0x55) & 0x7F]]
            si_t3 = ((t3 ^ 0xC63FFF15) + 2 * ((t3 ^ 0x4A) & 0x5F)) & m32
            r12_68 = (si_t3 + 0x7FDDE8FE) & m32
            t_final = t116[p128[(ax_t2 + r12_0 + 0xFFB57FF4 + rdi_90 + 2 * si_t3 + 0x26) & 0x7F]]
        else:
            t1 = t98f[u_in16[(rsi_s7 + r12_0 + 7) & 0xF]]
            r8_t1 = ((t1 ^ 0xAEFFEFD9) + 2 * ((t1 ^ 0x24) & 0xFFFFFFBD)) & m32
            rdi_90 = (r8_t1 + 0x7FFFF668) & m32
            t2 = t442[u_in16[(m_38 + r12_0 + 3 * m_68 + 2) & 0xF]]
            m_38 = ((t2 ^ 0xBFEEFBF2) + 2 * ((t2 ^ 9) & 0xFFFFFFFB) + 0x79B57D58) & m32
            t3 = tb64[p128[(rsi_s7 + r12_0 + rdi_90 + 5) & 0x7F]]
            r12_68 = ((t3 ^ 0xD6DDECE4) + 2 * ((t3 ^ 0x1B) & 0xFFFFFFDF) + 0x6F3FFB7E) & m32
            t_final = tcc8[p128[(r12_0 + r8_t1 + 0x7FFFF668 + m_38 + r12_68 + 7) & 0x7F]]

        m_a0 = ((t_final ^ 0x3CCEFBA1) + 2 * ((t_final ^ 0x16) & 0xFFFFFFB7)) & m32
        rsi_s7 = (m_a0 + 0xFBFB8FFE) & m32

        t_b1 = t980[u_in16[(rdi_90 + 0xB) & 0xF]]
        tmp_r11 = (r11 + (t_b1 ^ 0xFFFF9D9C) + 2 * ((t_b1 ^ 0x62) & 0xFFFFFFFE)) & m32
        m_80 = (tmp_r11 + 0x7F7E) & m32
        r11 = (tmp_r11 + 0x6202) & m16

        m_68 = r12_68
        raw_p = p128_raw[(r12_68 + 0x23) & 0x7F]
        dl = ((0xA7 * raw_p + 0x12) & 0xFF) ^ 4
        cl = (((((0xB2 * raw_p + 0x1A) & 0x3C) ^ 0xCB) + dl + 0x1F) ^ 0x1E) & 0xFF
        t_b2 = t40a[cl]
        edi_50 = ((m50 ^ 0x7894) + (t_b2 ^ 0xFFFFD06A) - ((2 * (t_b2 ^ 0x42)) & 0xFFFFFFAE)) & m32
        m50 = ((edi_50 + 0x2FD8) & m16) ^ 0x7894

        bx = t770[u_in16[(m_38 + 0xD) & 0xF]] ^ 0x4A
        r13_di = (di ^ ((bx - 2 * (bx & 0x74) + 0x6F74) & m32)) & m32

        b_p4 = p128[(m_a0 + 0x49) & 0x7F]
        t_b4 = t116[(((b_p4 ^ 0x4D) - ((2 * b_p4) & 0x24) + 0x12) ^ 0x12) & 0xFF]
        tmp_r9 = (r9 + (t_b4 ^ 0xFFFFCCE1) + 2 * ((t_b4 ^ 0x16) & 0xFFFFFFF7)) & m32
        r15_s = (tmp_r9 + 0x7F7D) & m32
        m_40 = (tmp_r9 + 0x3309) & m32
        r9 = m_40 & m16

        k_idx = (r8_0 + 2) & 0xF
        m5 = it % 5
        if m5 == 0:
            r13_x = (r13_di ^ 0x3C16) & m32
            ax = (r13_x - m_80 + 0x6968) & m32
            dx = ((ax ^ 0xFFFFF6B6) + r13_x + 2 * (ax & 0xFFFFF6B6)) & m32
            r13_n = ((dx + 0x94A) & m16) ^ 0x5362

            v0 = mat[((r8_0 + 0x21468213) & m32) % 20][((m_38 - 0x39A47953) & m32) % 19]
            v1 = mat[((r8_0 + 0x214682E7) & m32) % 20][((m_68 - 0x461DE85D) & m32) % 19]
            v2 = mat[((0x2CD * r12_0 + 0x333F88AD) & m32) % 20][((m_a0 + 0xC3310449) & m32) % 19]
            v3 = mat[((7 * r12_0 + 0xE726778D) & m32) % 20][((rdi_90 + 0xD10019DB) & m32) % 19]

            bx = (r13_n ^ 0x5362) & m16
            edi_k = (
                (bx ^ 0xFE) + r11 + 2 * (bx & 0x7E)
                + ((v0 & 0xFF) ^ 0xDFF8BF88) + (((2 * v0) & 0x1F4) ^ 0xE4)
                + (((v1 >> 8) & 0xFF) ^ 0x1BFBBDAD) + (((v1 >> 7) & 0x17E) ^ 0x24)
                + ((v2 >> 16) ^ 0xDBCDBEAA) + (((v2 >> 15) & 0xE2) ^ 0xA2)
                + ((v3 >> 24) ^ 0xFE) + (((v3 >> 23) & 0x6E) ^ 2)
            ) & m32
            dil = (edi_k + 0xB5) & 0xFF
            k16[k_idx] = (k16[k_idx] + dil) & 0xFF

            di = r13_n & m16
            cx_50 = (m50 ^ 0x7894) & m32
            m50 = (cx_50 - ((2 * cx_50 + 0xFFFFCB64) & 0xFFFFF128) + 0xFFFFDE46) & m16
        elif m5 == 1:
            v0 = mat[it % 20][((rdi_90 + 0xD10019DB) & m32) % 19]
            v1 = mat[((3 * r12_0 + 0x19EBEA15) & m32) % 20][((m_68 - 0x461DE85D) & m32) % 19]
            r10_v = ((v0 ^ 0x495B1272) + ((v1 >> 8) ^ 0x1B5AC29) + (((v1 >> 7) & 0x1F9EE76) ^ 0x90A624) + 0xFE0308C5) & m32
            v2 = mat[((r8_0 + 0x21468217) & m32) % 20][((m_38 + 0xC65B86AD) & m32) % 19]
            v3 = mat[((0x97 * r12_0 + 0xC3625B4B) & m32) % 20][((m_a0 + 0xC3310449) & m32) % 19]

            ax = (
                r11 + ((v2 >> 16) ^ 0xCF) + ((v3 >> 24) ^ 0xA3)
                + (((v2 >> 15) & 0x5528) ^ 0x20) + (((v3 >> 23) & 0xD4) ^ 0x90)
                + (r10_v ^ 0xFE) + 2 * (r10_v & 0x7E)
            ) & m32
            al = (ax + 0x98) & 0xFF
            k16[k_idx] = (k16[k_idx] + al) & 0xFF

            r9 = (m_40 + m_80 + 0xFFFF9698) & m16
            cx_di = (r13_di ^ 0xFFFFC4CB) & m32
            di = ((cx_di + 1) & m16) ^ 0x5362
        elif m5 == 2:
            r9_50 = (m50 ^ 0x7894) & m32
            ax_50 = (r9_50 + r15_s) & m32
            r_row = it % 20
            v0 = mat[r_row][((rdi_90 + 0xD10019DB) & m32) % 19]
            v1 = mat[r_row][((m_38 - 0x39A47953) & m32) % 19]
            ax_v = ((v0 ^ 0x495B1272) + ((v1 >> 8) ^ 0xE7F5E6F3) + (((v1 >> 7) & 0x1797BC2) ^ 0x103200) + 0x1843421F) & m32
            v2 = mat[((17 * r12_0 + 0xE838D9C8) & m32) % 20][((m_a0 + 0xC3310449) & m32) % 19]
            v3 = mat[((r8_0 + 0x21468275) & m32) % 20][((m_68 - 0x461DE85D) & m32) % 19]

            m50 = ((ax_50 + 0xFFFF8D91) & m16) ^ 0x7894
            si_50 = (m50 ^ 0x7894) & m16
            ax_k = (
                (si_50 ^ 0xB5) + 2 * (si_50 & 0x35)
                + ((v2 >> 16) ^ 0xE3) + ((v3 >> 24) ^ 0xB7)
                + (((v2 >> 15) & 0x1CF70) ^ 0x30) + (((v3 >> 23) & 0xFC) ^ 0x90)
                + (ax_v ^ 0xB7) + 2 * (ax_v & 0x37)
            ) & m32
            al = (ax_k + 0xDE) & 0xFF
            k16[k_idx] = (k16[k_idx] + al) & 0xFF

            di = (r13_di ^ (it ^ 0x493A) ^ 0x264E) & m16
            r11 = (m_80 + 0xFFFFE285) & m16
        else:
            v0 = mat[it % 20][((m_68 - 0x461DE85D) & m32) % 19]
            cx_r = (2 * r8_0 + 0x428D0424) & m32
            bx_r = (((cx_r ^ 0x7FC5FBFE) + 2 * (cx_r & 0xFFC5FBFE) + 0x803A0409) & m32) % 20
            v1 = mat[bx_r][((rdi_90 + 0xD10019DB) & m32) % 19]
            r8_v = ((v0 ^ 0x495B1272) + ((v1 >> 8) ^ 0x4FA4A566) + (((v1 >> 7) & 0x1DBFCE8) ^ 0x92B420) + 0xB012018C) & m32
            v2 = mat[((7 * r12_0 + 0xE7267812) & m32) % 20][((m_a0 + 0xC3310449) & m32) % 19]
            v3 = mat[((0x39 * r12_0 + 0xEC82603B) & m32) % 20][((m_38 - 0x39A47953) & m32) % 19]

            cx_d = ((m_80 - 0x6968) ^ 0xFFFF97FA) & m32
            si_d = (((2 * m_80 + 0xFFFF2D30) & 0xFFFF9FDE) ^ 0xFFFF900A) & m32
            ax_d = (((si_d + cx_d + 0xFFFFB011) ^ r13_di) ^ 0x3C16) & m16

            ax_k = (
                (ax_d ^ 0xFD) + 2 * (ax_d & 0x7D)
                + ((v2 >> 16) ^ 0x84) + ((v3 >> 24) ^ 0xA7)
                + (((v2 >> 15) & 0x1DFBE) ^ 0xB6) + (((v3 >> 23) & 0xDC) ^ 0x90)
                + (r8_v ^ 0xEB) + 2 * (r8_v & 0x6B)
            ) & m32
            al = (ax_k + 0x4B) & 0xFF
            k16[k_idx] = (k16[k_idx] + al) & 0xFF

            r11 = (si_d + cx_d + 0xFFFFFBFD) & m16
            di = (r13_di ^ 0x6F74) & m16
            r9 = (r15_s + 0x669F) & m16

    # S8: restore 0x4A mask and apply final 16-byte XOR tail
    return bytes(k16[i] ^ _S8_TAIL[i] for i in range(16))


def _pre_combine(s: list[int]) -> tuple[int, ...]:
    """Compute the 14 per-block stateful mixing masks from the 16-byte chain state ``s``."""
    s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15 = s
    cl = ((s0 - 0x73) ^ ((0xA7 * s14 + 0x12) & 0xFF)) & 0xFF
    r14_base = (0x59 * ((s6 - s2) & 0xFF)) & 0xFF
    m_168 = (0x59 * ((s4 - s10) & 0xFF) + 0xEB) & 0xFF
    r9 = (0xA7 * s9 + 0x12) & 0xFF
    m_230 = (((0xA7 * s15 + 0x12) & 0xFF) & r9) ^ 0x07
    sil = (((0xA7 * s1 + 0x12) & 0xFF) ^ (r14_base ^ 0x15)) & 0xFF
    m_140 = (cl + 0x5B) & 0xFF
    m_4e0 = ((s0 + m_140 + 0x32) & 0xFF) ^ 0x50
    cl2 = (((0xA7 * s7 + 0x12) & 0xFF) ^ m_4e0) & 0xFF
    m_160 = cl2 ^ 0x2F
    m_200 = sil ^ 0x7B
    m_1a0 = ((0xA7 * s6 + (m_200 ^ 0x6E) + 0x12) & 0xFF) ^ 0x5B
    m_188 = (0xA7 * ((s5 + s3) & 0xFF)) & 0xFF
    m_1e8 = (((m_188 + 0x24) & 0xFF) | ((0xA7 * s13 + 0x12) & 0xFF)) ^ 0x50
    m_b8 = (0xA7 * ((s12 + s7) & 0xFF) + 0xBF) & 0xFF
    m_238 = ((0xA7 * s11 + m_b8 + 0x2F) & 0xFF) ^ 0xEC
    m_1b0 = ((r14_base + 0x5D) & 0xFF) ^ 0x2F
    m_170 = (0xA7 * s8 - m_b8 + 0xAD) & 0xFF
    m_1c8 = (m_170 * r9 + 0xFB) & 0xFF
    return (
        m_168, m_140, m_4e0, m_160, m_200, m_188, m_b8, m_170,
        m_1c8, m_230, m_1a0, m_1e8, m_238, m_1b0,
    )


def _expand_half2(key16: bytes, in16: bytes, u_in16: bytes, state384: bytes) -> bytes:
    """Unwrap the AES-128 key and decrypt 24 blocks with stateful nonlinear chaining."""
    ct = bytes(_T_BASE[3 - (i & 3)][key16[i]] ^ _CT_MASK[i] for i in range(16))
    master_key = crypto.ecb_decrypt(_K_WRAP, ct)
    dec384 = crypto.ecb_decrypt(master_key, state384)

    s = [(0xA7 * in16[0] + 0x85) & 0xFF] + list(in16[1:])
    d_tab = _D_TAB
    out = bytearray(384)
    for blk in range(24):
        (
            m_168, m_140, m_4e0, m_160, m_200, m_188, m_b8, m_170,
            m_1c8, m_230, m_1a0, m_1e8, m_238, m_1b0,
        ) = _pre_combine(s)
        off = 16 * blk
        iv = u_in16 if blk == 0 else state384[off - 16 : off]
        d = [d_tab[i][dec384[off + i] ^ iv[i] ^ 0x12] for i in range(16)]

        m_90 = (d[2] + m_140 + 0x77) & 0xFF
        m_80 = d[6] ^ m_1b0
        m_a0 = d[15]
        m_a8 = (d[4] + m_170) & 0xFF
        m_c8 = d[3]
        m_100 = d[7] ^ m_160
        m_70 = d[11]
        m_138 = d[10] ^ m_1a0
        m_88 = (d[14] - m_168 + 0x2A) & 0xFF
        m_150 = d[5] ^ m_1e8
        r14 = (d[1] - m_1c8 + 0xFB) & 0xFF
        r8 = (d[13] - m_188 + 0x53) & 0xFF
        r15 = d[12] ^ m_4e0
        m_48 = s[10]
        o0 = (0x59 * m_48 + d[0] + 0xEE) & 0xFF
        m_b8_p = (m_b8 + 0x65) & 0xFF
        o8 = (d[8] ^ m_b8_p) ^ 0x49
        dl_9 = d[9]

        out[off] = o0
        out[off + 1] = r14
        out[off + 2] = (m_90 + 0x2E) & 0xFF
        out[off + 3] = ((m_c8 ^ 0x34) + 0x0D) & 0xFF
        out[off + 4] = m_a8
        out[off + 5] = m_150 ^ 0xF0
        out[off + 6] = m_80 ^ 0xA2
        out[off + 7] = m_100 ^ 0xFA
        out[off + 8] = o8
        out[off + 9] = dl_9 ^ m_200 ^ 0xF6
        out[off + 10] = m_138 ^ 0x96
        out[off + 11] = m_70 ^ m_238 ^ 0xBE
        out[off + 12] = r15 ^ 0x13
        out[off + 13] = (r8 - 0x77) & 0xFF
        out[off + 14] = (m_88 - 0x3F) & 0xFF
        out[off + 15] = m_a0 ^ m_230 ^ 0xD6

        s = [
            (((r15 ^ 0xEC) + (m_4e0 ^ 0x50)) + 0x74) & 0xFF,
            (23 * (dl_9 ^ 0x8C) + 0x62) & 0xFF,
            (23 * (((m_1b0 ^ 0x2F) + (m_80 ^ 0xA2)) & 0xFF) + 0x62) & 0xFF,
            (23 * (m_c8 ^ 0xCB) + 0x79) & 0xFF,
            (23 * (((0xA7 * m_48 + 0x12) & 0xFF) ^ o0) + 0x62) & 0xFF,
            (23 * ((m_188 - r8) & 0xFF) + 0x4F) & 0xFF,
            (23 * (((m_1a0 ^ 0x5B) + (m_138 ^ 0x96)) & 0xFF) + 0x62) & 0xFF,
            (23 * (((m_160 ^ 0x7F) + (m_100 ^ 0xFA)) & 0xFF) + 0x62) & 0xFF,
            (23 * (m_a8 & m_170) + 0x62) & 0xFF,
            (23 * (r14 | ((m_1c8 + 5) & 0xFF)) + 0x62) & 0xFF,
            (23 * ((m_168 - m_88) & 0xFF) + 0xEE) & 0xFF,
            (23 * (m_70 ^ 0xD2) + 0x62) & 0xFF,
            (23 * ((o8 + m_b8_p) & 0xFF) + 0x62) & 0xFF,
            (23 * (((m_1e8 ^ 0x50) + (m_150 ^ 0x0F)) & 0xFF) + 0x79) & 0xFF,
            (23 * ((m_90 + m_140) & 0xFF) + 0x57) & 0xFF,
            (23 * (m_a0 ^ 0xD1) + 0x62) & 0xFF,
        ]
    return bytes(out)


def derive_seed(
    x16: bytes | bytearray | memoryview,
    context384: bytes | bytearray | memoryview,
    key60: bytes | bytearray | memoryview,
    meta10_raw: int,
    meta18_raw: int,
    *,
    timestamp: int = 0,
    max_steps: int = 4_000_000,
    instructions: Any = None,
    runs: Any = None,
) -> bytes:
    """Derive the 384-byte Classic media VM seed from account fields and metadata."""
    del timestamp, max_steps, instructions, runs
    if not isinstance(x16, (bytes, bytearray, memoryview)):
        raise TypeError("x16 must be bytes-like")
    if not isinstance(context384, (bytes, bytearray, memoryview)):
        raise TypeError("context384 must be bytes-like")
    if not isinstance(key60, (bytes, bytearray, memoryview)):
        raise TypeError("key60 must be bytes-like")
    b_in16 = bytes(x16)
    b_state = bytes(context384)
    b_key = bytes(key60)
    if len(b_in16) != 16:
        raise ValueError(f"x16 must be 16 bytes, got {len(b_in16)}")
    if len(b_state) != 384:
        raise ValueError(f"context must be 384 bytes, got {len(b_state)}")
    if len(b_key) != 60:
        raise ValueError(f"descriptor key must be 60 bytes, got {len(b_key)}")
    ta = int(meta10_raw) & _MASK64
    tb = int(meta18_raw) & _MASK64

    u_in16 = bytes((0xA7 * b + 0x12) & 0xFF for b in b_in16)
    key16 = _derive_key16(u_in16, b_key, ta, tb)
    return _expand_half2(key16, b_in16, u_in16, b_state)
