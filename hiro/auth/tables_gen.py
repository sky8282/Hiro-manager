"""Precomputed static lookup tables for authentication transforms."""

from __future__ import annotations

from .backend import AES_SBOX as _AES_SBOX
from .backend import ROUND_CONSTANTS as _ROUND_CONSTANTS

__all__ = ('TABLES',)


def _hex_tuple(hex_str: str) -> tuple[int, ...]:
    return tuple(bytes.fromhex(hex_str))


def _invert_sbox(sbox: tuple[int, ...]) -> tuple[int, ...]:
    inverse = [0] * len(sbox)
    for index, value in enumerate(sbox):
        inverse[value] = index
    return tuple(inverse)


def _build_sap_decoder_constants(key_material_mask: tuple[int, ...]) -> tuple[int, ...]:
    header_repeat = bytes.fromhex('0ccf73dd2564d2e42b2eac989e831bff')
    word_bias = bytes.fromhex('db150d4d')
    linear_column = bytes.fromhex('86fae76d0b9ed2af')
    round_constants = tuple(
        bytes.fromhex(word) for word in (
            '32d22418', '3b68509a', '05a458a3', 'c6d5e4fc',
            '5729cecb', 'a31838ce', 'a746b9ec', '1694563b',
        )
    )
    pair_mask_base = bytes.fromhex('5819dc7c7f4cc68fa637cb82603698a3')
    pair_mask_row_xors = bytes.fromhex(
        '002b6b3ef7103b4d593d4a34aa64af5cafc78b111699fe1201eafa68e5c01b7a310ea32969d91375'
        '267da7538df3f267aadc52df8d4b0fe4e578e6f926c55ad07bee4169b8eb00c313dda8747b56bcea'
        '9a9236306c3778bd31a49e8704bc6c230583ff1f27fac9ec5810192512e23b481af1a707734520a5'
        '651b77ce39b702c86421a4ab592aca40727ff3c00586bf46'
    )
    buf = bytearray(key_material_mask)
    buf.extend(header_repeat * 2)
    buf.extend(word_bias)
    round_columns = linear_column * 8
    for constant in round_constants:
        buf.extend(round_columns)
        buf.extend(constant)
    for row_xor in pair_mask_row_xors:
        buf.extend(byte ^ row_xor for byte in pair_mask_base)
    return tuple(buf)


_IDENTITY_LINEAR_MAPS: tuple[int, ...] = (1, 2, 4, 8, 16, 32, 64, 128) * 4
_SAP_KEY_MATERIAL_MASK: tuple[int, ...] = _hex_tuple('cf983b55b7be6f56360952d45a9c35a5')

_ADI_REQUEST_DATA: tuple[int, ...] = _hex_tuple(
    'e3cb8696dcd69240310091ae69ed2ac25c022d990dfaacbea694e44d35c331872448637c31d38c49'
    '9b5b4dc7d3ffa7e3139f71c093e90d9af193571c29648bf181e514eb47e8a5df35713a00434135d7'
    '82b24e404ac8e82eaa8ffb5286f4a7a9b28145514f5d0b3a3980ee04a35a65753da3564b0a8aa965'
    'dfbe5d691dc4a2991f10a42856b4d669d8702013388350e2a46dea0e8d03042d27d08f057e4bf269'
    '571b9c5d829290293d712360e834bdfc3a0ba53e660a511cdfd4d024b93a38bc921c7dda19a749a8'
    'fb83c76ef8788529b367d998b9e82a37f72be12ba934c43478ae51f283dd4250d01b79292df3aeb6'
    'dd4146c4c397d40372ab7fef32a55b7215390c95fb56b554e8f5cca1d09e82e9a8a22e001adbccdb'
    'd39c58a05d4bf4b76d4495bd23aa1de7464a956241a716907438280c194f6b8f0baae342da01d97d'
    '5b9c0d2343a4f2a1a128e10d95faa90adc8eb099f5e55f7c317d1dbf37c7016a0043bd070143fafb'
    '650208a8e56ae98715ba1b1302ba1ba8e56ae9871519808715ba1ba8e56ae91d206ae98715ba1ba8'
    'e52240e98715ba1ba8e56a240115ba1ba8e56ae9872d041ba8e56ae98715ba3410e56ae98715ba1b'
    'a800b5edd2cd7a7593a51108a9a8540e77711b5f18045fa9a8540e77711b1c20540e77711b5fa9a8'
    '2110a8540e77711b5fa923400e77711b5fa9a854298077711b5fa9a8540e32021b5fa9a8540e7771'
    '3c01711b5fa9a8540e770079fd38da80415876041052d4de10ebc13cf507043cf552d4de10ebc10f'
    '08f552d4de10ebc13c1402c13cf552d4de10eb1e01ebc13cf552d4de10258010ebc13cf552d4de26'
    '40de10ebc13cf552d42c20d4de10ebc13cf552006901ca4277f7812b0501dba587582c88c6cf0b80'
    'cfdba587582c88c60e08582c88c6cfdba5871502a587582c88c6cfdb1a40c6cfdba587582c883320'
    '88c6cfdba587582c38102c88c6cfdba587583d0487582c88c6cfdba515ba1ba8e56ae987711b5fa9'
    'a8540e77ebc13cf552d4de10dba587582c88c6cf127ad36fe41f7e8ab8b198e3e6847349760e1208'
    'f779d9c972e428672a6c5fc30f8b9fa4fbc469db6773a9f10813d7aceb95f4c657f2fc44b66c982b'
    '8995bea06910ec563ef5ff075898c2d515227b4ce98230287b313d377ec80d7614f0a9c3518a8700'
    '35bd7b348382ca0fd71c80ab8012e451986215ef02c091b38d9cbe133751ebf62641b44c0f9382b7'
    'a0a8cb1c907d28842b9f967c9a1d4f81f548eacf7221b81d4711f41708c8c1e33567cd00a891a527'
    'c98c3a870ffec1320038b205a9df0e39f09b4b08b2bc6a86a2c0e1563795020c05f77009cbfeaa78'
    'a5bcb3175bad60b9deaaaa8d15d665c629357ea0a16e56fcb8c4523b4430938f67d8444cb52ce20a'
    '2bddf27e5e5b8be3a3a00a915632d1f3bfd30fa5'
)

# ADI end_data shares its first 628 bytes (spim + response_key) with request_data[320:948].
_ADI_END_DATA: tuple[int, ...] = _ADI_REQUEST_DATA[320:948] + _hex_tuple(
    '87fd495171c65b9a871ee16561d68bb832fd8fd54681b8b0af03436181dafc13'
)

TABLES: dict[str, tuple[int, ...]] = {
    'adi/data/android_hash_data.hpp:initial_state': (0x157BF464, 0x56158B2E, 0x70B81746, 0xDBE71132, 0x0FE0769E, 0x3F58150D, 0xC7E021A3, 0xE0AC3759),
    'adi/data/android_hash_data.hpp:round_constants': (
        0x194BCBCE, 0xFFB23193, 0x00DB6E75, 0xF303DA16, 0x824367E4, 0xBD2E67C2, 0x0560E22C, 0xCB747210,
        0x9CE24E7A, 0x8BD9941D, 0xA1F62BCC, 0xFCE3EC51, 0xD7ECE632, 0xA90BF29D, 0xEF2BC680, 0x90AD1D13,
        0x063F18CB, 0x423CA7E7, 0x1023CCE5, 0xC76D599E, 0xF4A3DAAB, 0x5556D81D, 0x1B2D4F39, 0x95C37886,
        0x98750A8F, 0x50028D93, 0xA24F5369, 0xA4926D3B, 0x6DD3887F, 0x0BD1B5E4, 0x6489BCB5, 0x945EEFF0,
        0x533BC7BF, 0x183012FF, 0xC21B81A1, 0x57FB15F5, 0xAE93CC24, 0x56F71D09, 0x48F75BE9, 0x522BA5B2,
        0xCDDA5EB6, 0xCF0DEE89, 0xEB432E6C, 0xF2542FCD, 0xF0DF72DB, 0x2FB53FF8, 0xEC7576D7, 0x38EC3895,
        0x4A698200, 0xE7F80C34, 0x28BEC2B6, 0x2C501A25, 0x4CE4BA27, 0xCE62B93D, 0x2457F115, 0xA7CF9D8D,
        0x9B6EC271, 0xFCE31C9A, 0xA50670F9, 0x2FA188B8, 0x3FA4E0D9, 0x76586C70, 0xA3D846C2, 0x45149A60,
    ),
    'adi/data/android_profile_data.hpp:key_map': _hex_tuple('ad30be84794a856e'),
    'adi/data/android_profile_data.hpp:key_offsets': _hex_tuple('be4d4f513431641faea43b09da7e8dbd'),
    'adi/data/android_profile_data.hpp:key_sources': (
        299, 154, 156, 157, 5, 338, 352, 70, 366, 115, 23, 208, 27, 105, 227, 315, 51, 284, 183, 3,
        145, 249, 65, 265, 188, 42, 163, 97, 52, 91, 350, 75, 247, 117, 55, 301, 343, 31, 76, 190,
        325, 340, 371, 255, 358, 212, 14, 292,
    ),
    'adi/data/android_profile_data.hpp:mixing_positions': (
        204, 111, 270, 159, 139, 95, 213, 331, 148, 215, 235, 216, 34, 40, 245, 296, 193, 295, 144, 226,
        72, 78, 207, 80, 123, 18, 285, 214, 82, 149, 298, 307, 125, 380, 67, 84, 143, 155, 60, 49,
        200, 1, 4, 282, 276, 168, 103, 256, 154, 338, 70, 208, 227, 284, 3, 65, 42, 52, 75, 55,
        31, 325, 255, 14, 299, 157, 352, 115, 27, 315, 183, 249, 188, 97, 350, 117, 343, 190, 371, 212,
        118, 257, 314, 199, 134, 242, 119, 300, 335, 238, 347, 26, 261, 192, 288, 206, 166, 69, 94, 107,
        73, 62, 66, 122, 243, 342, 291, 130, 308, 333, 12, 341, 277, 205, 43, 101, 179, 61, 45, 357,
        264, 187, 29, 6, 132, 221, 326, 37, 224, 222, 297, 324, 87, 231, 381, 359, 113, 104, 126, 239,
        367, 355, 263, 280, 275, 220, 116, 244, 203, 25, 9, 124, 374, 24, 120, 360, 175, 99, 370, 361,
        272, 294, 348, 356, 323, 146, 202, 44, 337, 21, 153, 19, 39, 177, 210, 310, 329, 228, 334, 138,
        46, 269, 30, 346, 88, 141, 68, 316, 373, 136, 368, 211, 318, 77, 363, 7, 172, 57, 173, 266,
        218, 167, 317, 197, 162, 229, 86, 345, 47, 278, 260, 161, 102, 53, 268, 241, 289, 165, 127, 233,
        240, 262, 217, 11, 96, 28, 16, 230, 109, 246, 369, 372, 253, 354, 184, 83, 362, 0, 379, 170,
        121, 164, 152, 328, 312, 169, 225, 2, 178, 271, 309, 219, 223, 349, 303, 320, 156, 5, 366, 23,
        105, 51, 145, 265, 163, 91, 247, 301, 76, 340, 358, 292, 41, 279, 330, 302, 142, 114, 250, 232,
        38, 58, 209, 110, 353, 128, 89, 186, 258, 196, 180, 274, 129, 147, 195, 8, 158, 59, 191, 344,
        251, 252, 133, 376, 267, 287, 81, 54, 50, 319, 248, 174, 151, 63, 273, 201, 313, 365, 140, 36,
        293, 176, 71, 150, 33, 290, 56, 351, 237, 306, 364, 10, 236, 327, 48, 112, 22, 283, 382, 234,
        92, 13, 305, 377, 339, 182, 321, 85, 281, 79, 98, 64, 108, 181, 383, 194, 304, 171, 32, 35,
        198, 15, 135, 17, 90, 185, 336, 375,
    ),
    'adi/data/android_profile_data.hpp:secondary_cipher': (
        _hex_tuple('2c0b426f884db337511104b035af490013cd35f4517bd2f6fd3d67357290994d')
        + (0x46,) * 16 + _IDENTITY_LINEAR_MAPS
    ),
    'adi/data/mac_hash_data.hpp:initial_state': (0x3360FEE1, 0x6A5D42BA, 0xBD465473, 0xE95B18D4, 0xA1855D86, 0xFC9B1DE3, 0xB9F4601A, 0xB664C489),
    'adi/data/mac_hash_data.hpp:round_constants': (
        0x2CD39470, 0x32CE453D, 0xFED85F11, 0xCEC3CAAC, 0x84B3B492, 0x681646A5, 0x9ACE0336, 0xA10E5838,
        0x3326574B, 0xB780C8C9, 0xEC1E6560, 0xD5FB1F47, 0x6FAF2F10, 0x58CA1223, 0xC8BCF0C8, 0xC8F04AFA,
        0xF4BB0E3A, 0xE5A6F87A, 0xF906432B, 0x11C9374C, 0x121D3024, 0x2F482881, 0xE541BFDB, 0xA23A8A88,
        0xB439346C, 0x1189E924, 0x2EFE6CCB, 0xFF64DEB8, 0x23D8E7E1, 0x84F27741, 0x0F7FFC14, 0xE108709D,
        0x75E4A091, 0xEAE66FF9, 0x58D64B23, 0xC201D45B, 0xBBB273EA, 0x19809E53, 0xD106A10E, 0x15D30AB0,
        0x0F5270AA, 0x0944AF32, 0x5C904DFD, 0x0AD8E46E, 0xC18E7215, 0x81A4CF9D, 0x605F4608, 0x7157269C,
        0xEC982070, 0xD90D9B9F, 0x80D855F6, 0xD4C2E227, 0x27DD8E44, 0x0F57876D, 0x77467601, 0xB440CE26,
        0x3C37C3F9, 0x2CC81563, 0x52E9E84E, 0xDD4DE751, 0x3B9C57A2, 0xFD1FEA25, 0xB14C8252, 0xE6B78AB5,
    ),
    'adi/data/mac_profile_data.hpp:key_map': _hex_tuple('97576d9fa822b2d6'),
    'adi/data/mac_profile_data.hpp:key_offsets': _hex_tuple('18c4b70f91471aa290fe12c886254630'),
    'adi/data/mac_profile_data.hpp:key_sources': (
        71, 386, 251, 395, 142, 274, 3, 283, 180, 100, 205, 355, 364, 116, 72, 279, 61, 385, 123, 218,
        185, 277, 38, 178, 241, 187, 1, 269, 326, 114, 179, 249, 263, 0, 11, 198, 2, 339, 95, 216,
        379, 89, 334, 338, 228, 301, 141, 299, 370, 229, 117, 281, 104, 174, 24, 359, 305, 231, 146, 273,
        16, 165, 34, 224,
    ),
    'adi/data/mac_profile_data.hpp:mixing_positions': (
        386, 274, 100, 116, 385, 277, 187, 114, 0, 339, 89, 301, 229, 174, 231, 165, 71, 142, 180, 364,
        61, 185, 241, 326, 263, 2, 379, 228, 370, 104, 305, 16, 345, 35, 144, 59, 66, 244, 131, 368,
        258, 352, 349, 79, 135, 317, 37, 127, 251, 283, 355, 72, 218, 178, 269, 179, 11, 95, 334, 299,
        117, 24, 146, 34, 377, 318, 315, 112, 203, 388, 197, 220, 215, 351, 4, 140, 192, 130, 154, 73,
        22, 5, 69, 341, 262, 139, 40, 311, 84, 75, 382, 219, 63, 115, 289, 320, 60, 194, 107, 213,
        252, 88, 307, 44, 313, 158, 10, 173, 208, 47, 170, 367, 133, 119, 211, 278, 312, 398, 163, 126,
        17, 265, 293, 204, 314, 286, 206, 62, 256, 105, 255, 282, 181, 287, 201, 300, 329, 288, 94, 264,
        156, 259, 361, 51, 190, 298, 49, 90, 193, 268, 362, 30, 372, 64, 186, 397, 9, 316, 147, 308,
        200, 337, 99, 246, 110, 97, 310, 222, 366, 240, 162, 275, 53, 188, 235, 358, 91, 276, 309, 122,
        393, 166, 106, 101, 68, 113, 42, 357, 164, 76, 102, 171, 381, 124, 227, 247, 383, 134, 297, 177,
        212, 207, 350, 306, 129, 195, 148, 250, 172, 392, 202, 245, 121, 199, 48, 233, 19, 331, 28, 25,
        184, 325, 57, 333, 395, 3, 205, 279, 123, 38, 1, 249, 198, 216, 338, 141, 281, 359, 273, 224,
        236, 387, 182, 125, 380, 369, 15, 143, 169, 346, 149, 26, 81, 226, 360, 223, 132, 254, 332, 294,
        209, 356, 176, 74, 21, 344, 291, 55, 371, 353, 217, 36, 138, 322, 304, 82, 214, 167, 399, 237,
        103, 270, 327, 155, 271, 284, 260, 8, 41, 56, 183, 39, 239, 145, 161, 234, 210, 118, 335, 280,
        221, 31, 266, 196, 373, 175, 374, 302, 43, 93, 160, 33, 18, 248, 136, 27, 159, 109, 257, 365,
        394, 390, 120, 295, 324, 80, 348, 92, 150, 168, 20, 391, 32, 191, 328, 243, 6, 77, 321, 347,
        225, 128, 46, 272, 261, 58, 137, 376, 96, 230, 157, 29, 343, 303, 7, 342, 153, 98, 86, 285,
        384, 12, 323, 70, 87, 152, 378, 242, 396, 232, 363, 296, 151, 52, 375, 83, 267, 238, 13, 85,
        111, 67, 50, 54,
    ),
    'adi/data/mac_profile_data.hpp:secondary_cipher': (
        _hex_tuple('00085cf17b4a1e596f79a1e8608e746ebc3c96884ca7846c3784a3da59f6e3ef')
        + (0x4D,) * 16 + _IDENTITY_LINEAR_MAPS
    ),
    'adi/data/tables.hpp:arithmetic_hash_initial_state': (0xA68565DC, 0xC7728228, 0x6F0D9521, 0xC9A5D106, 0xBCA9309D, 0xDF9BA1AB, 0x52530915, 0x6E751411),
    'adi/data/tables.hpp:arithmetic_hash_round_constants': (
        0x21DC111C, 0xB76C57C1, 0x30E73308, 0x862B5795, 0x77599CB4, 0xC03AE423, 0x56D5B89E, 0x2866DA22,
        0x9D7C4BFE, 0x31A60565, 0x22D50858, 0x5806AC8E, 0xEC8BBC0D, 0xB1914964, 0x7CECB88A, 0x8C083AB9,
        0xD005FF2F, 0x4418C05D, 0xB6016FD4, 0x155FD05B, 0x62CDEEF6, 0xC7E6224C, 0xB32A3BBF, 0x7C394219,
        0x31D26DA9, 0x6620FFC3, 0xECC8A7C5, 0x4155CCF8, 0xEE9AD4D6, 0xDE0AEFA4, 0x7AD041AA, 0xFF885909,
        0xB729525F, 0xA138AA75, 0x125E51AD, 0x89433297, 0xE0E7E5AF, 0x50FEB64A, 0xFE123E88, 0xD3F25B07,
        0x8F758B70, 0xB1360268, 0x2B18A51B, 0x7DDE32EF, 0x7C5948D2, 0x1B97E53D, 0x1A107E97, 0x5B0B40C3,
        0x10FB7EE4, 0xBDA3389F, 0x4F2D6CFE, 0xDE3225AC, 0xA350F5BC, 0x58C946BB, 0xF4A9C1F4, 0x0A22DF25,
        0xF99C3FBB, 0xB3DE00E8, 0x0D7DF081, 0x3B8B88C2, 0x6B0CD421, 0x4473345B, 0x0C8726E4, 0x4D6F79BC,
    ),
    'adi/data/tables.hpp:decoded_key_offsets': (0,) * 16,
    'adi/data/tables.hpp:encoded_key_offsets': _hex_tuple('b59b72dc2cc492e9d8be008de43d19c1'),
    'adi/data/tables.hpp:file_key_fixed_table': _hex_tuple(
        '267f672273672473672321677f7e67237067727467747e4d77777173247277672571677426672324'
        '672276677e75672576672271677770677025677676677371'
    ),
    'adi/data/tables.hpp:file_key_initial_tables': _hex_tuple(
        '1ac696ae43632c2598390182bf8ac8f7732e1ecef1a81704c5e81d777c26e47bbd9c404b00ce7f5e'
        'd21a3dcad6e2ab1c19ea7dd9356052d9cdb14fd97f17af0b20326420386320343920353520323120'
        '36382033302066332031382037372035302030622061390a30303634616430203430206334206561'
        '2066652037322039'
    ),
    'adi/data/tables.hpp:file_key_input_to_hash_mask': (0,) * 16,
    'adi/data/tables.hpp:file_key_preparation_base': _hex_tuple(
        '89869fd3d597d4d99fdddbd7cfc5d7c7cfdfcc92d7c2c5dfcccddf94302034382031662036632038'
        '362032332030620a3030363531343020623020623320323520336220666420363320656620306220'
        '35312065392062302032372062632033342036392036350a30303635313530206431203433203932'
        '2034382064652062642032622030612062392064662065392031312036322038332037642035380a'
        '30303635313630206363203164206561206634206333203965206132206539203334206161203064'
        '2066372032632032652031392064610a303036353137302061312030322064392066322065312065'
        '352063382031302033312037362065'
    ),
    'adi/data/tables.hpp:file_key_reduction_to_hash_mask': (0,) * 16,
    'adi/data/tables.hpp:state_body_output_mask': _hex_tuple('008a443fbb0994a6e5b681dbdfc0b168'),
    'adi/data/tables.hpp:state_file_tag_key_base_message': _hex_tuple(
        '662062652036380a303036343666302042435745135e4468011003064357082a3266206138206431'
        '2039362034612036'
    ),
    'adi/parameters.cpp:end_data': _ADI_END_DATA,
    'adi/parameters.cpp:request_data': _ADI_REQUEST_DATA,
    'adi/parameters.cpp:state_data': _hex_tuple(
        '9e3f640541418ec49b60c0ceaf779dfe622033652038640a30303634636630200000000000000000'
        '0000000000000000008a443fbb0994a6e5b681dbdfc0b16830392033342038372035652063332035'
        '320a303062be39128f72b01ce3cb8696dcd69240310091ae69ed2ac25c022d990dfaacbea694e44d'
        '35c331877c30b79340835fb9cb28281ae5f23dc422422d54d3fdbf20e7c47ec9ffa960d105050505'
        '05050505050505050505050501020408102040800102040810204080010204081020408001020408'
        '10204080050d7a386e7c0317ceb40c8964abcd20243ba327a9c728709d6d841288c8b098a7012667'
        '1c0f108239bfbc14afa1459c2435bad3bfa7bbe3bbcd6498a6a075cf4ca582680d7efa1a'
    ),
    'adi/parameters.cpp:store_data': _hex_tuple(
        'b43501b1d226eb95621897b02ebd69cca304b22662115ce0c8412c4442306c462962e35e2962e35e'
        '2962e35e2962e35e851f0b0dbee0a661f52f2427140fcc77135e223a70dbd6c75b017714440ca2ce'
    ),
    'adi/provisioning/mixer.cpp:working_base': _hex_tuple(
        'c9e816954d702c67b80728695e1ceceb6220e3161094ba04cab40039adedbb2ce81aeafde1574168'
        '00ed8d826b843069de7d31fa4b1325c54d177ad2975c81dc'
    ),
    'adi/provisioning/seed.cpp:working_base': _hex_tuple(
        'd2d17cdc807700a85456593d31219ee5199ed1bb1ca1e615dc4c00d9889cfc9d1abad564c439bbfa'
        '00a133acf9fdc521a2808d9adcd603e1c66d8c02f2a7e5b6'
    ),
    'sap/data/aes.hpp:aes_inverse_sbox': _invert_sbox(_AES_SBOX),
    'sap/data/aes.hpp:aes_sbox': _AES_SBOX,
    'sap/data/keys.hpp:initial_key_stream_state': (0xB3A7F261, 0x4A0BDF99, 0xF5063979, 0x30C0F293),
    'sap/data/keys.hpp:key_material_mask': _SAP_KEY_MATERIAL_MASK,
    'sap/data/keys.hpp:key_stream_coefficients': (0x12F511DF, 0xC2FECFCB, 0x75F61B05, 0x76542129),
    'sap/data/session.hpp:decoder_constants': _build_sap_decoder_constants(_SAP_KEY_MATERIAL_MASK),
    'sap/data/session.hpp:payload_padding': _hex_tuple('72c4300a3ee81cae1a8cf8'),
    'sap/mac_key.hpp:divisors': (7, 27, 47, 77, 9, 29, 49, 79, 5, 25, 45, 75),
    'sap/mac_key.hpp:offsets': (256, 48, 160, 128, 80, 0, 192, 448),
    'sap/mac_key.hpp:outputs': (512, 448, 192, 0, 80, 128, 160, 48, 256),
    'sap/mac_key.hpp:pairs': (4, 0, 11, 14),
    'sap/mac_key.hpp:permutation': (1, 6, 3, 8, 0, 4, 11, 14, 2, 13, 9, 5, 10, 15, 12, 7),
    'sap/mac_key.hpp:rcon': (0, *_ROUND_CONSTANTS),
    'sap/mac_key.hpp:rows': (1, 0, 2, 3),
    'sap/mac_key.hpp:sources': (
        544, 260, 296, 156, 548, 264, 300, 400, 552, 268, 32, 404, 556, 128, 36, 408, 272, 132, 40, 412,
        276, 136, 44, 560, 280, 140, 144, 564, 284, 288, 148, 568, 256, 292, 152, 572,
    ),
    'sap/mac_key.hpp:sources#2': (160, 512, 96, 0, 448, 304, 480, 368, 336),
    'sap/mac_key.hpp:widths': (3, 3, 5, 1),
    'sap/session_blob.hpp:pattern': (0xAB, 0xCD, 0xEF),
}
