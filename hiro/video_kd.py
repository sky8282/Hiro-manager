"""Pure-Python AES key derivation from FairPlay video ExtendedCK payloads."""

from __future__ import annotations

import base64
import struct

__all__ = ["derive_video_key"]

_EXTENDED_PAYLOAD_LEN = 448
_KEY_SCHED_MOD = 444
_ROUND_COUNT = 10

# Base85-encoded little-endian uint32 multiplier tables (445 forward + 445
# backward) extracted from the FairPlay video ExtendedCK key-schedule stage.
_MULT_B85 = (
    "-%v&WBme!f59H#c2hv!1+mKLGAy78Z_aZp(`>^XRfoY;qe=+6<?LlY{6Ki7@39qc&s}Owu37;{4K"
    "U=QTi@Lo+Be;#|n+8uV`&X5KVM(culUeuzdlbp+Z|4rd-"
    "IV;kLzq;X%S=TyM@b!>E!q?#onNyMIk-f?wS3W^NA-FW{|`QM1>vPv3#6V@5yPB0y{X5Elb*ftx5"
    "LrgjSVtl5nMInXSKXC!+m0LN$c^*_x4x`EhB+I%Y$-"
    "Xxw$4pCFm?I_iH_I>6x6bQ8kn~b9T_d!=pCIJ^rX7#h+HNnOdHY742V=&7WJhS2&X8H{w31F~!Vk"
    "XQY*?K|ld?ZTFaVfzIR-`#7#hk0-"
    "zZ=}ny7UFO{BC+vJ<%>wzFqvT~PUkIV0&voR$4Q(H=BkeocM@`YmSI>NkD`BpHQG>!3lVeuaBP!6"
    "JtsD#L)rQZ_f6!;|12=O@AK<WMqbdm8`-obf<>SyeL*ylGPmiX}4;d688S*~)=^jR?i~G5IdA&B0"
    "--f3kVKgi?D=hUB3(R&0?JA5uV?jQSeUTet{Vg#n4PXnq9n#CRI|f|&-4^o`Z!EUy9sFH-Egvl$#"
    "l1gqp`byfmC%P&0W;`Ar2)@7TgcG=XCo#d8G~GbXVm%?-OBgq8y+5<S*TsRyHKtnYs7k-"
    "<F5({&8`nQ&pK`?+c2Wi3j^pRmt@tgr>(@P#a#^s*Eblzul^2R`@YmL5$K)}jTb(n0j$l>+tIu%^"
    "Gx6FpXvWwPa<-"
    "d`+zpd>v;O4PuEmvOO9}Rb@|Zb<%WA&g@t*G&vDHky=CL48&du7ui{(vF=s_KS^a5gHxL-"
    "#jieXOBX<}Nt6_$76MDJ|ReSuIgLoH^BOT1iZ)x#{5fx(F7p&Bxw*nx(wMQ!uOJktNTR>>blllRU"
    "iRnW7Q8J~R9efMKr@IbV&j+o#?aej3L#|zP0qRPZkKRI3<6xU@b)KG}DF7Zi9~rZ|F>28E!)>l!b"
    "vwl-`%QgQ1rkrFJy}GBE83c0yMU~=zp2yDXUz-=HGm8-"
    "r^EQ^0hc^bd+9lr54jh|d!4fHJ35Zf<z-"
    "eW*QQiDUzRE1o72ld4I5|N?Z%u+eLZ<}IZ5r?1!(TJf$^9;S11>AM_C%!<rtW5oq+qgwYv4_)w!P"
    "f?^MbmrLC7x)zIsiGh5o!a|%{StpJRj%U-YB53rlAz2n<dLp<+5b??pG<tZrevrGm-"
    ")y;DeyLT#KtNfvjqoC7+ffkd_lh&SPFL^&HKQLU2(YlmYF*N4_MR2rZ6)<(`2SKGVd$pmr_xr|KQ"
    "|A@2<HbiB+q+s22`cJ!^DMFWJ29B0|9J=;*_<_HDOc~Ba|2E-"
    "G1a$?4R+*JSs=FiZ=6Il$1x%Py&30pbJ#zOf0UTCpFgQ4`&gy_J<Di}d#qG-"
    "^SpAnRZ$PaDHa+IgC~F@fA3b^D>Fw(v;T0oElSV@LqakY`=9KM7utWEM=iluO*C>RH7Sm@6)(zjV"
    "L!?6fxrg--$4nOO^X|zFD|>S?_y^tPkHx(TbUiAjbAZ&J+aXKF~~X$^~dRnc`tD2nVmVQL#X)BC-"
    "o?w|5lhv@0Ua?cQAhn6+f)m3$~?VoorqPSJ3Kx&%}Fug=g^6i%k1qeez^UK}&xgZ4~}ZpBvNJmpB"
    "O4r4)E&c^0l<_admR6RToYM`mb+-;Q-"
    "Hr83Xz2g;uPrz@hlL)m|Ok)86<>oYyF`6V`P3+JP^k>U90XUVbk+o#%vmBl;SA2>&lnT{3C!||S4"
    "V=G_dhqA0}fgA0Pn=V0@HKOYe4P&%>D<e(y5#Z}y4S{z8$={Qm)gg6*GcSkhhv25mPgPlCA7W4}n"
    "~Go$uk<jCb(sWGe<u!;iyA05#Y1<5uWd-_UlWaR5mUOeE1X<sAsh4)PrWFY0fvPS7vA}BovHaFF("
    "sDbQ(4PicWxm7<rYMD<pb76-9%*36%-fcaSN$G-FVxLr8yI>h0*#4>m?s)b-"
    "m@tEoeaJIhHpc8EE;di4^T%=bQyd-"
    "){6Az0|eFL8*kFr_Sh>X?v1jDU5KHm)UZM_u+OA$+X*Q1<ajnM`8TaUzjvYznNGUo#WEOhdssrO^"
    "y>}vlxs3`(KDbX&aJ_GiikIVRGE)<%F8I6C~(L4|$0qXPCL`w~`v1A&f0IiP8O>F?8Uo`R5VMCj("
    "sv3%(CK-(|7g{qqQxF*<e8xsmDbtGX+F1s9%)iOpa5pX3B+r<7Xfmx*BFrADX%+r-_6jaMib-"
    "M0P@-"
    "7t3rZ5NGLbv!pZS?$j^<(Ur8j}{4XZ4tj&lb=IKQFws&pXVTD9h1qEr}p~W1tjM2Z+ADKRkEc%!8"
    "k+geXk~ZgWi5w<M4tKaqmsNE!jkhbqIE-"
    "%as2RQ~FJWjS50x!&z!jjZW!p^%cHdj|52jrM5Dn#brjsA+#0-"
    "f5TD8mzB#GK|i78+t=Y)tw&{|1DwnTO_Y?-"
    "iCA)j3(nYuH|9%X*NN(qIf20XYmho{_XWl7yX1GRCtNPaK?`nL|4_jl!|LvWKZ>%9d2o#A^N)@mY"
    "5j=D>kR9|p;|1+V@)&-g)dMAq1&<Mh3xQ=F<TZ=w<-"
    "`4tz9G%Ey@)*Q8_J*5uZ+3!MtbW1K_D@$C}|mr=)K<8<Aw#5o1(`Nh(ln@wyDP`Qsz%`6^;^1;=_"
    ";V+=)<1)OaeiR^erqy4@NM}?<08N}S5`Sm)(zkei57xwmXWjL|Zy|P#ti&`7r)gFj>q10rWQ<Xje"
    "R~U7anIni!fl@QboyP%u=?x?FwYS+G;ib9G)l9wVC#X7;r@q$BmydEWfw8*;KYazL?QMn+^R;u{x"
    "4D>5HSm5d)%K$$Ia_KsPb`Rw9fm|l_Z~hceZZFd$JJA@D<*2TKgc^LO~FvT;n=)RUBw-"
    "_jZp>j!C&8N>mTlL>)r4@v(}*H57pvZ3ohp-^Jm-DF+lB)Mg3?Wx75)y2jW|o#n+6tb189-"
    "c{}2s+4de<S9b<DBao0@rI4FF%g>G61@PaUC6_Yn-"
    "y(sMiARl$$LHioy>R4Y<t8yyF&{&aD~A}U_oy2f{eRr5eGGwrD_N2&^EL>xi{;6u7o^P9cOzp1aa"
    "cikDN?}u5rRohA7<U;r)kAXfe37uEz7}b$?l8QEd=$qJt&#L5z-"
    "^ut3Q?<Z$D|2D;IYnaU}WHqk5WSD_f><kz3ERDQ2IfiD?fcmqt<_`_x01+fT!;DIXMB5uMPXV*&s"
    "j0r3xJFGeNg`=PD9qv4!EXE_Jn^^g&!-%gwzdry!t@kVoVjl4Q=r8bpDIksHOo2hF*OL%y-"
    "`5<VFXDh(@^IuZ^g(s8xwP2noSEpXWyCt`56H;}Q)v0TVXRH<w?~__;C23vUVQiI_Ez(Dur&rRus"
    "XMhm>5I|O(>EA<VU!m?S0fuz1HL;Lmu}|%Z(cQ!(-"
    "D<tWxwxnqoo?ydGhj5$3=`r0p}TuB_In!GiQ5ok0@NT)4rNtbCRi4an?x^^Nt#o(O^TBe=qOcdv<"
    "JA*R|2vsZb#X?Xz3YSE{$*Upp1ieYFFO$HAt9=|(UTS#&N$E&go+Ba?Iemy>PZZ_VD+k7z9pYg}}"
    "Y+3S7veFoVD1KgdH1BzX7xjy{Cqes<vyHgg!IV)z8(^h_93(`E?M^uXG%}ThSvDEPlGuXRNCp>Xi"
    "jqcQDTdzvk7xzE=CqopKVGZlkrMslGb+*hC$H3ma9S=DQ?|-45!M2pkyK&*jVb0zsZFWz$fxvn{-"
    "Bz6c3G{Tbi;LGl=~~{%U+FoS@0;8`{qm%?WmaG(DHIxv!LnEp72di4^}36K$uYPbIboM1iRQBzbt"
    "|!Dm9ef3Kicxp(-J$nw=Pu1*EjEI*$V#T1r?Ch!3{nsJvG7=TU-D78<IOO;f@|-"
    "H@N_?J@~W#DVuz>OaDE-m5m)vqZ`31Lz=yf{rv<or4s!QspZg-FMH&9v0OZh3+<qtx95<;XS$UKd"
    "wM1$FT&p7%TSB+<C3Mw@s)99|9r7eJ<n%HZ$G6dk3#UZYXP4Ho72!ZGtw(2``#ygJ)7et?d`T`pL"
    "2ado%J?d!}X~Vi#u2XL*5fSvqX%@gQG^~&0?-"
    "Z`KQRKDX3*2>zHsBQKN;i9m+$avDcPoVWrGEF?|_TEg4G{E$V12p)F-"
    "`V@Nyc_xMHlrR@u}ne1^vKf~Y*TXnB@1!sHf5eD_TS6G*6J8*Bo`~POib>0iH#m!3|F9AHVPlV@Y"
    "VMZXXp&F{_cRl|9;SW$wl^Y3xX>Y}Yk%I2nP3;o+eX45Ycet{q|ImXx*|t%zTk8fpAEtx1Bfv}v@"
    "6kwgPugkM-wsx?DY0MjS<8LxkqdF~Q`l3Rm%krWFRub+|BbH4hcyw^H`~!#xr^-"
    "%#qTH!HQ!35G0?!0V-"
    "G7Ix0kiXE7Q3IGi}dFHH{$YAsC@BSO3|Z!}}&YZLb4({e&KCcRpwNVO|cSX%ZefEty55!()+>!H("
    "2ZKOjW0sZyX@1Mqu@A%_r+i6mORQ6Jd^13SSZ&p<Y}Gc4KNu}LtLTW#D^kFYZvC)El#qhCf$rAhR"
    "u|9jKgNig{@Z$>wmu_8awvs-Yk89z_%{d=lRr@UP;i*z0;0h4zqAzShB#l~OYDachpixse&k4k@>"
    "ohTI&-6n_}sR$!3nfO4LkNfO?kAzJ2"
)

_M_FWD: tuple[int, ...]
_M_REV: tuple[int, ...]
_MULT_RAW = struct.unpack("<890I", base64.b85decode(_MULT_B85))
_M_FWD = _MULT_RAW[:445]
_M_REV = _MULT_RAW[445:]


def _gf_mul(a: int, b: int) -> int:
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = ((a << 1) ^ 0x11B) if (a & 0x80) else (a << 1)
        b >>= 1
    return result


def _build_aes_sbox() -> tuple[int, ...]:
    exp = [0] * 512
    log = [0] * 256
    value = 1
    for idx in range(255):
        exp[idx] = exp[idx + 255] = value
        log[value] = idx
        value = _gf_mul(value, 3)
    sbox = [0] * 256
    for idx in range(256):
        inv = 0 if idx == 0 else exp[255 - log[idx]]
        sbox[idx] = (
            inv
            ^ ((inv << 1) | (inv >> 7))
            ^ ((inv << 2) | (inv >> 6))
            ^ ((inv << 3) | (inv >> 5))
            ^ ((inv << 4) | (inv >> 4))
            ^ 0x63
        ) & 0xFF
    return tuple(sbox)


_SBOX = _build_aes_sbox()


def _aes128_last_round_key(key: bytes) -> tuple[int, int, int, int]:
    rk = list(key)
    rc = 1
    for _ in range(_ROUND_COUNT):
        temp = [_SBOX[rk[-3]] ^ rc, _SBOX[rk[-2]], _SBOX[rk[-1]], _SBOX[rk[-4]]]
        rc = ((rc << 1) ^ 0x11B) if (rc & 0x80) else (rc << 1)
        for _ in range(4):
            temp = [rk[-16 + k] ^ temp[k] for k in range(4)]
            rk.extend(temp)
    return struct.unpack(">4I", bytes(rk[160:176]))


def _extract_video_key(words: list[int], basis_lut: list[int]) -> bytes:
    inv = [0] * 256
    for idx, val in enumerate(basis_lut):
        inv[val] = idx

    def decode(word: int) -> int:
        word &= 0xFFFFFFFF
        return (
            inv[word & 0xFF]
            | (inv[(word >> 8) & 0xFF] << 8)
            | (inv[(word >> 16) & 0xFF] << 16)
            | (inv[(word >> 24) & 0xFF] << 24)
        )

    first = [decode(words[k] ^ words[44 + k]) for k in range(4)]
    last = [decode(words[40 + k] ^ words[84 + k]) for k in range(4)]
    # The four 32-bit key words may be cyclically rotated in the payload;
    # recover the rotation by matching the encoded final AES-128 round key.
    for rot in range(4):
        key = b"".join(first[(idx - rot) % 4].to_bytes(4, "big") for idx in range(4))
        expected = tuple(last[(idx - rot) % 4] for idx in range(4))
        if _aes128_last_round_key(key) == expected:
            return key
    raise ValueError("extended payload does not contain a valid AES-128 key schedule")


def derive_video_key(extended_payload: bytes) -> bytes:
    """Derive the 16-byte HLS video AES key from a 448-byte ExtendedCK payload."""
    if not isinstance(extended_payload, (bytes, bytearray, memoryview)):
        raise TypeError("extended_payload must be bytes-like")
    payload = bytes(extended_payload)
    if len(payload) != _EXTENDED_PAYLOAD_LEN:
        raise ValueError("extended_payload must be 448 bytes")

    buf = bytearray(payload)
    for idx in range(445):
        word = struct.unpack_from("<I", buf, idx)[0]
        struct.pack_into("<I", buf, idx, (word * _M_FWD[idx]) & 0xFFFFFFFF)
    for idx in range(445):
        pos = 444 - idx
        word = struct.unpack_from(">I", buf, pos)[0]
        struct.pack_into(">I", buf, pos, (word * _M_REV[idx]) & 0xFFFFFFFF)

    v1 = ((buf[447] << 8) | buf[446]) % _KEY_SCHED_MOD
    v2 = ((buf[445] << 8) | buf[444]) % _KEY_SCHED_MOD
    words = [
        (buf[(v1 + (4 * k + 6) * v2) % _KEY_SCHED_MOD] << 24)
        | (buf[(v1 + (4 * k + 5) * v2) % _KEY_SCHED_MOD] << 16)
        | (buf[(v1 + (4 * k + 4) * v2) % _KEY_SCHED_MOD] << 8)
        | buf[(v1 + (4 * k + 3) * v2) % _KEY_SCHED_MOD]
        for k in range(104)
    ]
    basis = [
        buf[(v1 - (10 + j) * v2) % _KEY_SCHED_MOD]
        ^ buf[(v1 - (18 + j) * v2) % _KEY_SCHED_MOD]
        for j in range(8)
    ]
    basis_lut = [0] * 256
    for x in range(256):
        val = 0
        for bit in range(8):
            if (x >> (7 - bit)) & 1:
                val ^= basis[bit]
        basis_lut[x] = val
    if len(set(basis_lut)) != 256:
        raise ValueError("extended payload basis is singular")
    return _extract_video_key(words, basis_lut)
