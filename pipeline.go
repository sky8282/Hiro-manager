package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strings"
)

const wbStateBase = 0x2000

var aesSbox = [256]byte{
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
}

var aesRcon = [10]byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}

var wbKeySlots = [16]int{
	0x3f8, 0x760, 0x5d8, 0x548, 0x430, 0x700, 0x578, 0x510,
	0x348, 0x770, 0x780, 0x740, 0x4d8, 0x640, 0x560, 0x5c0,
}

var wbK10Vars = [16][2]int{
	{888, -1}, {1736, -1}, {1304, -1}, {1680, -1},
	{760, -1}, {1712, -1}, {1128, -1}, {1288, -1},
	{-1, 0}, {-1, 1}, {1280, -1}, {1320, -1},
	{776, -1}, {1672, -1}, {1312, -1}, {1096, -1},
}

var (
	gfMul9  [256]byte
	gfMul11 [256]byte
	gfMul13 [256]byte
	gfMul14 [256]byte
)

func init() {
	for i := 0; i < 256; i++ {
		gfMul9[i] = gfMulByte(byte(i), 9)
		gfMul11[i] = gfMulByte(byte(i), 11)
		gfMul13[i] = gfMulByte(byte(i), 13)
		gfMul14[i] = gfMulByte(byte(i), 14)
	}
}

func gfMulByte(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func invMixWord(w [4]byte) [4]byte {
	return [4]byte{
		gfMul14[w[0]] ^ gfMul11[w[1]] ^ gfMul13[w[2]] ^ gfMul9[w[3]],
		gfMul9[w[0]] ^ gfMul14[w[1]] ^ gfMul11[w[2]] ^ gfMul13[w[3]],
		gfMul13[w[0]] ^ gfMul9[w[1]] ^ gfMul14[w[2]] ^ gfMul11[w[3]],
		gfMul11[w[0]] ^ gfMul13[w[1]] ^ gfMul9[w[2]] ^ gfMul14[w[3]],
	}
}

func expandAES128Words(key []byte) ([44][4]byte, [44][4]byte) {
	var enc, dec [44][4]byte
	for i := 0; i < 4; i++ {
		copy(enc[i][:], key[i*4:i*4+4])
	}
	for i := 4; i < 44; i++ {
		prev := enc[i-1]
		var w [4]byte
		if i%4 == 0 {
			w[0] = aesSbox[prev[1]] ^ aesRcon[i/4-1]
			w[1] = aesSbox[prev[2]]
			w[2] = aesSbox[prev[3]]
			w[3] = aesSbox[prev[0]]
		} else {
			w = prev
		}
		base := enc[i-4]
		w[0] ^= base[0]
		w[1] ^= base[1]
		w[2] ^= base[2]
		w[3] ^= base[3]
		enc[i] = w
	}
	for dr := 0; dr < 11; dr++ {
		srcBase := 4 * (10 - dr)
		for j := 0; j < 4; j++ {
			w := enc[srcBase+j]
			if dr == 0 || dr == 10 {
				dec[dr*4+j] = w
			} else {
				dec[dr*4+j] = invMixWord(w)
			}
		}
	}
	return enc, dec
}

type X86WhiteboxTemplate struct {
	Ctx   string `json:"ctx"`
	State string `json:"state"`
	RCX   string `json:"rcx"`
	RAX   string `json:"rax"`
	RDX   string `json:"rdx"`
	R9    string `json:"r9"`
	RBP   string `json:"rbp"`
}

func SynthesizeX86Template(keyBytes []byte, ivBytes []byte) (*X86WhiteboxTemplate, error) {
	if len(keyBytes) != 16 || len(ivBytes) != 16 {
		return nil, fmt.Errorf("invalid aes key/iv length (%d/%d)", len(keyBytes), len(ivBytes))
	}
	tbl, err := loadWhiteboxTables()
	if err != nil {
		return nil, err
	}
	enc, dec := expandAES128Words(keyBytes)
	buf := make([]byte, len(tbl.refState))
	copy(buf, tbl.refState)

	for _, m := range tbl.gf2Lanes {
		var x uint32
		if m[0] == 0 {
			x = uint32(dec[m[1]][m[2]])
		} else {
			x = uint32(ivBytes[m[1]*4+m[2]])
		}
		xx := x | 256
		var y byte
		for bit := 0; bit < 8; bit++ {
			if bits.OnesCount32(uint32(m[5+bit])&xx)&1 != 0 {
				y |= 1 << uint(bit)
			}
		}
		buf[wbStateBase-m[3]+m[4]] = y
	}

	for i := 0; i < 16; i++ {
		buf[wbStateBase-wbKeySlots[i]] = tbl.keySlotInv[keyBytes[i]]
	}

	for _, g := range tbl.word0 {
		w := dec[g.WordIdx]
		x := uint32(w[0])<<24 | uint32(w[1])<<16 | uint32(w[2])<<8 | uint32(w[3])
		var y uint32
		for bit := 0; bit < 32; bit++ {
			p := uint8(bits.OnesCount32(g.ColsLo[bit]&x) & 1)
			if (p^g.ColsConst[bit])&1 != 0 {
				y |= 1 << uint(bit)
			}
		}
		buf[wbStateBase-g.Slots[0]] = tbl.s2Inv[byte((y>>24)&0xff)^77]
		buf[wbStateBase-g.Slots[1]] = tbl.s2Inv[byte((y>>16)&0xff)^77]
		buf[wbStateBase-g.Slots[2]] = tbl.s2Inv[byte((y>>8)&0xff)^77]
		buf[wbStateBase-g.Slots[3]] = tbl.s2Inv[byte(y&0xff)^77]
	}

	var rcx, rax byte
	for i := 0; i < 16; i++ {
		k10Byte := enc[40+(i>>2)][i&3]
		val := tbl.k10Lut[i*256+int(k10Byte)]
		off := wbK10Vars[i][0]
		reg := wbK10Vars[i][1]
		switch reg {
		case 0:
			rcx = val
		case 1:
			rax = val
		default:
			buf[wbStateBase-off] = val
		}
	}

	return &X86WhiteboxTemplate{
		Ctx:   tbl.refCtxB64,
		State: base64.StdEncoding.EncodeToString(buf),
		RCX:   fmt.Sprintf("0x%x", rcx),
		RAX:   fmt.Sprintf("0x%x", rax),
		RDX:   "0x40",
		R9:    "0x0",
		RBP:   "0x0",
	}, nil
}

type WhiteboxExtractorFunc func(rawData []byte) ([]byte, []byte, error)

var customWhiteboxExtractor WhiteboxExtractorFunc

func SetWhiteboxExtractor(fn WhiteboxExtractorFunc) {
	customWhiteboxExtractor = fn
}

func decode16Bytes(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	if len(clean) == 32 {
		if b, err := hex.DecodeString(clean); err == nil && len(b) == 16 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(clean); err == nil && len(b) == 16 {
			return b, nil
		}
	}
	return nil, errors.New("invalid 16-byte key or iv encoding")
}

func BuildPrefetchKeyResult(targetFormat KeyFormat) RelayResult {
	keyBytes, _ := hex.DecodeString(PrefetchKeyHex)
	ivBytes, _ := hex.DecodeString(PrefetchIVHex)
	canonical := BuildCanonicalKeyResult(keyBytes, ivBytes, "prefetch")
	canonical.Headers["x-relay-cache"] = "PREFETCH-STATIC"
	return RenderKeyResult(canonical, targetFormat, PrefetchKeyURI, true, false)
}

func BuildCanonicalKeyResult(keyBytes, ivBytes []byte, sourceHeader string) RelayResult {
	payload := map[string]any{
		"code": 0,
		"msg":  "SUCCESS",
		"data": map[string]string{
			"arch": "aes128cbc",
			"key":  base64.StdEncoding.EncodeToString(keyBytes),
			"iv":   base64.StdEncoding.EncodeToString(ivBytes),
		},
	}
	body, _ := json.Marshal(payload)
	headers := map[string]string{
		"x-relay-cache":      "MISS",
		"x-relay-key-format": string(KeyFormatAES128CBC),
	}
	if sourceHeader != "" {
		headers["x-relay-source"] = sourceHeader
	}
	return RelayResult{
		Status:      200,
		ContentType: "application/json; charset=utf-8",
		Body:        body,
		Headers:     headers,
	}
}

func NormalizeKeyResponse(status int, body []byte, sourceHeader string) RelayResult {
	headers := map[string]string{"x-relay-cache": "MISS"}
	if sourceHeader != "" {
		headers["x-relay-source"] = sourceHeader
	}
	if status != 200 {
		return RelayResult{
			Status:      status,
			ContentType: "application/json; charset=utf-8",
			Body:        body,
			Headers:     headers,
		}
	}

	var env struct {
		Code int             `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return RelayResult{
			Status:      502,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"upstream returned invalid JSON for /key"}`),
			Headers:     headers,
		}
	}
	if env.Code != 0 {
		return RelayResult{
			Status:      status,
			ContentType: "application/json; charset=utf-8",
			Body:        body,
			Headers:     headers,
		}
	}
	if len(env.Data) == 0 {
		return RelayResult{
			Status:      502,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"upstream /key response missing data"}`),
			Headers:     headers,
		}
	}

	var dataObj map[string]any
	if err := json.Unmarshal(env.Data, &dataObj); err != nil {
		return RelayResult{
			Status:      502,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"upstream /key data is not an object"}`),
			Headers:     headers,
		}
	}

	keyStr, _ := dataObj["key"].(string)
	if keyStr == "" {
		keyStr, _ = dataObj["aesKey"].(string)
	}
	ivStr, _ := dataObj["iv"].(string)
	if ivStr == "" {
		ivStr, _ = dataObj["aesIv"].(string)
	}
	if keyStr != "" && ivStr != "" {
		kBytes, kErr := decode16Bytes(keyStr)
		ivBytes, ivErr := decode16Bytes(ivStr)
		if kErr == nil && ivErr == nil {
			return BuildCanonicalKeyResult(kBytes, ivBytes, sourceHeader)
		}
	}

	if _, hasCtx := dataObj["ctx"]; hasCtx {
		if _, hasState := dataObj["state"]; hasState {
			if customWhiteboxExtractor != nil {
				if kBytes, ivBytes, err := customWhiteboxExtractor(env.Data); err == nil && len(kBytes) == 16 && len(ivBytes) == 16 {
					return BuildCanonicalKeyResult(kBytes, ivBytes, sourceHeader)
				}
			}
			headers["x-relay-key-format"] = string(KeyFormatX86)
			return RelayResult{
				Status:      200,
				ContentType: "application/json; charset=utf-8",
				Body:        body,
				Headers:     headers,
			}
		}
	}

	return RelayResult{
		Status:      502,
		ContentType: "application/json; charset=utf-8",
		Body:        []byte(`{"code":502,"msg":"unsupported or corrupted /key payload from upstream"}`),
		Headers:     headers,
	}
}

func RenderKeyResult(canonical RelayResult, targetFormat KeyFormat, skdURI string, isPrefetch bool, allowX86PassThrough bool) RelayResult {
	if canonical.Status != 200 {
		return canonical
	}
	headers := make(map[string]string, len(canonical.Headers)+1)
	for k, v := range canonical.Headers {
		headers[k] = v
	}

	var env struct {
		Code int             `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(canonical.Body, &env); err != nil || env.Code != 0 || len(env.Data) == 0 {
		return canonical
	}

	var dataObj map[string]any
	if err := json.Unmarshal(env.Data, &dataObj); err != nil {
		return canonical
	}

	if _, hasCtx := dataObj["ctx"]; hasCtx {
		if targetFormat == KeyFormatX86 || allowX86PassThrough {
			headers["x-relay-key-format"] = string(KeyFormatX86)
			return RelayResult{
				Status:      200,
				ContentType: "application/json; charset=utf-8",
				Body:        canonical.Body,
				Headers:     headers,
			}
		}
		return RelayResult{
			Status:      502,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"upstream returned x86 white-box template without compact key extractor"}`),
			Headers:     headers,
		}
	}

	keyStr, _ := dataObj["key"].(string)
	ivStr, _ := dataObj["iv"].(string)
	keyBytes, kErr := decode16Bytes(keyStr)
	ivBytes, ivErr := decode16Bytes(ivStr)
	if kErr != nil || ivErr != nil {
		return canonical
	}

	msg := env.Msg
	if msg == "" {
		msg = "SUCCESS"
	}

	switch targetFormat {
	case KeyFormatAES128CBC:
		headers["x-relay-key-format"] = string(KeyFormatAES128CBC)
		out, _ := json.Marshal(map[string]any{
			"code": 0,
			"msg":  msg,
			"data": map[string]string{
				"arch": "aes128cbc",
				"key":  base64.StdEncoding.EncodeToString(keyBytes),
				"iv":   base64.StdEncoding.EncodeToString(ivBytes),
			},
		})
		return RelayResult{
			Status:      200,
			ContentType: "application/json; charset=utf-8",
			Body:        out,
			Headers:     headers,
		}

	case KeyFormatCBCS:
		headers["x-relay-key-format"] = string(KeyFormatCBCS)
		out, _ := json.Marshal(map[string]any{
			"code": 0,
			"msg":  msg,
			"data": map[string]any{
				"mode":        "cbcs",
				"key":         hex.EncodeToString(keyBytes),
				"iv":          hex.EncodeToString(ivBytes),
				"skd_uri":     skdURI,
				"is_prefetch": isPrefetch,
			},
		})
		return RelayResult{
			Status:      200,
			ContentType: "application/json; charset=utf-8",
			Body:        out,
			Headers:     headers,
		}

	case KeyFormatX86:
		tmpl, err := SynthesizeX86Template(keyBytes, ivBytes)
		if err != nil {
			errBody, _ := json.Marshal(map[string]any{
				"code": 500,
				"msg":  "failed to synthesize x86 template: " + err.Error(),
			})
			return RelayResult{
				Status:      500,
				ContentType: "application/json; charset=utf-8",
				Body:        errBody,
				Headers:     headers,
			}
		}
		headers["x-relay-key-format"] = string(KeyFormatX86)
		out, _ := json.Marshal(map[string]any{
			"code": 0,
			"msg":  msg,
			"data": tmpl,
		})
		return RelayResult{
			Status:      200,
			ContentType: "application/json; charset=utf-8",
			Body:        out,
			Headers:     headers,
		}
	}

	return canonical
}