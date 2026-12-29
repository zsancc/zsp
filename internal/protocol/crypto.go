package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"golang.org/x/crypto/curve25519"
)

const (
	codeAlphabet        = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	PlaceholderUUID     = "{{device_uuid}}"
	LegacyUserUUID      = "{{user_uuid}}"
	PlaceholderDevName  = "{{device_name}}"
	PlaceholderMiraiPSK = "{{device_mirai_psk}}"
)

// SHA256Hex 计算字节切片的 SHA-256 十六进制摘要。
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HashToken 对明文设备 token 做 SHA-256 哈希落库。
func HashToken(token string) string {
	return SHA256Hex([]byte(strings.TrimSpace(token)))
}

// RandomHex 生成指定字节数的密码学安全随机十六进制串。
func RandomHex(byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// GenerateAccessCode 生成形如 A7K2-9QXM 的易读授权码。
func GenerateAccessCode() (string, error) {
	var b strings.Builder
	b.Grow(9)
	max := big.NewInt(int64(len(codeAlphabet)))
	for i := 0; i < 8; i++ {
		if i == 4 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(codeAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// ValidateCustomAccessCode 校验并规范化管理员自定义的客户端授权码（4~32 位 ASCII 字母、数字、连字符或下划线，大小写不敏感匹配）。
func ValidateCustomAccessCode(raw string) (string, error) {
	code := strings.TrimSpace(raw)
	if len(code) < 4 || len(code) > 32 {
		return "", errors.New("自定义授权码长度须为 4 ~ 32 位（支持字母、数字、- 和 _）")
	}
	alnumCount := 0
	for i := 0; i < len(code); i++ {
		c := code[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if isAlpha || isDigit {
			alnumCount++
			continue
		}
		if c == '-' || c == '_' {
			continue
		}
		return "", errors.New("授权码仅允许包含英文字母、数字、连字符(-)与下划线(_)，请勿包含空格或中文")
	}
	if alnumCount < 3 {
		return "", errors.New("授权码至少需包含 3 位字母或数字")
	}
	return code, nil
}

// DeriveDeviceUUID 由服务端 SECRET 与设备 ID 确定性派生 RFC4122 v4 格式凭证（100% 兼容旧版算法）。
func DeriveDeviceUUID(secret string, deviceID int64) string {
	return deriveUUID(secret, fmt.Sprintf("device-uuid:%d", deviceID))
}

// DeriveLegacyUserUUID 仅用于识别或清理旧版残留凭证，以及单密码协议派生预共享密钥。
func DeriveLegacyUserUUID(secret string, userID int64) string {
	return deriveUUID(secret, fmt.Sprintf("user-uuid:%d", userID))
}

// DeriveDeviceMiraiPSK 由服务端 SECRET 与设备 ID 确定性派生 Mirai 协议所需的 32 字节（64 位十六进制）用户 PSK。
func DeriveDeviceMiraiPSK(secret string, deviceID int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("device-mirai-psk:%d", deviceID)))
	return hex.EncodeToString(mac.Sum(nil))
}

// DeriveLegacyUserMiraiPSK 用于未关联具体设备 ID 的回退场景，确定性派生 64 位十六进制 PSK。
func DeriveLegacyUserMiraiPSK(secret string, userID int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("user-mirai-psk:%d", userID)))
	return hex.EncodeToString(mac.Sum(nil))
}

// GenerateX25519KeyPairHex 生成 Mirai 服务端使用的 X25519 密钥对（64 位小写十六进制）。
func GenerateX25519KeyPairHex() (privHex, pubHex string, err error) {
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(priv[:]), hex.EncodeToString(pub), nil
}

// DeriveX25519PublicKeyHex 从 64 位十六进制 X25519 私钥派生对应 64 位十六进制公钥。
func DeriveX25519PublicKeyHex(privHex string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(privHex))
	if err != nil || len(raw) != 32 {
		return "", errors.New("无效的 X25519 私钥（须为 64 位十六进制）")
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(pub), nil
}

func deriveUUID(secret, identity string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(identity))
	sum := mac.Sum(nil)
	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(raw[0:4]),
		hex.EncodeToString(raw[4:6]),
		hex.EncodeToString(raw[6:8]),
		hex.EncodeToString(raw[8:10]),
		hex.EncodeToString(raw[10:16]),
	)
}

// NodeUsageGrantMAC 生成用户上报某外部节点流量时的 HMAC 授权凭据。
func NodeUsageGrantMAC(secret string, userID, nodeID int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("node-usage:%d:%d", userID, nodeID)))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyNodeUsageGrant 常量时间验证节点流量上报凭据。
func VerifyNodeUsageGrant(secret string, userID, nodeID int64, grantHex string) bool {
	got, err := hex.DecodeString(strings.TrimSpace(grantHex))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("node-usage:%d:%d", userID, nodeID)))
	return hmac.Equal(got, mac.Sum(nil))
}

// SigningPublicKeyHex 导出服务端离线许可公钥。
func SigningPublicKeyHex(secret string) string {
	seed := sha256.Sum256([]byte("zsproxy-offline-permit-v1:" + secret))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return hex.EncodeToString(pub)
}

// IssuePermit 使用服务端 SECRET 签发离线许可。
func IssuePermit(secret string, permit Permit) (SignedPermit, error) {
	seed := sha256.Sum256([]byte("zsproxy-offline-permit-v1:" + secret))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	payloadBytes, err := json.Marshal(permit)
	if err != nil {
		return SignedPermit{}, err
	}
	sig := ed25519.Sign(priv, payloadBytes)
	return SignedPermit{
		Payload:   string(payloadBytes),
		PublicKey: hex.EncodeToString(pub),
		Signature: hex.EncodeToString(sig),
	}, nil
}

// Verify 校验离线许可签名、设备归属与有效期。
func (sp SignedPermit) Verify(pinnedKeyHex, deviceToken string, nowUnix, lastObservedUnix int64) (*Permit, error) {
	keyHex := strings.TrimSpace(pinnedKeyHex)
	if keyHex == "" {
		return nil, errors.New("缺少服务端签名公钥，请联网同步")
	}
	if !hmac.Equal([]byte(strings.ToLower(sp.PublicKey)), []byte(strings.ToLower(keyHex))) {
		return nil, errors.New("服务端签名密钥已变化，请重新验证授权")
	}
	pubBytes, err := hex.DecodeString(keyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("本地保存的签名公钥格式无效")
	}
	sigBytes, err := hex.DecodeString(sp.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("离线许可签名格式无效")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(sp.Payload), sigBytes) {
		return nil, errors.New("离线许可签名校验失败")
	}
	var p Permit
	if err := json.Unmarshal([]byte(sp.Payload), &p); err != nil {
		return nil, errors.New("离线许可内容解析失败")
	}
	if p.TokenHash != HashToken(deviceToken) {
		return nil, errors.New("离线许可不属于当前设备")
	}
	if p.ValidUntil <= p.IssuedAt || p.ValidUntil-p.IssuedAt > 30*24*3600 {
		return nil, errors.New("离线许可期限异常")
	}
	effectiveNow := nowUnix
	if lastObservedUnix > effectiveNow {
		effectiveNow = lastObservedUnix
	}
	if effectiveNow < p.IssuedAt-600 {
		return nil, errors.New("本机系统时间异常滞后，请先校准系统时间")
	}
	if effectiveNow >= p.ValidUntil {
		return nil, errors.New("离线许可已过宽限期，请联网自动续期")
	}
	return &p, nil
}

// EncryptSecret 使用由 SECRET 派生的 AES-256-GCM 密钥加密敏感信息（如节点 SSH 密码/私钥）。
func EncryptSecret(masterSecret, plaintext string) (string, error) {
	key := sha256.Sum256([]byte("zsproxy-aes256gcm-v2:" + masterSecret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "v2:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret 解密 AES-256-GCM 密文。
func DecryptSecret(masterSecret, encoded string) (string, error) {
	raw, ok := strings.CutPrefix(encoded, "v2:")
	if !ok {
		return "", errors.New("不支持的密文版本")
	}
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte("zsproxy-aes256gcm-v2:" + masterSecret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(data) < gcm.NonceSize() {
		return "", errors.New("密文长度损坏")
	}
	nonce, ciphertext := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("密钥不匹配或密文已被篡改")
	}
	return string(plain), nil
}
