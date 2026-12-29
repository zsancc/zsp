package protocol

import (
	"regexp"
	"testing"
	"time"
)

func TestDeriveDeviceUUIDDeterministicAndUnique(t *testing.T) {
	u1 := DeriveDeviceUUID("test-master-secret-123456", 1)
	u1Again := DeriveDeviceUUID("test-master-secret-123456", 1)
	u2 := DeriveDeviceUUID("test-master-secret-123456", 2)

	if u1 != u1Again {
		t.Fatalf("同一设备 ID 派生的 UUID 必须稳定一致: %s != %s", u1, u1Again)
	}
	if u1 == u2 {
		t.Fatalf("不同设备 ID 派生的 UUID 必须彼此隔离: %s == %s", u1, u2)
	}
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuidRe.MatchString(u1) {
		t.Fatalf("派生结果不符合标准 UUIDv4 格式: %s", u1)
	}
}

func TestSignedPermitVerificationAndClockRollback(t *testing.T) {
	const masterSecret = "unit-test-master-secret-9988"
	pubHex := SigningPublicKeyHex(masterSecret)
	token := "device-bearer-token-abc"
	now := time.Now().Unix()

	sp, err := IssuePermit(masterSecret, Permit{
		Group:         "vip",
		TokenHash:     HashToken(token),
		ConfigVersion: 3,
		ConfigHash:    "deadbeef",
		IssuedAt:      now,
		ValidUntil:    now + 72*3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 正常离线校验通过
	got, err := sp.Verify(pubHex, token, now+600, now+300)
	if err != nil {
		t.Fatalf("期望离线校验通过，实际报错: %v", err)
	}
	if got.ConfigVersion != 3 || got.Group != "vip" {
		t.Fatalf("解析出的 Permit 字段不匹配: %+v", got)
	}

	// 2. 错误 Token 被拒绝
	if _, err := sp.Verify(pubHex, "wrong-token", now+600, now); err == nil {
		t.Fatal("期望错误 Token 校验失败")
	}

	// 3. 超出离线宽限期被拒绝
	if _, err := sp.Verify(pubHex, token, now+73*3600, now); err == nil {
		t.Fatal("期望超过离线宽限期校验失败")
	}

	// 4. 单调时钟防篡改：曾观测到已过期时间 (now+80h) 后将系统时钟恶意回拨至 (now+1h)，依然被拒绝
	if _, err := sp.Verify(pubHex, token, now+3600, now+80*3600); err == nil {
		t.Fatal("期望回拨系统时钟绕过离线宽限期的行为被拦截")
	}

	// 5. 本机系统时钟严重滞后于签发时间 (>10分钟) 被拒绝
	if _, err := sp.Verify(pubHex, token, now-3600, 0); err == nil {
		t.Fatal("期望本机时钟严重滞后被拦截")
	}
}

func TestAESGCMSecretEncryption(t *testing.T) {
	secret := "master-secret-at-least-16-bytes"
	plain := "-----BEGIN OPENSSH PRIVATE KEY-----\nsuper-secret-key\n-----END OPENSSH PRIVATE KEY-----"

	enc, err := EncryptSecret(secret, plain)
	if err != nil {
		t.Fatal(err)
	}
	if enc == plain {
		t.Fatal("密文不应等于明文")
	}
	dec, err := DecryptSecret(secret, enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec != plain {
		t.Fatalf("解密结果不一致: got %q", dec)
	}
	if _, err := DecryptSecret("wrong-master-secret-1234", enc); err == nil {
		t.Fatal("错误主密钥解密应当失败")
	}
}
