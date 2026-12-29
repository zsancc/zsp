package protocol

import (
	"strconv"
	"strings"
)

// NormalizeVersion 清理版本号前后空白、前导 v/V（后接数字时）以及连字符子版本段中的 -v/-V
// （例如 "v1.19.35-mirai-v1.0.4" → "1.19.35-mirai-1.0.4"）。
func NormalizeVersion(v string) string {
	s := strings.TrimSpace(v)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if strings.IndexByte(s, '-') >= 0 {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '-' && i+2 < len(s) && (s[i+1] == 'v' || s[i+1] == 'V') && s[i+2] >= '0' && s[i+2] <= '9' {
				b.WriteByte('-')
				i++ // 跳过连字符后紧邻数字的 v/V
				continue
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	return strings.TrimSpace(s)
}

// SameReleaseVersion 判断远端实测版本与控制面启用发布版本是否一致：
// - 忽略前导/子段 v 前缀与大小写差异（如 "v1.19.35-mirai-v1.0.4" 与 "1.19.35-mirai-1.0.4" 视为同一版本）；
// - 兼容 GitHub API 限流回退模式写入的短标签（如 target="mirai-1.0.4" 匹配 installed="1.19.35-mirai-v1.0.4"）。
func SameReleaseVersion(installed, target string) bool {
	a := strings.ToLower(NormalizeVersion(installed))
	b := strings.ToLower(NormalizeVersion(target))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if strings.HasPrefix(b, "mirai-") && strings.HasSuffix(a, "-"+b) {
		return true
	}
	return false
}

// CompareVersions 按语义化版本号比较 a 与 b：a > b 返回 1，a < b 返回 -1，相等返回 0。
// 支持 2.1.0、v2.10.3、2.1.0-rc.1、2026.12.09 等格式；纯数字段按数值比较，预发布版本低于同主版本的正式版。
func CompareVersions(a, b string) int {
	na := NormalizeVersion(a)
	nb := NormalizeVersion(b)
	if na == nb {
		return 0
	}
	if na == "" {
		return -1
	}
	if nb == "" {
		return 1
	}

	coreA, preA := splitPreRelease(na)
	coreB, preB := splitPreRelease(nb)

	partsA := strings.Split(coreA, ".")
	partsB := strings.Split(coreB, ".")
	maxLen := len(partsA)
	if len(partsB) > maxLen {
		maxLen = len(partsB)
	}
	for i := 0; i < maxLen; i++ {
		var pa, pb string
		if i < len(partsA) {
			pa = partsA[i]
		}
		if i < len(partsB) {
			pb = partsB[i]
		}
		if pa == pb {
			continue
		}
		numA, okA := parseNonNegInt(pa)
		numB, okB := parseNonNegInt(pb)
		if okA && okB {
			if numA > numB {
				return 1
			}
			if numA < numB {
				return -1
			}
			continue
		}
		if pa > pb {
			return 1
		}
		return -1
	}

	// 核心版本号一致时：正式版 > 预发布版
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	return comparePreRelease(preA, preB)
}

func splitPreRelease(v string) (core, pre string) {
	// 忽略 build metadata (+xxx)
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		return v[:idx], v[idx+1:]
	}
	return v, ""
}

func parseNonNegInt(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func comparePreRelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, okA := parseNonNegInt(pa[i])
		nb, okB := parseNonNegInt(pb[i])
		if okA && okB {
			if na > nb {
				return 1
			}
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	if len(pa) < len(pb) {
		return -1
	}
	return 0
}
