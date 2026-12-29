package protocol

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.1.0", "2.0.0", 1},
		{"v2.10.0", "v2.2.0", 1},
		{"2.1.0", "v2.1.0", 0},
		{"2.1", "2.1.0", 0},
		{"2.0.9", "2.1.0", -1},
		{"2.1.0", "2.1.0-rc.1", 1},
		{"2.1.0-rc.2", "2.1.0-rc.1", 1},
		{"2.1.0-beta.1", "2.1.0-rc.1", -1},
		{"2026.12.10", "2026.12.09", 1},
		{"v1.19.35-mirai-v1.0.4", "1.19.35-mirai-1.0.4", 0},
		{"1.19.35-mirai-v1.0.3", "1.19.35-mirai-1.0.4", -1},
		{"1.19.35-mirai-v1.0.5", "1.19.35-mirai-1.0.4", 1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestNormalizeAndSameReleaseVersion(t *testing.T) {
	normCases := []struct {
		in   string
		want string
	}{
		{"v1.19.35-mirai-v1.0.4", "1.19.35-mirai-1.0.4"},
		{"1.19.35-mirai-V1.0.4", "1.19.35-mirai-1.0.4"},
		{"V1.0.4", "1.0.4"},
		{"mirai-v1.0.4", "mirai-1.0.4"},
		{"1.19.35-variant", "1.19.35-variant"},
		{"alpha-g1234567", "alpha-g1234567"},
	}
	for _, tc := range normCases {
		if got := NormalizeVersion(tc.in); got != tc.want {
			t.Fatalf("NormalizeVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	sameCases := []struct {
		installed string
		target    string
		want      bool
	}{
		{"1.19.35-mirai-v1.0.4", "1.19.35-mirai-1.0.4", true},
		{"v1.19.35-mirai-v1.0.4", "1.19.35-mirai-1.0.4", true},
		{"1.19.35-mirai-1.0.4", "v1.19.35-mirai-v1.0.4", true},
		{"1.19.35-mirai-v1.0.4", "mirai-1.0.4", true},
		{"1.19.35-mirai-v1.0.3", "1.19.35-mirai-1.0.4", false},
		{"1.19.35-mirai-v1.0.3", "mirai-1.0.4", false},
		{"1.19.35", "1.19.35-mirai-1.0.4", false},
		{"1.19.35-mirai-1.0.4", "1.19.35", false},
		{"1.19.34-mirai-1.0.4", "1.19.35-mirai-1.0.4", false},
		{"v1.0.4", "1.0.4", true},
		{"1.0.3", "1.0.4", false},
		{"", "1.0.4", false},
	}
	for _, tc := range sameCases {
		if got := SameReleaseVersion(tc.installed, tc.target); got != tc.want {
			t.Fatalf("SameReleaseVersion(%q, %q) = %v, want %v", tc.installed, tc.target, got, tc.want)
		}
	}
}
