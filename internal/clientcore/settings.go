package clientcore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/zsancc/zsp/internal/configmerge"
	"github.com/zsancc/zsp/internal/protocol"
)

const (
	// DefaultMixedPort 客户端默认本地 HTTP/SOCKS5 混合代理端口。
	DefaultMixedPort = configmerge.DefaultMixedPort

	legacyDefaultMixedPort = 16888
	currentPrefsVersion    = 1
)

// LocalPreferences 用户在客户端本地配置的覆盖项（全部默认继承服务端，可随时本地覆盖）。
type LocalPreferences struct {
	Mode               string   `json:"mode"`               // "rule" (绕过大陆) | "global" (全局代理)
	SelectedNode       string   `json:"selectedNode"`       // 上次选中的节点名
	MixedPort          int      `json:"mixedPort"`          // 本地 HTTP/SOCKS 混合端口
	AllowLan           bool     `json:"allowLan"`           // 局域网共享开关
	TunStack           string   `json:"tunStack"`           // "" (继承服务端) | "mixed" | "system" | "gvisor"
	TunMTU             int      `json:"tunMtu"`             // 0 (继承服务端 1360) | 1280..1500
	DNSMode            string   `json:"dnsMode"`            // "" (继承服务端) | "fake-ip" | "redir-host"
	DisableQUIC        bool     `json:"disableQuic"`        // 屏蔽 UDP 443 强制 HTTP/2
	ProxyDomains       []string `json:"proxyDomains"`              // 本地强制走代理域名
	DirectDomains      []string `json:"directDomains"`             // 本地强制直连域名
	RealIPDomains      []string `json:"realIpDomains"`             // 本地追加 Fake-IP 排除域名
	BypassCIDRs        []string `json:"bypassCidrs,omitempty"`     // 本地内核路由级绕过 TUN 的 IP/CIDR 网段（不改源端口）
	DirectProcesses    []string `json:"directProcesses,omitempty"` // 本地全模式最高优先级直连进程名（如 easytier-core.exe）
	BypassApps         []string `json:"bypassApps,omitempty"`      // Android 端绕过 VPN 的应用包名列表（VpnService.addDisallowedApplication）
	CustomYAMLOverride string   `json:"customYamlOverride"`        // 本地自定义 Mihomo YAML 覆盖片段
	AutoConnect        bool     `json:"autoConnect"`        // 启动客户端时自动恢复上次连接
	Theme              string   `json:"theme,omitempty"`    // 界面主题：emerald | ocean | violet | coral | obsidian
}

// LocalState 客户端持久化状态（Token 使用 Windows DPAPI 加密保护）。
type LocalState struct {
	PrimaryServerURL   string                 `json:"primaryServerUrl"`
	ManualServiceURLs  []string               `json:"manualServiceUrls,omitempty"`
	LearnedServiceURLs []string               `json:"learnedServiceUrls,omitempty"`
	TokenEncrypted     string                 `json:"tokenEncrypted,omitempty"`
	PinnedPublicKey    string                 `json:"pinnedPublicKey,omitempty"`
	User               *protocol.UserView     `json:"user,omitempty"`
	Permit             *protocol.SignedPermit `json:"permit,omitempty"`
	ConfigETag         string                 `json:"configEtag,omitempty"`
	ConfigVersion      int64                  `json:"configVersion,omitempty"`
	ObservedClock      int64                  `json:"observedClock,omitempty"`
	MeterID            string                 `json:"meterId,omitempty"`
	CoreSHA256         string                 `json:"coreSha256,omitempty"`
	GeoSHA256          string                 `json:"geoSha256,omitempty"`
	TargetCoreSHA256   string                 `json:"targetCoreSha256,omitempty"`
	TargetGeoSHA256    string                 `json:"targetGeoSha256,omitempty"`
	PrefsVersion       int                    `json:"prefsVersion,omitempty"`
	Prefs              LocalPreferences       `json:"prefs"`

	TokenPlain string `json:"-"`
}

func DefaultDataDir() string {
	if custom := strings.TrimSpace(os.Getenv("ZSP_CLIENT_HOME")); custom != "" {
		return custom
	}
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("LOCALAPPDATA"); appData != "" {
			return filepath.Join(appData, "zsp")
		}
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "zsp")
		}
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return ".zsp-client"
	}
	return filepath.Join(cfgDir, "zsp")
}

type Paths struct {
	RootDir          string
	CoreDir          string
	CacheDir         string
	LogDir           string
	UpdateDir        string
	StateFile        string
	CachedCfgFile    string
	RuntimeYAML      string
	CoreLogFile      string
	TrafficFile      string
	UsageTotalsFile  string
	StagedUpdateFile string
}

func ResolvePaths(root string) Paths {
	if root == "" {
		root = DefaultDataDir()
	}
	coreDir := filepath.Join(root, "core")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "logs")
	updateDir := filepath.Join(root, "updates")
	for _, d := range []string{root, coreDir, cacheDir, logDir, updateDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	return Paths{
		RootDir:          root,
		CoreDir:          coreDir,
		CacheDir:         cacheDir,
		LogDir:           logDir,
		UpdateDir:        updateDir,
		StateFile:        filepath.Join(root, "state-v2.json"),
		CachedCfgFile:    filepath.Join(cacheDir, "server-config.sec"),
		RuntimeYAML:      filepath.Join(coreDir, "config.yaml"),
		CoreLogFile:      filepath.Join(logDir, "mihomo.log"),
		TrafficFile:      filepath.Join(cacheDir, "pending-traffic.json"),
		UsageTotalsFile:  filepath.Join(cacheDir, "usage-totals.json"),
		StagedUpdateFile: filepath.Join(updateDir, "staged-update.json"),
	}
}

func (p Paths) CoreExecutable() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(p.CoreDir, "mihomo.exe")
	}
	return filepath.Join(p.CoreDir, "mihomo")
}

// DefaultServerURL 可在编译期通过 -ldflags "-X github.com/zsancc/zsp/internal/clientcore.DefaultServerURL=https://panel.example.com" 注入；
// 开源默认留空，运行时可通过环境变量 ZSP_SERVER 或客户端界面设置。
var DefaultServerURL = ""

func LoadState(paths Paths) *LocalState {
	defaultServer := strings.TrimSpace(os.Getenv("ZSP_SERVER"))
	if defaultServer == "" {
		defaultServer = strings.TrimSpace(DefaultServerURL)
	}
	st := &LocalState{
		PrimaryServerURL: defaultServer,
		PrefsVersion:     currentPrefsVersion,
		Prefs: LocalPreferences{
			Mode:      "rule",
			MixedPort: DefaultMixedPort,
		},
	}
	loadedFromFile := false
	raw, err := os.ReadFile(paths.StateFile)
	if err == nil && len(raw) > 0 {
		// 保留磁盘中的真实 prefsVersion（旧版文件缺少该字段时应反序列化为 0 以触发一次性迁移）。
		st.PrefsVersion = 0
		if json.Unmarshal(raw, st) == nil {
			loadedFromFile = true
		}
	}
	if st.MeterID == "" {
		st.MeterID, _ = protocol.RandomHex(16)
	}
	if st.Prefs.Mode != "global" {
		st.Prefs.Mode = "rule"
	}
	migrated := false
	if loadedFromFile && st.PrefsVersion < currentPrefsVersion {
		if st.Prefs.MixedPort == legacyDefaultMixedPort {
			st.Prefs.MixedPort = DefaultMixedPort
		}
		st.PrefsVersion = currentPrefsVersion
		migrated = true
	}
	if st.Prefs.MixedPort <= 0 || st.Prefs.MixedPort > 65535 {
		st.Prefs.MixedPort = DefaultMixedPort
	}
	if st.TokenEncrypted != "" {
		if plain, err := unprotectBytes([]byte(st.TokenEncrypted)); err == nil {
			st.TokenPlain = strings.TrimSpace(string(plain))
		}
	}
	if migrated {
		_ = SaveState(paths, st)
	}
	return st
}

func SaveState(paths Paths, st *LocalState) error {
	if st.TokenPlain != "" {
		enc, err := protectBytes([]byte(st.TokenPlain))
		if err != nil {
			return err
		}
		st.TokenEncrypted = string(enc)
	} else {
		st.TokenEncrypted = ""
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := paths.StateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, paths.StateFile)
}

func SaveCachedConfig(paths Paths, resp *protocol.ConfigResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	enc, err := protectBytes(raw)
	if err != nil {
		return err
	}
	tmp := paths.CachedCfgFile + ".tmp"
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, paths.CachedCfgFile)
}

func LoadCachedConfig(paths Paths) (*protocol.ConfigResponse, error) {
	enc, err := os.ReadFile(paths.CachedCfgFile)
	if err != nil {
		return nil, err
	}
	raw, err := unprotectBytes(enc)
	if err != nil {
		return nil, err
	}
	var resp protocol.ConfigResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
