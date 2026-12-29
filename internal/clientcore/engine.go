package clientcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zsancc/zsp/internal/configmerge"
	"github.com/zsancc/zsp/internal/protocol"
)

type NodeStatus struct {
	Name      string `json:"name"`
	DelayMS   int64  `json:"delayMs"`   // 0=未测速, -1=超时, >0=延迟毫秒
	Testing   bool   `json:"testing"`   // true=该节点正在测速中
	UpBytes   int64  `json:"upBytes"`   // 该节点累计代理上传字节数
	DownBytes int64  `json:"downBytes"` // 该节点累计代理下载字节数
	Selected  bool   `json:"selected"`
}

// StatusSnapshot 是跨平台客户端 UI 订阅的只读状态视图（Win11 / Linux / Android 共用）。
type StatusSnapshot struct {
	Authorized        bool
	Connected         bool
	Connecting        bool
	TestingDelays     bool
	BusyText         string
	ErrorText        string
	NoticeText       string
	UserName         string
	Group            string
	Mode             string // "rule" | "global"
	SelectedNode     string
	Nodes            []NodeStatus
	UpTotal          int64
	DownTotal        int64
	UpRate           int64
	DownRate         int64
	Billing          *protocol.BillingSummary
	ActiveServerURL   string
	PrimaryServerURL  string
	ManualServerURLs  []string
	LearnedServerURLs []string
	CoreVersion          string
	CoreReady            bool
	ActiveMixedPort      int
	ActiveUplink         string
	ClientUpdateVer      string
	ClientUpdateNotes    string
	ClientUpdateURL      string
	ClientUpdateState    string // "" | "downloading" | "ready" | "applying" | "error"
	ClientUpdatePercent  int
	ClientUpdateError    string
	ClientUpdateRequired bool
	Prefs                LocalPreferences
}

type coreStarterFunc func(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error)
type uplinkSwitchFunc func(paths Paths, ownTunName, currentUplink string, proc *CoreProcess) (string, bool, error)

// EngineOptions 允许移动端（如 Android 内嵌 Mihomo 内核 + VpnService TUN fd）按需定制启动方式，默认零值完全保持桌面端原有行为。
type EngineOptions struct {
	EmbeddedCore    bool
	DisableAutoConn bool
	StartCoreFn     func(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error)
}

type Engine struct {
	paths          Paths
	backend        *BackendClient
	traffic        *TrafficTracker
	startCoreFn    coreStarterFunc
	switchUplinkFn uplinkSwitchFunc
	embeddedCore   bool

	mu                   sync.Mutex
	opMu                 sync.Mutex
	assetMu              sync.Mutex
	clientUpdateMu       sync.Mutex
	probeMu              sync.Mutex
	state                *LocalState
	core                 *CoreProcess
	probeCore            *CoreProcess
	probeTimer           *time.Timer
	probeActiveRefs      int
	probeConfigSig       string
	probeCtx             context.Context
	probeCancel          context.CancelFunc
	watchCancel          context.CancelFunc
	connecting           bool
	closing              bool
	busyText             string
	errText              string
	noticeText           string
	coreVer              string
	wantedMixedPort      int
	activeMixedPort      int
	activeDNSPort        int
	activeUplink         string
	activeTunDevice      string
	activeTunFD          int
	activeTunMTU         int
	cachedNodeNames      []string
	coreAsset            *protocol.ReleaseView
	geoAsset             *protocol.ReleaseView
	clientAsset          *protocol.ReleaseView
	clientUpdateVer      string
	clientUpdateNotes    string
	clientUpdateURL      string
	clientUpdateState    string
	clientUpdatePct      int
	clientUpdateErr      string
	clientUpdateRequired bool
	stagedUpdate         *StagedClientUpdate
	updateAutoApplyCb    func(ver string)
	onCoreExitCb         func(reason string)
	delays               map[string]int64
	testingNodes         map[string]bool
	usageGrants          []protocol.NodeUsageGrant
	listeners            []func(StatusSnapshot)
	bgCtx                context.Context
	bgCancel             context.CancelFunc
}

func NewEngine(customDataDir string) *Engine {
	return NewEngineWithOptions(customDataDir, EngineOptions{})
}

func NewEngineWithOptions(customDataDir string, opts EngineOptions) *Engine {
	paths := ResolvePaths(customDataDir)
	// 启动时第一时间清理上次强杀遗留的孤儿 mihomo.exe 并恢复任何未释放的网卡转发租约
	RecoverStaleTunPlatformState(paths)
	st := LoadState(paths)
	backend := NewBackendClient(st.PrimaryServerURL, st.ManualServiceURLs, st.LearnedServiceURLs, st.TokenPlain)
	tracker := NewTrafficTracker(paths.TrafficFile, paths.UsageTotalsFile)

	starter := coreStarterFunc(StartMihomoProcess)
	if opts.StartCoreFn != nil {
		starter = opts.StartCoreFn
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		paths:          paths,
		backend:        backend,
		traffic:        tracker,
		startCoreFn:    starter,
		switchUplinkFn: SwitchTunUplinkIfNeeded,
		embeddedCore:   opts.EmbeddedCore,
		state:          st,
		delays:         make(map[string]int64),
		testingNodes:   make(map[string]bool),
		bgCtx:          ctx,
		bgCancel:       cancel,
	}
	if cfg, err := LoadCachedConfig(paths); err == nil && cfg != nil {
		e.cachedNodeNames = configmerge.ExtractNodeNames(cfg.YAML)
	}
	if st.Permit != nil && st.PinnedPublicKey != "" && st.TokenPlain != "" {
		if p, err := st.Permit.Verify(st.PinnedPublicKey, st.TokenPlain, time.Now().Unix(), st.ObservedClock); err == nil {
			e.usageGrants = p.UsageNodes
			e.noticeText = p.QuotaNotice
		}
	}

	go e.backgroundLoop(ctx)
	if st.TokenPlain != "" {
		go func() {
			if st.Prefs.AutoConnect && !opts.DisableAutoConn {
				_ = e.Connect(ctx)
			} else {
				// 已登录状态下启动客户端立即静默同步一次最新节点列表与配额状态，无需用户手动点同步
				_ = e.SyncNow(ctx)
			}
		}()
	}
	return e
}

// OnCoreExit 注册当运行中的内核意外退出时的回调（供 Android VpnService 及时清理 TUN 与通知栏状态）。
func (e *Engine) OnCoreExit(fn func(reason string)) {
	e.mu.Lock()
	e.onCoreExitCb = fn
	e.mu.Unlock()
}

// EffectiveTunMTU 返回当前生效的 TUN MTU（默认继承黄金值 1360，若用户本地设置了 1280..1500 则返回覆盖值）。
func (e *Engine) EffectiveTunMTU() int {
	e.mu.Lock()
	mtu := e.state.Prefs.TunMTU
	e.mu.Unlock()
	if mtu >= 1280 && mtu <= 1500 {
		return mtu
	}
	return 1360
}

// EffectiveTunBypassCIDRs 返回当前生效的全部内核路由级 TUN 绕过网段（私网/CGNAT + 服务端全局与分组配置 + 本地覆盖）。
// 供 Android VpnService 等外部接管系统路由的平台直接复用，确保与桌面端保持 100% 一致的绕过语义。
func (e *Engine) EffectiveTunBypassCIDRs() []string {
	e.mu.Lock()
	p := e.state.Prefs
	e.mu.Unlock()

	serverYAML := ""
	if cfg, err := LoadCachedConfig(e.paths); err == nil && cfg != nil {
		serverYAML = cfg.YAML
	}
	return configmerge.ExtractEffectiveBypassCIDRs(serverYAML, configmerge.ClientOverrides{
		BypassCIDRs:        p.BypassCIDRs,
		CustomYAMLOverride: p.CustomYAMLOverride,
	})
}

// HandleNetworkChanged 在移动端发生 Wi-Fi / 5G 蜂窝切换时调用，清空旧底层网络上的存量公网连接以秒级恢复流量。
func (e *Engine) HandleNetworkChanged() {
	e.mu.Lock()
	proc := e.core
	e.mu.Unlock()
	if proc != nil && proc.Alive() {
		_ = proc.ClosePublicConnections()
	}
}

func (e *Engine) Paths() Paths {
	return e.paths
}

func (e *Engine) Close() {
	e.mu.Lock()
	e.closing = true
	e.mu.Unlock()
	if e.bgCancel != nil {
		e.bgCancel()
	}
	e.stopProbeCore()
	_ = e.Disconnect()
}

// OnClientUpdateReady 注册当客户端更新已下载校验就绪、且当前处于空闲未连接状态（或用户刚断开连接）时的自动原地替换回调。
func (e *Engine) OnClientUpdateReady(fn func(ver string)) {
	e.mu.Lock()
	e.updateAutoApplyCb = fn
	e.mu.Unlock()
}

// StagedClientUpdate 返回当前已校验就绪的暂存客户端更新信息副本（未就绪返回 nil）。
func (e *Engine) StagedClientUpdate() *StagedClientUpdate {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stagedUpdate == nil {
		return nil
	}
	cp := *e.stagedUpdate
	return &cp
}

// MarkClientUpdateApplying 在界面开始执行原地替换重启前标记状态。
func (e *Engine) MarkClientUpdateApplying() {
	e.mu.Lock()
	e.clientUpdateState = "applying"
	e.clientUpdateErr = ""
	e.mu.Unlock()
	e.notify()
}

// SetClientUpdateError 记录客户端自更新替换阶段发生的错误。
func (e *Engine) SetClientUpdateError(msg string) {
	e.mu.Lock()
	e.clientUpdateState = "error"
	e.clientUpdateErr = msg
	e.mu.Unlock()
	e.notify()
}

// RetryClientUpdate 在下载或校验失败后手动重新触发后台客户端更新下载。
func (e *Engine) RetryClientUpdate() {
	e.mu.Lock()
	asset := e.clientAsset
	if asset == nil {
		e.mu.Unlock()
		go func() { _ = e.SyncNow(e.bgCtx) }()
		return
	}
	cp := *asset
	e.clientUpdateErr = ""
	e.mu.Unlock()
	go e.ensureClientUpdateStaged(e.bgCtx, &cp)
}

// PrepareForClientUpdate 在原地热更新重启前优雅停止运行中的内核与测速实例，并保留原有 AutoConnect 偏好，返回更新前是否处于已连接状态。
func (e *Engine) PrepareForClientUpdate() bool {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	wasConnected := e.core != nil && e.core.Alive()
	e.closing = true
	e.mu.Unlock()

	if e.bgCancel != nil {
		e.bgCancel()
	}
	e.stopProbeCore()
	e.stopCoreUnlocked()
	return wasConnected
}

func (e *Engine) OnChange(fn func(StatusSnapshot)) {
	e.mu.Lock()
	e.listeners = append(e.listeners, fn)
	snap := e.snapshotLocked()
	e.mu.Unlock()
	fn(snap)
}

func (e *Engine) Snapshot() StatusSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshotLocked()
}

func (e *Engine) snapshotLocked() StatusSnapshot {
	up, down, upR, downR := e.traffic.TotalsAndRates()
	perNodeTotals := e.traffic.NodeTotalsSnapshot()
	var nodes []NodeStatus
	if len(e.cachedNodeNames) > 0 {
		sel := e.state.Prefs.SelectedNode
		if sel == "" {
			sel = e.cachedNodeNames[0]
		}
		nodes = make([]NodeStatus, 0, len(e.cachedNodeNames))
		for _, n := range e.cachedNodeNames {
			nt := perNodeTotals[n]
			nodes = append(nodes, NodeStatus{
				Name:      n,
				DelayMS:   e.delays[n],
				Testing:   e.testingNodes[n],
				UpBytes:   nt[0],
				DownBytes: nt[1],
				Selected:  n == sel,
			})
		}
	}
	coreReady := e.embeddedCore
	if !coreReady {
		_, coreErr := os.Stat(e.paths.CoreExecutable())
		coreReady = coreErr == nil
	}
	var uName, uGroup string
	var billing *protocol.BillingSummary
	if e.state.User != nil {
		uName = e.state.User.Name
		uGroup = e.state.User.Group
		billing = e.state.User.Billing
	}
	activePort := e.activeMixedPort
	if activePort <= 0 {
		activePort = e.state.Prefs.MixedPort
	}
	if activePort <= 0 {
		activePort = DefaultMixedPort
	}
	return StatusSnapshot{
		Authorized:        e.state.TokenPlain != "",
		Connected:         e.core != nil && e.core.Alive(),
		Connecting:        e.connecting,
		TestingDelays:     len(e.testingNodes) > 0,
		BusyText:          e.busyText,
		ErrorText:         e.errText,
		NoticeText:        e.noticeText,
		UserName:          uName,
		Group:             uGroup,
		Mode:              e.state.Prefs.Mode,
		SelectedNode:      e.state.Prefs.SelectedNode,
		Nodes:             nodes,
		UpTotal:           up,
		DownTotal:         down,
		UpRate:            upR,
		DownRate:          downR,
		Billing:           billing,
		ActiveServerURL:   e.backend.ActiveOrigin(),
		PrimaryServerURL:  e.state.PrimaryServerURL,
		ManualServerURLs:  append([]string{}, e.state.ManualServiceURLs...),
		LearnedServerURLs: append([]string{}, e.state.LearnedServiceURLs...),
		CoreVersion:          e.coreVer,
		CoreReady:            coreReady,
		ActiveMixedPort:      activePort,
		ActiveUplink:         e.activeUplink,
		ClientUpdateVer:      e.clientUpdateVer,
		ClientUpdateNotes:    e.clientUpdateNotes,
		ClientUpdateURL:      e.clientUpdateURL,
		ClientUpdateState:    e.clientUpdateState,
		ClientUpdatePercent:  e.clientUpdatePct,
		ClientUpdateError:    e.clientUpdateErr,
		ClientUpdateRequired: e.clientUpdateRequired,
		Prefs:                e.state.Prefs,
	}
}

func (e *Engine) notify() {
	snap := e.Snapshot()
	e.mu.Lock()
	cbs := append([]func(StatusSnapshot){}, e.listeners...)
	e.mu.Unlock()
	for _, cb := range cbs {
		cb(snap)
	}
}

// Authorize 使用服务地址与 8 位授权码登录并立即拉取初始配置。
func (e *Engine) Authorize(ctx context.Context, serverURL, accessCode, deviceName string) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	orig := normalizeOrigin(serverURL)
	if orig == "" {
		return errors.New("请填写有效的服务端地址（例如 https://panel.example.com）")
	}
	code := strings.TrimSpace(accessCode)
	if code == "" {
		return errors.New("请输入有效的授权码")
	}
	reqID, _ := protocol.RandomHex(16)
	cred, _ := protocol.RandomHex(32)
	if deviceName == "" {
		deviceName, _ = os.Hostname()
	}

	e.setBusy("正在验证授权码...", "")
	defer e.setBusy("", "")

	e.mu.Lock()
	manuals := append([]string{}, e.state.ManualServiceURLs...)
	e.mu.Unlock()
	e.backend.Configure(orig, manuals, nil, "")
	res, err := e.backend.Redeem(ctx, protocol.RedeemRequest{
		Code:          code,
		RequestID:     reqID,
		Credential:    cred,
		DeviceName:    deviceName,
		Platform:      ClientPlatform,
		Arch:          ClientArch,
		ClientVersion: ClientVersion,
	})
	if err != nil {
		e.setError(err.Error())
		return err
	}

	e.mu.Lock()
	e.state.PrimaryServerURL = orig
	e.state.LearnedServiceURLs = res.ServiceURL
	e.state.TokenPlain = res.Token
	e.state.PinnedPublicKey = res.PublicKey
	e.state.User = &res.User
	e.state.Permit = &res.Permit
	e.state.ObservedClock = time.Now().Unix()
	e.errText = ""
	_ = SaveState(e.paths, e.state)
	e.backend.Configure(e.state.PrimaryServerURL, e.state.ManualServiceURLs, e.state.LearnedServiceURLs, e.state.TokenPlain)
	e.mu.Unlock()

	// 独立 25 秒元数据同步上下文拉取首份节点配置（与内核大文件下载彻底解耦，1 秒内即可加载节点列表）
	e.setBusy("正在同步节点配置...", "")
	syncCtx, syncCancel := context.WithTimeout(context.Background(), 25*time.Second)
	syncErr := e.syncUnlocked(syncCtx)
	syncCancel()
	if syncErr != nil {
		e.setError(syncErr.Error())
	}
	e.notify()
	return nil
}

// Logout 退出当前账号：即使远端服务入口彻底断网，也保证 100% 清理本地凭证，绝不死锁！
func (e *Engine) Logout(ctx context.Context) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.stopProbeCore()
	e.stopCoreUnlocked()
	// 尽力最后冲刷一次流量与远端登出（限时 3 秒，失败不影响本地退出）
	flushCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = e.flushTrafficUnlocked(flushCtx)
	_ = e.backend.Logout(flushCtx)
	cancel()

	e.traffic.ResetAll()
	_ = os.Remove(e.paths.CachedCfgFile)
	_ = os.Remove(e.paths.RuntimeYAML)

	e.mu.Lock()
	e.state.TokenPlain = ""
	e.state.TokenEncrypted = ""
	e.state.PinnedPublicKey = ""
	e.state.User = nil
	e.state.Permit = nil
	e.state.ConfigETag = ""
	e.state.ConfigVersion = 0
	e.state.Prefs.AutoConnect = false
	e.errText = ""
	e.noticeText = ""
	e.cachedNodeNames = nil
	e.delays = make(map[string]int64)
	e.testingNodes = make(map[string]bool)
	_ = SaveState(e.paths, e.state)
	e.backend.Configure(e.state.PrimaryServerURL, e.state.ManualServiceURLs, nil, "")
	e.mu.Unlock()
	e.notify()
}

func (e *Engine) SyncNow(ctx context.Context) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.setBusy("正在同步最新节点配置...", "")
	defer e.setBusy("", "")

	syncCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	err := e.syncUnlocked(syncCtx)
	if err != nil {
		e.setError(err.Error())
	} else {
		e.setError("")
	}
	e.notify()
	return err
}

// syncUnlocked 仅同步轻量级元数据 (/manifest) 与节点 YAML 配置 (/config)，绝不在此阻塞下载几十 MB 的内核或 Geo 包！
func (e *Engine) syncUnlocked(ctx context.Context) error {
	e.mu.Lock()
	tok := e.state.TokenPlain
	pinned := e.state.PinnedPublicKey
	oldETag := e.state.ConfigETag
	var prevPermitIssuedAt int64
	if e.state.Permit != nil {
		var prevP protocol.Permit
		if json.Unmarshal([]byte(e.state.Permit.Payload), &prevP) == nil {
			prevPermitIssuedAt = prevP.IssuedAt
		}
	}
	e.mu.Unlock()

	if tok == "" {
		return errors.New("请先输入授权码登录")
	}

	manifest, err := e.backend.Manifest(ctx)
	if err != nil {
		if IsUnauthorized(err) {
			e.forceClearAuthUnlocked(err.Error())
		}
		return err
	}

	keyToUse := pinned
	if keyToUse == "" {
		keyToUse = manifest.Permit.PublicKey
	}
	nowUnix := time.Now().Unix()
	// 实时联网从控制面拿到的新版许可属于权威在线续期，校验时不受本地历史异常跳变后的 ObservedClock 阻塞；
	// 同时检查 IssuedAt 不早于此前已签发许可 5 分钟，防止旧响应重放。
	permit, err := manifest.Permit.Verify(keyToUse, tok, nowUnix, 0)
	if err != nil {
		return err
	}
	if prevPermitIssuedAt > 0 && permit.IssuedAt < prevPermitIssuedAt-300 {
		return errors.New("服务端返回了过期的许可时间，请检查系统时钟或稍后重试")
	}

	e.mu.Lock()
	e.state.PinnedPublicKey = manifest.Permit.PublicKey
	e.state.Permit = &manifest.Permit
	e.state.LearnedServiceURLs = permit.ServiceURLs
	e.state.User = &manifest.User
	// 在线权威续期成功后，将本地单调时钟基线校准到当前真实时间（防止曾因双系统/BIOS 时钟前进跳变导致永久死锁）
	e.state.ObservedClock = nowUnix
	e.usageGrants = permit.UsageNodes
	e.noticeText = permit.QuotaNotice
	var pendingClientAsset *protocol.ReleaseView
	needsClientUpdate := manifest.Client != nil &&
		strings.TrimSpace(manifest.Client.Version) != "" &&
		strings.TrimSpace(manifest.Client.URL) != "" &&
		protocol.CompareVersions(manifest.Client.Version, ClientVersion) > 0
	if needsClientUpdate {
		selfSHA := CurrentExecutableSHA256()
		if selfSHA != "" && manifest.Client.SHA256 != "" && strings.EqualFold(selfSHA, manifest.Client.SHA256) {
			needsClientUpdate = false
		}
	}
	if needsClientUpdate {
		cp := *manifest.Client
		pendingClientAsset = &cp
		e.clientAsset = &cp
		e.clientUpdateVer = cp.Version
		e.clientUpdateNotes = cp.Notes
		e.clientUpdateURL = cp.URL
		e.clientUpdateRequired = strings.TrimSpace(cp.MinVersion) != "" &&
			protocol.CompareVersions(ClientVersion, cp.MinVersion) < 0
	} else {
		e.clientAsset = nil
		e.clientUpdateVer = ""
		e.clientUpdateNotes = ""
		e.clientUpdateURL = ""
		e.clientUpdateState = ""
		e.clientUpdatePct = 0
		e.clientUpdateErr = ""
		e.clientUpdateRequired = false
		e.stagedUpdate = nil
		ClearStagedClientUpdate(e.paths)
	}
	e.coreAsset = manifest.Core
	e.geoAsset = manifest.Geo
	if manifest.Core != nil {
		e.state.TargetCoreSHA256 = manifest.Core.SHA256
	}
	if manifest.Geo != nil {
		e.state.TargetGeoSHA256 = manifest.Geo.SHA256
	}
	_ = SaveState(e.paths, e.state)
	e.backend.Configure(e.state.PrimaryServerURL, e.state.ManualServiceURLs, e.state.LearnedServiceURLs, e.state.TokenPlain)
	curCoreSHA := e.state.CoreSHA256
	curGeoSHA := e.state.GeoSHA256
	coreRunning := e.core != nil && e.core.Alive()
	e.mu.Unlock()

	// 先拉取轻量级节点配置 (/api/v1/config)，确保节点列表秒级呈现
	existingCfg, cacheMissing := LoadCachedConfig(e.paths)
	cacheMatchesManifest := false
	if cacheMissing == nil && existingCfg != nil {
		e.mu.Lock()
		if len(e.cachedNodeNames) == 0 {
			e.cachedNodeNames = configmerge.ExtractNodeNames(existingCfg.YAML)
		}
		e.mu.Unlock()
		if permit.ConfigHash != "" && protocol.SHA256Hex([]byte(existingCfg.YAML)) == permit.ConfigHash {
			cacheMatchesManifest = true
		}
	}
	needFetchCfg := cacheMissing != nil || oldETag == "" || manifest.ConfigETag != oldETag
	forceFullFetch := cacheMissing != nil
	if !needFetchCfg && existingCfg != nil {
		if cacheMatchesManifest {
			// 配置内容未变但 /manifest 已签发新许可：同步刷新落盘 server-config.sec 内的 Permit，彻底杜绝 72h 后旧缓存许可过期死锁！
			if existingCfg.Permit.Signature != manifest.Permit.Signature {
				existingCfg.Permit = manifest.Permit
				_ = SaveCachedConfig(e.paths, existingCfg)
			}
		} else {
			// 本地缓存 YAML 哈希与最新 manifest 不一致（或 fallback 无 ConfigHash 且旧缓存许可已失效），强制全量拉取新配置
			if permit.ConfigHash != "" {
				needFetchCfg = true
				forceFullFetch = true
			} else if _, pErr := existingCfg.Permit.Verify(keyToUse, tok, nowUnix, 0); pErr != nil {
				needFetchCfg = true
				forceFullFetch = true
			}
		}
	}
	if needFetchCfg {
		ifTag := oldETag
		if forceFullFetch {
			ifTag = ""
		}
		cfgResp, notMod, err := e.backend.Config(ctx, ifTag)
		if err != nil {
			if IsUnauthorized(err) {
				e.forceClearAuthUnlocked(err.Error())
			}
			return err
		}
		if notMod && existingCfg != nil && cacheMatchesManifest && existingCfg.Permit.Signature != manifest.Permit.Signature {
			existingCfg.Permit = manifest.Permit
			_ = SaveCachedConfig(e.paths, existingCfg)
		}
		if !notMod && cfgResp != nil {
			cfgPermit, err := cfgResp.Permit.Verify(keyToUse, tok, time.Now().Unix(), 0)
			if err != nil {
				return err
			}
			if cfgPermit.ConfigHash != protocol.SHA256Hex([]byte(cfgResp.YAML)) {
				return errors.New("服务端配置内容签名校验不匹配")
			}
			if err := SaveCachedConfig(e.paths, cfgResp); err != nil {
				return err
			}

			e.mu.Lock()
			e.state.ConfigETag = cfgResp.ETag
			e.state.ConfigVersion = cfgResp.Version
			e.state.Permit = &cfgResp.Permit
			e.usageGrants = cfgPermit.UsageNodes
			names := configmerge.ExtractNodeNames(cfgResp.YAML)
			e.cachedNodeNames = names
			if len(names) > 0 && !containsString(names, e.state.Prefs.SelectedNode) {
				e.state.Prefs.SelectedNode = names[0]
			}
			_ = SaveState(e.paths, e.state)
			running := e.core != nil && e.core.Alive()
			e.mu.Unlock()

			// 若当前正在连接运行，原地无损热重载新配置，绝不踢断用户 VPN！
			if running {
				_ = e.reloadRunningCoreUnlocked()
			} else {
				e.stopProbeCore()
			}
		}
	}

	// 检查内核或 Geo 是否需要后台静默预热下载（独立长超时上下文，不阻塞配置同步）
	needCore := false
	if !e.embeddedCore {
		_, coreStatErr := os.Stat(e.paths.CoreExecutable())
		needCore = manifest.Core != nil && (coreStatErr != nil || (manifest.Core.SHA256 != "" && curCoreSHA != manifest.Core.SHA256))
	}
	_, geoStatErr := os.Stat(filepath.Join(e.paths.CoreDir, "geosite.dat"))
	needGeo := manifest.Geo != nil && (geoStatErr != nil || (manifest.Geo.SHA256 != "" && curGeoSHA != manifest.Geo.SHA256))

	if needCore || needGeo {
		if coreRunning {
			e.mu.Lock()
			if e.noticeText == "" {
				e.noticeText = "服务端已发布新版内核或分流规则，断开重连即可自动更新"
			}
			e.mu.Unlock()
		} else {
			go e.prefetchAssetsBackground()
		}
	}
	if pendingClientAsset != nil {
		go e.ensureClientUpdateStaged(e.bgCtx, pendingClientAsset)
	}
	return nil
}

func (e *Engine) ensureClientUpdateStaged(ctx context.Context, asset *protocol.ReleaseView) {
	if asset == nil || strings.TrimSpace(asset.URL) == "" {
		return
	}
	e.clientUpdateMu.Lock()
	defer e.clientUpdateMu.Unlock()

	if ctx.Err() != nil {
		return
	}

	// 若当前内存中已经暂存了同一目标版本且文件有效，无需重复下载
	e.mu.Lock()
	if e.stagedUpdate != nil &&
		protocol.CompareVersions(e.stagedUpdate.Version, asset.Version) == 0 &&
		(asset.SHA256 == "" || strings.EqualFold(e.stagedUpdate.PackageSHA256, asset.SHA256) || strings.EqualFold(e.stagedUpdate.ExeSHA256, asset.SHA256)) {
		if _, err := os.Stat(e.stagedUpdate.FilePath); err == nil {
			idle := !e.connecting && (e.core == nil || !e.core.Alive()) && !e.closing
			cb := e.updateAutoApplyCb
			ver := e.stagedUpdate.Version
			e.clientUpdateState = "ready"
			e.clientUpdatePct = 100
			e.clientUpdateErr = ""
			e.mu.Unlock()
			e.notify()
			if idle && cb != nil {
				go cb(ver)
			}
			return
		}
	}
	e.clientUpdateState = "downloading"
	e.clientUpdatePct = 0
	e.clientUpdateErr = ""
	e.mu.Unlock()
	e.notify()

	dlCtx, dlCancel := context.WithTimeout(ctx, 15*time.Minute)
	defer dlCancel()

	lastPct := -1
	staged, err := e.backend.StageClientUpdateWithProgress(dlCtx, e.paths, asset, func(done, total int64) {
		pct := 0
		if total > 0 {
			pct = int(done * 100 / total)
			if pct > 99 {
				pct = 99
			}
		}
		if pct != lastPct && (pct == 0 || pct-lastPct >= 2) {
			lastPct = pct
			e.mu.Lock()
			if e.clientUpdateState == "downloading" {
				e.clientUpdatePct = pct
			}
			e.mu.Unlock()
			e.notify()
		}
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		e.mu.Lock()
		e.clientUpdateState = "error"
		e.clientUpdateErr = err.Error()
		e.mu.Unlock()
		e.notify()
		return
	}

	// 再次用提取后的真实可执行文件 SHA256 与当前运行二进制比对，100% 杜绝版本标错引发无限重启循环
	if selfSHA := CurrentExecutableSHA256(); selfSHA != "" && strings.EqualFold(selfSHA, staged.ExeSHA256) {
		ClearStagedClientUpdate(e.paths)
		e.mu.Lock()
		e.stagedUpdate = nil
		e.clientUpdateVer = ""
		e.clientUpdateNotes = ""
		e.clientUpdateURL = ""
		e.clientUpdateState = ""
		e.clientUpdatePct = 0
		e.clientUpdateErr = ""
		e.clientUpdateRequired = false
		e.mu.Unlock()
		e.notify()
		return
	}

	e.mu.Lock()
	e.stagedUpdate = staged
	e.clientUpdateVer = staged.Version
	e.clientUpdateNotes = staged.Notes
	e.clientUpdateState = "ready"
	e.clientUpdatePct = 100
	e.clientUpdateErr = ""
	idle := !e.connecting && (e.core == nil || !e.core.Alive()) && !e.closing
	cb := e.updateAutoApplyCb
	ver := staged.Version
	e.mu.Unlock()
	e.notify()

	// 空闲未连接状态下，下载校验完成后立即自动执行原地替换并重启到最新版；
	// 若当前正在运行代理，绝不断开连接，交由主窗口弹窗提示或等用户点击/断开/重启时自动切换。
	if idle && cb != nil {
		go cb(ver)
	}
}

func formatProgressText(label string, downloaded, total int64) string {
	dlMB := float64(downloaded) / (1024 * 1024)
	if total > 0 {
		totMB := float64(total) / (1024 * 1024)
		pct := int(float64(downloaded) * 100 / float64(total))
		if pct > 100 {
			pct = 100
		}
		return fmt.Sprintf("%s %.1f / %.1f MB (%d%%)", label, dlMB, totMB, pct)
	}
	return fmt.Sprintf("%s %.1f MB...", label, dlMB)
}

func (e *Engine) prefetchAssetsBackground() {
	if e.bgCtx == nil || e.bgCtx.Err() != nil {
		return
	}
	dlCtx, cancel := context.WithTimeout(e.bgCtx, 15*time.Minute)
	defer cancel()
	_ = e.ensureRuntimeAssets(dlCtx, false)
}

// ensureRuntimeAssets 使用独立长超时与互斥锁保证内核与 Geo 规则完整性，支持实时进度展示，绝不重复并发下载。
func (e *Engine) ensureRuntimeAssets(ctx context.Context, showBusy bool) error {
	e.assetMu.Lock()
	defer e.assetMu.Unlock()

	e.mu.Lock()
	coreRunning := e.core != nil && e.core.Alive()
	coreAsset := e.coreAsset
	geoAsset := e.geoAsset
	curCoreSHA := e.state.CoreSHA256
	curGeoSHA := e.state.GeoSHA256
	e.mu.Unlock()

	if coreRunning {
		return nil
	}

	if !e.embeddedCore {
		_, coreMissing := os.Stat(e.paths.CoreExecutable())
		needCore := coreMissing != nil || (coreAsset != nil && coreAsset.SHA256 != "" && curCoreSHA != coreAsset.SHA256)
		if needCore && coreAsset != nil {
			if showBusy {
				e.setBusy("正在下载运行内核...", "")
			}
			err := e.backend.DownloadAndExtractVerifiedWithProgress(ctx, coreAsset, e.paths.CoreDir, func(dl, tot int64) {
				if showBusy {
					e.setBusy(formatProgressText("正在下载内核", dl, tot), "")
				}
			})
			if err != nil {
				return fmt.Errorf("同步运行内核失败: %w", err)
			}
			e.mu.Lock()
			e.state.CoreSHA256 = coreAsset.SHA256
			_ = SaveState(e.paths, e.state)
			e.mu.Unlock()
			e.notify()
		}
	}

	_, geoMissing := os.Stat(filepath.Join(e.paths.CoreDir, "geosite.dat"))
	needGeo := geoMissing != nil || (geoAsset != nil && geoAsset.SHA256 != "" && curGeoSHA != geoAsset.SHA256)
	if needGeo && geoAsset != nil {
		if showBusy {
			e.setBusy("正在下载 Geo 分流规则...", "")
		}
		err := e.backend.DownloadAndExtractVerifiedWithProgress(ctx, geoAsset, e.paths.CoreDir, func(dl, tot int64) {
			if showBusy {
				e.setBusy(formatProgressText("正在下载分流规则", dl, tot), "")
			}
		})
		if err != nil {
			return fmt.Errorf("同步 Geo 分流规则失败: %w", err)
		}
		e.mu.Lock()
		e.state.GeoSHA256 = geoAsset.SHA256
		_ = SaveState(e.paths, e.state)
		e.mu.Unlock()
		e.notify()
	}
	return nil
}

// EnsureReadyForConnect 在移动端（如 Android VpnService）实际建立系统 TUN 接口之前，预先确保本地配置与 Geo 规则就绪。
func (e *Engine) EnsureReadyForConnect(ctx context.Context) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	cachedCfg, err := e.verifiedLocalConfigUnlocked()
	if err != nil {
		e.setBusy("正在同步节点配置...", "")
		defer e.setBusy("", "")
		syncCtx, syncCancel := context.WithTimeout(ctx, 25*time.Second)
		syncErr := e.syncUnlocked(syncCtx)
		syncCancel()
		if syncErr != nil {
			e.setError(syncErr.Error())
			return syncErr
		}
		cachedCfg, err = e.verifiedLocalConfigUnlocked()
		if err != nil {
			e.setError(err.Error())
			return err
		}
	}
	e.mu.Lock()
	geoStale := e.state.TargetGeoSHA256 != "" && e.state.GeoSHA256 != e.state.TargetGeoSHA256
	needGeoManifest := e.geoAsset == nil
	e.mu.Unlock()
	_, geoMissing := os.Stat(filepath.Join(e.paths.CoreDir, "geosite.dat"))
	if geoMissing != nil || geoStale {
		if needGeoManifest {
			e.setBusy("正在查询分流规则信息...", "")
			mCtx, mCancel := context.WithTimeout(ctx, 25*time.Second)
			_ = e.syncUnlocked(mCtx)
			mCancel()
			if updatedCfg, cfgErr := e.verifiedLocalConfigUnlocked(); cfgErr == nil {
				cachedCfg = updatedCfg
			}
		}
		dlCtx, dlCancel := context.WithTimeout(ctx, 15*time.Minute)
		dlErr := e.ensureRuntimeAssets(dlCtx, true)
		dlCancel()
		if dlErr != nil {
			e.setError(dlErr.Error())
			return dlErr
		}
	}
	if _, err := os.Stat(filepath.Join(e.paths.CoreDir, "geosite.dat")); err != nil &&
		(strings.Contains(strings.ToUpper(cachedCfg.YAML), "GEOSITE") || strings.Contains(strings.ToLower(cachedCfg.YAML), "geosite:")) {
		msg := "本地缺少 Geo 分流规则 (geosite.dat)，请先在管理后台「内核与版本分发」启用 Geo 规则包"
		e.setError(msg)
		return errors.New(msg)
	}
	e.setBusy("", "")
	return nil
}

// Connect 优先使用本地已验证缓存秒级启动 TUN 代理；仅当本地无缓存或离线宽限期已满时才联网拉取。
func (e *Engine) Connect(ctx context.Context) error {
	return e.connectWithExternalTun(ctx, 0, 0)
}

// ConnectWithTunFD 使用由 Android VpnService 建立并传入的 TUN 文件描述符（子进程侧映射为 fd 3）启动受控代理。
func (e *Engine) ConnectWithTunFD(ctx context.Context, childTunFD int, activeMTU int) error {
	return e.connectWithExternalTun(ctx, childTunFD, activeMTU)
}

func (e *Engine) connectWithExternalTun(ctx context.Context, childTunFD int, activeMTU int) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	if e.core != nil && e.core.Alive() {
		return nil
	}

	e.mu.Lock()
	if e.clientUpdateRequired && e.clientUpdateVer != "" {
		st := e.clientUpdateState
		ver := e.clientUpdateVer
		pct := e.clientUpdatePct
		cb := e.updateAutoApplyCb
		ready := e.stagedUpdate != nil
		e.mu.Unlock()
		if ready && cb != nil {
			go cb(ver)
			return fmt.Errorf("正在自动升级到必须版本 %s...", ver)
		}
		if st == "downloading" {
			msg := fmt.Sprintf("当前版本过低，正在自动下载必须更新 %s (%d%%)，完成后将自动升级", ver, pct)
			e.setError(msg)
			return errors.New(msg)
		}
		e.RetryClientUpdate()
		msg := fmt.Sprintf("当前版本低于服务端最低要求，正在重试下载更新 %s", ver)
		e.setError(msg)
		return errors.New(msg)
	}
	e.connecting = true
	e.errText = ""
	e.activeTunFD = childTunFD
	e.activeTunMTU = activeMTU
	e.mu.Unlock()
	e.notify()

	// 确保任何未连接态无头测速探测进程在启动正式 TUN 内核前彻底退出并释放 cache.db 句柄
	e.stopProbeCore()

	connectedOK := false
	defer func() {
		e.mu.Lock()
		e.connecting = false
		e.busyText = ""
		if !connectedOK {
			e.activeTunFD = 0
			e.activeTunMTU = 0
		}
		e.mu.Unlock()
		e.notify()
	}()

	cachedCfg, err := e.verifiedLocalConfigUnlocked()
	if err != nil {
		e.setBusy("正在同步节点配置...", "")
		syncCtx, syncCancel := context.WithTimeout(ctx, 25*time.Second)
		syncErr := e.syncUnlocked(syncCtx)
		syncCancel()
		if syncErr != nil {
			e.setError(syncErr.Error())
			return syncErr
		}
		cachedCfg, err = e.verifiedLocalConfigUnlocked()
		if err != nil {
			e.setError(err.Error())
			return err
		}
	}

	// 若本地尚未下载 mihomo 内核 / Geo 规则库，或后台已推送新版本，启动前使用独立长超时上下文拉取并实时报告进度
	e.mu.Lock()
	coreStale := !e.embeddedCore && e.state.TargetCoreSHA256 != "" && e.state.CoreSHA256 != e.state.TargetCoreSHA256
	geoStale := e.state.TargetGeoSHA256 != "" && e.state.GeoSHA256 != e.state.TargetGeoSHA256
	needManifestForAssets := (!e.embeddedCore && e.coreAsset == nil) || e.geoAsset == nil
	e.mu.Unlock()
	coreMissing := error(nil)
	if !e.embeddedCore {
		_, coreMissing = os.Stat(e.paths.CoreExecutable())
	}
	_, geoMissing := os.Stat(filepath.Join(e.paths.CoreDir, "geosite.dat"))
	if coreMissing != nil || geoMissing != nil || coreStale || geoStale {
		if needManifestForAssets {
			e.setBusy("正在查询内核与规则包信息...", "")
			mCtx, mCancel := context.WithTimeout(ctx, 25*time.Second)
			_ = e.syncUnlocked(mCtx)
			mCancel()
			if updatedCfg, cfgErr := e.verifiedLocalConfigUnlocked(); cfgErr == nil {
				cachedCfg = updatedCfg
			}
		}
		dlCtx, dlCancel := context.WithTimeout(ctx, 15*time.Minute)
		dlErr := e.ensureRuntimeAssets(dlCtx, true)
		dlCancel()
		if dlErr != nil {
			e.setError(dlErr.Error())
			return dlErr
		}
	}
	if !e.embeddedCore {
		if _, err := os.Stat(e.paths.CoreExecutable()); err != nil {
			msg := fmt.Sprintf("本地缺少运行内核 (%s)，请先在管理后台「内核与版本分发」启用客户端内核", filepath.Base(e.paths.CoreExecutable()))
			e.setError(msg)
			return errors.New(msg)
		}
	}
	if _, err := os.Stat(filepath.Join(e.paths.CoreDir, "geosite.dat")); err != nil &&
		(strings.Contains(strings.ToUpper(cachedCfg.YAML), "GEOSITE") || strings.Contains(strings.ToLower(cachedCfg.YAML), "geosite:")) {
		msg := "本地缺少 Geo 分流规则 (geosite.dat)，请先在管理后台「内核与版本分发」启用 Geo 规则包"
		e.setError(msg)
		return errors.New(msg)
	}

	ctrlPort, err := PickFreeLocalPort(19090, 19091, 19092)
	if err != nil {
		e.setError(err.Error())
		return err
	}
	dnsPort, _ := PickFreeLocalPort(11053, 11054)
	e.mu.Lock()
	wantMixed := e.state.Prefs.MixedPort
	allowLan := e.state.Prefs.AllowLan
	e.mu.Unlock()
	if wantMixed <= 0 || wantMixed > 65535 {
		wantMixed = DefaultMixedPort
	}
	mixedPort := wantMixed
	if allowLan {
		if err := CheckTCPPortAvailable("0.0.0.0", wantMixed); err != nil {
			msg := fmt.Sprintf("局域网共享端口 %d 已被其他程序占用，请在设置中修改混合端口或关闭占用程序", wantMixed)
			e.setError(msg)
			return errors.New(msg)
		}
		_ = EnsureLanFirewallRule(e.paths.CoreExecutable())
	} else {
		if freeMixed, mErr := PickFreeLocalPort(wantMixed, wantMixed+1, wantMixed+2); mErr == nil && freeMixed > 0 {
			mixedPort = freeMixed
		}
	}
	e.mu.Lock()
	e.wantedMixedPort = wantMixed
	e.activeMixedPort = mixedPort
	e.activeDNSPort = dnsPort
	e.mu.Unlock()
	ctrlSecret, _ := protocol.RandomHex(20)

	// 先预校验 YAML 语法并提取 TUN 网卡名称，再执行物理出口探测与防双 TUN 回环检查
	preYAML, err := e.composeRuntimeYAMLUnlocked(cachedCfg.YAML, ctrlPort, ctrlSecret, dnsPort, mixedPort, "")
	if err != nil {
		e.setError(err.Error())
		return err
	}
	tunEnabled, tunDevice := configmerge.InspectRuntimeTunConfig(preYAML)

	var (
		lease            *ForwardingLease
		uplinkName       string
		leaseTransferred bool
	)
	defer func() {
		if !leaseTransferred && lease != nil {
			_ = lease.Release()
		}
	}()

	runtimeYAML := preYAML
	if tunEnabled && childTunFD <= 0 {
		e.setBusy("正在绑定物理出口网卡与检查路由环境...", "")
		var prepErr error
		lease, uplinkName, prepErr = PrepareTunUplinkSession(e.paths, tunDevice)
		if prepErr != nil {
			e.setError(prepErr.Error())
			return prepErr
		}
		if uplinkName != "" {
			runtimeYAML, err = e.composeRuntimeYAMLUnlocked(cachedCfg.YAML, ctrlPort, ctrlSecret, dnsPort, mixedPort, uplinkName)
			if err != nil {
				e.setError(err.Error())
				return err
			}
		}
	} else if !tunEnabled {
		KillStaleCoreByPath(e.paths.CoreExecutable())
		tunDevice = ""
	} else {
		// 外部已由 Android VpnService 提供 TUN fd，无需桌面端物理网卡检测与 Wintun 轮询
		tunDevice = ""
	}

	if err := os.WriteFile(e.paths.RuntimeYAML, []byte(runtimeYAML), 0o600); err != nil {
		e.setError(err.Error())
		return err
	}

	e.setBusy("正在启动 Mihomo TUN 内核...", "")
	proc, err := e.startCoreFn(e.paths.CoreExecutable(), e.paths.CoreDir, e.paths.RuntimeYAML, e.paths.CoreLogFile, ctrlPort, ctrlSecret, tunDevice)
	if err != nil {
		e.setError(err.Error())
		return err
	}
	proc.AttachForwardingLease(lease)
	leaseTransferred = true

	ver, _ := proc.Version()
	nowSel, allNodes, err := proc.CurrentSelectedAndList()
	if err == nil && len(allNodes) > 0 {
		wanted := e.state.Prefs.SelectedNode
		if wanted == "" || !containsString(allNodes, wanted) {
			wanted = allNodes[0]
		}
		if wanted != nowSel {
			_ = proc.SelectNode(wanted)
		}
		e.mu.Lock()
		e.state.Prefs.SelectedNode = wanted
		e.mu.Unlock()
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	go WatchCoreConnections(watchCtx, ctrlPort, ctrlSecret, e.traffic, func() []protocol.NodeUsageGrant {
		e.mu.Lock()
		defer e.mu.Unlock()
		return append([]protocol.NodeUsageGrant{}, e.usageGrants...)
	})

	// 监控内核意外退出，确保任何异常崩溃也会立即释放物理网卡转发租约
	go func(p *CoreProcess) {
		<-p.Exited()
		p.Stop()
		e.mu.Lock()
		if e.core == p {
			e.core = nil
			e.activeUplink = ""
			e.activeTunDevice = ""
			e.activeTunFD = 0
			e.activeTunMTU = 0
			e.wantedMixedPort = 0
			e.activeMixedPort = 0
			if e.watchCancel != nil {
				e.watchCancel()
				e.watchCancel = nil
			}
			e.errText = "Mihomo 内核已停止运行"
			exitCb := e.onCoreExitCb
			e.mu.Unlock()
			e.traffic.ClearRates()
			e.notify()
			if exitCb != nil {
				exitCb("Mihomo 内核已停止运行")
			}
			return
		}
		e.mu.Unlock()
	}(proc)

	e.mu.Lock()
	e.core = proc
	e.activeUplink = uplinkName
	e.activeTunDevice = tunDevice
	e.watchCancel = watchCancel
	e.coreVer = ver
	e.state.Prefs.AutoConnect = true
	_ = SaveState(e.paths, e.state)
	e.mu.Unlock()
	if tunEnabled && childTunFD <= 0 {
		go FlushSystemDNSCache()
	}
	connectedOK = true

	return nil
}

func (e *Engine) Disconnect() error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	hadCore := false
	e.mu.Lock()
	hadCore = e.core != nil
	e.mu.Unlock()
	e.stopCoreUnlocked()
	if hadCore && !e.embeddedCore {
		go FlushSystemDNSCache()
	}
	e.mu.Lock()
	e.state.Prefs.AutoConnect = false
	e.errText = ""
	_ = SaveState(e.paths, e.state)
	var autoApplyVer string
	var autoApplyCb func(string)
	if !e.closing && e.stagedUpdate != nil && e.clientUpdateState == "ready" && e.updateAutoApplyCb != nil {
		autoApplyVer = e.stagedUpdate.Version
		autoApplyCb = e.updateAutoApplyCb
	}
	e.mu.Unlock()
	e.notify()

	// 用户手动断开连接后，若新版客户端已后台下载校验就绪，自动无缝原地替换并重启到最新版。
	if autoApplyCb != nil && autoApplyVer != "" {
		go autoApplyCb(autoApplyVer)
	}
	return nil
}

func (e *Engine) Toggle(ctx context.Context) error {
	if e.Snapshot().Connected {
		return e.Disconnect()
	}
	return e.Connect(ctx)
}

func (e *Engine) SelectNode(nodeName string) error {
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		return errors.New("节点名称不能为空")
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	proc := e.core
	prevNode := e.state.Prefs.SelectedNode
	e.mu.Unlock()

	// 已连接时先要求 Mihomo 内核真实切换并关闭旧节点存量长连接，确认成功后再持久化与刷新 UI，杜绝「界面假切换」。
	if proc != nil && proc.Alive() {
		if err := proc.SelectNode(nodeName); err != nil {
			e.setError("切换节点失败: " + err.Error())
			e.notify()
			return err
		}
	}

	e.mu.Lock()
	e.state.Prefs.SelectedNode = nodeName
	if prevNode != nodeName {
		e.errText = ""
	}
	_ = SaveState(e.paths, e.state)
	e.mu.Unlock()
	e.notify()
	return nil
}

func (e *Engine) SetMode(mode string) error {
	if mode != "global" {
		mode = "rule"
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.state.Prefs.Mode == mode {
		e.mu.Unlock()
		return nil
	}
	prevMode := e.state.Prefs.Mode
	e.state.Prefs.Mode = mode
	_ = SaveState(e.paths, e.state)
	proc := e.core
	running := proc != nil && proc.Alive()
	preserveHosts := e.controlPlaneHostsLocked()
	e.mu.Unlock()

	if running {
		if err := e.reloadRunningCoreUnlocked(); err != nil {
			e.mu.Lock()
			e.state.Prefs.Mode = prevMode
			_ = SaveState(e.paths, e.state)
			e.mu.Unlock()
			e.setError("应用模式切换失败: " + err.Error())
			e.notify()
			return err
		}
		// 热重载新分流规则后关闭公网存量长连接（保留局域网/回环与控制面连接），让模式切换立即生效。
		_ = proc.ClosePublicConnections(preserveHosts...)
	}
	e.notify()
	return nil
}

func (e *Engine) controlPlaneHostsLocked() []string {
	var preserveHosts []string
	for _, rawURL := range append([]string{e.state.PrimaryServerURL}, append(e.state.ManualServiceURLs, e.state.LearnedServiceURLs...)...) {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Hostname() != "" {
			preserveHosts = append(preserveHosts, u.Hostname())
		}
	}
	return preserveHosts
}

// SaveOverrides 保存用户在客户端本地修改的服务入口与 Mihomo 覆盖参数，若网络参数变更且已连接则立即无损热重载生效。
// 仅修改纯界面偏好（如颜色主题）时直接落盘并通知刷新，不触发 Mihomo 内核重载。
func (e *Engine) SaveOverrides(primaryURL string, manuals []string, prefs LocalPreferences) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	oldPrimary := e.state.PrimaryServerURL
	oldManuals := append([]string{}, e.state.ManualServiceURLs...)
	oldPrefs := e.state.Prefs
	if orig := normalizeOrigin(primaryURL); orig != "" {
		e.state.PrimaryServerURL = orig
	}
	e.state.ManualServiceURLs = manuals
	if prefs.SelectedNode == "" {
		prefs.SelectedNode = e.state.Prefs.SelectedNode
	}
	if prefs.Mode != "global" {
		prefs.Mode = "rule"
	}
	e.state.Prefs = prefs
	_ = SaveState(e.paths, e.state)
	e.backend.Configure(e.state.PrimaryServerURL, e.state.ManualServiceURLs, e.state.LearnedServiceURLs, e.state.TokenPlain)
	proc := e.core
	running := proc != nil && proc.Alive()
	preserveHosts := e.controlPlaneHostsLocked()
	netChanged := oldPrimary != e.state.PrimaryServerURL ||
		!stringSlicesEqual(oldManuals, e.state.ManualServiceURLs) ||
		!prefsNetworkEqual(oldPrefs, prefs)
	e.mu.Unlock()

	if netChanged {
		if running {
			if prefs.AllowLan {
				_ = EnsureLanFirewallRule(e.paths.CoreExecutable())
			}
			if err := e.reloadRunningCoreUnlocked(); err != nil {
				// 热重载失败时立即原子回滚已写入的本地偏好与服务入口，避免磁盘残留不可用配置
				e.mu.Lock()
				e.state.PrimaryServerURL = oldPrimary
				e.state.ManualServiceURLs = oldManuals
				e.state.Prefs = oldPrefs
				_ = SaveState(e.paths, e.state)
				e.backend.Configure(e.state.PrimaryServerURL, e.state.ManualServiceURLs, e.state.LearnedServiceURLs, e.state.TokenPlain)
				e.mu.Unlock()
				e.setError("本地覆盖配置语法有误或热重载失败: " + err.Error())
				e.notify()
				return err
			}
			// 热重载成功后清理公网存量长连接（保留局域网与控制面），使新的分流/DNS/QUIC/端口设置立即生效
			_ = proc.ClosePublicConnections(preserveHosts...)
		} else {
			e.stopProbeCore()
		}
	}
	e.setError("")
	e.notify()
	return nil
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func prefsNetworkEqual(a, b LocalPreferences) bool {
	return a.Mode == b.Mode &&
		a.SelectedNode == b.SelectedNode &&
		a.MixedPort == b.MixedPort &&
		a.AllowLan == b.AllowLan &&
		a.TunStack == b.TunStack &&
		a.TunMTU == b.TunMTU &&
		a.DNSMode == b.DNSMode &&
		a.DisableQUIC == b.DisableQUIC &&
		a.CustomYAMLOverride == b.CustomYAMLOverride &&
		stringSlicesEqual(a.ProxyDomains, b.ProxyDomains) &&
		stringSlicesEqual(a.DirectDomains, b.DirectDomains) &&
		stringSlicesEqual(a.RealIPDomains, b.RealIPDomains) &&
		stringSlicesEqual(a.BypassCIDRs, b.BypassCIDRs) &&
		stringSlicesEqual(a.DirectProcesses, b.DirectProcesses)
}

const probeIdleTTL = 20 * time.Second

// TestNodeDelay 针对单个指定节点测试真实代理协议延迟；已连接时直接复用当前运行内核，未连接时自动拉起零侵入无头非 TUN 探测实例。
func (e *Engine) TestNodeDelay(ctx context.Context, nodeName string) (int64, error) {
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		return 0, errors.New("节点名称不能为空")
	}
	e.mu.Lock()
	if e.testingNodes[nodeName] {
		e.mu.Unlock()
		return 0, nil
	}
	e.testingNodes[nodeName] = true
	e.mu.Unlock()
	e.notify()

	defer func() {
		e.mu.Lock()
		delete(e.testingNodes, nodeName)
		e.mu.Unlock()
		e.notify()
	}()

	proc, testCtx, release, err := e.acquireDelayCore(ctx)
	if err != nil {
		e.setError(err.Error())
		return 0, err
	}
	defer release()

	ms, err := proc.TestNodeDelay(testCtx, nodeName)
	e.mu.Lock()
	if err != nil || ms <= 0 {
		e.delays[nodeName] = -1
	} else {
		e.delays[nodeName] = ms
	}
	e.mu.Unlock()
	return ms, err
}

// TestAllDelays 并发测试当前分组全部节点的真实代理协议延迟（已连接与未连接状态均直接可用）。
func (e *Engine) TestAllDelays(ctx context.Context) {
	snap := e.Snapshot()
	if !snap.Authorized {
		return
	}
	names := make([]string, 0, len(snap.Nodes))
	e.mu.Lock()
	for _, n := range snap.Nodes {
		if !e.testingNodes[n.Name] {
			e.testingNodes[n.Name] = true
			names = append(names, n.Name)
		}
	}
	e.mu.Unlock()
	if len(names) == 0 {
		return
	}
	e.notify()

	clearRemaining := func(fromIdx int) {
		e.mu.Lock()
		for _, rest := range names[fromIdx:] {
			delete(e.testingNodes, rest)
		}
		e.mu.Unlock()
		e.notify()
	}

	proc, testCtx, release, err := e.acquireDelayCore(ctx)
	if err != nil {
		e.setError(err.Error())
		clearRemaining(0)
		return
	}
	defer release()

	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)
	for _, name := range names {
		wg.Add(1)
		go func(node string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ms, dErr := proc.TestNodeDelay(testCtx, node)
			e.mu.Lock()
			if dErr != nil || ms <= 0 {
				e.delays[node] = -1
			} else {
				e.delays[node] = ms
			}
			delete(e.testingNodes, node)
			e.mu.Unlock()
			e.notify()
		}(name)
	}
	wg.Wait()
}

// acquireDelayCore 获取用于测速的 Mihomo 控制句柄：
//   - 若当前已连接，直接零开销复用运行中的 TUN 内核；
//   - 若当前未连接，按需启动/复用纯回环无头探测内核（tun.enable=false，不改系统路由、不建虚拟网卡、空闲 20 秒或点连接时自动销毁）。
func (e *Engine) acquireDelayCore(ctx context.Context) (*CoreProcess, context.Context, func(), error) {
	for {
		e.mu.Lock()
		running := e.core
		isConnecting := e.connecting
		e.mu.Unlock()

		if running != nil && running.Alive() {
			return running, ctx, func() {}, nil
		}
		if !isConnecting {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx, func() {}, ctx.Err()
		case <-time.After(80 * time.Millisecond):
		}
	}

	cachedCfg, err := e.ensureAssetsAndConfigForProbe(ctx)
	if err != nil {
		return nil, ctx, func() {}, err
	}

	e.probeMu.Lock()
	// 二次确认：若等待锁期间用户已连接成功，直接走正式内核
	e.mu.Lock()
	running := e.core
	isConnecting := e.connecting
	e.mu.Unlock()
	if running != nil && running.Alive() {
		e.probeMu.Unlock()
		return running, ctx, func() {}, nil
	}
	if isConnecting {
		e.probeMu.Unlock()
		return nil, ctx, func() {}, errors.New("正在建立主连接，请稍后再测延迟")
	}

	sig := protocol.SHA256Hex([]byte(cachedCfg.YAML))
	if e.probeCore != nil && e.probeCore.Alive() && e.probeConfigSig == sig {
		if e.probeTimer != nil {
			e.probeTimer.Stop()
		}
		e.probeActiveRefs++
		pCore := e.probeCore
		pCtx := e.probeCtx
		e.probeMu.Unlock()
		mergedCtx, cancel := mergeProbeContext(ctx, pCtx)
		return pCore, mergedCtx, func() {
			cancel()
			e.releaseProbeRef()
		}, nil
	}

	e.stopProbeLocked()

	ctrlPort, err := PickFreeLocalPort()
	if err != nil {
		e.probeMu.Unlock()
		return nil, ctx, func() {}, err
	}
	mixedPort, err := PickFreeLocalPort()
	if err != nil {
		e.probeMu.Unlock()
		return nil, ctx, func() {}, err
	}
	dnsPort, _ := PickFreeLocalPort()
	ctrlSecret, _ := protocol.RandomHex(20)

	probeYAML, err := e.composeProbeYAMLUnlocked(cachedCfg.YAML, ctrlPort, ctrlSecret, dnsPort, mixedPort)
	if err != nil {
		e.probeMu.Unlock()
		return nil, ctx, func() {}, err
	}
	probeCfgPath := filepath.Join(e.paths.CacheDir, "probe-config.yaml")
	probeLogPath := filepath.Join(e.paths.LogDir, "probe.log")
	if err := os.WriteFile(probeCfgPath, []byte(probeYAML), 0o600); err != nil {
		e.probeMu.Unlock()
		return nil, ctx, func() {}, err
	}

	proc, err := e.startCoreFn(e.paths.CoreExecutable(), e.paths.CoreDir, probeCfgPath, probeLogPath, ctrlPort, ctrlSecret, "")
	if err != nil {
		e.probeMu.Unlock()
		return nil, ctx, func() {}, fmt.Errorf("启动离线测速引擎失败: %w", err)
	}
	if ver, vErr := proc.Version(); vErr == nil && ver != "" {
		e.mu.Lock()
		if e.coreVer == "" {
			e.coreVer = ver
		}
		e.mu.Unlock()
	}

	pCtx, pCancel := context.WithCancel(context.Background())
	e.probeCore = proc
	e.probeCtx = pCtx
	e.probeCancel = pCancel
	e.probeConfigSig = sig
	e.probeActiveRefs = 1
	e.probeMu.Unlock()

	mergedCtx, cancel := mergeProbeContext(ctx, pCtx)
	return proc, mergedCtx, func() {
		cancel()
		e.releaseProbeRef()
	}, nil
}

func mergeProbeContext(callerCtx, probeCtx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(callerCtx)
	if probeCtx != nil {
		go func() {
			select {
			case <-probeCtx.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, cancel
}

func (e *Engine) releaseProbeRef() {
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	if e.probeActiveRefs > 0 {
		e.probeActiveRefs--
	}
	if e.probeActiveRefs == 0 && e.probeCore != nil {
		if e.probeTimer != nil {
			e.probeTimer.Stop()
		}
		e.probeTimer = time.AfterFunc(probeIdleTTL, func() {
			e.probeMu.Lock()
			defer e.probeMu.Unlock()
			if e.probeActiveRefs == 0 {
				e.stopProbeLocked()
			}
		})
	}
}

func (e *Engine) stopProbeCore() {
	e.probeMu.Lock()
	defer e.probeMu.Unlock()
	e.stopProbeLocked()
}

func (e *Engine) stopProbeLocked() {
	if e.probeTimer != nil {
		e.probeTimer.Stop()
		e.probeTimer = nil
	}
	if e.probeCancel != nil {
		e.probeCancel()
		e.probeCancel = nil
	}
	if e.probeCore != nil {
		e.probeCore.Stop()
		e.probeCore = nil
	}
	e.probeConfigSig = ""
	e.probeActiveRefs = 0
}

func (e *Engine) ensureAssetsAndConfigForProbe(ctx context.Context) (*protocol.ConfigResponse, error) {
	cachedCfg, err := e.verifiedLocalConfigUnlocked()
	if err != nil {
		syncCtx, syncCancel := context.WithTimeout(ctx, 20*time.Second)
		syncErr := e.syncUnlocked(syncCtx)
		syncCancel()
		if syncErr != nil {
			return nil, syncErr
		}
		cachedCfg, err = e.verifiedLocalConfigUnlocked()
		if err != nil {
			return nil, err
		}
	}

	coreMissing := error(nil)
	if !e.embeddedCore {
		_, coreMissing = os.Stat(e.paths.CoreExecutable())
	}
	_, geoMissing := os.Stat(filepath.Join(e.paths.CoreDir, "geosite.dat"))
	if coreMissing != nil || geoMissing != nil {
		e.mu.Lock()
		needManifest := (!e.embeddedCore && e.coreAsset == nil) || e.geoAsset == nil
		e.mu.Unlock()
		if needManifest {
			mCtx, mCancel := context.WithTimeout(ctx, 20*time.Second)
			_ = e.syncUnlocked(mCtx)
			mCancel()
		}
		dlCtx, dlCancel := context.WithTimeout(ctx, 15*time.Minute)
		dlErr := e.ensureRuntimeAssets(dlCtx, true)
		dlCancel()
		if dlErr != nil {
			return nil, dlErr
		}
	}
	if !e.embeddedCore {
		if _, err := os.Stat(e.paths.CoreExecutable()); err != nil {
			return nil, fmt.Errorf("本地缺少运行内核 (%s)，请先在管理后台「内核与版本分发」启用客户端内核", filepath.Base(e.paths.CoreExecutable()))
		}
	}
	return cachedCfg, nil
}

func (e *Engine) composeProbeYAMLUnlocked(serverYAML string, ctrlPort int, ctrlSecret string, dnsPort int, mixedPort int) (string, error) {
	e.mu.Lock()
	p := e.state.Prefs
	var ctrlURLs []string
	if e.state.PrimaryServerURL != "" {
		ctrlURLs = append(ctrlURLs, e.state.PrimaryServerURL)
	}
	ctrlURLs = append(ctrlURLs, e.state.ManualServiceURLs...)
	ctrlURLs = append(ctrlURLs, e.state.LearnedServiceURLs...)
	e.mu.Unlock()

	tunFalse := false
	return configmerge.BuildClientRuntime(serverYAML, configmerge.ClientOverrides{
		Mode:               p.Mode,
		SelectedNode:       p.SelectedNode,
		MixedPort:          mixedPort,
		AllowLan:           false,
		ControllerPort:     ctrlPort,
		ControllerSecret:   ctrlSecret,
		DNSListenPort:      dnsPort,
		TunEnable:          &tunFalse,
		DNSMode:            "redir-host",
		DisableQUIC:        p.DisableQUIC,
		ControlPlaneURLs:   ctrlURLs,
		CustomYAMLOverride: p.CustomYAMLOverride,
	})
}

func (e *Engine) reloadRunningCoreUnlocked() error {
	e.mu.Lock()
	proc := e.core
	wantedNode := e.state.Prefs.SelectedNode
	dnsPort := e.activeDNSPort
	uplink := e.activeUplink
	wantMixed := e.state.Prefs.MixedPort
	if wantMixed <= 0 || wantMixed > 65535 {
		wantMixed = DefaultMixedPort
	}
	allowLan := e.state.Prefs.AllowLan
	curWantedMixed := e.wantedMixedPort
	curActiveMixed := e.activeMixedPort
	e.mu.Unlock()
	if proc == nil || !proc.Alive() {
		return nil
	}
	cachedCfg, err := LoadCachedConfig(e.paths)
	if err != nil {
		return err
	}
	if dnsPort <= 0 {
		dnsPort, _ = PickFreeLocalPort(11053, 11054)
	}
	mixedPort := curActiveMixed
	if curActiveMixed <= 0 || wantMixed != curWantedMixed {
		if allowLan {
			if err := CheckTCPPortAvailable("0.0.0.0", wantMixed); err != nil {
				return fmt.Errorf("局域网共享端口 %d 已被其他程序占用，请更换混合端口或关闭占用程序", wantMixed)
			}
			mixedPort = wantMixed
		} else {
			if freeMixed, mErr := PickFreeLocalPort(wantMixed, wantMixed+1, wantMixed+2); mErr == nil && freeMixed > 0 {
				mixedPort = freeMixed
			} else {
				mixedPort = wantMixed
			}
		}
	}
	runtimeYAML, err := e.composeRuntimeYAMLUnlocked(cachedCfg.YAML, proc.ctrlPort, proc.ctrlSecret, dnsPort, mixedPort, uplink)
	if err != nil {
		return err
	}
	if err := os.WriteFile(e.paths.RuntimeYAML, []byte(runtimeYAML), 0o600); err != nil {
		return err
	}
	if err := proc.ReloadConfig(e.paths.RuntimeYAML); err != nil {
		return err
	}
	e.mu.Lock()
	e.wantedMixedPort = wantMixed
	e.activeMixedPort = mixedPort
	e.activeDNSPort = dnsPort
	e.mu.Unlock()
	if wantedNode != "" {
		_ = proc.SelectNode(wantedNode)
	}
	return nil
}

func (e *Engine) composeRuntimeYAMLUnlocked(serverYAML string, ctrlPort int, ctrlSecret string, dnsPort int, mixedPort int, outboundInterface string) (string, error) {
	e.mu.Lock()
	p := e.state.Prefs
	tunFD := e.activeTunFD
	pinnedMTU := e.activeTunMTU
	var ctrlURLs []string
	if e.state.PrimaryServerURL != "" {
		ctrlURLs = append(ctrlURLs, e.state.PrimaryServerURL)
	}
	ctrlURLs = append(ctrlURLs, e.state.ManualServiceURLs...)
	ctrlURLs = append(ctrlURLs, e.state.LearnedServiceURLs...)
	e.mu.Unlock()
	if mixedPort <= 0 {
		mixedPort = p.MixedPort
	}
	tunMTU := p.TunMTU
	if tunFD > 0 && pinnedMTU >= 1280 && pinnedMTU <= 1500 {
		// 外部 Android TUN 运行中固定与 VpnService 一致的 MTU，保证 PUT /configs 热重载命中 tunConf.Equal 不误关闭 fd
		tunMTU = pinnedMTU
	}
	tunTrue := true
	return configmerge.BuildClientRuntime(serverYAML, configmerge.ClientOverrides{
		Mode:               p.Mode,
		SelectedNode:       p.SelectedNode,
		MixedPort:          mixedPort,
		AllowLan:           p.AllowLan,
		ControllerPort:     ctrlPort,
		ControllerSecret:   ctrlSecret,
		DNSListenPort:      dnsPort,
		TunEnable:          &tunTrue,
		TunStack:           p.TunStack,
		TunMTU:             tunMTU,
		DNSMode:            p.DNSMode,
		DisableQUIC:        p.DisableQUIC,
		RealIPDomains:      p.RealIPDomains,
		ProxyDomains:       p.ProxyDomains,
		DirectDomains:      p.DirectDomains,
		BypassCIDRs:        p.BypassCIDRs,
		DirectProcesses:    p.DirectProcesses,
		ControlPlaneURLs:   ctrlURLs,
		OutboundInterface:  outboundInterface,
		TunFileDescriptor:  tunFD,
		CustomYAMLOverride: p.CustomYAMLOverride,
	})
}

// PreviewRuntimeYAML 验证本地缓存配置并合成最终的第 3 层 Mihomo 运行时 YAML。
func (e *Engine) PreviewRuntimeYAML() (string, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	cfg, err := e.verifiedLocalConfigUnlocked()
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	uplink := e.activeUplink
	e.mu.Unlock()
	return e.composeRuntimeYAMLUnlocked(cfg.YAML, 19090, "preview-secret", 11053, 0, uplink)
}

// RecordProxyTraffic 记录指定代理节点的流量增量（供内核采样器与集成验收调用）。
func (e *Engine) RecordProxyTraffic(nodeName string, uplink, downlink int64) {
	e.mu.Lock()
	grants := append([]protocol.NodeUsageGrant{}, e.usageGrants...)
	e.mu.Unlock()

	grantMap := make(map[int64]string)
	var nodeDeltas map[int64][2]int64
	for _, g := range grants {
		grantMap[g.ID] = g.Grant
		if g.Name == nodeName {
			nodeDeltas = map[int64][2]int64{g.ID: {uplink, downlink}}
		}
	}
	var nodeNameDeltas map[string][2]int64
	if strings.TrimSpace(nodeName) != "" {
		nodeNameDeltas = map[string][2]int64{nodeName: {uplink, downlink}}
	}
	bucket := (time.Now().Unix() / 60) * 60
	e.traffic.addDelta(bucket, uplink, downlink, nodeDeltas, nodeNameDeltas, grantMap)
	e.traffic.FlushTotals()
}

// ResetLocalUsageStats 清零客户端本地展示的全局与单节点累计流量统计（不影响待上报服务端的计费桶）。
func (e *Engine) ResetLocalUsageStats() {
	e.traffic.ResetDisplayTotals()
	e.notify()
}

// FlushTraffic 立即向服务端上报待冲刷的分钟级流量桶。
func (e *Engine) FlushTraffic(ctx context.Context) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	return e.flushTrafficUnlocked(ctx)
}

func (e *Engine) verifiedLocalConfigUnlocked() (*protocol.ConfigResponse, error) {
	e.mu.Lock()
	tok := e.state.TokenPlain
	key := e.state.PinnedPublicKey
	obs := e.state.ObservedClock
	permit := e.state.Permit
	e.mu.Unlock()

	if tok == "" || key == "" || permit == nil {
		return nil, errors.New("首次使用需联网同步配置")
	}
	nowUnix := time.Now().Unix()
	statePermit, err := permit.Verify(key, tok, nowUnix, obs)
	if err != nil {
		return nil, err
	}
	cfg, err := LoadCachedConfig(e.paths)
	if err != nil {
		return nil, errors.New("本地暂无节点配置缓存")
	}
	yamlHash := protocol.SHA256Hex([]byte(cfg.YAML))
	if statePermit.ConfigHash != "" {
		// e.state.Permit 已通过 Ed25519 签名、设备归属与有效期校验；只要其签名的 ConfigHash 与本地缓存 YAML 一致，
		// 即可直接放行，无需再受 server-config.sec 里早先旧副本 Permit 过期时间戳的影响。
		if statePermit.ConfigHash != yamlHash {
			return nil, errors.New("本地配置缓存校验不一致")
		}
		return cfg, nil
	}
	cfgPermit, err := cfg.Permit.Verify(key, tok, nowUnix, obs)
	if err != nil {
		return nil, err
	}
	if cfgPermit.ConfigHash != yamlHash {
		return nil, errors.New("本地配置缓存校验不一致")
	}
	return cfg, nil
}

func (e *Engine) stopCoreUnlocked() {
	e.mu.Lock()
	proc := e.core
	cancel := e.watchCancel
	e.core = nil
	e.activeUplink = ""
	e.activeTunDevice = ""
	e.activeTunFD = 0
	e.activeTunMTU = 0
	e.wantedMixedPort = 0
	e.activeMixedPort = 0
	e.watchCancel = nil
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if proc != nil {
		proc.Stop()
	}
	e.traffic.FlushTotals()
	e.traffic.ClearRates()
}

func (e *Engine) forceClearAuthUnlocked(reason string) {
	e.stopCoreUnlocked()
	_ = os.Remove(e.paths.CachedCfgFile)
	e.mu.Lock()
	e.state.TokenPlain = ""
	e.state.TokenEncrypted = ""
	e.state.Permit = nil
	e.cachedNodeNames = nil
	e.errText = reason
	_ = SaveState(e.paths, e.state)
	e.mu.Unlock()
}

func (e *Engine) flushTrafficUnlocked(ctx context.Context) error {
	e.mu.Lock()
	tok := e.state.TokenPlain
	meterID := e.state.MeterID
	cv := e.coreVer
	e.mu.Unlock()
	if tok == "" {
		return nil
	}
	buckets := e.traffic.PendingBuckets(200)
	if len(buckets) == 0 {
		return nil
	}
	ack, err := e.backend.ReportTraffic(ctx, protocol.TrafficReport{
		MeterID:       meterID,
		Buckets:       buckets,
		ClientVersion: ClientVersion,
		CoreVersion:   cv,
	})
	if err != nil {
		return err
	}
	e.traffic.Acknowledge(ack.Buckets)
	return nil
}

func (e *Engine) checkUplinkFailover() {
	e.mu.Lock()
	if e.closing || e.core == nil || !e.core.Alive() || e.activeTunDevice == "" || e.activeUplink == "" || e.switchUplinkFn == nil {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	// 非阻塞尝试加锁，确保后台出口检测绝不阻塞用户的手动连接/切节点/设置操作
	if !e.opMu.TryLock() {
		return
	}
	defer e.opMu.Unlock()

	e.mu.Lock()
	proc := e.core
	tunDev := e.activeTunDevice
	curUplink := e.activeUplink
	switchFn := e.switchUplinkFn
	closing := e.closing
	e.mu.Unlock()
	if closing || proc == nil || !proc.Alive() || tunDev == "" || curUplink == "" || switchFn == nil {
		return
	}

	newUplink, changed, err := switchFn(e.paths, tunDev, curUplink, proc)
	if err != nil || !changed || strings.TrimSpace(newUplink) == "" {
		return
	}

	e.mu.Lock()
	if e.core != proc {
		e.mu.Unlock()
		return
	}
	e.activeUplink = newUplink
	e.mu.Unlock()

	if err := e.reloadRunningCoreUnlocked(); err != nil {
		// 热重载失败时回退记录，允许下一周期继续尝试自愈
		e.mu.Lock()
		if e.core == proc {
			e.activeUplink = curUplink
		}
		e.mu.Unlock()
		return
	}
	// 清空卡在旧网卡上的存量公网长连接，让新物理出口秒级恢复流量
	_ = proc.ClosePublicConnections()
	e.notify()
}

func (e *Engine) backgroundLoop(ctx context.Context) {
	syncTicker := time.NewTicker(10 * time.Minute)
	reportTicker := time.NewTicker(3 * time.Minute)
	uplinkTicker := time.NewTicker(4 * time.Second)
	rateTicker := time.NewTicker(1 * time.Second)
	defer syncTicker.Stop()
	defer reportTicker.Stop()
	defer uplinkTicker.Stop()
	defer rateTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-rateTicker.C:
			e.mu.Lock()
			connected := e.core != nil && e.core.Alive()
			e.mu.Unlock()
			if connected {
				e.notify()
			}
		case <-uplinkTicker.C:
			e.checkUplinkFailover()
		case <-reportTicker.C:
			rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_ = e.flushTrafficUnlocked(rCtx)
			cancel()
		case <-syncTicker.C:
			// 后台每 10 分钟静默同步：后台临时不可达时静默忽略，绝不断开有效本地连接！
			e.opMu.Lock()
			e.mu.Lock()
			hasToken := e.state.TokenPlain != ""
			e.mu.Unlock()
			if hasToken {
				sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				if syncErr := e.syncUnlocked(sCtx); syncErr == nil {
					e.setError("")
				}
				cancel()
			}
			e.opMu.Unlock()
			e.notify()
		}
	}
}

func (e *Engine) setBusy(busy, errMsg string) {
	e.mu.Lock()
	e.busyText = busy
	if errMsg != "" {
		e.errText = errMsg
	}
	e.mu.Unlock()
	e.notify()
}

func (e *Engine) setError(msg string) {
	e.mu.Lock()
	e.errText = msg
	e.mu.Unlock()
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
