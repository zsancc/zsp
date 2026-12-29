package clientcore

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zsancc/zsp/internal/configmerge"
	"github.com/zsancc/zsp/internal/protocol"
)

func TestAuthorizeLoadsNodesImmediatelyDespiteSlowAssetDownload(t *testing.T) {
	const masterSecret = "unit-test-master-secret-2026"
	const deviceToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	yamlText, nodeHashes, err := configmerge.ComposeServerConfig(configmerge.ComposeInput{
		BaseYAML: configmerge.DefaultServerBaseYAML,
		Nodes: []configmerge.NodeSpec{
			{
				ID: 1, Name: "香港专线 · Mieru", Protocol: "mieru", Server: "hk.example.com", Port: 8443,
				CredentialMode: "managed", Params: map[string]any{"transport": "UDP", "username": "{{device_name}}", "password": "{{device_uuid}}"},
			},
			{
				ID: 2, Name: "日本直连 · Reality", Protocol: "vless", Server: "jp.example.com", Port: 443,
				CredentialMode: "managed", Params: map[string]any{"uuid": "{{device_uuid}}", "tls": true},
			},
		},
		Identity: configmerge.DeviceIdentity{Secret: masterSecret, UserID: 1, DeviceID: 1, DeviceName: "PC"},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig: %v", err)
	}
	nowUnix := time.Now().Unix()
	permit, err := protocol.IssuePermit(masterSecret, protocol.Permit{
		TokenHash:     protocol.HashToken(deviceToken),
		Group:         "me",
		IssuedAt:      nowUnix,
		ValidUntil:    nowUnix + 3600,
		ConfigVersion: 1,
		ConfigHash:    protocol.SHA256Hex([]byte(yamlText)),
		AllowedNodes:  nodeHashes,
	})
	if err != nil {
		t.Fatalf("IssuePermit: %v", err)
	}
	pubKey := protocol.SigningPublicKeyHex(masterSecret)
	etag := protocol.SHA256Hex([]byte(yamlText))

	var returnNoNodes bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/auth/redeem":
			_ = json.NewEncoder(w).Encode(protocol.RedeemResponse{
				Token:     deviceToken,
				PublicKey: pubKey,
				Permit:    permit,
				User:      protocol.UserView{ID: 1, DeviceID: 1, Name: "demo", Group: "me"},
			})
		case r.URL.Path == "/api/v1/manifest":
			_ = json.NewEncoder(w).Encode(protocol.ManifestResponse{
				Permit:        permit,
				ConfigETag:    etag,
				ConfigVersion: 1,
				User:          protocol.UserView{ID: 1, DeviceID: 1, Name: "demo", Group: "me"},
				Core: &protocol.ReleaseView{
					Version: "1.19.0", URL: "/dl/slow-core.zip", SHA256: "deadbeef",
				},
			})
		case r.URL.Path == "/api/v1/config":
			if returnNoNodes {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(protocol.ApiErrorEnvelope{
					Service: "zsp",
					Error:   protocol.ApiErrorDetail{Code: "no_nodes", Message: "当前分组 [me] 暂未分配可用代理节点"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.ConfigResponse{
				Permit: permit, Version: 1, ETag: etag, Group: "me", YAML: yamlText,
			})
		case strings.HasPrefix(r.URL.Path, "/dl/"):
			// 模拟极慢的内核大包下载，验证绝不会拖死 Authorize / SyncNow 的节点配置同步
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			w.WriteHeader(http.StatusGatewayTimeout)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	eng := NewEngine(t.TempDir())
	defer eng.Close()

	// 仅给 1.2 秒短超时调用 Authorize：即便 /dl/ 慢达 3 秒，节点列表也必须在几百毫秒内拉取成功！
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	if err := eng.Authorize(ctx, srv.URL, "vip-code", "Win11"); err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}

	snap := eng.Snapshot()
	if !snap.Authorized || snap.UserName != "demo" || snap.Group != "me" {
		t.Fatalf("unexpected auth snapshot: %+v", snap)
	}
	if snap.ErrorText != "" {
		t.Fatalf("expected clean ErrorText after Authorize, got: %s", snap.ErrorText)
	}
	if len(snap.Nodes) != 2 {
		t.Fatalf("expected 2 nodes loaded immediately, got %d", len(snap.Nodes))
	}

	// 验证服务端 404 no_nodes 业务报错原样透传，不再被伪装成“所有服务入口暂时不可达”
	returnNoNodes = true
	eng.mu.Lock()
	eng.state.ConfigETag = ""
	eng.mu.Unlock()
	syncErr := eng.SyncNow(context.Background())
	if syncErr == nil || !strings.Contains(syncErr.Error(), "暂未分配可用代理节点") {
		t.Fatalf("expected transparent no_nodes business error, got: %v", syncErr)
	}
	if strings.Contains(syncErr.Error(), "不可达") {
		t.Fatalf("business 404 error must NOT be masked as unreachable: %v", syncErr)
	}

	// 验证活跃物理出口在绕过大陆与全局模式切换下均持久保留，且局域网内核路由排除与置顶规则不丢失
	returnNoNodes = false
	_ = eng.SyncNow(context.Background())
	eng.mu.Lock()
	eng.activeUplink = "以太网"
	eng.mu.Unlock()

	for _, m := range []string{"rule", "global"} {
		if err := eng.SetMode(m); err != nil {
			t.Fatalf("SetMode(%s) failed: %v", m, err)
		}
		preview, err := eng.PreviewRuntimeYAML()
		if err != nil {
			t.Fatalf("PreviewRuntimeYAML(%s) failed: %v", m, err)
		}
		for _, mustHave := range []string{
			"interface-name: 以太网",
			"auto-detect-interface: false",
			"192.168.0.0/16",
			"10.0.0.0/8",
			"127.0.0.0/8",
			"100.64.0.0/10",
			"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
			"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		} {
			if !strings.Contains(preview, mustHave) {
				t.Fatalf("mode %s preview missing %q:\n%s", m, mustHave, preview)
			}
		}
	}
}

func TestCoreProcessConfirmedSelectNodeAndLanPortCheck(t *testing.T) {
	currentNow := "HK-01"
	allowApply := true
	ctrlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if allowApply {
				currentNow = body.Name
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"PROXY": map[string]any{
						"now": currentNow,
						"all": []string{"HK-01", "JP-02"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ctrlSrv.Close()

	u, _ := url.Parse(ctrlSrv.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	ctrlPort, _ := strconv.Atoi(portStr)

	cp := &CoreProcess{
		ctrlPort:   ctrlPort,
		ctrlSecret: "test-secret",
		httpClient: ctrlSrv.Client(),
		exitedCh:   make(chan struct{}),
	}
	if err := cp.SelectNode("JP-02"); err != nil {
		t.Fatalf("expected confirmed SelectNode to succeed, got: %v", err)
	}
	allowApply = false
	if err := cp.SelectNode("HK-01"); err == nil {
		t.Fatalf("expected SelectNode to fail when core does not confirm node switch")
	}

	// 验证局域网共享端口冲突检测
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen 0.0.0.0:0 failed: %v", err)
	}
	defer ln.Close()
	busyPort := ln.Addr().(*net.TCPAddr).Port
	if err := CheckTCPPortAvailable("0.0.0.0", busyPort); err == nil {
		t.Fatalf("expected CheckTCPPortAvailable to detect occupied LAN port %d", busyPort)
	}
}

func TestDisconnectedSingleAndBatchDelayWithHeadlessProbe(t *testing.T) {
	const masterSecret = "probe-delay-secret-2026"
	const deviceToken = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

	yamlText, nodeHashes, err := configmerge.ComposeServerConfig(configmerge.ComposeInput{
		BaseYAML: configmerge.DefaultServerBaseYAML,
		Nodes: []configmerge.NodeSpec{
			{
				ID: 1, Name: "香港专线 · Mieru", Protocol: "mieru", Server: "hk.example.com", Port: 8443,
				CredentialMode: "managed", Params: map[string]any{"transport": "UDP", "username": "{{device_name}}", "password": "{{device_uuid}}"},
			},
			{
				ID: 2, Name: "日本直连 · Reality", Protocol: "vless", Server: "jp.example.com", Port: 443,
				CredentialMode: "managed", Params: map[string]any{"uuid": "{{device_uuid}}", "tls": true},
			},
		},
		Identity: configmerge.DeviceIdentity{Secret: masterSecret, UserID: 1, DeviceID: 2, DeviceName: "PC"},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig: %v", err)
	}
	nowUnix := time.Now().Unix()
	permit, _ := protocol.IssuePermit(masterSecret, protocol.Permit{
		TokenHash:     protocol.HashToken(deviceToken),
		Group:         "me",
		IssuedAt:      nowUnix,
		ValidUntil:    nowUnix + 3600,
		ConfigVersion: 1,
		ConfigHash:    protocol.SHA256Hex([]byte(yamlText)),
		AllowedNodes:  nodeHashes,
	})
	pubKey := protocol.SigningPublicKeyHex(masterSecret)
	etag := protocol.SHA256Hex([]byte(yamlText))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/redeem":
			_ = json.NewEncoder(w).Encode(protocol.RedeemResponse{
				Token: deviceToken, PublicKey: pubKey, Permit: permit,
				User: protocol.UserView{ID: 1, DeviceID: 2, Name: "demo", Group: "me"},
			})
		case "/api/v1/manifest":
			_ = json.NewEncoder(w).Encode(protocol.ManifestResponse{
				Permit: permit, ConfigETag: etag, ConfigVersion: 1,
				User: protocol.UserView{ID: 1, DeviceID: 2, Name: "demo", Group: "me"},
			})
		case "/api/v1/config":
			_ = json.NewEncoder(w).Encode(protocol.ConfigResponse{
				Permit: permit, Version: 1, ETag: etag, Group: "me", YAML: yamlText,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 模拟 Mihomo 控制接口，按节点名返回真实延迟
	mockCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"version": "v1.19.34"})
		case strings.HasPrefix(r.URL.Path, "/proxies/") && strings.HasSuffix(r.URL.Path, "/delay"):
			trimmed := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/proxies/"), "/delay")
			nodeName, _ := url.PathUnescape(trimmed)
			delay := int64(85)
			if strings.Contains(nodeName, "香港") {
				delay = 36
			} else if strings.Contains(nodeName, "日本") {
				delay = 52
			}
			_ = json.NewEncoder(w).Encode(map[string]int64{"delay": delay})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCtrl.Close()
	ctrlURL, _ := url.Parse(mockCtrl.URL)
	_, mockPortStr, _ := net.SplitHostPort(ctrlURL.Host)
	mockCtrlPort, _ := strconv.Atoi(mockPortStr)

	dataDir := t.TempDir()
	eng := NewEngine(dataDir)
	defer eng.Close()

	// 放置占位内核与 geosite 文件，并注入无头探测进程工厂
	_ = os.WriteFile(eng.Paths().CoreExecutable(), []byte("stub"), 0o700)
	_ = os.WriteFile(filepath.Join(eng.Paths().CoreDir, "geosite.dat"), []byte("stub"), 0o600)

	var probeSpawns atomic.Int32
	eng.startCoreFn = func(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error) {
		if tunDevice != "" {
			t.Fatalf("disconnected delay probe MUST run with empty tunDevice (non-TUN), got %q", tunDevice)
		}
		rawYAML, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		tunOn, _ := configmerge.InspectRuntimeTunConfig(string(rawYAML))
		if tunOn {
			t.Fatalf("disconnected delay probe YAML MUST have tun.enable=false:\n%s", string(rawYAML))
		}
		probeSpawns.Add(1)
		return &CoreProcess{
			ctrlPort:   mockCtrlPort,
			ctrlSecret: ctrlSecret,
			httpClient: mockCtrl.Client(),
			exitedCh:   make(chan struct{}),
		}, nil
	}

	if err := eng.Authorize(context.Background(), srv.URL, "code-1", "Win11"); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if eng.Snapshot().Connected {
		t.Fatalf("expected engine to remain disconnected")
	}

	// 1. 未连接状态下单独测试第 2 个节点：仅该节点产生延迟，第 1 个节点保持未测速(0)，且主连接状态仍为未连接！
	ms, err := eng.TestNodeDelay(context.Background(), "日本直连 · Reality")
	if err != nil || ms != 52 {
		t.Fatalf("TestNodeDelay(日本) got ms=%d err=%v", ms, err)
	}
	snap1 := eng.Snapshot()
	if snap1.Connected {
		t.Fatalf("single node delay probe must NOT flip Connected=true")
	}
	for _, n := range snap1.Nodes {
		if n.Name == "日本直连 · Reality" && n.DelayMS != 52 {
			t.Fatalf("expected 日本 delay=52, got %d", n.DelayMS)
		}
		if n.Name == "香港专线 · Mieru" && n.DelayMS != 0 {
			t.Fatalf("expected 香港 untested delay=0, got %d", n.DelayMS)
		}
	}

	// 2. 紧接着测试全部节点：直接零开销复用已热身的无头探测实例（probeSpawns 仍为 1）
	eng.TestAllDelays(context.Background())
	if got := probeSpawns.Load(); got != 1 {
		t.Fatalf("expected warm probe reuse (1 spawn), got %d spawns", got)
	}
	snap2 := eng.Snapshot()
	for _, n := range snap2.Nodes {
		if n.DelayMS <= 0 {
			t.Fatalf("expected positive delay for %s after TestAllDelays, got %d", n.Name, n.DelayMS)
		}
	}

	// 3. 验证单节点与全局累计流量落盘持久化、重启恢复及本地清零（不丢待上报计费桶）
	eng.RecordProxyTraffic("香港专线 · Mieru", 12*1024*1024, 48*1024*1024)
	eng.RecordProxyTraffic("日本直连 · Reality", 3*1024*1024, 9*1024*1024)

	eng.stopProbeCore()
	eng.Close()

	eng2 := NewEngine(dataDir)
	defer eng2.Close()
	snap3 := eng2.Snapshot()
	if snap3.UpTotal != 15*1024*1024 || snap3.DownTotal != 57*1024*1024 {
		t.Fatalf("expected persisted global traffic 15MB/57MB, got up=%d down=%d", snap3.UpTotal, snap3.DownTotal)
	}
	for _, n := range snap3.Nodes {
		switch n.Name {
		case "香港专线 · Mieru":
			if n.UpBytes != 12*1024*1024 || n.DownBytes != 48*1024*1024 {
				t.Fatalf("expected persisted 香港 traffic 12MB/48MB, got up=%d down=%d", n.UpBytes, n.DownBytes)
			}
		case "日本直连 · Reality":
			if n.UpBytes != 3*1024*1024 || n.DownBytes != 9*1024*1024 {
				t.Fatalf("expected persisted 日本 traffic 3MB/9MB, got up=%d down=%d", n.UpBytes, n.DownBytes)
			}
		}
	}

	eng2.ResetLocalUsageStats()
	snap4 := eng2.Snapshot()
	if snap4.UpTotal != 0 || snap4.DownTotal != 0 {
		t.Fatalf("expected local totals reset to 0, got up=%d down=%d", snap4.UpTotal, snap4.DownTotal)
	}
	for _, n := range snap4.Nodes {
		if n.UpBytes != 0 || n.DownBytes != 0 {
			t.Fatalf("expected per-node local totals reset to 0 on %s, got up=%d down=%d", n.Name, n.UpBytes, n.DownBytes)
		}
	}
	if len(eng2.traffic.PendingBuckets(50)) == 0 {
		t.Fatalf("ResetLocalUsageStats must NOT drop unreported server billing buckets")
	}
}

func TestThemePreferencePersistenceWithoutCoreReload(t *testing.T) {
	dataDir := t.TempDir()
	eng := NewEngine(dataDir)
	defer eng.Close()

	var reloadCalls atomic.Int32
	mockCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/configs") {
			reloadCalls.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer mockCtrl.Close()
	ctrlURL, _ := url.Parse(mockCtrl.URL)
	_, portStr, _ := net.SplitHostPort(ctrlURL.Host)
	ctrlPort, _ := strconv.Atoi(portStr)

	// 模拟已运行中的 Mihomo 核心进程（Alive() == true）
	eng.mu.Lock()
	eng.state.PrimaryServerURL = "https://panel.example.com"
	eng.state.ManualServiceURLs = nil
	eng.core = &CoreProcess{
		ctrlPort:   ctrlPort,
		ctrlSecret: "sec",
		httpClient: mockCtrl.Client(),
		exitedCh:   make(chan struct{}),
	}
	eng.mu.Unlock()

	// 仅修改 Theme（同时混用 nil 与空切片），严禁触发内核重载
	prefs := eng.Snapshot().Prefs
	prefs.Theme = "obsidian"
	prefs.ProxyDomains = []string{}
	if err := eng.SaveOverrides("https://panel.example.com", []string{}, prefs); err != nil {
		t.Fatalf("SaveOverrides(theme only): %v", err)
	}
	if got := reloadCalls.Load(); got != 0 {
		t.Fatalf("expected 0 core reloads on theme-only change, got %d", got)
	}
	if got := eng.Snapshot().Prefs.Theme; got != "obsidian" {
		t.Fatalf("expected snapshot theme=obsidian, got %q", got)
	}

	// 重启引擎后确认主题偏好已持久化恢复
	eng.Close()
	eng2 := NewEngine(dataDir)
	defer eng2.Close()
	if got := eng2.Snapshot().Prefs.Theme; got != "obsidian" {
		t.Fatalf("expected persisted theme=obsidian after reload, got %q", got)
	}
}

func TestPermitRenewalWithUnchangedETagDoesNotDeadlock(t *testing.T) {
	const masterSecret = "test-secret-permit-renewal-etag-unchanged"
	yamlText := "proxies:\n  - name: Node-Alpha\n    type: vless\n    server: 203.0.113.10\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - Node-Alpha\nrules:\n  - MATCH,PROXY\n"
	yamlHash := protocol.SHA256Hex([]byte(yamlText))
	etag := "etag-unchanged-72h"

	var issuedToken string
	var configFetches atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().Unix()
		makeFreshPermit := func(tok string) protocol.SignedPermit {
			p, err := protocol.IssuePermit(masterSecret, protocol.Permit{
				ServiceURLs:   []string{srv.URL},
				TokenHash:     protocol.HashToken(tok),
				Group:         "me",
				IssuedAt:      now,
				ValidUntil:    now + 72*3600,
				ConfigVersion: 1,
				ConfigHash:    yamlHash,
			})
			if err != nil {
				t.Fatalf("IssuePermit: %v", err)
			}
			return p
		}
		switch r.URL.Path {
		case "/api/v1/auth/redeem":
			var req protocol.RedeemRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			issuedToken = req.Credential
			p := makeFreshPermit(issuedToken)
			_ = json.NewEncoder(w).Encode(protocol.RedeemResponse{
				Token:     issuedToken,
				PublicKey: protocol.SigningPublicKeyHex(masterSecret),
				Permit:    p,
				User:      protocol.UserView{ID: 1, DeviceID: 1, Name: "u1", Group: "me"},
			})
		case "/api/v1/manifest":
			p := makeFreshPermit(issuedToken)
			_ = json.NewEncoder(w).Encode(protocol.ManifestResponse{
				Permit:        p,
				ConfigETag:    etag,
				ConfigVersion: 1,
				User:          protocol.UserView{ID: 1, Name: "u1", Group: "me"},
			})
		case "/api/v1/config":
			configFetches.Add(1)
			if strings.Trim(r.Header.Get("If-None-Match"), `"`) == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			p := makeFreshPermit(issuedToken)
			_ = json.NewEncoder(w).Encode(protocol.ConfigResponse{
				Permit:  p,
				Version: 1,
				ETag:    etag,
				Group:   "me",
				YAML:    yamlText,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	eng := NewEngine(dataDir)
	defer eng.Close()

	ctx := context.Background()
	if err := eng.Authorize(ctx, srv.URL, "TEST-72H1", "Win-PC"); err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}
	if configFetches.Load() != 1 {
		t.Fatalf("expected 1 initial /config fetch, got %d", configFetches.Load())
	}

	// 1. 复现 72 小时无配置变更死锁：将 state.Permit 与 server-config.sec 内的 Permit 全部替换为 75 小时前已过期许可，同时保持 ETag 不变
	past := time.Now().Unix() - 75*3600
	expiredPermit, err := protocol.IssuePermit(masterSecret, protocol.Permit{
		ServiceURLs:   []string{srv.URL},
		TokenHash:     protocol.HashToken(issuedToken),
		Group:         "me",
		IssuedAt:      past,
		ValidUntil:    past + 72*3600, // 3 小时前已过期
		ConfigVersion: 1,
		ConfigHash:    yamlHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.mu.Lock()
	eng.state.Permit = &expiredPermit
	_ = SaveState(eng.paths, eng.state)
	eng.mu.Unlock()
	if err := SaveCachedConfig(eng.paths, &protocol.ConfigResponse{
		Permit:  expiredPermit,
		Version: 1,
		ETag:    etag,
		Group:   "me",
		YAML:    yamlText,
	}); err != nil {
		t.Fatal(err)
	}

	// 未联网续期前，离线校验必须拒绝已过期许可
	if _, err := eng.PreviewRuntimeYAML(); err == nil || !strings.Contains(err.Error(), "离线许可已过宽限期") {
		t.Fatalf("expected offline expired error before sync, got %v", err)
	}

	// 执行 SyncNow（控制面 ConfigETag 仍与本地一致，不重复下载 /config）：必须顺利续期并刷新磁盘 server-config.sec 内的 Permit！
	if err := eng.SyncNow(ctx); err != nil {
		t.Fatalf("SyncNow failed: %v", err)
	}
	if configFetches.Load() != 1 {
		t.Fatalf("expected SyncNow with matching ETag & ConfigHash not to redownload /config, got fetches=%d", configFetches.Load())
	}
	if _, err := eng.PreviewRuntimeYAML(); err != nil {
		t.Fatalf("PreviewRuntimeYAML must succeed after SyncNow even with unchanged ETag, got: %v", err)
	}
	// 验证磁盘上的 server-config.sec 内的 Permit 也已同步更新为未过期状态
	diskCfg, err := LoadCachedConfig(eng.paths)
	if err != nil {
		t.Fatalf("LoadCachedConfig failed: %v", err)
	}
	if _, err := diskCfg.Permit.Verify(eng.state.PinnedPublicKey, issuedToken, time.Now().Unix(), eng.state.ObservedClock); err != nil {
		t.Fatalf("expected persisted server-config.sec permit refreshed on disk, got: %v", err)
	}

	// 2. 验证本地缓存 YAML 与最新 manifest.Permit.ConfigHash 不一致时（即使 ETag 巧合相同），强制不带 If-None-Match 全量重拉自愈
	if err := SaveCachedConfig(eng.paths, &protocol.ConfigResponse{
		Permit:  expiredPermit,
		Version: 1,
		ETag:    etag,
		Group:   "me",
		YAML:    "proxies: []\n",
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.SyncNow(ctx); err != nil {
		t.Fatalf("SyncNow hash-mismatch recovery failed: %v", err)
	}
	if configFetches.Load() != 2 {
		t.Fatalf("expected forced full /config fetch on hash mismatch, got fetches=%d", configFetches.Load())
	}
	if _, err := eng.PreviewRuntimeYAML(); err != nil {
		t.Fatalf("PreviewRuntimeYAML after hash-mismatch recovery failed: %v", err)
	}
}

func TestOnlineManifestRenewalHealsFutureObservedClock(t *testing.T) {
	const masterSecret = "test-secret-observed-clock-heal"
	yamlText := "proxies:\n  - name: Node-Beta\n    type: vless\n    server: 203.0.113.20\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - Node-Beta\nrules:\n  - MATCH,PROXY\n"
	yamlHash := protocol.SHA256Hex([]byte(yamlText))
	etag := "etag-clock-heal"

	var issuedToken string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().Unix()
		makeFreshPermit := func(tok string) protocol.SignedPermit {
			p, _ := protocol.IssuePermit(masterSecret, protocol.Permit{
				ServiceURLs:   []string{srv.URL},
				TokenHash:     protocol.HashToken(tok),
				Group:         "me",
				IssuedAt:      now,
				ValidUntil:    now + 72*3600,
				ConfigVersion: 1,
				ConfigHash:    yamlHash,
			})
			return p
		}
		switch r.URL.Path {
		case "/api/v1/auth/redeem":
			var req protocol.RedeemRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			issuedToken = req.Credential
			_ = json.NewEncoder(w).Encode(protocol.RedeemResponse{
				Token:     issuedToken,
				PublicKey: protocol.SigningPublicKeyHex(masterSecret),
				Permit:    makeFreshPermit(issuedToken),
				User:      protocol.UserView{ID: 1, DeviceID: 1, Name: "u2", Group: "me"},
			})
		case "/api/v1/manifest":
			_ = json.NewEncoder(w).Encode(protocol.ManifestResponse{
				Permit:        makeFreshPermit(issuedToken),
				ConfigETag:    etag,
				ConfigVersion: 1,
				User:          protocol.UserView{ID: 1, Name: "u2", Group: "me"},
			})
		case "/api/v1/config":
			_ = json.NewEncoder(w).Encode(protocol.ConfigResponse{
				Permit:  makeFreshPermit(issuedToken),
				Version: 1,
				ETag:    etag,
				Group:   "me",
				YAML:    yamlText,
			})
		}
	}))
	defer srv.Close()

	eng := NewEngine(t.TempDir())
	defer eng.Close()

	ctx := context.Background()
	if err := eng.Authorize(ctx, srv.URL, "TEST-CLK1", "Win-PC"); err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}

	// 模拟双系统/BIOS 曾导致本地 ObservedClock 跳到 5 天后（远超 72h 宽限期），随后系统时间已自动校准回真实时间
	eng.mu.Lock()
	eng.state.ObservedClock = time.Now().Unix() + 5*24*3600
	_ = SaveState(eng.paths, eng.state)
	eng.mu.Unlock()

	// 离线状态下防回拨保护仍生效，拒绝继续使用旧离线许可
	if _, err := eng.PreviewRuntimeYAML(); err == nil || !strings.Contains(err.Error(), "离线许可已过宽限期") {
		t.Fatalf("expected offline rollback guard to reject when ObservedClock is 5d ahead, got %v", err)
	}

	// 在线联网同步必须以权威控制面签发的实时许可校准 ObservedClock 并恢复正常使用，无需退出重新授权
	if err := eng.SyncNow(ctx); err != nil {
		t.Fatalf("SyncNow failed to heal future ObservedClock: %v", err)
	}
	if _, err := eng.PreviewRuntimeYAML(); err != nil {
		t.Fatalf("PreviewRuntimeYAML must succeed after online ObservedClock heal, got %v", err)
	}
}
