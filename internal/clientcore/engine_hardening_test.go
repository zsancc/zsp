package clientcore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zsancc/zsp/internal/configmerge"
	"github.com/zsancc/zsp/internal/protocol"
)

func buildTestServerConfigYAML(t *testing.T, nodeNames ...string) string {
	t.Helper()
	var nodes []configmerge.NodeSpec
	for i, name := range nodeNames {
		nodes = append(nodes, configmerge.NodeSpec{
			ID:             int64(i + 1),
			Name:           name,
			Protocol:       "trojan",
			Server:         "203.0.113.10",
			Port:           443 + i,
			CredentialMode: "external",
			Params:         map[string]any{"password": "secret"},
		})
	}
	y, _, err := configmerge.ComposeServerConfig(configmerge.ComposeInput{
		BaseYAML: configmerge.DefaultServerBaseYAML,
		Nodes:    nodes,
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}
	return y
}

func TestSaveOverridesMixedPortHotReloadRollbackAndConnCleanup(t *testing.T) {
	var (
		mu             sync.Mutex
		rejectReload   bool
		reloadCount    int
		deletedConnIDs = make(map[string]bool)
		selectedNodes  []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			mu.Lock()
			reject := rejectReload
			if !reject {
				reloadCount++
			}
			mu.Unlock()
			if reject {
				http.Error(w, `{"message":"invalid yaml"}`, http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			selectedNodes = append(selectedNodes, body.Name)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections": []map[string]any{
					{
						"id":     "conn-public",
						"chains": []string{"node-a", "PROXY"},
						"metadata": map[string]any{
							"host":          "example.com",
							"destinationIP": "93.184.216.34",
						},
					},
					{
						"id":     "conn-lan",
						"chains": []string{"DIRECT"},
						"metadata": map[string]any{
							"host":          "",
							"destinationIP": "192.168.1.50",
						},
					},
					{
						"id":     "conn-ctrl",
						"chains": []string{"DIRECT"},
						"metadata": map[string]any{
							"host":          "panel.example.com",
							"destinationIP": "198.51.100.1",
						},
					},
				},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			id := strings.TrimPrefix(r.URL.Path, "/connections/")
			mu.Lock()
			deletedConnIDs[id] = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	ctrlPort, _ := strconv.Atoi(u.Port())

	dataDir := t.TempDir()
	paths := ResolvePaths(dataDir)
	yamlStr := buildTestServerConfigYAML(t, "node-a", "node-b")
	if err := SaveCachedConfig(paths, &protocol.ConfigResponse{YAML: yamlStr}); err != nil {
		t.Fatalf("SaveCachedConfig failed: %v", err)
	}

	eng := NewEngine(dataDir)
	defer eng.Close()

	proc := &CoreProcess{
		ctrlPort:   ctrlPort,
		ctrlSecret: "sec",
		httpClient: srv.Client(),
		exitedCh:   make(chan struct{}),
	}
	eng.mu.Lock()
	eng.core = proc
	eng.state.PrimaryServerURL = "https://panel.example.com"
	eng.state.Prefs.SelectedNode = "node-a"
	eng.state.Prefs.MixedPort = DefaultMixedPort
	eng.wantedMixedPort = DefaultMixedPort
	eng.activeMixedPort = DefaultMixedPort
	eng.activeUplink = "WLAN"
	eng.activeTunDevice = "ZSP"
	eng.mu.Unlock()

	newPort, err := PickFreeLocalPort(18891, 18892, 18893)
	if err != nil {
		t.Fatalf("PickFreeLocalPort failed: %v", err)
	}
	prefs := eng.Snapshot().Prefs
	prefs.MixedPort = newPort
	prefs.DisableQUIC = true
	if err := eng.SaveOverrides("https://panel.example.com", nil, prefs); err != nil {
		t.Fatalf("SaveOverrides failed: %v", err)
	}

	rawRuntime, err := os.ReadFile(paths.RuntimeYAML)
	if err != nil {
		t.Fatalf("read runtime.yaml failed: %v", err)
	}
	if !strings.Contains(string(rawRuntime), "mixed-port: "+strconv.Itoa(newPort)) {
		t.Fatalf("runtime.yaml did not apply new mixed-port %d:\n%s", newPort, string(rawRuntime))
	}
	if got := eng.Snapshot().ActiveMixedPort; got != newPort {
		t.Fatalf("expected ActiveMixedPort=%d, got %d", newPort, got)
	}

	mu.Lock()
	if reloadCount != 1 {
		t.Fatalf("expected 1 reload, got %d", reloadCount)
	}
	if !deletedConnIDs["conn-public"] || deletedConnIDs["conn-lan"] || deletedConnIDs["conn-ctrl"] {
		t.Fatalf("unexpected closed connections: %v", deletedConnIDs)
	}
	mu.Unlock()

	// 验证热重载失败时必须完整回滚内存与磁盘状态
	mu.Lock()
	rejectReload = true
	mu.Unlock()

	badPrefs := eng.Snapshot().Prefs
	badPrefs.MixedPort = newPort + 5
	badPrefs.ProxyDomains = []string{"bad.example.com"}
	if err := eng.SaveOverrides("https://broken.example.com", []string{"https://bak.example.com"}, badPrefs); err == nil {
		t.Fatal("expected SaveOverrides error when kernel rejects reload")
	}
	snap := eng.Snapshot()
	if snap.PrimaryServerURL != "https://panel.example.com" {
		t.Fatalf("PrimaryServerURL not rolled back: %q", snap.PrimaryServerURL)
	}
	if snap.Prefs.MixedPort != newPort || len(snap.Prefs.ProxyDomains) != 0 {
		t.Fatalf("Prefs not rolled back: %+v", snap.Prefs)
	}
	diskState := LoadState(paths)
	if diskState.PrimaryServerURL != "https://panel.example.com" || diskState.Prefs.MixedPort != newPort {
		t.Fatalf("disk state not rolled back: primary=%q port=%d", diskState.PrimaryServerURL, diskState.Prefs.MixedPort)
	}
}

func TestUplinkFailoverSelfHealing(t *testing.T) {
	var (
		mu             sync.Mutex
		reloadCount    int
		deletedConnIDs = make(map[string]bool)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			mu.Lock()
			reloadCount++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections": []map[string]any{
					{
						"id":     "conn-stale-eth",
						"chains": []string{"node-a", "PROXY"},
						"metadata": map[string]any{
							"host":          "cloudflare.com",
							"destinationIP": "1.1.1.1",
						},
					},
				},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			mu.Lock()
			deletedConnIDs[strings.TrimPrefix(r.URL.Path, "/connections/")] = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	ctrlPort, _ := strconv.Atoi(u.Port())

	dataDir := t.TempDir()
	paths := ResolvePaths(dataDir)
	yamlStr := buildTestServerConfigYAML(t, "node-a")
	if err := SaveCachedConfig(paths, &protocol.ConfigResponse{YAML: yamlStr}); err != nil {
		t.Fatalf("SaveCachedConfig failed: %v", err)
	}

	eng := NewEngine(dataDir)
	defer eng.Close()

	proc := &CoreProcess{
		ctrlPort:   ctrlPort,
		ctrlSecret: "sec",
		httpClient: srv.Client(),
		exitedCh:   make(chan struct{}),
	}
	eng.mu.Lock()
	eng.core = proc
	eng.state.Prefs.SelectedNode = "node-a"
	eng.wantedMixedPort = DefaultMixedPort
	eng.activeMixedPort = DefaultMixedPort
	eng.activeUplink = "Ethernet"
	eng.activeTunDevice = "ZSP"
	eng.switchUplinkFn = func(_ Paths, ownTun, curUplink string, _ *CoreProcess) (string, bool, error) {
		if ownTun == "ZSP" && curUplink == "Ethernet" {
			return "WLAN", true, nil
		}
		return "", false, nil
	}
	eng.mu.Unlock()

	eng.checkUplinkFailover()

	if got := eng.Snapshot().ActiveUplink; got != "WLAN" {
		t.Fatalf("expected ActiveUplink=WLAN after failover, got %q", got)
	}
	rawRuntime, err := os.ReadFile(paths.RuntimeYAML)
	if err != nil {
		t.Fatalf("read runtime.yaml failed: %v", err)
	}
	if !strings.Contains(string(rawRuntime), "interface-name: WLAN") {
		t.Fatalf("runtime.yaml did not bind new uplink WLAN:\n%s", string(rawRuntime))
	}
	mu.Lock()
	defer mu.Unlock()
	if reloadCount != 1 || !deletedConnIDs["conn-stale-eth"] {
		t.Fatalf("expected reload=1 and stale connection closed, got reload=%d deleted=%v", reloadCount, deletedConnIDs)
	}
}

func TestSnapshotUsesRAMCachedNodesWithoutDiskRead(t *testing.T) {
	dataDir := t.TempDir()
	paths := ResolvePaths(dataDir)
	yamlStr := buildTestServerConfigYAML(t, "node-alpha", "node-beta")
	if err := SaveCachedConfig(paths, &protocol.ConfigResponse{YAML: yamlStr}); err != nil {
		t.Fatalf("SaveCachedConfig failed: %v", err)
	}

	eng := NewEngine(dataDir)
	defer eng.Close()

	// 删除磁盘缓存后，Snapshot 仍从内存缓存直接读取节点列表（证明每秒刷新不触发磁盘 I/O 与 DPAPI 解密）
	if err := os.Remove(paths.CachedCfgFile); err != nil {
		t.Fatalf("remove cached config failed: %v", err)
	}
	snap := eng.Snapshot()
	if len(snap.Nodes) != 2 || snap.Nodes[0].Name != "node-alpha" || snap.Nodes[1].Name != "node-beta" {
		t.Fatalf("unexpected cached nodes in snapshot: %+v", snap.Nodes)
	}

	// Logout 后必须立即清空内存节点缓存
	eng.Logout(context.Background())
	if after := eng.Snapshot(); len(after.Nodes) != 0 {
		t.Fatalf("expected 0 nodes after Logout, got %+v", after.Nodes)
	}
}

func TestAuthorizeTrimsAccessCodeAndBackendSwitchesPrimary(t *testing.T) {
	var gotCode string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/redeem":
			var req protocol.RedeemRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			gotCode = req.Code
			mu.Unlock()
			http.Error(w, `{"service":"zsp","error":{"code":"invalid_code","message":"测试拦截"}}`, http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	eng := NewEngine(t.TempDir())
	defer eng.Close()

	_ = eng.Authorize(context.Background(), srv.URL, "  ABCD1234 \r\n", "pc-test")
	mu.Lock()
	code := gotCode
	mu.Unlock()
	if code != "ABCD1234" {
		t.Fatalf("expected trimmed access code ABCD1234, got %q", code)
	}

	// 验证切换主服务入口后 ActiveOrigin 立刻切至新入口，不再黏在旧地址上
	bc := NewBackendClient("https://old.example.com", nil, nil, "")
	if bc.ActiveOrigin() != "https://old.example.com" {
		t.Fatalf("unexpected initial origin: %q", bc.ActiveOrigin())
	}
	bc.Configure("https://new.example.com", []string{"https://old.example.com"}, nil, "tok")
	if bc.ActiveOrigin() != "https://new.example.com" {
		t.Fatalf("expected ActiveOrigin switched to new primary, got %q", bc.ActiveOrigin())
	}
	// 仅更新 learned 备选列表时，若主入口未变且当前活跃入口仍在列表中，保持故障切换粘性
	bc.markSuccess("https://old.example.com")
	bc.Configure("https://new.example.com", []string{"https://old.example.com"}, []string{"https://learned.example.com"}, "tok")
	if bc.ActiveOrigin() != "https://old.example.com" {
		t.Fatalf("expected sticky backup origin preserved when primary unchanged, got %q", bc.ActiveOrigin())
	}
}

func TestCoreProcessAttachLeaseAfterStopReleasesImmediately(t *testing.T) {
	be := newFakeForwardingBackend()
	id := makeTestGUID(1)
	jPath := filepath.Join(t.TempDir(), "journal.json")
	lease, err := AcquireForwardingLease(be, jPath, []ForwardingAdapter{{ID: id, Name: "nic-1", Forwarding: true}})
	if err != nil {
		t.Fatalf("AcquireForwardingLease failed: %v", err)
	}
	if a, _ := be.ReadAdapter(id); a.Forwarding {
		t.Fatal("expected forwarding temporarily disabled while lease active")
	}

	exited := make(chan struct{})
	close(exited)
	proc := &CoreProcess{exitedCh: exited}
	proc.Stop()

	// 内核已退出后才迟到挂载的新租约必须立刻释放，绝不泄漏网卡状态
	proc.AttachForwardingLease(lease)
	if a, _ := be.ReadAdapter(id); !a.Forwarding {
		t.Fatal("expected forwarding restored immediately when attaching lease to stopped process")
	}
	if _, err := os.Stat(jPath); !os.IsNotExist(err) {
		t.Fatalf("expected forwarding journal cleaned up, stat err=%v", err)
	}
	_ = time.Second
}
