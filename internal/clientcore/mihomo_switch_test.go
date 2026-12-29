package clientcore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCoreProcessSelectNodeClosesStaleProxyConnectionsOnly(t *testing.T) {
	var (
		mu         sync.Mutex
		currentNow = "us-node-nat-tcp"
		deletedIDs = make(map[string]bool)
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Name == "non-existent-node" {
				http.Error(w, "proxy not found", http.StatusBadRequest)
				return
			}
			currentNow = body.Name
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"PROXY": map[string]any{
						"now": currentNow,
						"all": []string{"us-node-nat-tcp", "us-node-mieru-tcp", "us-node-tcp1"},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections": []map[string]any{
					{"id": "conn-ip-sb", "chains": []string{"us-node-nat-tcp", "PROXY"}, "metadata": map[string]any{"host": "ip.sb", "destinationIP": "104.26.13.31"}},
					{"id": "conn-doh", "chains": []string{"us-node-mieru-tcp", "PROXY"}, "metadata": map[string]any{"host": "cloudflare-dns.com", "destinationIP": "1.1.1.1"}},
					{"id": "conn-direct-rdp", "chains": []string{"DIRECT"}, "metadata": map[string]any{"host": "", "destinationIP": "192.168.31.10"}},
					{"id": "conn-control", "chains": []string{"DIRECT"}, "metadata": map[string]any{"host": "panel.example.com", "destinationIP": "203.0.113.10"}},
					{"id": "conn-new-node", "chains": []string{"us-node-tcp1", "PROXY"}, "metadata": map[string]any{"host": "example.com", "destinationIP": "93.184.216.34"}},
				},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			id := strings.TrimPrefix(r.URL.Path, "/connections/")
			deletedIDs[id] = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	proc := &CoreProcess{
		ctrlPort:   port,
		ctrlSecret: "test-secret",
		httpClient: &http.Client{Timeout: 3 * time.Second},
		exitedCh:   make(chan struct{}),
	}

	// 1. 切换节点时：必须精准关闭走旧节点的代理长连接（conn-ip-sb / conn-doh），保留 DIRECT 与新节点连接
	if err := proc.SelectNode("us-node-tcp1"); err != nil {
		t.Fatalf("SelectNode failed: %v", err)
	}
	mu.Lock()
	if currentNow != "us-node-tcp1" {
		t.Fatalf("expected PROXY.now=us-node-tcp1, got %s", currentNow)
	}
	if !deletedIDs["conn-ip-sb"] || !deletedIDs["conn-doh"] {
		t.Fatalf("expected stale proxy connections closed, deleted=%v", deletedIDs)
	}
	if deletedIDs["conn-direct-rdp"] || deletedIDs["conn-control"] || deletedIDs["conn-new-node"] {
		t.Fatalf("must NOT close DIRECT or target-node connections, deleted=%v", deletedIDs)
	}

	// 2. 验证 ClosePublicConnections（切换分流模式时）关闭公网连接但严格保留局域网/控制面连接
	deletedIDs = make(map[string]bool)
	mu.Unlock()

	closed := proc.ClosePublicConnections("panel.example.com")
	if closed != 3 {
		t.Fatalf("expected 3 public connections closed, got %d", closed)
	}
	mu.Lock()
	if deletedIDs["conn-direct-rdp"] || deletedIDs["conn-control"] {
		t.Fatalf("must preserve LAN and control-plane connections, deleted=%v", deletedIDs)
	}
	if !deletedIDs["conn-ip-sb"] || !deletedIDs["conn-doh"] || !deletedIDs["conn-new-node"] {
		t.Fatalf("expected public connections closed, deleted=%v", deletedIDs)
	}
	mu.Unlock()

	// 3. 验证内核拒绝切换时，Engine.SelectNode 报错且绝不假切换 UI 中的 SelectedNode
	dataDir := t.TempDir()
	eng := NewEngine(dataDir)
	defer eng.Close()
	eng.mu.Lock()
	eng.core = proc
	eng.state.Prefs.SelectedNode = "us-node-tcp1"
	eng.mu.Unlock()

	if err := eng.SelectNode("non-existent-node"); err == nil {
		t.Fatal("expected error when kernel rejects node selection")
	}
	if got := eng.Snapshot().SelectedNode; got != "us-node-tcp1" {
		t.Fatalf("expected SelectedNode unchanged on error, got %q", got)
	}
}
