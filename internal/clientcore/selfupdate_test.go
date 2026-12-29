package clientcore

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zsancc/zsp/internal/protocol"
)

func makeFakeClientBinary(tag string) []byte {
	var head []byte
	if runtime.GOOS == "windows" {
		head = []byte("MZ\x90\x00FAKE-ZSP-WIN-CLIENT-" + tag + "-")
	} else {
		head = []byte("\x7fELF-FAKE-ZSP-LINUX-CLIENT-" + tag + "-")
	}
	return append(head, bytes.Repeat([]byte("Z"), 8192)...)
}

func makeClientZipPayload(t *testing.T, innerName string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(innerName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSelfUpdateStageAndAtomicReplaceInPlace(t *testing.T) {
	v1Bytes := makeFakeClientBinary("v1")
	v2Bytes := makeFakeClientBinary("v2")
	v2SHA := protocol.SHA256Hex(v2Bytes)

	zipBytes := makeClientZipPayload(t, "zsp-client.exe", v2Bytes)
	zipSHA := protocol.SHA256Hex(zipBytes)

	var exeDownloads atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dev-token-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/dl/zsp-client-2.1.1.exe":
			exeDownloads.Add(1)
			_, _ = w.Write(v2Bytes)
		case "/dl/zsp-client-2.1.1.zip":
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	paths := ResolvePaths(t.TempDir())
	bc := NewBackendClient(ts.URL, nil, nil, "dev-token-123")
	ctx := context.Background()

	// 1. 校验被篡改 SHA256 必须被严格拦截
	_, err := bc.StageClientUpdateWithProgress(ctx, paths, &protocol.ReleaseView{
		Version: "2.1.1",
		URL:     ts.URL + "/dl/zsp-client-2.1.1.exe",
		SHA256:  strings.Repeat("0", 64),
	}, nil)
	if err == nil {
		t.Fatal("expected tampered SHA256 to be rejected")
	}

	// 2. 正常下载裸 .exe 并校验暂存，第二次同版本调用复用缓存零重复下载
	var sawProgress bool
	staged, err := bc.StageClientUpdateWithProgress(ctx, paths, &protocol.ReleaseView{
		Version: "2.1.1",
		URL:     ts.URL + "/dl/zsp-client-2.1.1.exe",
		SHA256:  v2SHA,
		Notes:   "修复若干稳定性问题",
	}, func(done, total int64) {
		if done > 0 {
			sawProgress = true
		}
	})
	if err != nil {
		t.Fatalf("StageClientUpdateWithProgress (.exe) failed: %v", err)
	}
	if !sawProgress {
		t.Fatal("expected progress callback to be invoked")
	}
	if staged.ExeSHA256 != v2SHA {
		t.Fatalf("expected exe sha %s, got %s", v2SHA, staged.ExeSHA256)
	}

	beforeCount := exeDownloads.Load()
	stagedAgain, err := bc.StageClientUpdateWithProgress(ctx, paths, &protocol.ReleaseView{
		Version: "2.1.1",
		URL:     ts.URL + "/dl/zsp-client-2.1.1.exe",
		SHA256:  v2SHA,
	}, nil)
	if err != nil {
		t.Fatalf("reuse staged failed: %v", err)
	}
	if exeDownloads.Load() != beforeCount || stagedAgain.FilePath != staged.FilePath {
		t.Fatalf("expected staged cache hit without re-download, count=%d->%d", beforeCount, exeDownloads.Load())
	}

	// 3. 验证标准命名客户端原地升级自动切换为带版本号文件名 + 清理旧版本 .old 残余
	targetDir := t.TempDir()
	targetExe := filepath.Join(targetDir, "zsp-client.exe")
	if err := os.WriteFile(targetExe, v1Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := ApplyStagedClientUpdateToTarget(paths, staged, targetExe)
	if err != nil {
		t.Fatalf("ApplyStagedClientUpdateToTarget failed: %v", err)
	}
	wantNewExe := filepath.Join(targetDir, versionedClientExeBase("2.1.1"))
	if res.Relocated || !res.PathChanged || res.NewExePath != wantNewExe {
		t.Fatalf("expected versioned in-place upgrade to %s, got %+v", wantNewExe, res)
	}
	gotNew, err := os.ReadFile(wantNewExe)
	if err != nil || !bytes.Equal(gotNew, v2Bytes) {
		t.Fatal("replaced versioned target exe content mismatch")
	}
	if _, err := os.Stat(targetExe); !os.IsNotExist(err) {
		t.Fatal("expected old unversioned exe moved to .old")
	}
	gotOld, err := os.ReadFile(targetExe + ".old")
	if err != nil || !bytes.Equal(gotOld, v1Bytes) {
		t.Fatal("expected .old backup to preserve previous binary")
	}
	if _, err := LoadStagedClientUpdate(paths); err == nil {
		t.Fatal("expected staged update metadata cleared after apply")
	}
	cleanupOldExecutableAt(wantNewExe)
	if _, err := os.Stat(targetExe + ".old"); !os.IsNotExist(err) {
		t.Fatal("expected cleanupOldExecutableAt to remove previous version .old file")
	}

	// 4. 兼容 .zip 内嵌 exe 自动提取并校验，同时验证带版本号 exe 连续升版本 (v2.1.1 -> v2.1.2)
	stagedZip, err := bc.StageClientUpdateWithProgress(ctx, paths, &protocol.ReleaseView{
		Version: "2.1.2",
		URL:     ts.URL + "/dl/zsp-client-2.1.1.zip",
		SHA256:  zipSHA,
	}, nil)
	if err != nil {
		t.Fatalf("StageClientUpdateWithProgress (.zip) failed: %v", err)
	}
	if stagedZip.ExeSHA256 != v2SHA {
		t.Fatalf("expected extracted exe sha %s, got %s", v2SHA, stagedZip.ExeSHA256)
	}
	res2, err := ApplyStagedClientUpdateToTarget(paths, stagedZip, wantNewExe)
	if err != nil {
		t.Fatalf("ApplyStagedClientUpdateToTarget (v2.1.1->v2.1.2) failed: %v", err)
	}
	wantV212 := filepath.Join(targetDir, versionedClientExeBase("2.1.2"))
	if res2.Relocated || !res2.PathChanged || res2.NewExePath != wantV212 {
		t.Fatalf("expected versioned upgrade to %s, got %+v", wantV212, res2)
	}
	cleanupOldExecutableAt(wantV212)
	if _, err := os.Stat(wantNewExe + ".old"); !os.IsNotExist(err) {
		t.Fatal("expected cleanupOldExecutableAt to remove v2.1.1 .old file")
	}

	// 5. 若用户主动重命名为自定义文件名，则原地保留该自定义文件名
	customExe := filepath.Join(targetDir, "my-custom-tool.exe")
	if err := os.WriteFile(customExe, v1Bytes, 0o755); err != nil {
		t.Fatal(err)
	}
	stagedCustom, err := bc.StageClientUpdateWithProgress(ctx, paths, &protocol.ReleaseView{
		Version: "2.1.3",
		URL:     ts.URL + "/dl/zsp-client-2.1.1.exe",
		SHA256:  v2SHA,
	}, nil)
	if err != nil {
		t.Fatalf("StageClientUpdateWithProgress (custom) failed: %v", err)
	}
	resCustom, err := ApplyStagedClientUpdateToTarget(paths, stagedCustom, customExe)
	if err != nil {
		t.Fatalf("ApplyStagedClientUpdateToTarget (custom) failed: %v", err)
	}
	if resCustom.Relocated || resCustom.PathChanged || resCustom.NewExePath != customExe {
		t.Fatalf("expected custom exe name preserved at %s, got %+v", customExe, resCustom)
	}
	cleanupOldExecutableAt(customExe)
	if _, err := os.Stat(customExe + ".old"); !os.IsNotExist(err) {
		t.Fatal("expected cleanupOldExecutableAt to remove custom .old file")
	}
}

func TestEngineClientAutoUpdateIdleAndDisconnectTriggers(t *testing.T) {
	vNew := makeFakeClientBinary("v9.9.9")
	vNewSHA := protocol.SHA256Hex(vNew)
	token := "unit-client-token-999"
	secret := "unit-test-master-secret"

	yamlText := "mixed-port: 17890\nmode: rule\nproxies:\n  - name: Node-A\n    type: socks5\n    server: 1.1.1.1\n    port: 1080\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [Node-A]\nrules:\n  - MATCH,PROXY\n"
	etag := protocol.SHA256Hex([]byte(yamlText))

	var tsURL string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		now := time.Now().Unix()
		permit, _ := protocol.IssuePermit(secret, protocol.Permit{
			ServiceURLs:   []string{tsURL},
			TokenHash:     protocol.HashToken(token),
			Group:         "default",
			IssuedAt:      now,
			ValidUntil:    now + 3600,
			ConfigVersion: 1,
			ConfigHash:    protocol.SHA256Hex([]byte(yamlText)),
		})
		switch r.URL.Path {
		case "/api/v1/manifest":
			_ = json.NewEncoder(w).Encode(protocol.ManifestResponse{
				Permit:        permit,
				ConfigETag:    etag,
				ConfigVersion: 1,
				User:          protocol.UserView{ID: 1, DeviceID: 1, Name: "tester", Group: "default"},
				Client: &protocol.ReleaseView{
					Version: "9.9.9",
					URL:     tsURL + "/dl/zsp-client-9.9.9.exe",
					SHA256:  vNewSHA,
					Notes:   "自动更新体验升级",
				},
			})
		case "/api/v1/config":
			_ = json.NewEncoder(w).Encode(protocol.ConfigResponse{
				Permit:  permit,
				Version: 1,
				ETag:    etag,
				Group:   "default",
				YAML:    yamlText,
			})
		case "/dl/zsp-client-9.9.9.exe":
			_, _ = w.Write(vNew)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	tsURL = ts.URL

	// 场景 1：空闲未连接时，同步发现新版本 -> 静默下载校验完成 -> 自动触发原地更新回调
	t.Run("idle auto triggers update callback", func(t *testing.T) {
		dataDir := t.TempDir()
		paths := ResolvePaths(dataDir)
		st := LoadState(paths)
		st.PrimaryServerURL = tsURL
		st.TokenPlain = token
		if err := SaveState(paths, st); err != nil {
			t.Fatal(err)
		}

		eng := NewEngine(dataDir)
		defer eng.Close()

		triggered := make(chan string, 1)
		eng.OnClientUpdateReady(func(ver string) {
			select {
			case triggered <- ver:
			default:
			}
		})

		if err := eng.SyncNow(context.Background()); err != nil {
			t.Fatalf("SyncNow failed: %v", err)
		}

		select {
		case ver := <-triggered:
			if ver != "9.9.9" {
				t.Fatalf("expected auto update trigger for 9.9.9, got %s", ver)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for idle auto-update callback, snap=%+v", eng.Snapshot())
		}
	})

	// 场景 2：连接运行中绝不主动触发重启，直到手动 Disconnect() 后自动触发
	t.Run("connected holds off update until disconnect", func(t *testing.T) {
		dataDir := t.TempDir()
		paths := ResolvePaths(dataDir)
		st := LoadState(paths)
		st.PrimaryServerURL = tsURL
		st.TokenPlain = token
		if err := SaveState(paths, st); err != nil {
			t.Fatal(err)
		}

		eng := NewEngine(dataDir)
		defer eng.Close()

		// 模拟一个正在运行中的代理内核状态（未退出，具备可响应热重载的本地控制句柄）
		eng.mu.Lock()
		eng.core = &CoreProcess{
			exitedCh:   make(chan struct{}),
			ctrlPort:   1,
			httpClient: &http.Client{Timeout: 100 * time.Millisecond},
		}
		eng.mu.Unlock()

		triggered := make(chan string, 1)
		eng.OnClientUpdateReady(func(ver string) {
			select {
			case triggered <- ver:
			default:
			}
		})

		if err := eng.SyncNow(context.Background()); err != nil {
			t.Fatalf("SyncNow failed: %v", err)
		}

		// 等待后台下载进入 ready 状态
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if eng.Snapshot().ClientUpdateState == "ready" {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		snap := eng.Snapshot()
		if snap.ClientUpdateState != "ready" || snap.ClientUpdateVer != "9.9.9" || !snap.Connected {
			t.Fatalf("expected connected + ready state, got connected=%v state=%s ver=%s", snap.Connected, snap.ClientUpdateState, snap.ClientUpdateVer)
		}

		// 验证代理连接中绝不擅自触发重启更新
		select {
		case ver := <-triggered:
			t.Fatalf("must NOT auto-apply update (%s) while proxy is connected!", ver)
		case <-time.After(250 * time.Millisecond):
		}

		// 用户手动断开连接 -> 自动触发更新回调
		if err := eng.Disconnect(); err != nil {
			t.Fatalf("Disconnect failed: %v", err)
		}
		select {
		case ver := <-triggered:
			if ver != "9.9.9" {
				t.Fatalf("expected disconnect auto-update for 9.9.9, got %s", ver)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("expected auto-update callback to fire immediately after Disconnect()")
		}
	})
}

func TestLaunchUpdatedExecutableStartsDetachedChild(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific launch verification")
	}
	marker := filepath.Join(t.TempDir(), "launched.txt")
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if err := LaunchUpdatedExecutable(cmdExe, "/C", "echo relaunched > "+marker); err != nil {
		t.Fatalf("LaunchUpdatedExecutable failed: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(marker); err == nil && strings.Contains(string(raw), "relaunched") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("detached updated child did not produce marker file %s within timeout", marker)
}
