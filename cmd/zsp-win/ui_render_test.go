//go:build windows

package main

import (
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"github.com/zsancc/zsp/internal/clientcore"
	"github.com/zsancc/zsp/internal/protocol"
)

const swShowNoActivate = 4

func pumpWinMessages(duration time.Duration) {
	deadline := time.Now().Add(duration)
	var m MSG
	for time.Now().Before(deadline) {
		for {
			ret, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0, 1) // PM_REMOVE = 1
			if ret == 0 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
		time.Sleep(8 * time.Millisecond)
	}
}

func captureHwndPNG(t *testing.T, hwnd uintptr, outPath string) *image.RGBA {
	t.Helper()
	var wr RECT
	procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr)))
	w := int(wr.Right - wr.Left)
	h := int(wr.Bottom - wr.Top)
	if w <= 0 || h <= 0 {
		t.Fatalf("invalid window rect: %+v", wr)
	}

	var bmi BITMAPINFO
	bmi.BmiHeader.BiSize = uint32(unsafe.Sizeof(bmi.BmiHeader))
	bmi.BmiHeader.BiWidth = int32(w)
	bmi.BmiHeader.BiHeight = -int32(h) // top-down
	bmi.BmiHeader.BiPlanes = 1
	bmi.BmiHeader.BiBitCount = 32

	screenDC, _, _ := procGetDC.Call(0)
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	var bits unsafe.Pointer
	dib, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if screenDC != 0 {
		procReleaseDC.Call(0, screenDC)
	}
	if dib == 0 || bits == nil {
		procDeleteDC.Call(memDC)
		t.Fatalf("CreateDIBSection failed")
	}
	defer func() {
		procDeleteObject.Call(dib)
		procDeleteDC.Call(memDC)
	}()

	oldBmp, _, _ := procSelectObject.Call(memDC, dib)
	defer procSelectObject.Call(memDC, oldBmp)

	// PW_RENDERFULLCONTENT = 2 捕获完整 DWM + GDI+ + 子控件渲染画面
	ok, _, _ := procPrintWindow.Call(hwnd, memDC, 2)
	if ok == 0 {
		procPrintWindow.Call(hwnd, memDC, 0)
	}

	raw := unsafe.Slice((*byte)(bits), w*h*4)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	distinct := make(map[uint32]struct{}, 128)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			b := raw[off]
			g := raw[off+1]
			r := raw[off+2]
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
			distinct[(uint32(r)<<16)|(uint32(g)<<8)|uint32(b)] = struct{}{}
		}
	}
	if len(distinct) < 16 {
		t.Fatalf("rendered screenshot %s looks blank (only %d distinct colors)", outPath, len(distinct))
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", outPath, err)
	}
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create %s: %v", outPath, err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatalf("encode png %s: %v", outPath, err)
	}
	return img
}

func TestWin11ClientUIRender(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enablePerMonitorDPI()
	enableVisualStyles()
	initGdiplus()
	defer shutdownGdiplus()
	themePreviewActive = false
	syncThemeFromID("emerald")
	defer func() {
		themePreviewActive = false
		syncThemeFromID("emerald")
	}()

	outDir := os.Getenv("ZSP_UI_SCREENSHOT_DIR")
	if outDir == "" {
		outDir = t.TempDir()
	}

	snapMu.Lock()
	latestSnap = clientcore.StatusSnapshot{
		Authorized:       false,
		PrimaryServerURL: "https://panel.example.com",
	}
	snapMu.Unlock()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hwnd, icon := createMainAppWindow(hInst)
	if hwnd == 0 {
		t.Fatal("createMainAppWindow returned 0")
	}
	defer func() {
		quitting.Store(true)
		closeLogViewerIfOpen()
		if activeSettingsDlg != nil && activeSettingsDlg.hwnd != 0 {
			procDestroyWindow.Call(activeSettingsDlg.hwnd)
		}
		procDestroyWindow.Call(hwnd)
		removeSystemTray()
		if icon != 0 {
			procDestroyIcon.Call(icon)
		}
		// 排空 DestroyWindow 触发的 WM_QUIT，避免污染同线程后续测试的消息队列
		var msg MSG
		for {
			r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1)
			if r == 0 {
				break
			}
		}
	}()

	// 1. 渲染并截取未授权登录引导页（模拟客户端授权码输入框聚焦态）
	procShowWindow.Call(hwnd, swShowNoActivate)
	syncOnboardingVisibility()
	setControlText(edAuthCode, "vip-2026")
	procSetFocus.Call(edAuthCode)
	procInvalidateRect.Call(hwnd, 0, 0)
	procUpdateWindow.Call(hwnd)
	pumpWinMessages(90 * time.Millisecond)
	captureHwndPNG(t, hwnd, filepath.Join(outDir, "login.png"))

	// 2. 渲染并截取未连接 + 零节点 + 错误提示横幅态（核验空状态卡片与动态横幅排版无挤压）
	snapMu.Lock()
	latestSnap = clientcore.StatusSnapshot{
		Authorized:       true,
		Connected:        false,
		Mode:             "rule",
		UserName:         "demo",
		Group:            "me",
		ActiveMixedPort:  16888,
		ErrorText:        "当前分组 [me] 暂未分配可用代理节点，请在管理后台分组页绑定节点后点击重试",
		PrimaryServerURL: "https://panel.example.com",
	}
	snapMu.Unlock()
	syncOnboardingVisibility()
	procInvalidateRect.Call(hwnd, 0, 0)
	procUpdateWindow.Call(hwnd)
	pumpWinMessages(80 * time.Millisecond)
	captureHwndPNG(t, hwnd, filepath.Join(outDir, "dashboard_empty_alert.png"))

	// 2.5 渲染并截取「单节点已连接态」（精准对应用户日常 1 节点使用场景，核验黄金留白与配色协调度）
	snapMu.Lock()
	latestSnap = clientcore.StatusSnapshot{
		Authorized:       true,
		Connected:        true,
		Mode:             "rule",
		SelectedNode:     "us-node-mieru",
		UserName:         "demo",
		Group:            "me",
		ActiveUplink:     "以太网",
		UpRate:           18 * 1024,
		DownRate:         1420 * 1024,
		UpTotal:          57252249,
		DownTotal:        73400320,
		ActiveMixedPort:  16888,
		CoreVersion:      "v1.19.34",
		PrimaryServerURL: "https://panel.example.com",
		Nodes: []clientcore.NodeStatus{
			{Name: "us-node-mieru", Selected: true, DelayMS: 252, UpBytes: 57252249, DownBytes: 73400320},
		},
	}
	snapMu.Unlock()
	syncSystemTray(hwnd, latestSnap)
	procInvalidateRect.Call(hwnd, 0, 0)
	procUpdateWindow.Call(hwnd)
	pumpWinMessages(80 * time.Millisecond)
	captureHwndPNG(t, hwnd, filepath.Join(outDir, "dashboard_single_node.png"))

	// 2.6 渲染并截取「未连接待机态」
	snapMu.Lock()
	latestSnap.Connected = false
	latestSnap.UpRate = 0
	latestSnap.DownRate = 0
	snapMu.Unlock()
	syncSystemTray(hwnd, latestSnap)
	procInvalidateRect.Call(hwnd, 0, 0)
	procUpdateWindow.Call(hwnd)
	pumpWinMessages(80 * time.Millisecond)
	captureHwndPNG(t, hwnd, filepath.Join(outDir, "dashboard_disconnected.png"))

	// 3. 渲染并截取已授权 TUN 连接运行态主面板（含多节点延迟胶囊、流量仪表与配额条）
	snapMu.Lock()
	latestSnap = clientcore.StatusSnapshot{
		Authorized:       true,
		Connected:        true,
		Mode:             "rule",
		SelectedNode:     "香港 BGP 专线 · Mieru-UDP",
		UserName:         "林深",
		Group:            "主力高速",
		UpRate:           438 * 1024,
		DownRate:         19450 * 1024,
		UpTotal:          186 * 1024 * 1024,
		DownTotal:        1420 * 1024 * 1024,
		ActiveMixedPort:  16888,
		PrimaryServerURL: "https://panel.example.com",
		ManualServerURLs: []string{"https://bak1.example.com"},
		Nodes: []clientcore.NodeStatus{
			{Name: "香港 BGP 专线 · Mieru-UDP", Selected: true, DelayMS: 36, UpBytes: 142 * 1024 * 1024, DownBytes: 1180 * 1024 * 1024},
			{Name: "东京 CN2 GIA · VLESS-Reality", Selected: false, DelayMS: 68, UpBytes: 38 * 1024 * 1024, DownBytes: 218 * 1024 * 1024},
			{Name: "新加坡 高防直连 · Hysteria2", Selected: false, DelayMS: 215, UpBytes: 6 * 1024 * 1024, DownBytes: 22 * 1024 * 1024},
			{Name: "美西 圣何塞 · AnyTLS", Selected: false, DelayMS: 164, Testing: true},
			{Name: "欧洲 法兰克福备用 · Trojan", Selected: false, DelayMS: -1},
			{Name: "日本东京 · TUIC", Selected: false, DelayMS: 0},
		},
		Billing: &protocol.BillingSummary{
			UsedBytes:    68 * 1024 * 1024 * 1024,
			MonthlyQuota: 200 * 1024 * 1024 * 1024,
		},
		Prefs: clientcore.LocalPreferences{
			MixedPort:          16888,
			AllowLan:           true,
			TunStack:           "mixed",
			TunMTU:             1360,
			DNSMode:            "fake-ip",
			DisableQUIC:        true,
			ProxyDomains:       []string{"claude.ai", "anthropic.com", "github.com"},
			DirectDomains:      []string{"edu.cn", "bilibili.com"},
			RealIPDomains:      []string{"stun.l.google.com", "tailscale.com"},
			CustomYAMLOverride: "sniffer:\n  enable: true\n  parse-pure-ip: true\ntun:\n  auto-route: true",
		},
	}
	snapMu.Unlock()

	syncOnboardingVisibility()
	procInvalidateRect.Call(hwnd, 0, 0)
	procUpdateWindow.Call(hwnd)
	pumpWinMessages(80 * time.Millisecond)
	captureHwndPNG(t, hwnd, filepath.Join(outDir, "dashboard.png"))

	// 验证自由拉伸放大至 1140x760 宽屏后的自适应布局无错位
	scale := windowScale(hwnd)
	s := func(v int32) int32 { return int32(float64(v) * scale) }
	procMoveWindow.Call(hwnd, 80, 50, uintptr(s(1140)), uintptr(s(760)), 1)
	procUpdateWindow.Call(hwnd)
	pumpWinMessages(80 * time.Millisecond)
	captureHwndPNG(t, hwnd, filepath.Join(outDir, "dashboard_resized.png"))

	// 4. 渲染并截取左侧栏式设置窗口的全部四个分页
	openSettingsWindow(hwnd, nil)
	if activeSettingsDlg == nil || activeSettingsDlg.hwnd == 0 {
		t.Fatal("openSettingsWindow did not create dialog")
	}
	procSetFocus.Call(activeSettingsDlg.edServer)
	procInvalidateRect.Call(activeSettingsDlg.hwnd, 0, 0)
	procUpdateWindow.Call(activeSettingsDlg.hwnd)
	pumpWinMessages(80 * time.Millisecond)
	captureHwndPNG(t, activeSettingsDlg.hwnd, filepath.Join(outDir, "settings_tab0.png"))

	for tabIdx := 1; tabIdx <= 3; tabIdx++ {
		activeSettingsDlg.activeTab = tabIdx
		syncSettingsTabControls(activeSettingsDlg)
		procInvalidateRect.Call(activeSettingsDlg.hwnd, 0, 0)
		procUpdateWindow.Call(activeSettingsDlg.hwnd)
		pumpWinMessages(80 * time.Millisecond)
		captureHwndPNG(t, activeSettingsDlg.hwnd, filepath.Join(outDir, "settings_tab"+string(rune('0'+tabIdx))+".png"))
		if tabIdx == 2 {
			activeSettingsDlg.ruleSubTab = 3
			setControlText(activeSettingsDlg.edBypassCIDR, "203.0.113.10/32\r\n198.51.100.0/24")
			setControlText(activeSettingsDlg.edDirectProc, "easytier-core.exe\r\neasytier-gui.exe")
			syncSettingsTabControls(activeSettingsDlg)
			procInvalidateRect.Call(activeSettingsDlg.hwnd, 0, 0)
			procUpdateWindow.Call(activeSettingsDlg.hwnd)
			pumpWinMessages(80 * time.Millisecond)
			captureHwndPNG(t, activeSettingsDlg.hwnd, filepath.Join(outDir, "settings_tab2_bypass.png"))
			activeSettingsDlg.ruleSubTab = 0
		}
	}

	// 5. 渲染并截取独立「运行日志查看器」窗口（校验真实日志显示、级别过滤、搜索筛选及多 DPI 渲染）
	sampleLogPath := filepath.Join(t.TempDir(), "mihomo.log")
	sampleLogText := "" +
		"time=\"2026-12-08T21:03:48+08:00\" level=info msg=\"Start initial configuration in progress\"\n" +
		"time=\"2026-12-08T21:03:48+08:00\" level=info msg=\"TUN listening at: ZSP-TUN(198.18.0.1)\"\n" +
		"time=\"2026-12-08T21:03:51+08:00\" level=info msg=\"[TCP] 198.18.0.1:50120 --> challenges.cloudflare.com:443 match GeoSite(cloudflare) using PROXY[us-node-mieru-tcp]\"\n" +
		"time=\"2026-12-08T21:03:54+08:00\" level=warning msg=\"[UDP] dial PROXY 198.18.0.1:60811 --> www.example.org:443 error: QUIC blocked by local rule\"\n" +
		"time=\"2026-12-08T21:03:58+08:00\" level=error msg=\"[mieru] remote peer reset connection (EOF)\"\n" +
		"time=\"2026-12-08T21:04:01+08:00\" level=info msg=\"[TCP] 198.18.0.1:50208 --> api.github.com:443 match DomainSuffix(github.com) using PROXY[us-node-mieru-tcp]\"\n"
	if err := os.WriteFile(sampleLogPath, []byte(sampleLogText), 0o600); err != nil {
		t.Fatalf("write sample log: %v", err)
	}
	logViewerTestPathReady = sampleLogPath
	defer func() { logViewerTestPathReady = "" }()
	openLogViewerWindow(hwnd, nil)
	if activeLogViewer == nil || activeLogViewer.hwnd == 0 {
		t.Fatal("openLogViewerWindow did not create dialog")
	}
	if activeLogViewer.totalLines != 6 || activeLogViewer.matchLines != 6 {
		t.Fatalf("unexpected log viewer line counts: total=%d match=%d", activeLogViewer.totalLines, activeLogViewer.matchLines)
	}
	procInvalidateRect.Call(activeLogViewer.hwnd, 0, 0)
	procUpdateWindow.Call(activeLogViewer.hwnd)
	pumpWinMessages(90 * time.Millisecond)
	captureHwndPNG(t, activeLogViewer.hwnd, filepath.Join(outDir, "log_viewer.png"))

	// 验证点击 ERROR 过滤后仅保留错误行，再切回全部
	activeLogViewer.levelFilter = "error"
	activeLogViewer.reloadLog(true)
	if activeLogViewer.matchLines != 1 {
		t.Fatalf("expected 1 error line after levelFilter=error, got %d", activeLogViewer.matchLines)
	}
	activeLogViewer.levelFilter = ""
	activeLogViewer.keyword = "cloudflare"
	activeLogViewer.reloadLog(true)
	if activeLogViewer.matchLines != 1 {
		t.Fatalf("expected 1 cloudflare line after keyword filter, got %d", activeLogViewer.matchLines)
	}
	closeLogViewerIfOpen()

	// 6. 验证四态动态托盘图标跟随连接与模式实时切换，并输出 64x64 + 20x20 真实托盘图标对比图
	verifyAndRenderTrayIconsStrip(t, hwnd, filepath.Join(outDir, "tray_icons_strip.png"))
}

func verifyAndRenderTrayIconsStrip(t *testing.T, hwnd uintptr, outPath string) {
	t.Helper()
	ensureTrayIconsLoaded()
	states := []struct {
		snap clientcore.StatusSnapshot
		want trayVisualState
	}{
		{clientcore.StatusSnapshot{Connected: false, Connecting: false}, trayStateIdle},
		{clientcore.StatusSnapshot{Connecting: true}, trayStateConnecting},
		{clientcore.StatusSnapshot{Connected: true, Mode: "rule", SelectedNode: "HK-01"}, trayStateConnectedRule},
		{clientcore.StatusSnapshot{Connected: true, Mode: "global", SelectedNode: "HK-01"}, trayStateConnectedGlobal},
	}

	seenHandles := make(map[uintptr]bool)
	for _, tc := range states {
		syncSystemTray(hwnd, tc.snap)
		if currentTrayState != tc.want {
			t.Fatalf("expected tray state %d, got %d", tc.want, currentTrayState)
		}
		h := trayIcons[tc.want]
		if h == 0 {
			t.Fatalf("tray icon handle for state %d is 0", tc.want)
		}
		seenHandles[h] = true
	}
	if len(seenHandles) != 4 {
		t.Fatalf("expected 4 distinct HICON handles for 4 tray states, got %d", len(seenHandles))
	}

	// 在深浅双色任务栏模拟条上绘制 64x64 高清预览与 20x20 真实任务栏尺寸预览
	const w, h = 520, 150
	var bmi BITMAPINFO
	bmi.BmiHeader.BiSize = uint32(unsafe.Sizeof(bmi.BmiHeader))
	bmi.BmiHeader.BiWidth = w
	bmi.BmiHeader.BiHeight = -h
	bmi.BmiHeader.BiPlanes = 1
	bmi.BmiHeader.BiBitCount = 32

	screenDC, _, _ := procGetDC.Call(0)
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	var bits unsafe.Pointer
	dib, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if screenDC != 0 {
		procReleaseDC.Call(0, screenDC)
	}
	defer func() {
		procDeleteObject.Call(dib)
		procDeleteDC.Call(memDC)
	}()
	oldBmp, _, _ := procSelectObject.Call(memDC, dib)
	defer procSelectObject.Call(memDC, oldBmp)

	gp := newGPCanvas(memDC)
	gp.FillStrokeRoundRect(RECT{0, 0, w, 102}, 0, argb(255, 244, 246, 250), 0, 0)
	gp.FillStrokeRoundRect(RECT{0, 102, w, h}, 0, argb(255, 28, 33, 43), 0, 0) // Win11 深色任务栏底色对比
	gp.Close()

	const diNormal = 0x0003
	labels := []string{"未连接(灰)", "连接中(琥珀)", "绕过大陆(鲜红)", "全局代理(深红)"}
	for i := 0; i < 4; i++ {
		x0 := int32(28 + i*124)
		ic := trayIcons[i]
		procDrawIconEx.Call(memDC, uintptr(x0+16), 14, ic, 64, 64, 0, 0, diNormal)
		drawLabel(memDC, fontTiny, labels[i], RECT{x0 - 8, 80, x0 + 104, 100}, rgb(51, 65, 85), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		// 20x20 真实任务栏托盘尺寸（深色底 + 浅色小胶囊对比）
		procDrawIconEx.Call(memDC, uintptr(x0+22), 116, ic, 20, 20, 0, 0, diNormal)
		procDrawIconEx.Call(memDC, uintptr(x0+56), 114, ic, 24, 24, 0, 0, diNormal)
	}

	raw := unsafe.Slice((*byte)(bits), w*h*4)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			img.SetRGBA(x, y, color.RGBA{R: raw[off+2], G: raw[off+1], B: raw[off], A: 255})
		}
	}
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create %s: %v", outPath, err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatalf("encode %s: %v", outPath, err)
	}
}

// TestWin11MessagePumpNoHang 模拟真实阻塞式 GetMessageW 主循环与多协程并发系统调用抢占，
// 持续运行超过 Windows DWM 的 5 秒 Ghost Window（未响应）判定阈值，验证线程亲和锁死后零假死。
func TestWin11MessagePumpNoHang(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enablePerMonitorDPI()
	enableVisualStyles()
	initGdiplus()
	defer shutdownGdiplus()
	themePreviewActive = false
	syncThemeFromID("emerald")
	defer func() {
		themePreviewActive = false
		syncThemeFromID("emerald")
	}()

	quitting.Store(false)
	wasAuthed = false
	globalEngine = clientcore.NewEngine(t.TempDir())
	defer func() {
		globalEngine.Close()
		globalEngine = nil
	}()
	snapMu.Lock()
	latestSnap = globalEngine.Snapshot()
	snapMu.Unlock()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hwnd, icon := createMainAppWindow(hInst)
	if hwnd == 0 {
		t.Fatal("createMainAppWindow returned 0")
	}
	defer func() {
		if icon != 0 {
			procDestroyIcon.Call(icon)
		}
		var msg MSG
		for {
			r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1)
			if r == 0 {
				break
			}
		}
	}()

	creatorTID, _, _ := procGetCurrentThreadId.Call()
	wndTID, _, _ := procGetWindowThreadProcessId.Call(hwnd, 0)
	if creatorTID == 0 || creatorTID != wndTID {
		t.Fatalf("window thread mismatch right after creation: creator=%d window=%d", creatorTID, wndTID)
	}

	globalEngine.OnChange(func(snap clientcore.StatusSnapshot) {
		snapMu.Lock()
		latestSnap = snap
		snapMu.Unlock()
		if mainHwnd != 0 {
			procPostMessageW.Call(mainHwnd, WM_APP_SNAPSHOT, 0, 0)
		}
	})

	procShowWindow.Call(hwnd, SW_SHOWNORMAL)
	procUpdateWindow.Call(hwnd)
	syncOnboardingVisibility()
	procSetFocus.Call(edAuthCode)

	stopWorkers := make(chan struct{})
	var wg sync.WaitGroup
	var handledSnapshots atomic.Int64

	// 启动 16 个并发工作协程制造密集的调度抢占与阻塞系统调用，模拟真实运行时环境
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for {
				select {
				case <-stopWorkers:
					return
				default:
					_, _ = os.Stat(os.Args[0])
					if workerID == 0 {
						procPostMessageW.Call(hwnd, WM_APP_SNAPSHOT, 0, 0)
						procPostMessageW.Call(hwnd, WM_MOUSEMOVE, 0, uintptr((200<<16)|120))
					}
					time.Sleep(15 * time.Millisecond)
				}
			}
		}(i)
	}

	var hungDetected atomic.Bool
	go func() {
		// 持续监测 5.6 秒（超过 Windows 5 秒 Ghost Window "(未响应)" 阈值）
		deadline := time.Now().Add(5600 * time.Millisecond)
		for time.Now().Before(deadline) {
			hung, _, _ := procIsHungAppWindow.Call(hwnd)
			if hung != 0 {
				hungDetected.Store(true)
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		close(stopWorkers)
		quitting.Store(true)
		procPostMessageW.Call(hwnd, WM_CLOSE, 0, 0)
	}()

	var m MSG
	for {
		curTID, _, _ := procGetCurrentThreadId.Call()
		if curTID != creatorTID {
			t.Fatalf("UI goroutine migrated across OS threads! creator=%d current=%d", creatorTID, curTID)
		}
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		if m.Message == WM_APP_SNAPSHOT {
			handledSnapshots.Add(1)
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	wg.Wait()

	if hungDetected.Load() {
		t.Fatal("Windows DWM IsHungAppWindow detected UI hang (未响应)!")
	}
	if handledSnapshots.Load() < 20 {
		t.Fatalf("expected continuous WM_APP_SNAPSHOT processing, got only %d", handledSnapshots.Load())
	}
}

type textMetricW struct {
	Height           int32
	Ascent           int32
	Descent          int32
	InternalLeading  int32
	ExternalLeading  int32
	AveCharWidth     int32
	MaxCharWidth     int32
	Weight           int32
	Overhang         int32
	DigitizedAspectX int32
	DigitizedAspectY int32
	FirstChar        uint16
	LastChar         uint16
	DefaultChar      uint16
	BreakChar        uint16
	Italic           byte
	Underlined       byte
	StruckOut        byte
	PitchAndFamily   byte
	CharSet          byte
}

func measureFontPixelHeight(t *testing.T, hfont uintptr) int32 {
	t.Helper()
	if hfont == 0 {
		t.Fatal("hfont is 0")
	}
	procGetTextMetricsW := gdi32.NewProc("GetTextMetricsW")
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		t.Fatal("GetDC(0) returned 0")
	}
	defer procReleaseDC.Call(0, screenDC)

	oldF, _, _ := procSelectObject.Call(screenDC, hfont)
	defer procSelectObject.Call(screenDC, oldF)

	var tm textMetricW
	ok, _, _ := procGetTextMetricsW.Call(screenDC, uintptr(unsafe.Pointer(&tm)))
	if ok == 0 || tm.Height <= 0 {
		t.Fatalf("GetTextMetricsW failed: ok=%d height=%d", ok, tm.Height)
	}
	return tm.Height
}

func renderOffscreenFramePNG(t *testing.T, dpi uint32, snap clientcore.StatusSnapshot, outPath string) {
	t.Helper()
	w := scalePxForDPI(dpi, 860)
	h := scalePxForDPI(dpi, 610)

	var bmi BITMAPINFO
	bmi.BmiHeader.BiSize = uint32(unsafe.Sizeof(bmi.BmiHeader))
	bmi.BmiHeader.BiWidth = w
	bmi.BmiHeader.BiHeight = -h
	bmi.BmiHeader.BiPlanes = 1
	bmi.BmiHeader.BiBitCount = 32

	screenDC, _, _ := procGetDC.Call(0)
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	var bits unsafe.Pointer
	dib, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if screenDC != 0 {
		procReleaseDC.Call(0, screenDC)
	}
	if dib == 0 || bits == nil {
		procDeleteDC.Call(memDC)
		t.Fatal("CreateDIBSection failed")
	}
	defer func() {
		procDeleteObject.Call(dib)
		procDeleteDC.Call(memDC)
	}()
	oldBmp, _, _ := procSelectObject.Call(memDC, dib)
	defer procSelectObject.Call(memDC, oldBmp)

	renderMainFrame(memDC, w, h, dpi, snap)

	raw := unsafe.Slice((*byte)(bits), int(w*h*4))
	img := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	for y := 0; y < int(h); y++ {
		for x := 0; x < int(w); x++ {
			off := (y*int(w) + x) * 4
			img.SetRGBA(x, y, color.RGBA{R: raw[off+2], G: raw[off+1], B: raw[off], A: 255})
		}
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", outPath, err)
	}
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create %s: %v", outPath, err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatalf("encode %s: %v", outPath, err)
	}
}

// TestWin11DPIScalingAndRemoteDesktopTransition 针对远程桌面切换不同分辨率与缩放倍率（如 175% -> 125% -> 100% -> 200%）进行回归验证：
// 1. 校验窗口工作区边界收敛（防止高分屏切低分屏后窗口飘出屏幕或超出可视区）；
// 2. 校验主窗口与设置弹窗字体随 DPI 动态重建、子编辑框 WM_SETFONT 实时同步且连续切换 30 次零 GDI 句柄泄漏；
// 3. 模拟「先在 175% 高缩放启动、再远程切回 125% / 100% 缩放」真实复现场景并导出渲染图校验无字块重叠截断。
func TestWin11DPIScalingAndRemoteDesktopTransition(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// 1. 远程桌面分辨率突变时的工作区收敛算法校验
	workSmall := RECT{0, 0, 1280, 720}
	from4K := RECT{2200, 1100, 3520, 2075} // 原本在 4K 屏右下角 1320x975
	clamped := clampWindowRectToWorkArea(from4K, workSmall, 760, 560)
	if clamped.Left < workSmall.Left || clamped.Top < workSmall.Top || clamped.Right > workSmall.Right || clamped.Bottom > workSmall.Bottom {
		t.Fatalf("clamped window rect escaped work area: got %+v, work %+v", clamped, workSmall)
	}
	if clamped.Right-clamped.Left != 1280 || clamped.Bottom-clamped.Top != 720 {
		t.Fatalf("expected oversized window to shrink into 1280x720 work area, got %+v", clamped)
	}

	fromDisconnectedMon := RECT{-1600, -400, -720, 250}
	clampedPrimary := clampWindowRectToWorkArea(fromDisconnectedMon, RECT{0, 0, 1920, 1040}, 760, 560)
	if clampedPrimary.Left != 0 || clampedPrimary.Top != 0 || clampedPrimary.Right != 880 || clampedPrimary.Bottom != 650 {
		t.Fatalf("expected off-screen negative rect to snap cleanly to (0,0,880,650), got %+v", clampedPrimary)
	}

	enablePerMonitorDPI()
	enableVisualStyles()
	initGdiplus()
	defer shutdownGdiplus()
	themePreviewActive = false
	syncThemeFromID("emerald")
	defer func() {
		themePreviewActive = false
		syncThemeFromID("emerald")
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hwnd, icon := createMainAppWindow(hInst)
	if hwnd == 0 {
		t.Fatal("createMainAppWindow returned 0")
	}
	defer func() {
		quitting.Store(true)
		closeLogViewerIfOpen()
		if activeSettingsDlg != nil && activeSettingsDlg.hwnd != 0 {
			procDestroyWindow.Call(activeSettingsDlg.hwnd)
		}
		procDestroyWindow.Call(hwnd)
		removeSystemTray()
		if icon != 0 {
			procDestroyIcon.Call(icon)
		}
		var msg MSG
		for {
			r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1)
			if r == 0 {
				break
			}
		}
	}()

	openSettingsWindow(hwnd, nil)
	if activeSettingsDlg == nil || activeSettingsDlg.hwnd == 0 {
		t.Fatal("openSettingsWindow failed")
	}

	// 2. 验证各缩放档位（100% / 125% / 150% / 175% / 200%）下字体像素高度严格单调比例缩放，且子控件字体同步更新
	const wmGetFont = 0x0031
	dpis := []uint32{96, 120, 144, 168, 192}
	var prevHeroH, prevSetH int32
	for _, dpi := range dpis {
		ensureMainFonts(dpi)
		activeSettingsDlg.ensureFonts(dpi)

		heroH := measureFontPixelHeight(t, fontHeroBig)
		setH := measureFontPixelHeight(t, activeSettingsDlg.fontH2)
		if heroH <= prevHeroH || setH <= prevSetH {
			t.Fatalf("DPI %d font height did not scale monotonically: hero %d->%d, settings %d->%d", dpi, prevHeroH, heroH, prevSetH, setH)
		}
		prevHeroH = heroH
		prevSetH = setH

		gotEditFont, _, _ := procSendMessageW.Call(edAuthCode, wmGetFont, 0, 0)
		if gotEditFont != fontCode {
			t.Fatalf("DPI %d edAuthCode font handle not updated: got %#x want %#x", dpi, gotEditFont, fontCode)
		}
		gotSrvFont, _, _ := procSendMessageW.Call(activeSettingsDlg.edServer, wmGetFont, 0, 0)
		if gotSrvFont != activeSettingsDlg.fontBody {
			t.Fatalf("DPI %d settings edServer font handle not updated: got %#x want %#x", dpi, gotSrvFont, activeSettingsDlg.fontBody)
		}
	}

	// 3. 连续 120 次（累计创建 2160 个 HFONT）远程桌面高/低 DPI 往返切换，
	//    用 GetGuiResources 验证进程总 GDI 对象数收敛于系统固定字形缓存上限（< 40），零线性泄漏。
	procGetGuiResources := user32.NewProc("GetGuiResources")
	curProc := uintptr(windows.CurrentProcess())

	gdiBefore, _, _ := procGetGuiResources.Call(curProc, 0) // GR_GDIOBJECTS = 0
	for i := 0; i < 120; i++ {
		targetDPI := dpis[i%len(dpis)]
		ensureMainFonts(targetDPI)
		activeSettingsDlg.ensureFonts(targetDPI)
	}
	gdiAfter, _, _ := procGetGuiResources.Call(curProc, 0)
	if gdiBefore > 0 && int(gdiAfter)-int(gdiBefore) > 40 {
		t.Fatalf("detected unbounded GDI handle leak across 120 DPI transitions (2160 fonts): before=%d after=%d", gdiBefore, gdiAfter)
	}

	scrollY = 200
	mainFontDPI = 192
	suggested := RECT{60, 60, 60 + 880, 60 + 650} // 模拟从 192 DPI (200%) 远程切到 96 DPI (100%)
	procSendMessageW.Call(hwnd, WM_DPICHANGED, uintptr((96<<16)|96), uintptr(unsafe.Pointer(&suggested)))
	if scrollY != 100 {
		t.Fatalf("expected scrollY to scale proportionally 200 -> 100 on 192->96 DPI switch, got %d", scrollY)
	}
	var afterRect RECT
	procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&afterRect)))
	if afterRect.Right-afterRect.Left != 880 || afterRect.Bottom-afterRect.Top != 650 {
		t.Fatalf("expected WM_DPICHANGED to apply suggested 880x650 rect, got %+v", afterRect)
	}

	// 4. 精确复现用户反馈场景：先在 175% (168 DPI) 渲染，再远程切到 125% (120 DPI) 与 100% (96 DPI)，输出实测帧图
	outDir := os.Getenv("ZSP_UI_SCREENSHOT_DIR")
	if outDir == "" {
		outDir = t.TempDir()
	}
	rdpSnap := clientcore.StatusSnapshot{
		Authorized:       true,
		Connected:        true,
		Mode:             "rule",
		SelectedNode:     "us-node-mieru-tcp",
		UserName:         "demo",
		Group:            "me",
		ActiveUplink:     "以太网",
		DownRate:         14233, // 13.9 KB/s
		UpRate:           511,   // 511 B/s
		DownTotal:        229323571,
		UpTotal:          1004116377,
		ActiveMixedPort:  17890,
		CoreVersion:      "v1.19.34",
		PrimaryServerURL: "https://panel.example.com",
		Nodes: []clientcore.NodeStatus{
			{Name: "us-node-mieru", Selected: false, DelayMS: 252, DownBytes: 73400320, UpBytes: 57252249},
			{Name: "us-node-mieru-tcp", Selected: true, DelayMS: 225, DownBytes: 155923251, UpBytes: 946864128},
		},
	}
	renderOffscreenFramePNG(t, 168, rdpSnap, filepath.Join(outDir, "dpi_start_175.png"))
	renderOffscreenFramePNG(t, 120, rdpSnap, filepath.Join(outDir, "dpi_after_rdp_125.png"))
	renderOffscreenFramePNG(t, 96, rdpSnap, filepath.Join(outDir, "dpi_after_rdp_100.png"))
}

func renderIconCenterRGB(t *testing.T, hIcon uintptr) (r, g, b uint8) {
	t.Helper()
	const sz = 64
	var bmi BITMAPINFO
	bmi.BmiHeader.BiSize = uint32(unsafe.Sizeof(bmi.BmiHeader))
	bmi.BmiHeader.BiWidth = sz
	bmi.BmiHeader.BiHeight = -sz
	bmi.BmiHeader.BiPlanes = 1
	bmi.BmiHeader.BiBitCount = 32

	screenDC, _, _ := procGetDC.Call(0)
	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	var bits unsafe.Pointer
	dib, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if screenDC != 0 {
		procReleaseDC.Call(0, screenDC)
	}
	defer func() {
		procDeleteObject.Call(dib)
		procDeleteDC.Call(memDC)
	}()
	oldBmp, _, _ := procSelectObject.Call(memDC, dib)
	defer procSelectObject.Call(memDC, oldBmp)

	const diNormal = 0x0003
	procDrawIconEx.Call(memDC, 0, 0, hIcon, sz, sz, 0, 0, diNormal)
	raw := unsafe.Slice((*byte)(bits), sz*sz*4)
	// 取左上象限内部（避开中间白色 Z 笔画与右下角状态点）的图标背景主色
	off := (12*sz + 12) * 4
	return raw[off+2], raw[off+1], raw[off]
}

// TestWin11ThemesAndFixedTrayIndependence 验证：
// 1. 全部 5 套内置颜色主题均能正常渲染并导出实帧供视觉核验；
// 2. 设置弹窗内点击主题色卡实时预览生效，未保存直接取消/关闭时完整回滚原主题；
// 3. 无论切换至哪套软件内部主题，系统托盘图标颜色始终固定：开启为红色，未开启为灰色，互不耦合。
func TestWin11ThemesAndFixedTrayIndependence(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enablePerMonitorDPI()
	enableVisualStyles()
	initGdiplus()
	defer shutdownGdiplus()

	themePreviewActive = false
	syncThemeFromID("emerald")
	defer func() {
		themePreviewActive = false
		syncThemeFromID("emerald")
	}()

	outDir := os.Getenv("ZSP_UI_SCREENSHOT_DIR")
	if outDir == "" {
		outDir = t.TempDir()
	}

	baseSnap := clientcore.StatusSnapshot{
		Authorized:       true,
		Connected:        true,
		Mode:             "rule",
		SelectedNode:     "香港 BGP 专线 · Mieru-TCP",
		UserName:         "demo",
		Group:            "主力高速",
		ActiveUplink:     "以太网",
		UpRate:           438 * 1024,
		DownRate:         19450 * 1024,
		UpTotal:          186 * 1024 * 1024,
		DownTotal:        1420 * 1024 * 1024,
		ActiveMixedPort:  16888,
		CoreVersion:      "v1.19.34",
		PrimaryServerURL: "https://panel.example.com",
		Nodes: []clientcore.NodeStatus{
			{Name: "香港 BGP 专线 · Mieru-TCP", Selected: true, DelayMS: 36, UpBytes: 142 * 1024 * 1024, DownBytes: 1180 * 1024 * 1024},
			{Name: "东京 CN2 GIA · VLESS-Reality", Selected: false, DelayMS: 68, UpBytes: 38 * 1024 * 1024, DownBytes: 218 * 1024 * 1024},
			{Name: "美西节点 · Mieru-TCP", Selected: false, DelayMS: 225, UpBytes: 6 * 1024 * 1024, DownBytes: 22 * 1024 * 1024},
		},
	}

	snapMu.Lock()
	latestSnap = baseSnap
	snapMu.Unlock()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hwnd, icon := createMainAppWindow(hInst)
	if hwnd == 0 {
		t.Fatal("createMainAppWindow returned 0")
	}
	defer func() {
		quitting.Store(true)
		closeLogViewerIfOpen()
		if activeSettingsDlg != nil && activeSettingsDlg.hwnd != 0 {
			procDestroyWindow.Call(activeSettingsDlg.hwnd)
		}
		procDestroyWindow.Call(hwnd)
		removeSystemTray()
		if icon != 0 {
			procDestroyIcon.Call(icon)
		}
		var msg MSG
		for {
			r, _, _ := procPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1)
			if r == 0 {
				break
			}
		}
	}()

	ensureTrayIconsLoaded()
	origIdleIcon := trayIcons[trayStateIdle]
	origRuleIcon := trayIcons[trayStateConnectedRule]
	origGlobalIcon := trayIcons[trayStateConnectedGlobal]

	// 1. 验证托盘图标基础色值：未连接为中性灰，已连接（分流/全局）均为高醒目红色
	ir, ig, ib := renderIconCenterRGB(t, origIdleIcon)
	if absDiffU8(ir, ig) > 35 || absDiffU8(ig, ib) > 45 || ir > 180 {
		t.Fatalf("expected idle tray icon to be slate gray, got RGB(%d,%d,%d)", ir, ig, ib)
	}
	rr, rg, rb := renderIconCenterRGB(t, origRuleIcon)
	if rr < 200 || int(rr)-int(rg) < 80 || int(rr)-int(rb) < 80 {
		t.Fatalf("expected connected-rule tray icon to be bright red, got RGB(%d,%d,%d)", rr, rg, rb)
	}
	gr, gg, gb := renderIconCenterRGB(t, origGlobalIcon)
	if gr < 170 || int(gr)-int(gg) < 90 || int(gr)-int(gb) < 70 {
		t.Fatalf("expected connected-global tray icon to be deep crimson red, got RGB(%d,%d,%d)", gr, gg, gb)
	}

	// 2. 逐一渲染 5 套内置主题主面板，并断言系统托盘图标句柄与红/灰视觉状态完全独立不变
	if len(builtinThemes) < 5 {
		t.Fatalf("expected at least 5 built-in themes, got %d", len(builtinThemes))
	}
	for _, item := range builtinThemes {
		syncThemeFromID(item.ID)
		s := baseSnap
		s.Prefs.Theme = item.ID
		renderOffscreenFramePNG(t, 120, s, filepath.Join(outDir, "dashboard_theme_"+item.ID+".png"))

		syncSystemTray(hwnd, s)
		if trayIcons[trayStateIdle] != origIdleIcon || trayIcons[trayStateConnectedRule] != origRuleIcon || trayIcons[trayStateConnectedGlobal] != origGlobalIcon {
			t.Fatalf("tray icon handles changed when switching theme to %s", item.ID)
		}
	}

	// 3. 验证设置弹窗主题色卡实时预览与“取消不保存”自动回滚
	syncThemeFromID("emerald")
	snapMu.Lock()
	latestSnap.Prefs.Theme = "emerald"
	snapMu.Unlock()

	openSettingsWindow(hwnd, nil)
	if activeSettingsDlg == nil || activeSettingsDlg.hwnd == 0 {
		t.Fatal("openSettingsWindow failed")
	}
	pumpWinMessages(60 * time.Millisecond)
	captureHwndPNG(t, activeSettingsDlg.hwnd, filepath.Join(outDir, "settings_theme_emerald.png"))

	// 点击暗夜墨玉主题色卡，实时预览生效
	handleSettingsZoneClick(activeSettingsDlg, hitZone{id: "theme", arg: "obsidian"})
	if activeThemeID != "obsidian" || activeSettingsDlg.themeID != "obsidian" {
		t.Fatalf("expected live preview obsidian, got active=%q dlg=%q", activeThemeID, activeSettingsDlg.themeID)
	}
	procInvalidateRect.Call(activeSettingsDlg.hwnd, 0, 1)
	procUpdateWindow.Call(activeSettingsDlg.hwnd)
	pumpWinMessages(80 * time.Millisecond)
	captureHwndPNG(t, activeSettingsDlg.hwnd, filepath.Join(outDir, "settings_theme_obsidian.png"))

	// 同时截取暗色主题下的运行日志查看器
	sampleLogPath := filepath.Join(t.TempDir(), "mihomo.log")
	_ = os.WriteFile(sampleLogPath, []byte("time=\"2026-12-09T10:20:01+08:00\" level=info msg=\"TUN listening at: ZSP-TUN(198.18.0.1)\"\ntime=\"2026-12-09T10:20:05+08:00\" level=warning msg=\"[UDP] QUIC blocked\"\n"), 0o600)
	logViewerTestPathReady = sampleLogPath
	defer func() { logViewerTestPathReady = "" }()
	openLogViewerWindow(hwnd, nil)
	if activeLogViewer != nil && activeLogViewer.hwnd != 0 {
		procInvalidateRect.Call(activeLogViewer.hwnd, 0, 1)
		procUpdateWindow.Call(activeLogViewer.hwnd)
		pumpWinMessages(80 * time.Millisecond)
		captureHwndPNG(t, activeLogViewer.hwnd, filepath.Join(outDir, "log_viewer_obsidian.png"))
		closeLogViewerIfOpen()
	}

	// 不保存直接点击取消关闭设置窗口：必须回滚回原本的 emerald 主题
	handleSettingsZoneClick(activeSettingsDlg, hitZone{id: "cancel"})
	pumpWinMessages(60 * time.Millisecond)
	if activeThemeID != "emerald" || themePreviewActive {
		t.Fatalf("expected theme rollback to emerald after cancel, got active=%q preview=%v", activeThemeID, themePreviewActive)
	}
}

func absDiffU8(a, b uint8) int {
	if a >= b {
		return int(a - b)
	}
	return int(b - a)
}
