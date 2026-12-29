//go:build windows

package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"gopkg.in/yaml.v3"
	"github.com/zsancc/zsp/internal/clientcore"
	"github.com/zsancc/zsp/internal/configmerge"
)

type settingsDialog struct {
	hwnd   uintptr
	engine *clientcore.Engine
	icon   uintptr

	fontH2    uintptr
	fontBold  uintptr
	fontBody  uintptr
	fontSmall uintptr
	fontTiny   uintptr
	fontMono   uintptr
	fontDPI    uint32
	pendingDPI uint32

	activeTab  int // 0=服务与常规, 1=TUN与DNS, 2=分流与YAML, 3=会话与维护
	ruleSubTab int // 0=强制代理, 1=强制直连, 2=真实IP, 3=绕过TUN与进程, 4=自定义YAML

	authorized bool
	userName   string
	groupName  string
	dataDir    string

	edServer     uintptr
	edBackups    uintptr
	edMixedPort  uintptr
	edTunMTU     uintptr
	edProxyDom   uintptr
	edDirectDom  uintptr
	edRealIPDom  uintptr
	edBypassCIDR uintptr
	edDirectProc uintptr
	edCustomYAML uintptr

	allowLan    bool
	tunStack    string
	dnsMode     string
	disableQUIC   bool
	autoStart     bool
	origAutoStart bool
	themeID       string
	origThemeID string
	saved       bool

	zones     []hitZone
	hoverZone string
}

type settingsLayout struct {
	sidebarW int32
	footTop  int32
	cLeft    int32
	cRight   int32

	// Tab 0: 服务与常规
	t0Card1, t0Card2, t0Card3 RECT
	srvBox, bakBox, portBox   RECT
	swAllowLan, swAutoStart   RECT

	// Tab 1: TUN 与 DNS
	t1Card1, t1Card2     RECT
	stackTrack, dnsTrack RECT
	mtuBox               RECT
	swNoQUIC             RECT

	// Tab 2: 分流与 YAML
	t2Card        RECT
	ruleSubBar    RECT
	ruleEditBox   RECT
	bypassCidrBox RECT
	directProcBox RECT

	// Tab 3: 会话与维护
	t3InfoCard                       RECT
	btnViewLogs, btnOpenDir          RECT
	btnSyncNow, btnResetStats        RECT
	btnLogout                        RECT

	// Footer
	btnReset, btnCancel, btnSave RECT
}

var activeSettingsDlg *settingsDialog
var settingsClassRegistered bool

func computeSettingsLayout(w, h int32, s func(int32) int32) settingsLayout {
	var L settingsLayout
	L.sidebarW = s(176)
	L.footTop = h - s(58)
	L.cLeft = L.sidebarW + s(28)
	L.cRight = min(w-s(28), L.cLeft+s(760))
	if L.cRight < L.cLeft+s(360) {
		L.cRight = w - s(24)
	}

	// Tab 0
	L.t0Card1 = RECT{L.cLeft, s(76), L.cRight, s(198)}
	L.srvBox = RECT{L.cLeft + s(116), s(94), L.cRight - s(18), s(130)}
	L.bakBox = RECT{L.cLeft + s(116), s(142), L.cRight - s(18), s(178)}

	L.t0Card2 = RECT{L.cLeft, s(212), L.cRight, s(358)}
	L.portBox = RECT{L.cRight - s(122), s(226), L.cRight - s(18), s(260)}
	L.swAllowLan = RECT{L.cRight - s(64), s(278), L.cRight - s(20), s(302)}
	L.swAutoStart = RECT{L.cRight - s(64), s(320), L.cRight - s(20), s(344)}
	L.t0Card3 = RECT{L.cLeft, s(372), L.cRight, s(476)}

	// Tab 1
	L.t1Card1 = RECT{L.cLeft, s(76), L.cRight, s(204)}
	L.stackTrack = RECT{L.cLeft + s(116), s(94), L.cRight - s(18), s(130)}
	L.mtuBox = RECT{L.cLeft + s(116), s(148), L.cLeft + s(216), s(182)}

	L.t1Card2 = RECT{L.cLeft, s(218), L.cRight, s(368)}
	L.dnsTrack = RECT{L.cLeft + s(116), s(236), L.cRight - s(18), s(272)}
	L.swNoQUIC = RECT{L.cRight - s(64), s(306), L.cRight - s(20), s(330)}

	// Tab 2
	L.t2Card = RECT{L.cLeft, s(76), L.cRight, max(s(260), L.footTop-s(18))}
	L.ruleSubBar = RECT{L.t2Card.Left + s(16), L.t2Card.Top + s(14), L.t2Card.Right - s(16), L.t2Card.Top + s(48)}
	L.ruleEditBox = RECT{L.t2Card.Left + s(16), L.t2Card.Top + s(82), L.t2Card.Right - s(16), max(L.t2Card.Top+s(150), L.t2Card.Bottom-s(16))}
	availTop := L.ruleSubBar.Bottom + s(10)
	availBot := max(availTop+s(180), L.t2Card.Bottom-s(16))
	lblH := s(22)
	gap := s(12)
	boxH := max(s(64), (availBot-availTop-lblH*2-gap)/2)
	L.bypassCidrBox = RECT{L.t2Card.Left + s(16), availTop + lblH, L.t2Card.Right - s(16), availTop + lblH + boxH}
	L.directProcBox = RECT{L.t2Card.Left + s(16), L.bypassCidrBox.Bottom + gap + lblH, L.t2Card.Right - s(16), availBot}

	// Tab 3（三列自适应按钮网格，宽窄窗口均不挤压）
	L.t3InfoCard = RECT{L.cLeft, s(76), L.cRight, s(218)}
	t3Gap := s(10)
	t3BtnW := min(s(176), max(s(128), (L.cRight-L.cLeft-t3Gap*2)/3))
	L.btnViewLogs = RECT{L.cLeft, s(236), L.cLeft + t3BtnW, s(272)}
	L.btnOpenDir = RECT{L.btnViewLogs.Right + t3Gap, s(236), L.btnViewLogs.Right + t3Gap + t3BtnW, s(272)}
	L.btnSyncNow = RECT{L.btnOpenDir.Right + t3Gap, s(236), L.btnOpenDir.Right + t3Gap + t3BtnW, s(272)}
	L.btnResetStats = RECT{L.cLeft, s(284), L.cLeft + t3BtnW, s(320)}
	L.btnLogout = RECT{L.btnResetStats.Right + t3Gap, s(284), L.btnResetStats.Right + t3Gap + t3BtnW, s(320)}

	// Footer
	L.btnReset = RECT{s(18), L.footTop + s(11), s(142), L.footTop + s(47)}
	L.btnCancel = RECT{w - s(232), L.footTop + s(11), w - s(142), L.footTop + s(47)}
	L.btnSave = RECT{w - s(134), L.footTop + s(11), w - s(18), L.footTop + s(47)}
	return L
}

// ensureFonts 在设置窗口创建、跨缩放显示器拖动或远程桌面 DPI 改变时动态重建字体集并刷新全部子编辑框字体。
func (d *settingsDialog) ensureFonts(dpi uint32) {
	if d == nil {
		return
	}
	if dpi < 96 {
		dpi = 96
	}
	if d.fontDPI == dpi && d.fontH2 != 0 {
		return
	}
	oldFonts := []uintptr{d.fontH2, d.fontBold, d.fontBody, d.fontSmall, d.fontTiny, d.fontMono}
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }

	d.fontH2 = createUIFont(s(19), 700, "Microsoft YaHei UI")
	d.fontBold = createUIFont(s(13), 600, "Microsoft YaHei UI")
	d.fontBody = createUIFont(s(13), 400, "Microsoft YaHei UI")
	d.fontSmall = createUIFont(s(12), 400, "Microsoft YaHei UI")
	d.fontTiny = createUIFont(s(11), 600, "Microsoft YaHei UI")
	d.fontMono = createUIFont(s(12), 400, "Consolas")
	d.fontDPI = dpi

	for _, ed := range []uintptr{d.edServer, d.edBackups, d.edMixedPort, d.edTunMTU, d.edProxyDom, d.edDirectDom, d.edRealIPDom, d.edDirectProc} {
		if ed != 0 && d.fontBody != 0 {
			procSendMessageW.Call(ed, WM_SETFONT, d.fontBody, 0)
		}
	}
	for _, ed := range []uintptr{d.edBypassCIDR, d.edCustomYAML} {
		if ed != 0 && d.fontMono != 0 {
			procSendMessageW.Call(ed, WM_SETFONT, d.fontMono, 0)
		}
	}
	for _, f := range oldFonts {
		if f != 0 {
			procDeleteObject.Call(f)
		}
	}
}

func openSettingsWindow(parentHwnd uintptr, engine *clientcore.Engine) {
	if activeSettingsDlg != nil && activeSettingsDlg.hwnd != 0 {
		procShowWindow.Call(activeSettingsDlg.hwnd, SW_RESTORE)
		dpi := windowDPI(activeSettingsDlg.hwnd)
		activeSettingsDlg.ensureFonts(dpi)
		s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
		ensureWindowOnScreen(activeSettingsDlg.hwnd, s(680), s(540))
		layoutSettingsControls(activeSettingsDlg)
		procSetForegroundWindow.Call(activeSettingsDlg.hwnd)
		procInvalidateRect.Call(activeSettingsDlg.hwnd, 0, 0)
		return
	}

	initSharedBrushes()
	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName := utf16Ptr("ZspSettingsWnd")
	icon := createBrandAppIcon()
	if !settingsClassRegistered {
		cursor, _, _ := procLoadCursorW.Call(0, IDC_ARROW)
		wcx := WNDCLASSEXW{
			Size:       uint32(unsafe.Sizeof(WNDCLASSEXW{})),
			WndProc:    syscall.NewCallback(settingsWndProc),
			Instance:   hInst,
			Icon:       icon,
			Cursor:     cursor,
			Background: brushCanvas,
			ClassName:  clsName,
			IconSm:     icon,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcx)))
		settingsClassRegistered = true
	}

	initDPI := windowDPI(parentHwnd)
	sInit := func(v int32) int32 { return scalePxForDPI(initDPI, v) }
	winW, winH := sInit(800), sInit(606)
	wx, wy := centerWindowRect(parentHwnd, winW, winH)

	// 启用 WS_OVERLAPPEDWINDOW 支持自由拖拽缩放与最大化
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(utf16Ptr("ZSP · 服务与网络设置"))),
		WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
		uintptr(wx), uintptr(wy), uintptr(winW), uintptr(winH),
		parentHwnd, 0, hInst, 0,
	)
	if hwnd == 0 {
		if icon != 0 {
			procDestroyIcon.Call(icon)
		}
		return
	}
	th := currentTheme()
	applyWin11WindowTheme(hwnd, th.CaptionRGB, th.CaptionTextRGB, th.IsDark)
	if icon != 0 {
		procSendMessageW.Call(hwnd, WM_SETICON, ICON_SMALL, icon)
		procSendMessageW.Call(hwnd, WM_SETICON, ICON_BIG, icon)
	}

	actualDPI := windowDPI(hwnd)
	if actualDPI != initDPI {
		winW, winH = scalePxForDPI(actualDPI, 800), scalePxForDPI(actualDPI, 606)
		wx, wy = centerWindowRect(parentHwnd, winW, winH)
		procMoveWindow.Call(hwnd, uintptr(wx), uintptr(wy), uintptr(winW), uintptr(winH), 1)
	}

	dlg := &settingsDialog{
		hwnd:   hwnd,
		engine: engine,
		icon:   icon,
	}
	dlg.ensureFonts(actualDPI)
	activeSettingsDlg = dlg

	var snap clientcore.StatusSnapshot
	if engine != nil {
		snap = engine.Snapshot()
		dlg.dataDir = engine.Paths().RootDir
	} else {
		snapMu.Lock()
		snap = latestSnap
		snapMu.Unlock()
		dlg.dataDir = clientcore.DefaultDataDir()
	}
	prefs := snap.Prefs
	dlg.authorized = snap.Authorized
	dlg.userName = snap.UserName
	dlg.groupName = snap.Group
	dlg.allowLan = prefs.AllowLan
	dlg.tunStack = prefs.TunStack
	dlg.dnsMode = prefs.DNSMode
	dlg.disableQUIC = prefs.DisableQUIC
	dlg.autoStart = isAutoStartEnabled()
	dlg.origAutoStart = dlg.autoStart
	dlg.origThemeID = normalizeThemeID(prefs.Theme)
	dlg.themeID = dlg.origThemeID
	themePreviewActive = true
	syncThemeFromID(dlg.themeID)

	mkEdit := func(val, placeholder string, multi, mono bool) uintptr {
		style := uintptr(WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL)
		if multi {
			style = uintptr(WS_CHILD | WS_TABSTOP | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN)
		}
		c, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(utf16Ptr("EDIT"))), uintptr(unsafe.Pointer(utf16Ptr(val))),
			style, 0, 0, 80, 20, hwnd, 0, hInst, 0)
		f := dlg.fontBody
		if mono {
			f = dlg.fontMono
		}
		procSendMessageW.Call(c, WM_SETFONT, f, 1)
		if !multi && placeholder != "" {
			setEditCueBanner(c, placeholder)
		}
		return c
	}

	srvURL := strings.TrimSpace(snap.PrimaryServerURL)
	if srvURL == "" {
		srvURL = strings.TrimSpace(clientcore.DefaultServerURL)
	}
	dlg.edServer = mkEdit(srvURL, "https://panel.example.com", false, false)
	dlg.edBackups = mkEdit(strings.Join(snap.ManualServerURLs, ", "), "多个备用地址用逗号分隔，留空自动下发", false, false)

	mixedPort := prefs.MixedPort
	if mixedPort <= 0 || mixedPort > 65535 {
		mixedPort = clientcore.DefaultMixedPort
	}
	dlg.edMixedPort = mkEdit(strconv.Itoa(mixedPort), strconv.Itoa(clientcore.DefaultMixedPort), false, false)

	mtuStr := "0"
	if prefs.TunMTU > 0 {
		mtuStr = strconv.Itoa(prefs.TunMTU)
	}
	dlg.edTunMTU = mkEdit(mtuStr, "0", false, false)

	dlg.edProxyDom = mkEdit(strings.Join(prefs.ProxyDomains, "\r\n"), "", true, false)
	dlg.edDirectDom = mkEdit(strings.Join(prefs.DirectDomains, "\r\n"), "", true, false)
	dlg.edRealIPDom = mkEdit(strings.Join(prefs.RealIPDomains, "\r\n"), "", true, false)
	dlg.edBypassCIDR = mkEdit(strings.Join(prefs.BypassCIDRs, "\r\n"), "", true, true)
	dlg.edDirectProc = mkEdit(strings.Join(prefs.DirectProcesses, "\r\n"), "", true, false)
	dlg.edCustomYAML = mkEdit(strings.ReplaceAll(prefs.CustomYAMLOverride, "\n", "\r\n"), "", true, true)

	layoutSettingsControls(dlg)
	syncSettingsTabControls(dlg)
	procShowWindow.Call(hwnd, SW_SHOWNORMAL)
	procUpdateWindow.Call(hwnd)
}

func layoutSettingsControls(d *settingsDialog) {
	if d == nil || d.hwnd == 0 {
		return
	}
	dpi := windowDPI(d.hwnd)
	d.ensureFonts(dpi)
	var rc RECT
	procGetClientRect.Call(d.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if w <= 0 || h <= 0 {
		return
	}
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	L := computeSettingsLayout(w, h, s)

	placeSingle := func(ed uintptr, box RECT) {
		if ed == 0 {
			return
		}
		bh := box.Bottom - box.Top
		eh := s(19)
		top := box.Top + max(s(4), (bh-eh)/2)
		procMoveWindow.Call(ed, uintptr(box.Left+s(11)), uintptr(top), uintptr(max(s(20), box.Right-box.Left-s(22))), uintptr(eh), 1)
	}
	placeMulti := func(ed uintptr, box RECT) {
		if ed == 0 {
			return
		}
		procMoveWindow.Call(ed, uintptr(box.Left+s(12)), uintptr(box.Top+s(10)), uintptr(max(s(20), box.Right-box.Left-s(24))), uintptr(max(s(20), box.Bottom-box.Top-s(20))), 1)
	}

	placeSingle(d.edServer, L.srvBox)
	placeSingle(d.edBackups, L.bakBox)
	placeSingle(d.edMixedPort, L.portBox)
	placeSingle(d.edTunMTU, L.mtuBox)
	placeMulti(d.edProxyDom, L.ruleEditBox)
	placeMulti(d.edDirectDom, L.ruleEditBox)
	placeMulti(d.edRealIPDom, L.ruleEditBox)
	placeMulti(d.edBypassCIDR, L.bypassCidrBox)
	placeMulti(d.edDirectProc, L.directProcBox)
	placeMulti(d.edCustomYAML, L.ruleEditBox)
}

func syncSettingsTabControls(d *settingsDialog) {
	if d == nil {
		return
	}
	setVis := func(ed uintptr, vis bool) {
		if ed == 0 {
			return
		}
		if vis {
			procShowWindow.Call(ed, SW_SHOW)
		} else {
			procShowWindow.Call(ed, SW_HIDE)
		}
	}
	setVis(d.edServer, d.activeTab == 0)
	setVis(d.edBackups, d.activeTab == 0)
	setVis(d.edMixedPort, d.activeTab == 0)
	setVis(d.edTunMTU, d.activeTab == 1)
	setVis(d.edProxyDom, d.activeTab == 2 && d.ruleSubTab == 0)
	setVis(d.edDirectDom, d.activeTab == 2 && d.ruleSubTab == 1)
	setVis(d.edRealIPDom, d.activeTab == 2 && d.ruleSubTab == 2)
	setVis(d.edBypassCIDR, d.activeTab == 2 && d.ruleSubTab == 3)
	setVis(d.edDirectProc, d.activeTab == 2 && d.ruleSubTab == 3)
	setVis(d.edCustomYAML, d.activeTab == 2 && d.ruleSubTab == 4)
}

func settingsWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	d := activeSettingsDlg
	switch msg {
	case WM_ERASEBKGND:
		return 1

	case WM_GETMINMAXINFO:
		if lParam != 0 {
			var dpi uint32
			if d != nil && d.hwnd == hwnd && d.pendingDPI >= 96 {
				dpi = d.pendingDPI
			} else {
				dpi = windowDPI(hwnd)
			}
			s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
			setMinTrackSize(lParam, s(680), s(540))
			return 0
		}

	case WM_DPICHANGED:
		newDPI := uint32(wParam & 0xffff)
		if newDPI < 96 {
			newDPI = windowDPI(hwnd)
		}
		if d != nil && d.hwnd == hwnd {
			d.ensureFonts(newDPI)
		}
		s := func(v int32) int32 { return scalePxForDPI(newDPI, v) }
		if lParam != 0 {
			if d != nil && d.hwnd == hwnd {
				d.pendingDPI = newDPI
			}
			applySuggestedDPIRect(hwnd, lParam, s(680), s(540))
			if d != nil && d.hwnd == hwnd {
				d.pendingDPI = 0
			}
		}
		if d != nil && d.hwnd == hwnd {
			layoutSettingsControls(d)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_DISPLAYCHANGE:
		dpi := windowDPI(hwnd)
		if d != nil && d.hwnd == hwnd {
			d.ensureFonts(dpi)
		}
		s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
		ensureWindowOnScreen(hwnd, s(680), s(540))
		if d != nil && d.hwnd == hwnd {
			layoutSettingsControls(d)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_SIZE:
		if d != nil && d.hwnd == hwnd {
			layoutSettingsControls(d)
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case WM_CTLCOLOREDIT:
		initSharedBrushes()
		th := currentTheme()
		procSetTextColor.Call(wParam, th.InputTextRGB)
		focus, _, _ := procGetFocus.Call()
		if focus != 0 && focus == lParam {
			procSetBkColor.Call(wParam, th.InputFocusRGB)
			return brushInputFocus
		}
		procSetBkColor.Call(wParam, th.InputIdleRGB)
		return brushInputIdle

	case WM_SETCURSOR:
		if d != nil && wParam == hwnd && (lParam&0xffff) == HTCLIENT && d.hoverZone != "" {
			curID := uintptr(IDC_HAND)
			if strings.HasPrefix(d.hoverZone, "focus:") {
				curID = IDC_IBEAM
			}
			cur, _, _ := procLoadCursorW.Call(0, curID)
			procSetCursor.Call(cur)
			return 1
		}

	case WM_MOUSEMOVE:
		if d != nil && d.hwnd == hwnd {
			x := int32(int16(lParam & 0xffff))
			y := int32(int16((lParam >> 16) & 0xffff))
			found := ""
			for _, z := range d.zones {
				if z.rect.Contains(x, y) {
					found = z.id + ":" + z.arg
					break
				}
			}
			if found != d.hoverZone {
				d.hoverZone = found
				procInvalidateRect.Call(hwnd, 0, 0)
			}
		}
		return 0

	case WM_LBUTTONUP:
		if d != nil && d.hwnd == hwnd {
			x := int32(int16(lParam & 0xffff))
			y := int32(int16((lParam >> 16) & 0xffff))
			for _, z := range d.zones {
				if z.rect.Contains(x, y) {
					handleSettingsZoneClick(d, z)
					return 0
				}
			}
		}
		return 0

	case WM_COMMAND:
		notifyCode := int((wParam >> 16) & 0xffff)
		if lParam != 0 && (notifyCode == EN_SETFOCUS || notifyCode == EN_KILLFOCUS) {
			procInvalidateRect.Call(lParam, 0, 1)
			procInvalidateRect.Call(hwnd, 0, 0)
			return 0
		}
		return 0

	case WM_PAINT:
		if d != nil && d.hwnd == hwnd {
			paintSettingsWindow(d)
			return 0
		}

	case WM_DESTROY:
		if d != nil && d.hwnd == hwnd {
			wasSaved := d.saved
			origTheme := d.origThemeID
			for _, f := range []uintptr{d.fontH2, d.fontBold, d.fontBody, d.fontSmall, d.fontTiny, d.fontMono} {
				if f != 0 {
					procDeleteObject.Call(f)
				}
			}
			if d.icon != 0 {
				procDestroyIcon.Call(d.icon)
			}
			activeSettingsDlg = nil
			themePreviewActive = false
			if !wasSaved && origTheme != "" {
				syncThemeFromID(origTheme)
			}
		}
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func activeRuleEditHwnd(d *settingsDialog) uintptr {
	switch d.ruleSubTab {
	case 1:
		return d.edDirectDom
	case 2:
		return d.edRealIPDom
	case 3:
		return d.edBypassCIDR
	case 4:
		return d.edCustomYAML
	default:
		return d.edProxyDom
	}
}

func handleSettingsZoneClick(d *settingsDialog, z hitZone) {
	switch z.id {
	case "nav":
		idx, _ := strconv.Atoi(z.arg)
		if idx >= 0 && idx <= 3 && d.activeTab != idx {
			d.activeTab = idx
			syncSettingsTabControls(d)
			procInvalidateRect.Call(d.hwnd, 0, 0)
		}
	case "subtab":
		idx, _ := strconv.Atoi(z.arg)
		if idx >= 0 && idx <= 4 && d.ruleSubTab != idx {
			d.ruleSubTab = idx
			syncSettingsTabControls(d)
			if ed := activeRuleEditHwnd(d); ed != 0 {
				procSetFocus.Call(ed)
			}
			procInvalidateRect.Call(d.hwnd, 0, 0)
		}
	case "focus":
		target := map[string]uintptr{
			"srv":         d.edServer,
			"bak":         d.edBackups,
			"port":        d.edMixedPort,
			"mtu":         d.edTunMTU,
			"rule":        activeRuleEditHwnd(d),
			"bypass_cidr": d.edBypassCIDR,
			"direct_proc": d.edDirectProc,
		}[z.arg]
		if target != 0 {
			procSetFocus.Call(target)
		}
	case "sw_lan":
		d.allowLan = !d.allowLan
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "sw_auto":
		d.autoStart = !d.autoStart
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "sw_quic":
		d.disableQUIC = !d.disableQUIC
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "stack":
		d.tunStack = z.arg
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "dns":
		d.dnsMode = z.arg
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "theme":
		nextID := normalizeThemeID(z.arg)
		if d.themeID != nextID {
			d.themeID = nextID
			syncThemeFromID(nextID)
		}
	case "reset_page":
		switch d.activeTab {
		case 0:
			setControlText(d.edMixedPort, strconv.Itoa(clientcore.DefaultMixedPort))
			d.allowLan = false
			d.themeID = "emerald"
			syncThemeFromID(d.themeID)
		case 1:
			d.tunStack = ""
			setControlText(d.edTunMTU, "0")
			d.dnsMode = ""
			d.disableQUIC = false
		case 2:
			if d.ruleSubTab == 3 {
				if d.edBypassCIDR != 0 {
					setControlText(d.edBypassCIDR, "")
				}
				if d.edDirectProc != 0 {
					setControlText(d.edDirectProc, "")
				}
			} else if ed := activeRuleEditHwnd(d); ed != 0 {
				setControlText(ed, "")
			}
		}
		procInvalidateRect.Call(d.hwnd, 0, 0)
	case "view_logs":
		eng := d.engine
		if eng == nil {
			eng = globalEngine
		}
		openLogViewerWindow(mainHwnd, eng)
	case "open_dir":
		if d.dataDir != "" {
			verb, _ := syscall.UTF16PtrFromString("open")
			dir, _ := syscall.UTF16PtrFromString(d.dataDir)
			_ = windows.ShellExecute(windows.Handle(d.hwnd), verb, dir, nil, nil, SW_SHOWNORMAL)
		}
	case "sync_now":
		eng := d.engine
		if eng == nil {
			eng = globalEngine
		}
		if eng != nil {
			go func() { _ = eng.SyncNow(context.Background()) }()
		}
	case "reset_stats":
		ans, _, _ := procMessageBoxW.Call(
			d.hwnd,
			uintptr(unsafe.Pointer(utf16Ptr("确定要清零客户端本地显示的全部节点累计流量统计吗？（不影响服务端套餐记录）"))),
			uintptr(unsafe.Pointer(utf16Ptr("清零本地流量统计"))),
			MB_YESNO|MB_ICONWARNING,
		)
		if ans == IDYES {
			eng := d.engine
			if eng == nil {
				eng = globalEngine
			}
			if eng != nil {
				eng.ResetLocalUsageStats()
			}
		}
	case "logout":
		ans, _, _ := procMessageBoxW.Call(
			d.hwnd,
			uintptr(unsafe.Pointer(utf16Ptr("确定要断开连接并退出当前设备授权吗？"))),
			uintptr(unsafe.Pointer(utf16Ptr("退出账号"))),
			MB_YESNO|MB_ICONWARNING,
		)
		if ans == IDYES {
			eng := d.engine
			if eng == nil {
				eng = globalEngine
			}
			procDestroyWindow.Call(d.hwnd)
			if eng != nil {
				go func() { eng.Logout(context.Background()) }()
			}
		}
	case "cancel":
		procDestroyWindow.Call(d.hwnd)
	case "save":
		saveSettingsAndClose(d)
	}
}

func saveSettingsAndClose(d *settingsDialog) {
	eng := d.engine
	if eng == nil {
		eng = globalEngine
	}
	if eng == nil {
		procDestroyWindow.Call(d.hwnd)
		return
	}

	snap := eng.Snapshot()
	nextPrefs := snap.Prefs

	mpVal, _ := strconv.Atoi(strings.TrimSpace(getControlText(d.edMixedPort)))
	if mpVal >= 1 && mpVal <= 65535 {
		nextPrefs.MixedPort = mpVal
	} else {
		nextPrefs.MixedPort = clientcore.DefaultMixedPort
	}
	nextPrefs.AllowLan = d.allowLan
	nextPrefs.TunStack = d.tunStack

	mtuVal, _ := strconv.Atoi(strings.TrimSpace(getControlText(d.edTunMTU)))
	if mtuVal < 1280 || mtuVal > 1500 {
		mtuVal = 0
	}
	nextPrefs.TunMTU = mtuVal
	nextPrefs.DNSMode = d.dnsMode
	nextPrefs.DisableQUIC = d.disableQUIC

	nextPrefs.ProxyDomains = splitNonEmptyLines(getControlText(d.edProxyDom))
	nextPrefs.DirectDomains = splitNonEmptyLines(getControlText(d.edDirectDom))
	nextPrefs.RealIPDomains = splitNonEmptyLines(getControlText(d.edRealIPDom))

	rawBypassCIDRs := splitNonEmptyLines(getControlText(d.edBypassCIDR))
	cleanedBypassCIDRs, err := configmerge.ValidateBypassCIDRs(rawBypassCIDRs)
	if err != nil {
		msgBox(d.hwnd, "绕过 TUN 网段格式有误", err.Error(), MB_ICONERROR)
		return
	}
	nextPrefs.BypassCIDRs = cleanedBypassCIDRs
	nextPrefs.DirectProcesses = configmerge.CleanProcessNames(splitNonEmptyLines(getControlText(d.edDirectProc)))

	customYAML := strings.ReplaceAll(getControlText(d.edCustomYAML), "\r\n", "\n")
	if strings.TrimSpace(customYAML) != "" {
		var checkMap map[string]any
		if err := yaml.Unmarshal([]byte(customYAML), &checkMap); err != nil {
			msgBox(d.hwnd, "YAML 语法有误", fmt.Sprintf("高级本地 YAML 覆盖片段解析失败：\n%v", err), MB_ICONERROR)
			return
		}
	}
	nextPrefs.CustomYAMLOverride = customYAML
	nextPrefs.Theme = normalizeThemeID(d.themeID)

	// 在所有输入校验通过后，仅当开机自启开关变化（或需要从旧版 Run 注册表平滑升级为免 UAC 计划任务）时才更新系统自启配置
	if d.autoStart != d.origAutoStart || (d.autoStart && isLegacyRunAutoStartOnly()) {
		_ = setAutoStartEnabled(d.autoStart)
	}

	srvURL := strings.TrimSpace(getControlText(d.edServer))
	manuals := splitNonEmptyLines(strings.ReplaceAll(getControlText(d.edBackups), ",", "\n"))

	d.saved = true
	themePreviewActive = false
	snapMu.Lock()
	latestSnap.Prefs.Theme = nextPrefs.Theme
	snapMu.Unlock()
	syncThemeFromID(nextPrefs.Theme)
	procDestroyWindow.Call(d.hwnd)
	go func() {
		_ = eng.SaveOverrides(srvURL, manuals, nextPrefs)
	}()
}

func paintSettingsWindow(d *settingsDialog) {
	var ps PAINTSTRUCT
	hdc, _, _ := procBeginPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))
	defer procEndPaint.Call(d.hwnd, uintptr(unsafe.Pointer(&ps)))

	var rc RECT
	procGetClientRect.Call(d.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if w <= 0 || h <= 0 {
		return
	}

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	defer procDeleteDC.Call(memDC)
	memBmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	oldBmp, _, _ := procSelectObject.Call(memDC, memBmp)
	defer func() {
		procSelectObject.Call(memDC, oldBmp)
		procDeleteObject.Call(memBmp)
	}()

	gp := newGPCanvas(memDC)
	defer gp.Close()

	dpi := windowDPI(d.hwnd)
	d.ensureFonts(dpi)
	scale := scaleForDPI(dpi)
	sc := float32(scale)
	s := func(v int32) int32 { return scalePxForDPI(dpi, v) }
	L := computeSettingsLayout(w, h, s)
	focus, _, _ := procGetFocus.Call()
	d.zones = d.zones[:0]

	th := currentTheme()
	// 1. 左侧云母侧边导航栏 + 右侧内容区 + 底部固定操作栏
	gp.FillStrokeRoundRect(RECT{0, 0, L.sidebarW, L.footTop}, 0, th.SidebarBg, 0, 0)
	gp.FillStrokeRoundRect(RECT{L.sidebarW, 0, w, L.footTop}, 0, th.ContentBg, 0, 0)
	gp.FillStrokeRoundRect(RECT{L.sidebarW, 0, L.sidebarW + max(1, s(1)), L.footTop}, 0, th.CardBorder, 0, 0)

	navTitles := []string{"服务与常规", "TUN 与 DNS", "分流与高级", "会话与维护"}
	for idx, title := range navTitles {
		ny := s(18) + int32(idx)*s(46)
		navRc := RECT{s(12), ny, L.sidebarW - s(12), ny + s(40)}
		idxStr := strconv.Itoa(idx)
		if d.activeTab == idx {
			gp.FillStrokeRoundRect(navRc, float32(s(10)), th.CardBg, th.AccentSoftBorder, sc)
			barRc := RECT{navRc.Left + s(6), ny + s(11), navRc.Left + s(10), ny + s(29)}
			gp.FillStrokeRoundRect(barRc, float32(s(2)), th.Accent2, 0, 0)
			drawLabel(memDC, d.fontBold, title, RECT{navRc.Left + s(18), navRc.Top, navRc.Right - s(8), navRc.Bottom}, th.AccentText, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
		} else {
			if d.hoverZone == "nav:"+idxStr {
				gp.FillStrokeRoundRect(navRc, float32(s(10)), th.SubtleHoverBg, 0, 0)
			}
			drawLabel(memDC, d.fontBody, title, RECT{navRc.Left + s(18), navRc.Top, navRc.Right - s(8), navRc.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
		}
		d.zones = append(d.zones, hitZone{id: "nav", arg: idxStr, rect: navRc})
	}

	// 2. 右侧主内容区
	switch d.activeTab {
	case 0:
		paintSettingsTabGeneral(memDC, gp, th, d, L, focus, sc, s)
	case 1:
		paintSettingsTabTunDNS(memDC, gp, th, d, L, focus, sc, s)
	case 2:
		paintSettingsTabRules(memDC, gp, th, d, L, focus, sc, s)
	case 3:
		paintSettingsTabSession(memDC, gp, th, d, L, sc, s)
	}

	// 3. 底部固定操作条
	gp.FillStrokeRoundRect(RECT{0, L.footTop, w, h}, 0, th.FooterBg, 0, 0)
	gp.FillStrokeRoundRect(RECT{0, L.footTop, w, L.footTop + max(1, s(1))}, 0, th.CardBorder, 0, 0)

	if d.activeTab <= 2 {
		rsFill := th.CardBg
		rsBorder := th.CardBorder
		rsCol := th.TextSecondary
		if d.hoverZone == "reset_page:" {
			rsFill = th.AccentSoftBg
			rsBorder = th.AccentSoftBorder
			rsCol = th.AccentText
		}
		gp.FillStrokeRoundRect(L.btnReset, float32(s(10)), rsFill, rsBorder, sc)
		drawLabel(memDC, d.fontSmall, "恢复本页默认", L.btnReset, rsCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: "reset_page", rect: L.btnReset})
	}

	canFill := th.CardBg
	canBorder := th.CardBorder
	if d.hoverZone == "cancel:" {
		canFill = th.SubtleHoverBg
	}
	gp.FillStrokeRoundRect(L.btnCancel, float32(s(10)), canFill, canBorder, sc)
	drawLabel(memDC, d.fontBody, "取消", L.btnCancel, th.TextSecondary, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "cancel", rect: L.btnCancel})

	gp.FillStrokeRoundRect(RECT{L.btnSave.Left + s(2), L.btnSave.Top + s(2), L.btnSave.Right - s(2), L.btnSave.Bottom + s(3)}, float32(s(10)), th.AccentGlow, 0, 0)
	sc1 := th.Accent1
	sc2 := th.Accent2
	if d.hoverZone == "save:" {
		sc1 = th.AccentHover1
		sc2 = th.AccentHover2
	}
	gp.FillGradientRoundRect(L.btnSave, float32(s(10)), sc1, sc2, true)
	drawLabel(memDC, d.fontBold, "保存并关闭", L.btnSave, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "save", rect: L.btnSave})

	procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, SRCCOPY)
}

func paintSettingsHeader(memDC uintptr, th uiTheme, d *settingsDialog, L settingsLayout, title, sub string, s func(int32) int32) {
	drawLabel(memDC, d.fontH2, title, RECT{L.cLeft, s(18), L.cRight, s(46)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	drawLabel(memDC, d.fontSmall, sub, RECT{L.cLeft, s(46), L.cRight, s(66)}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
}

func paintSettingsTabGeneral(memDC uintptr, gp gpCanvas, th uiTheme, d *settingsDialog, L settingsLayout, focus uintptr, sc float32, s func(int32) int32) {
	paintSettingsHeader(memDC, th, d, L, "服务与常规设置", "管理控制面入口地址、本地混合端口、开机自启与软件外观主题", s)

	gp.DrawCard(L.t0Card1, float32(s(14)), th.CardBg, th.CardBorder, sc)
	drawLabel(memDC, d.fontBody, "主服务入口", RECT{L.cLeft + s(18), L.srvBox.Top, L.srvBox.Left - s(8), L.srvBox.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	gp.DrawInputBox(L.srvBox, float32(s(10)), focus != 0 && focus == d.edServer, sc)
	d.zones = append(d.zones, hitZone{id: "focus", arg: "srv", rect: L.srvBox})

	drawLabel(memDC, d.fontBody, "备用入口", RECT{L.cLeft + s(18), L.bakBox.Top, L.bakBox.Left - s(8), L.bakBox.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	gp.DrawInputBox(L.bakBox, float32(s(10)), focus != 0 && focus == d.edBackups, sc)
	d.zones = append(d.zones, hitZone{id: "focus", arg: "bak", rect: L.bakBox})

	gp.DrawCard(L.t0Card2, float32(s(14)), th.CardBg, th.CardBorder, sc)
	drawLabel(memDC, d.fontBody, "本地混合代理端口 (HTTP / SOCKS5)", RECT{L.cLeft + s(18), L.portBox.Top, L.portBox.Left - s(16), L.portBox.Bottom}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	gp.DrawInputBox(L.portBox, float32(s(9)), focus != 0 && focus == d.edMixedPort, sc)
	d.zones = append(d.zones, hitZone{id: "focus", arg: "port", rect: L.portBox})

	gp.FillStrokeRoundRect(RECT{L.cLeft + s(18), s(268), L.cRight - s(18), s(269)}, 0, th.Divider, 0, 0)

	lanRow := RECT{L.cLeft + s(18), s(272), L.cRight - s(18), s(308)}
	drawLabel(memDC, d.fontBody, "允许局域网内其他设备连接本机代理端口", RECT{lanRow.Left, lanRow.Top, L.swAllowLan.Left - s(12), lanRow.Bottom}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	gp.DrawToggleSwitch(L.swAllowLan, d.allowLan, d.hoverZone == "sw_lan:")
	d.zones = append(d.zones, hitZone{id: "sw_lan", rect: lanRow})

	gp.FillStrokeRoundRect(RECT{L.cLeft + s(18), s(312), L.cRight - s(18), s(313)}, 0, th.Divider, 0, 0)

	autoRow := RECT{L.cLeft + s(18), s(316), L.cRight - s(18), s(350)}
	drawLabel(memDC, d.fontBody, "登录 Windows 时开机自动后台启动并驻留托盘", RECT{autoRow.Left, autoRow.Top, L.swAutoStart.Left - s(12), autoRow.Bottom}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	gp.DrawToggleSwitch(L.swAutoStart, d.autoStart, d.hoverZone == "sw_auto:")
	d.zones = append(d.zones, hitZone{id: "sw_auto", rect: autoRow})

	// 卡片 3：内置界面颜色主题选择器（实时预览；状态栏托盘图标颜色固定：开启红/未开启灰）
	gp.DrawCard(L.t0Card3, float32(s(14)), th.CardBg, th.CardBorder, sc)
	thTitleW := measureTextWidth(memDC, d.fontBold, "界面颜色主题")
	drawLabel(memDC, d.fontBold, "界面颜色主题", RECT{L.t0Card3.Left + s(18), L.t0Card3.Top + s(12), L.t0Card3.Left + s(18) + thTitleW + s(6), L.t0Card3.Top + s(34)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	drawLabel(memDC, d.fontTiny, "状态栏托盘图标固定：开启为红 · 未开启为灰", RECT{L.t0Card3.Left + s(26) + thTitleW, L.t0Card3.Top + s(12), L.t0Card3.Right - s(18), L.t0Card3.Top + s(34)}, th.TextFaint, DT_RIGHT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	swRowTop := L.t0Card3.Top + s(44)
	swRowBot := L.t0Card3.Bottom - s(14)
	swGap := s(8)
	nThemes := int32(len(builtinThemes))
	swAvail := (L.t0Card3.Right - L.t0Card3.Left) - s(36) - swGap*(nThemes-1)
	swW := swAvail / nThemes
	for i, item := range builtinThemes {
		left := L.t0Card3.Left + s(18) + int32(i)*(swW+swGap)
		right := left + swW
		if i == len(builtinThemes)-1 {
			right = L.t0Card3.Right - s(18)
		}
		box := RECT{left, swRowTop, right, swRowBot}
		selected := normalizeThemeID(d.themeID) == item.ID
		hovered := d.hoverZone == "theme:"+item.ID

		fill := th.SubtleBg
		border := th.CardBorder
		txtCol := th.TextSecondary
		strokeW := sc
		if selected {
			fill = th.AccentSoftBg
			border = th.Accent2
			txtCol = th.AccentText
			strokeW = max(1.5, 1.5*sc)
		} else if hovered {
			fill = th.SubtleHoverBg
			border = th.CardHoverBorder
			txtCol = th.TextPrimary
		}
		gp.FillStrokeRoundRect(box, float32(s(10)), fill, border, strokeW)

		dotR := s(7)
		dotCX := box.Left + s(16)
		dotCY := (box.Top + box.Bottom) / 2
		dotRc := RECT{dotCX - dotR, dotCY - dotR, dotCX + dotR, dotCY + dotR}
		gp.FillGradientRoundRect(dotRc, float32(dotR), item.Swatch1, item.Swatch2, false)
		gp.StrokeCircle(float32(dotCX), float32(dotCY), float32(dotR), argb(80, 255, 255, 255), max(1.0, sc))

		lblFont := d.fontSmall
		if selected {
			lblFont = d.fontBold
		}
		drawLabel(memDC, lblFont, item.Name, RECT{dotRc.Right + s(7), box.Top, box.Right - s(6), box.Bottom}, txtCol, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		d.zones = append(d.zones, hitZone{id: "theme", arg: item.ID, rect: box})
	}
}

func paintSettingsTabTunDNS(memDC uintptr, gp gpCanvas, th uiTheme, d *settingsDialog, L settingsLayout, focus uintptr, sc float32, s func(int32) int32) {
	paintSettingsHeader(memDC, th, d, L, "TUN 网卡与 DNS 策略", "留空或保持默认即自动继承服务端黄金配置（保存后无损热应用）", s)

	gp.DrawCard(L.t1Card1, float32(s(14)), th.CardBg, th.CardBorder, sc)
	drawLabel(memDC, d.fontBody, "TUN 协议栈", RECT{L.cLeft + s(18), L.stackTrack.Top, L.stackTrack.Left - s(8), L.stackTrack.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	paintSegmentedSelector(memDC, gp, th, d, L.stackTrack, "stack", d.tunStack, []segOption{
		{val: "", label: "沿用服务端"},
		{val: "mixed", label: "Mixed (推荐)"},
		{val: "system", label: "System"},
		{val: "gvisor", label: "gVisor"},
	}, sc, s)

	drawLabel(memDC, d.fontBody, "网卡 MTU", RECT{L.cLeft + s(18), L.mtuBox.Top, L.mtuBox.Left - s(8), L.mtuBox.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	gp.DrawInputBox(L.mtuBox, float32(s(9)), focus != 0 && focus == d.edTunMTU, sc)
	drawLabel(memDC, d.fontSmall, "填 0 沿用服务端配置（默认 1360，防止大包分片黑洞）", RECT{L.mtuBox.Right + s(14), L.mtuBox.Top, L.cRight - s(18), L.mtuBox.Bottom}, th.TextFaint, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "focus", arg: "mtu", rect: L.mtuBox})

	gp.DrawCard(L.t1Card2, float32(s(14)), th.CardBg, th.CardBorder, sc)
	drawLabel(memDC, d.fontBody, "域名返回模式", RECT{L.cLeft + s(18), L.dnsTrack.Top, L.dnsTrack.Left - s(8), L.dnsTrack.Bottom}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	paintSegmentedSelector(memDC, gp, th, d, L.dnsTrack, "dns", d.dnsMode, []segOption{
		{val: "", label: "沿用服务端"},
		{val: "fake-ip", label: "本机覆盖：Fake-IP"},
		{val: "redir-host", label: "本机覆盖：真实 IP"},
	}, sc, s)

	gp.FillStrokeRoundRect(RECT{L.cLeft + s(18), s(286), L.cRight - s(18), s(287)}, 0, th.Divider, 0, 0)

	quicHit := RECT{L.cLeft + s(18), s(296), L.cRight - s(18), s(356)}
	drawLabel(memDC, d.fontBody, "屏蔽 UDP 443 (QUIC)", RECT{quicHit.Left, s(298), L.swNoQUIC.Left - s(16), s(324)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	drawLabel(memDC, d.fontSmall, "强制浏览器回退至 TCP HTTP/2，修复校园网或高丢包 UDP 链路网页卡顿", RECT{quicHit.Left, s(324), L.swNoQUIC.Left - s(16), s(350)}, th.TextFaint, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	gp.DrawToggleSwitch(L.swNoQUIC, d.disableQUIC, d.hoverZone == "sw_quic:")
	d.zones = append(d.zones, hitZone{id: "sw_quic", rect: quicHit})
}

func paintSettingsTabRules(memDC uintptr, gp gpCanvas, th uiTheme, d *settingsDialog, L settingsLayout, focus uintptr, sc float32, s func(int32) int32) {
	paintSettingsHeader(memDC, th, d, L, "本地分流、绕过 TUN 与高级覆盖", "最高优先级本地分流例外、内核路由绕过（适配 EasyTier / 组网打洞）与自定义 YAML", s)

	gp.DrawCard(L.t2Card, float32(s(14)), th.CardBg, th.CardBorder, sc)
	paintSegmentedSelector(memDC, gp, th, d, L.ruleSubBar, "subtab", strconv.Itoa(d.ruleSubTab), []segOption{
		{val: "0", label: "强制代理"},
		{val: "1", label: "强制直连"},
		{val: "2", label: "真实 IP"},
		{val: "3", label: "绕过 TUN"},
		{val: "4", label: "高级 YAML"},
	}, sc, s)

	if d.ruleSubTab == 3 {
		lblH := s(22)
		drawLabel(memDC, d.fontSmall, "绕过 TUN 网段 / IP（直出物理网卡不改源端口，如 203.0.113.10、198.51.100.0/24）",
			RECT{L.bypassCidrBox.Left, L.bypassCidrBox.Top - lblH, L.bypassCidrBox.Right, L.bypassCidrBox.Top - s(2)},
			th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		gp.DrawInputBox(L.bypassCidrBox, float32(s(10)), focus != 0 && focus == d.edBypassCIDR, sc)
		d.zones = append(d.zones, hitZone{id: "focus", arg: "bypass_cidr", rect: L.bypassCidrBox})

		drawLabel(memDC, d.fontSmall, "强制直连进程（全模式最高优先级直连，每行一个，如 easytier-core.exe）",
			RECT{L.directProcBox.Left, L.directProcBox.Top - lblH, L.directProcBox.Right, L.directProcBox.Top - s(2)},
			th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)
		gp.DrawInputBox(L.directProcBox, float32(s(10)), focus != 0 && focus == d.edDirectProc, sc)
		d.zones = append(d.zones, hitZone{id: "focus", arg: "direct_proc", rect: L.directProcBox})
		return
	}

	desc := "每行填写一个域名后缀（如 claude.ai），在任何模式下均优先走当前代理节点"
	switch d.ruleSubTab {
	case 1:
		desc = "每行填写一个域名后缀（如 edu.cn），绕过代理隧道并优先使用国内直连 DNS 解析"
	case 2:
		desc = "每行填写一个域名，追加至 Fake-IP 排除名单以返回真实 DNS 解析地址（已默认内置常见 STUN 域名）"
	case 4:
		desc = "自定义 Mihomo YAML 键值片段（安全并集合并 rules / route-exclude-address / fake-ip-filter，不冲毁服务端规则）"
	}
	drawLabel(memDC, d.fontSmall, desc, RECT{L.ruleEditBox.Left, L.ruleSubBar.Bottom + s(8), L.ruleEditBox.Right, L.ruleEditBox.Top - s(4)}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	curEd := activeRuleEditHwnd(d)
	gp.DrawInputBox(L.ruleEditBox, float32(s(10)), focus != 0 && focus == curEd, sc)
	d.zones = append(d.zones, hitZone{id: "focus", arg: "rule", rect: L.ruleEditBox})
}

func paintSettingsTabSession(memDC uintptr, gp gpCanvas, th uiTheme, d *settingsDialog, L settingsLayout, sc float32, s func(int32) int32) {
	paintSettingsHeader(memDC, th, d, L, "会话诊断与数据维护", "查看当前授权设备状态、打开本地日志目录或切换授权账号", s)

	gp.DrawCard(L.t3InfoCard, float32(s(14)), th.CardBg, th.CardBorder, sc)
	statusLine := "未登录（请返回主界面输入授权码）"
	if d.authorized {
		statusLine = fmt.Sprintf("已授权生效  ·  用户：%s  ·  所属分组：%s", defaultIfEmpty(d.userName, "-"), defaultIfEmpty(d.groupName, "默认"))
	}
	drawLabel(memDC, d.fontBold, "当前会话状态", RECT{L.cLeft + s(18), L.t3InfoCard.Top + s(16), L.cRight - s(18), L.t3InfoCard.Top + s(38)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	drawLabel(memDC, d.fontBody, statusLine, RECT{L.cLeft + s(18), L.t3InfoCard.Top + s(42), L.cRight - s(18), L.t3InfoCard.Top + s(66)}, th.TextSecondary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)

	gp.FillStrokeRoundRect(RECT{L.cLeft + s(18), L.t3InfoCard.Top + s(76), L.cRight - s(18), L.t3InfoCard.Top + s(77)}, 0, th.Divider, 0, 0)
	drawLabel(memDC, d.fontBold, "本地数据与内核目录", RECT{L.cLeft + s(18), L.t3InfoCard.Top + s(88), L.cRight - s(18), L.t3InfoCard.Top + s(110)}, th.TextPrimary, DT_LEFT|DT_VCENTER|DT_SINGLELINE)
	drawLabel(memDC, d.fontSmall, d.dataDir, RECT{L.cLeft + s(18), L.t3InfoCard.Top + s(112), L.cRight - s(18), L.t3InfoCard.Top + s(134)}, th.TextMuted, DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS)

	logFill := th.AccentSoftBg
	logBorder := th.AccentSoftBorder
	logCol := th.AccentText
	if d.hoverZone == "view_logs:" {
		logFill = th.SubtleHoverBg
		logBorder = th.Accent2
	}
	gp.FillStrokeRoundRect(L.btnViewLogs, float32(s(10)), logFill, logBorder, sc)
	drawLabel(memDC, d.fontBold, "查看实时运行日志", L.btnViewLogs, logCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "view_logs", rect: L.btnViewLogs})

	dirFill := th.CardBg
	dirBorder := th.CardBorder
	dirCol := th.TextSecondary
	if d.hoverZone == "open_dir:" {
		dirFill = th.AccentSoftBg
		dirBorder = th.AccentSoftBorder
		dirCol = th.AccentText
	}
	gp.FillStrokeRoundRect(L.btnOpenDir, float32(s(10)), dirFill, dirBorder, sc)
	drawLabel(memDC, d.fontBody, "打开数据与日志目录", L.btnOpenDir, dirCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "open_dir", rect: L.btnOpenDir})

	rstFill := th.CardBg
	rstBorder := th.CardBorder
	rstCol := th.TextSecondary
	if d.hoverZone == "reset_stats:" {
		rstFill = th.AccentSoftBg
		rstBorder = th.AccentSoftBorder
		rstCol = th.AccentText
	}
	gp.FillStrokeRoundRect(L.btnResetStats, float32(s(10)), rstFill, rstBorder, sc)
	drawLabel(memDC, d.fontBody, "清零本地流量统计", L.btnResetStats, rstCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
	d.zones = append(d.zones, hitZone{id: "reset_stats", rect: L.btnResetStats})

	if d.authorized {
		syFill := th.CardBg
		syBorder := th.CardBorder
		syCol := th.TextSecondary
		if d.hoverZone == "sync_now:" {
			syFill = th.AccentSoftBg
			syBorder = th.AccentSoftBorder
			syCol = th.AccentText
		}
		gp.FillStrokeRoundRect(L.btnSyncNow, float32(s(10)), syFill, syBorder, sc)
		drawLabel(memDC, d.fontBody, "立即重新同步配置", L.btnSyncNow, syCol, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: "sync_now", rect: L.btnSyncNow})

		outFill := th.DangerBg
		outBorder := th.DangerBorder
		if d.hoverZone == "logout:" {
			outFill = th.DangerHoverBg
		}
		gp.FillStrokeRoundRect(L.btnLogout, float32(s(10)), outFill, outBorder, sc)
		drawLabel(memDC, d.fontBold, "退出当前设备授权", L.btnLogout, th.DangerText, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		d.zones = append(d.zones, hitZone{id: "logout", rect: L.btnLogout})
	}
}

type segOption struct {
	val   string
	label string
}

func paintSegmentedSelector(memDC uintptr, gp gpCanvas, th uiTheme, d *settingsDialog, track RECT, zoneID, current string, opts []segOption, sc float32, s func(int32) int32) {
	if len(opts) == 0 {
		return
	}
	gp.FillStrokeRoundRect(track, float32(s(10)), th.TrackBg, th.CardBorder, sc)
	pad := s(3)
	innerW := (track.Right - track.Left) - pad*2
	segW := innerW / int32(len(opts))
	for i, opt := range opts {
		left := track.Left + pad + int32(i)*segW
		right := left + segW
		if i == len(opts)-1 {
			right = track.Right - pad
		}
		segRc := RECT{left, track.Top + pad, right, track.Bottom - pad}
		if opt.val == current {
			gp.FillGradientRoundRect(segRc, float32(s(7)), th.Accent1, th.Accent2, true)
			drawLabel(memDC, d.fontBold, opt.label, segRc, rgb(255, 255, 255), DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		} else {
			col := th.TextMuted
			if d.hoverZone == zoneID+":"+opt.val {
				col = th.TextPrimary
			}
			drawLabel(memDC, d.fontSmall, opt.label, segRc, col, DT_CENTER|DT_VCENTER|DT_SINGLELINE)
		}
		d.zones = append(d.zones, hitZone{id: zoneID, arg: opt.val, rect: segRc})
	}
}

func splitNonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}
