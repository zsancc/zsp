package clientcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/zsancc/zsp/internal/configmerge"
	"github.com/zsancc/zsp/internal/protocol"
)

// CoreProcess 管理受控的 Mihomo 子进程与 REST/WebSocket 控制通道。
type CoreProcess struct {
	cmd             *exec.Cmd
	logFile         *os.File
	ctrlPort        int
	ctrlSecret      string
	httpClient      *http.Client
	exitedCh        chan struct{}
	stopOnce        sync.Once
	leaseMu         sync.Mutex
	stopped         bool
	forwardingLease *ForwardingLease
}

func (c *CoreProcess) AttachForwardingLease(lease *ForwardingLease) {
	c.leaseMu.Lock()
	if c.stopped {
		c.leaseMu.Unlock()
		if lease != nil {
			_ = lease.Release()
		}
		return
	}
	c.forwardingLease = lease
	c.leaseMu.Unlock()
}

// SwapForwardingLease 在物理出口切换时安全替换或释放当前网卡转发租约（先交接引用，再释放旧租约）。
func (c *CoreProcess) SwapForwardingLease(newLease *ForwardingLease) error {
	c.leaseMu.Lock()
	old := c.forwardingLease
	if c.stopped {
		c.forwardingLease = nil
		c.leaseMu.Unlock()
		var firstErr error
		if old != nil {
			firstErr = old.Release()
		}
		if newLease != nil {
			if err := newLease.Release(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	c.forwardingLease = newLease
	c.leaseMu.Unlock()
	if old != nil {
		return old.Release()
	}
	return nil
}

func CheckTCPPortAvailable(bindHost string, port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("无效端口号 %d", port)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, port))
	if err != nil {
		return err
	}
	_ = ln.Close()
	return nil
}

func PickFreeLocalPort(preferred ...int) (int, error) {
	for _, p := range preferred {
		if p > 0 {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err == nil {
				_ = ln.Close()
				return p, nil
			}
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func StartMihomoProcess(exePath, workDir, configPath, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error) {
	if _, err := os.Stat(exePath); err != nil {
		return nil, fmt.Errorf("未找到 Mihomo 内核可执行文件 (%s)，请先在管理后台「内核与版本分发」同步并启用内核", exePath)
	}
	cmd := exec.Command(exePath, "-d", workDir, "-f", configPath)
	hideSubprocessWindow(cmd)
	return StartCoreCommand(cmd, logPath, ctrlPort, ctrlSecret, tunDevice)
}

// StartCoreCommand 统一启动受控 Mihomo 子进程（支持桌面独立二进制与 Android 多合一内嵌子进程复用），负责日志重定向、就绪探测与崩溃诊断。
func StartCoreCommand(cmd *exec.Cmd, logPath string, ctrlPort int, ctrlSecret string, tunDevice string) (*CoreProcess, error) {
	openFlags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	var startOffset int64
	if st, err := os.Stat(logPath); err == nil {
		if st.Size() > 4<<20 {
			openFlags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		} else {
			startOffset = st.Size()
		}
	}
	lf, err := os.OpenFile(logPath, openFlags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("打开内核日志失败: %w", err)
	}

	cmd.Stdout = lf
	cmd.Stderr = lf

	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("启动 Mihomo 内核进程失败: %w", err)
	}

	cp := &CoreProcess{
		cmd:        cmd,
		logFile:    lf,
		ctrlPort:   ctrlPort,
		ctrlSecret: ctrlSecret,
		httpClient: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			Timeout:   6 * time.Second,
		},
		exitedCh: make(chan struct{}),
	}

	go func() {
		_ = cmd.Wait()
		_ = lf.Close()
		close(cp.exitedCh)
	}()

	// 等待控制接口就绪（最多 12 秒）
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-cp.exitedCh:
			detail := readRecentCrashReason(logPath, startOffset)
			if detail != "" {
				return nil, fmt.Errorf("Mihomo 内核启动失败: %s", detail)
			}
			return nil, errors.New("Mihomo 内核启动后立即退出（请检查是否以管理员权限运行以创建 TUN 网卡，或查看 logs/mihomo.log）")
		default:
		}
		if _, err := cp.Version(); err == nil {
			if strings.TrimSpace(tunDevice) != "" {
				// 首次启动时 Windows Defender 扫描与 Wintun 驱动初始化可能需要 8~12 秒，给足 15 秒避免误超时
				if tunErr := WaitTunInterfaceReady(tunDevice, 15*time.Second, cp.exitedCh); tunErr != nil {
					detail := readRecentCrashReason(logPath, startOffset)
					cp.Stop()
					if detail != "" {
						return nil, fmt.Errorf("%v（内核日志: %s）", tunErr, detail)
					}
					return nil, tunErr
				}
			}
			return cp, nil
		}
		time.Sleep(120 * time.Millisecond)
	}
	cp.Stop()
	return nil, errors.New("等待 Mihomo 控制接口就绪超时")
}

func readRecentCrashReason(logPath string, offset int64) string {
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	if offset > 0 {
		_, _ = f.Seek(offset, io.SeekStart)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 32*1024))
	if err != nil || len(raw) == 0 {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.Contains(low, "level=fatal") || strings.Contains(low, "level=error") || strings.Contains(low, "error") || strings.Contains(low, "panic") {
			if idx := strings.Index(line, "msg="); idx >= 0 {
				return strings.Trim(line[idx+4:], `" `)
			}
			return line
		}
	}
	return strings.TrimSpace(lines[len(lines)-1])
}

func (c *CoreProcess) Alive() bool {
	select {
	case <-c.exitedCh:
		return false
	default:
		return true
	}
}

func (c *CoreProcess) Exited() <-chan struct{} {
	return c.exitedCh
}

func (c *CoreProcess) Stop() {
	c.stopOnce.Do(func() {
		if c.cmd != nil && c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
			select {
			case <-c.exitedCh:
			case <-time.After(3 * time.Second):
			}
		}
		c.leaseMu.Lock()
		c.stopped = true
		lease := c.forwardingLease
		c.forwardingLease = nil
		c.leaseMu.Unlock()
		if lease != nil {
			_ = lease.Release()
		}
	})
}

func (c *CoreProcess) ctrlReq(ctx context.Context, method, path string, body any, dst any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", c.ctrlPort, path), rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.ctrlSecret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("内核接口返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}

func (c *CoreProcess) Version() (string, error) {
	var out struct {
		Version string `json:"version"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.ctrlReq(ctx, http.MethodGet, "/version", nil, &out); err != nil {
		return "", err
	}
	return out.Version, nil
}

func (c *CoreProcess) SelectNode(nodeName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := c.ctrlReq(ctx, http.MethodPut, "/proxies/"+url.PathEscape(configmerge.ProxyGroupName),
		map[string]string{"name": nodeName}, nil); err != nil {
		return err
	}
	now, _, err := c.CurrentSelectedAndList()
	if err != nil {
		return err
	}
	if now != nodeName {
		return fmt.Errorf("内核未确认应用节点 %s（当前为 %s）", nodeName, now)
	}
	// 精准断开走旧节点的活跃代理长连接（保留全部 DIRECT 直连连接与新节点自身连接），
	// 防止浏览器 HTTP/2 Keep-Alive（如 ip.sb / DoH / ChatGPT）继续复用旧节点导致切换后 IP 不变。
	_ = c.CloseProxyConnections(nodeName)
	return nil
}

// CloseProxyConnections 精准关闭所有经过 PROXY 代理组（且未走 keepNode）的活跃存量连接，绝不误断 DIRECT 直连连接。
// 当 keepNode 为空时，关闭全部经过 PROXY 组的活跃代理连接。
func (c *CoreProcess) CloseProxyConnections(keepNode string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var snap struct {
		Connections []struct {
			ID     string   `json:"id"`
			Chains []string `json:"chains"`
		} `json:"connections"`
	}
	if err := c.ctrlReq(ctx, http.MethodGet, "/connections", nil, &snap); err != nil {
		return 0
	}

	var targets []string
	for _, conn := range snap.Connections {
		if conn.ID == "" {
			continue
		}
		usesProxy := false
		alreadyOnKeep := false
		for _, ch := range conn.Chains {
			if ch == configmerge.ProxyGroupName {
				usesProxy = true
			}
			if keepNode != "" && ch == keepNode {
				alreadyOnKeep = true
			}
		}
		if usesProxy && !alreadyOnKeep {
			targets = append(targets, conn.ID)
		}
	}
	return c.closeConnectionIDs(ctx, targets)
}

// ClosePublicConnections 在切换分流模式（绕过大陆 <-> 全局代理）后断开公网存量连接，保留局域网/回环直连与控制面连接不断。
func (c *CoreProcess) ClosePublicConnections(preserveHosts ...string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var snap struct {
		Connections []struct {
			ID       string   `json:"id"`
			Chains   []string `json:"chains"`
			Metadata struct {
				Host          string `json:"host"`
				DestinationIP string `json:"destinationIP"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	if err := c.ctrlReq(ctx, http.MethodGet, "/connections", nil, &snap); err != nil {
		return 0
	}

	keepHostSet := make(map[string]bool, len(preserveHosts))
	for _, h := range preserveHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			keepHostSet[h] = true
		}
	}

	var targets []string
	for _, conn := range snap.Connections {
		if conn.ID == "" {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(conn.Metadata.Host))
		if host != "" && keepHostSet[host] {
			continue
		}
		if isPrivateOrLoopbackIP(conn.Metadata.DestinationIP) {
			continue
		}
		targets = append(targets, conn.ID)
	}
	return c.closeConnectionIDs(ctx, targets)
}

func (c *CoreProcess) closeConnectionIDs(ctx context.Context, ids []string) int {
	if len(ids) == 0 {
		return 0
	}
	var (
		wg     sync.WaitGroup
		closed atomic.Int32
	)
	sem := make(chan struct{}, 12)
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func(connID string) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := c.ctrlReq(ctx, http.MethodDelete, "/connections/"+url.PathEscape(connID), nil, nil); err == nil {
				closed.Add(1)
			}
		}(id)
	}
	wg.Wait()
	return int(closed.Load())
}

func isPrivateOrLoopbackIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// CGNAT / Tailscale 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return false
}

func (c *CoreProcess) CurrentSelectedAndList() (selected string, all []string, err error) {
	var resp struct {
		Proxies map[string]struct {
			Now string   `json:"now"`
			All []string `json:"all"`
		} `json:"proxies"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.ctrlReq(ctx, http.MethodGet, "/proxies", nil, &resp); err != nil {
		return "", nil, err
	}
	grp, ok := resp.Proxies[configmerge.ProxyGroupName]
	if !ok {
		return "", nil, errors.New("内核中未找到 PROXY 选择组")
	}
	return grp.Now, grp.All, nil
}

// ReloadConfig 无损热重载新生成的 runtime.yaml（无需销毁重启进程或重建 TUN 网卡）。
func (c *CoreProcess) ReloadConfig(configPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return c.ctrlReq(ctx, http.MethodPut, "/configs?force=true", map[string]string{"path": configPath}, nil)
}

func (c *CoreProcess) TestNodeDelay(ctx context.Context, nodeName string) (int64, error) {
	var out struct {
		Delay int64 `json:"delay"`
	}
	q := url.Values{}
	q.Set("url", "https://www.gstatic.com/generate_204")
	q.Set("timeout", "4000")
	path := fmt.Sprintf("/proxies/%s/delay?%s", url.PathEscape(nodeName), q.Encode())
	if err := c.ctrlReq(ctx, http.MethodGet, path, nil, &out); err != nil {
		return 0, err
	}
	return out.Delay, nil
}

// --- 零双跳中继的纯代理流量采集器（直接订阅 Mihomo /connections WebSocket） ---

type persistedUsageTotals struct {
	UpTotal   int64               `json:"upTotal"`
	DownTotal int64               `json:"downTotal"`
	Nodes     map[string][2]int64 `json:"nodes"`
}

type TrafficTracker struct {
	upTotal   atomic.Int64
	downTotal atomic.Int64
	upRate    atomic.Int64
	downRate  atomic.Int64

	mu              sync.Mutex
	file            string
	totalsFile      string
	buckets         map[string]*protocol.UsageBucket // key: "<bucketStart>:<nodeID>"
	nodeTotals      map[string][2]int64              // key: nodeName -> [uplinkBytes, downlinkBytes]
	totalsDirty     bool
	lastTotalsSaved time.Time
}

func NewTrafficTracker(persistPath string, totalsPaths ...string) *TrafficTracker {
	var tPath string
	if len(totalsPaths) > 0 {
		tPath = totalsPaths[0]
	}
	tt := &TrafficTracker{
		file:       persistPath,
		totalsFile: tPath,
		buckets:    make(map[string]*protocol.UsageBucket),
		nodeTotals: make(map[string][2]int64),
	}
	if raw, err := os.ReadFile(persistPath); err == nil && len(raw) > 0 {
		var saved []*protocol.UsageBucket
		if json.Unmarshal(raw, &saved) == nil {
			for _, b := range saved {
				if b != nil {
					key := fmt.Sprintf("%d:%d", b.BucketStart, b.NodeID)
					tt.buckets[key] = b
				}
			}
		}
	}
	if tPath != "" {
		if raw, err := os.ReadFile(tPath); err == nil && len(raw) > 0 {
			var pt persistedUsageTotals
			if json.Unmarshal(raw, &pt) == nil {
				if pt.UpTotal > 0 {
					tt.upTotal.Store(pt.UpTotal)
				}
				if pt.DownTotal > 0 {
					tt.downTotal.Store(pt.DownTotal)
				}
				for k, pair := range pt.Nodes {
					if strings.TrimSpace(k) != "" && (pair[0] > 0 || pair[1] > 0) {
						tt.nodeTotals[k] = pair
					}
				}
			}
		}
	}
	return tt
}

func (t *TrafficTracker) TotalsAndRates() (up, down, upPerSec, downPerSec int64) {
	return t.upTotal.Load(), t.downTotal.Load(), t.upRate.Load(), t.downRate.Load()
}

func (t *TrafficTracker) NodeTotalsSnapshot() map[string][2]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string][2]int64, len(t.nodeTotals))
	for k, v := range t.nodeTotals {
		out[k] = v
	}
	return out
}

func (t *TrafficTracker) ClearRates() {
	t.upRate.Store(0)
	t.downRate.Store(0)
}

func (t *TrafficTracker) FlushTotals() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.totalsDirty {
		t.persistTotalsLocked()
	}
}

// ResetDisplayTotals 仅清零客户端本地界面展示的全局与单节点累计流量统计，不影响待上报给服务端的计费分钟桶。
func (t *TrafficTracker) ResetDisplayTotals() {
	t.upTotal.Store(0)
	t.downTotal.Store(0)
	t.mu.Lock()
	t.nodeTotals = make(map[string][2]int64)
	t.totalsDirty = false
	if t.totalsFile != "" {
		_ = os.Remove(t.totalsFile)
	}
	t.mu.Unlock()
}

func (t *TrafficTracker) ResetAll() {
	t.upTotal.Store(0)
	t.downTotal.Store(0)
	t.ClearRates()
	t.mu.Lock()
	t.buckets = make(map[string]*protocol.UsageBucket)
	t.nodeTotals = make(map[string][2]int64)
	t.totalsDirty = false
	_ = os.Remove(t.file)
	if t.totalsFile != "" {
		_ = os.Remove(t.totalsFile)
	}
	t.mu.Unlock()
}

func (t *TrafficTracker) addDelta(bucketUnix int64, proxyUp, proxyDown int64, nodeDeltas map[int64][2]int64, nodeNameDeltas map[string][2]int64, grants map[int64]string) {
	if proxyUp == 0 && proxyDown == 0 && len(nodeDeltas) == 0 && len(nodeNameDeltas) == 0 {
		return
	}
	newUp := t.upTotal.Add(proxyUp)
	newDown := t.downTotal.Add(proxyDown)

	t.mu.Lock()
	defer t.mu.Unlock()

	if proxyUp > 0 || proxyDown > 0 {
		key := fmt.Sprintf("%d:0", bucketUnix)
		b, ok := t.buckets[key]
		if !ok {
			b = &protocol.UsageBucket{BucketStart: bucketUnix, NodeID: 0}
			t.buckets[key] = b
		}
		b.UplinkTotal += proxyUp
		b.DownlinkTotal += proxyDown
		t.totalsDirty = true
	}
	for name, pair := range nodeNameDeltas {
		if name == "" || (pair[0] <= 0 && pair[1] <= 0) {
			continue
		}
		cur := t.nodeTotals[name]
		t.nodeTotals[name] = [2]int64{cur[0] + pair[0], cur[1] + pair[1]}
		t.totalsDirty = true
	}
	for nid, pair := range nodeDeltas {
		if pair[0] <= 0 && pair[1] <= 0 {
			continue
		}
		key := fmt.Sprintf("%d:%d", bucketUnix, nid)
		b, ok := t.buckets[key]
		if !ok {
			b = &protocol.UsageBucket{BucketStart: bucketUnix, NodeID: nid, Grant: grants[nid]}
			t.buckets[key] = b
		}
		b.UplinkTotal += pair[0]
		b.DownlinkTotal += pair[1]
	}
	t.persistLocked()
	if t.totalsDirty && (t.lastTotalsSaved.IsZero() || time.Since(t.lastTotalsSaved) >= 2*time.Second) {
		t.persistTotalsWithGlobalsLocked(newUp, newDown)
	}
}

func (t *TrafficTracker) persistTotalsLocked() {
	t.persistTotalsWithGlobalsLocked(t.upTotal.Load(), t.downTotal.Load())
}

func (t *TrafficTracker) persistTotalsWithGlobalsLocked(upTot, downTot int64) {
	if t.totalsFile == "" {
		t.totalsDirty = false
		return
	}
	snap := persistedUsageTotals{
		UpTotal:   upTot,
		DownTotal: downTot,
		Nodes:     t.nodeTotals,
	}
	if data, err := json.Marshal(snap); err == nil {
		tmp := t.totalsFile + ".tmp"
		if os.WriteFile(tmp, data, 0o600) == nil {
			_ = os.Rename(tmp, t.totalsFile)
		}
	}
	t.totalsDirty = false
	t.lastTotalsSaved = time.Now()
}

func (t *TrafficTracker) PendingBuckets(maxCount int) []protocol.UsageBucket {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]protocol.UsageBucket, 0, len(t.buckets))
	nowMin := (time.Now().Unix() / 60) * 60
	for k, b := range t.buckets {
		if b.BucketStart < nowMin-6*86400 {
			delete(t.buckets, k)
			continue
		}
		out = append(out, *b)
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

func (t *TrafficTracker) Acknowledge(acks []protocol.UsageAck) {
	t.mu.Lock()
	defer t.mu.Unlock()
	nowMin := (time.Now().Unix() / 60) * 60
	for _, a := range acks {
		key := fmt.Sprintf("%d:%d", a.BucketStart, a.NodeID)
		if b, ok := t.buckets[key]; ok {
			// 已过去的整分钟桶且服务端确认金额 >= 本地累计金额，即可安全移除，仅保留当前活跃分钟桶继续单调累加
			if a.BucketStart < nowMin && a.UplinkTotal >= b.UplinkTotal && a.DownlinkTotal >= b.DownlinkTotal {
				delete(t.buckets, key)
			}
		}
	}
	t.persistLocked()
}

func (t *TrafficTracker) persistLocked() {
	if t.file == "" {
		return
	}
	list := make([]*protocol.UsageBucket, 0, len(t.buckets))
	for _, b := range t.buckets {
		list = append(list, b)
	}
	if data, err := json.Marshal(list); err == nil {
		_ = os.WriteFile(t.file, data, 0o600)
	}
}

type wsConnSnapshot struct {
	Connections []struct {
		ID       string   `json:"id"`
		Upload   int64    `json:"upload"`
		Download int64    `json:"download"`
		Chains   []string `json:"chains"`
	} `json:"connections"`
}

// WatchCoreConnections 持续订阅 Mihomo /connections，仅统计真实走代理出站的流量（彻底摒弃本地双跳 SOCKS5 中继！）。
func WatchCoreConnections(ctx context.Context, ctrlPort int, ctrlSecret string, tracker *TrafficTracker, getGrants func() []protocol.NodeUsageGrant) {
	defer tracker.ClearRates()
	seenFlows := make(map[string][2]int64)
	lastTick := time.Now()

	for {
		if ctx.Err() != nil {
			return
		}
		wsURL := fmt.Sprintf("ws://127.0.0.1:%d/connections?interval=1000", ctrlPort)
		hdr := http.Header{}
		hdr.Set("Authorization", "Bearer "+ctrlSecret)
		dialer := websocket.Dialer{HandshakeTimeout: 4 * time.Second}
		conn, _, err := dialer.DialContext(ctx, wsURL, hdr)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
				continue
			}
		}

		for {
			if ctx.Err() != nil {
				_ = conn.Close()
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, msg, err := conn.ReadMessage()
			if err != nil {
				_ = conn.Close()
				break
			}
			var snap wsConnSnapshot
			if json.Unmarshal(msg, &snap) != nil {
				continue
			}

			grants := getGrants()
			grantByName := make(map[string]protocol.NodeUsageGrant, len(grants))
			grantHexByID := make(map[int64]string, len(grants))
			for _, g := range grants {
				grantByName[g.Name] = g
				grantHexByID[g.ID] = g.Grant
			}

			activeIDs := make(map[string]bool, len(snap.Connections))
			var deltaUp, deltaDown int64
			nodeDeltas := make(map[int64][2]int64)
			nodeNameDeltas := make(map[string][2]int64)

			for _, c := range snap.Connections {
				activeIDs[c.ID] = true
				prev := seenFlows[c.ID]
				dUp := max(int64(0), c.Upload-prev[0])
				dDown := max(int64(0), c.Download-prev[1])
				seenFlows[c.ID] = [2]int64{c.Upload, c.Download}

				if dUp == 0 && dDown == 0 {
					continue
				}
				isProxy := false
				var matchedLeafName string
				for _, ch := range c.Chains {
					if ch == configmerge.ProxyGroupName {
						isProxy = true
					}
					if ng, ok := grantByName[ch]; ok {
						isProxy = true
						matchedLeafName = ch
						cur := nodeDeltas[ng.ID]
						nodeDeltas[ng.ID] = [2]int64{cur[0] + dUp, cur[1] + dDown}
					}
				}
				if isProxy {
					if matchedLeafName == "" {
						for _, ch := range c.Chains {
							up := strings.ToUpper(strings.TrimSpace(ch))
							if up != "" && up != configmerge.ProxyGroupName && up != "DIRECT" && up != "REJECT" && up != "REJECT-DROP" && up != "GLOBAL" && up != "PASS" {
								matchedLeafName = ch
								break
							}
						}
					}
					if matchedLeafName != "" {
						curN := nodeNameDeltas[matchedLeafName]
						nodeNameDeltas[matchedLeafName] = [2]int64{curN[0] + dUp, curN[1] + dDown}
					}
					deltaUp += dUp
					deltaDown += dDown
				}
			}

			for oldID := range seenFlows {
				if !activeIDs[oldID] {
					delete(seenFlows, oldID)
				}
			}

			now := time.Now()
			elapsed := now.Sub(lastTick).Seconds()
			if elapsed < 0.2 {
				elapsed = 1.0
			}
			lastTick = now
			tracker.upRate.Store(int64(float64(deltaUp) / elapsed))
			tracker.downRate.Store(int64(float64(deltaDown) / elapsed))

			bucketUnix := (now.UTC().Unix() / 60) * 60
			tracker.addDelta(bucketUnix, deltaUp, deltaDown, nodeDeltas, nodeNameDeltas, grantHexByID)
		}
	}
}
