package clientcore

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zsancc/zsp/internal/protocol"
)

// ClientVersion 客户端语义化版本号，构建时可通过 -ldflags "-X github.com/zsancc/zsp/internal/clientcore.ClientVersion=x.y.z" 注入。
var ClientVersion = "2.0.0"

// ClientPlatform 与 ClientArch 默认取自 runtime，Android 静态交叉编译为 linux/arm64 时可覆写为 "android"/"arm64"。
var ClientPlatform = runtime.GOOS
var ClientArch = runtime.GOARCH

// RemoteError 区分服务端明确拒绝（401/403）与普通网络不可达（保留离线缓存不中断）。
type RemoteError struct {
	Status  int
	Code    string
	Message string
}

func (e *RemoteError) Error() string {
	return e.Message
}

func IsUnauthorized(err error) bool {
	var re *RemoteError
	return errors.As(err, &re) && re.Status == http.StatusUnauthorized
}

// BackendClient 多服务入口自动故障切换客户端（显式禁用代理，避免管理面流量钻进自身代理死锁）。
type BackendClient struct {
	httpClient     *http.Client
	downloadClient *http.Client

	mu         sync.RWMutex
	origins    []string
	activeOrig string
	token      string
}

func NewBackendClient(primary string, manuals, learned []string, token string) *BackendClient {
	directTransport := &http.Transport{
		Proxy: nil, // 严禁走系统代理，防止自身请求回环
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	dlTransport := directTransport.Clone()
	dlTransport.ResponseHeaderTimeout = 45 * time.Second

	bc := &BackendClient{
		httpClient: &http.Client{
			Transport: directTransport,
			Timeout:   20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				// 仅允许同主机名的 HTTP -> HTTPS 规范化重定向，阻断校园网异域认证门户劫持
				if len(via) > 0 && strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
					return nil
				}
				return http.ErrUseLastResponse
			},
		},
		downloadClient: &http.Client{
			Transport: dlTransport,
			Timeout:   15 * time.Minute,
		},
	}
	bc.Configure(primary, manuals, learned, token)
	return bc
}

func (b *BackendClient) Configure(primary string, manuals, learned []string, token string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var list []string
	add := func(raw string) {
		u := normalizeOrigin(raw)
		if u == "" {
			return
		}
		for _, ex := range list {
			if strings.EqualFold(ex, u) {
				return
			}
		}
		list = append(list, u)
	}
	add(primary)
	for _, m := range manuals {
		add(m)
	}
	for _, l := range learned {
		add(l)
	}
	if len(list) == 0 {
		if def := normalizeOrigin(DefaultServerURL); def != "" {
			list = []string{def}
		}
	}
	oldPrimary := ""
	if len(b.origins) > 0 {
		oldPrimary = b.origins[0]
	}
	b.origins = list
	b.token = strings.TrimSpace(token)
	if len(list) == 0 {
		b.activeOrig = ""
		return
	}
	activeStillValid := false
	for _, o := range list {
		if strings.EqualFold(o, b.activeOrig) {
			activeStillValid = true
			break
		}
	}
	// 当原主入口变化或当前活跃入口已不在候选列表中时，立即切回新主入口
	if b.activeOrig == "" || !activeStillValid || (oldPrimary != "" && !strings.EqualFold(oldPrimary, list[0])) {
		b.activeOrig = list[0]
	}
}

func (b *BackendClient) ActiveOrigin() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.activeOrig
}

func (b *BackendClient) orderedOrigins() ([]string, string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]string, 0, len(b.origins))
	if b.activeOrig != "" {
		for _, o := range b.origins {
			if o == b.activeOrig {
				out = append(out, o)
				break
			}
		}
	}
	for _, o := range b.origins {
		if o != b.activeOrig {
			out = append(out, o)
		}
	}
	return out, b.token
}

func (b *BackendClient) markSuccess(origin string) {
	b.mu.Lock()
	b.activeOrig = origin
	b.mu.Unlock()
}

func describeTransportErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "请求超时"
	}
	if errors.Is(err, context.Canceled) {
		return "操作已取消"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "域名解析失败"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "连接超时"
	}
	msg := strings.TrimSpace(err.Error())
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "tls") || strings.Contains(low, "certificate"):
		return "TLS 握手失败"
	case strings.Contains(low, "refused"):
		return "目标端口拒绝连接"
	case strings.Contains(low, "reset") || strings.Contains(low, "forcibly closed") || strings.Contains(low, "eof"):
		return "连接被中断或重置"
	}
	return "网络连接异常 (" + msg + ")"
}

func (b *BackendClient) doJSON(ctx context.Context, method, apiPath string, reqBody any, headers map[string]string, respDst any) (notModified bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("同步请求未完成：%s", describeTransportErr(err))
	}
	origins, tok := b.orderedOrigins()
	if len(origins) == 0 {
		return false, errors.New("尚未配置控制面服务端地址，请先在设置中填写")
	}
	var bodyBytes []byte
	if reqBody != nil {
		bodyBytes, err = json.Marshal(reqBody)
		if err != nil {
			return false, err
		}
	}

	var errs []string
	for _, base := range origins {
		var resp *http.Response
		var reqErr error
		// 对瞬时连接重置 / 偶发丢包自动原地重试 1 次
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				reqErr = ctx.Err()
				break
			}
			var reader io.Reader
			if bodyBytes != nil {
				reader = bytes.NewReader(bodyBytes)
			}
			req, buildErr := http.NewRequestWithContext(ctx, method, base+apiPath, reader)
			if buildErr != nil {
				reqErr = buildErr
				break
			}
			req.Header.Set("User-Agent", "zsp-client/"+ClientVersion)
			req.Header.Set("X-Zsp-Platform", ClientPlatform)
			req.Header.Set("X-Zsp-Arch", ClientArch)
			if bodyBytes != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			if tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, reqErr = b.httpClient.Do(req)
			if reqErr == nil {
				break
			}
			if attempt == 0 && ctx.Err() == nil {
				time.Sleep(250 * time.Millisecond)
			}
		}
		if reqErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", base, describeTransportErr(reqErr)))
			continue
		}
		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusNotModified {
			b.markSuccess(base)
			return true, nil
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if respDst != nil && len(rawResp) > 0 {
				if decErr := json.Unmarshal(rawResp, respDst); decErr != nil {
					errs = append(errs, fmt.Sprintf("%s: 响应非预期 JSON（可能被校园网认证页拦截）", base))
					continue
				}
			}
			b.markSuccess(base)
			return false, nil
		}

		var env protocol.ApiErrorEnvelope
		if json.Unmarshal(rawResp, &env) == nil && (env.Service == "zsp" || env.Service == "zsproxy") && env.Error.Message != "" {
			re := &RemoteError{
				Status:  resp.StatusCode,
				Code:    env.Error.Code,
				Message: env.Error.Message,
			}
			// 服务端已明确响应的业务状态（400/401/403/404 无节点/429 限流）直接原样透传，绝不伪装成“服务入口不可达”！
			if resp.StatusCode == http.StatusUnauthorized ||
				resp.StatusCode == http.StatusForbidden ||
				resp.StatusCode == http.StatusBadRequest ||
				resp.StatusCode == http.StatusNotFound ||
				resp.StatusCode == http.StatusTooManyRequests {
				b.markSuccess(base)
				return false, re
			}
			errs = append(errs, fmt.Sprintf("%s: %s", base, re.Message))
			continue
		}
		errs = append(errs, fmt.Sprintf("%s: HTTP %d", base, resp.StatusCode))
	}
	return false, fmt.Errorf("连接服务入口失败 (%s)", strings.Join(errs, "；"))
}

func (b *BackendClient) Redeem(ctx context.Context, req protocol.RedeemRequest) (*protocol.RedeemResponse, error) {
	var out protocol.RedeemResponse
	_, err := b.doJSON(ctx, http.MethodPost, "/api/v1/auth/redeem", req, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (b *BackendClient) Logout(ctx context.Context) error {
	_, err := b.doJSON(ctx, http.MethodPost, "/api/v1/auth/logout", map[string]any{}, nil, nil)
	return err
}

func (b *BackendClient) Manifest(ctx context.Context) (*protocol.ManifestResponse, error) {
	path := fmt.Sprintf("/api/v1/manifest?platform=%s&arch=%s", ClientPlatform, ClientArch)
	var out protocol.ManifestResponse
	_, err := b.doJSON(ctx, http.MethodGet, path, nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (b *BackendClient) Config(ctx context.Context, ifNoneMatch string) (*protocol.ConfigResponse, bool, error) {
	hdr := map[string]string{}
	if ifNoneMatch != "" {
		hdr["If-None-Match"] = `"` + ifNoneMatch + `"`
	}
	var out protocol.ConfigResponse
	notMod, err := b.doJSON(ctx, http.MethodGet, "/api/v1/config", nil, hdr, &out)
	if err != nil {
		return nil, false, err
	}
	if notMod {
		return nil, true, nil
	}
	return &out, false, nil
}

func (b *BackendClient) ReportTraffic(ctx context.Context, report protocol.TrafficReport) (*protocol.TrafficAck, error) {
	var out protocol.TrafficAck
	_, err := b.doJSON(ctx, http.MethodPost, "/api/v1/traffic/sync", report, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

type progressReader struct {
	r          io.Reader
	total      int64
	read       int64
	lastReport time.Time
	onProgress func(downloaded, total int64)
}

func (pr *progressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	if n > 0 {
		pr.read += int64(n)
		if pr.onProgress != nil {
			now := time.Now()
			if now.Sub(pr.lastReport) >= 180*time.Millisecond || err == io.EOF {
				pr.lastReport = now
				pr.onProgress(pr.read, pr.total)
			}
		}
	}
	return n, err
}

// DownloadAndExtractVerified 从可用服务入口流式下载内核或 Geo 资产，严格校验 SHA-256 后解压/安装到目标目录。
func (b *BackendClient) DownloadAndExtractVerified(ctx context.Context, asset *protocol.ReleaseView, destDir string) error {
	return b.DownloadAndExtractVerifiedWithProgress(ctx, asset, destDir, nil)
}

func (b *BackendClient) downloadAssetToFile(ctx context.Context, asset *protocol.ReleaseView, destFile string, onProgress func(downloaded, total int64)) (string, string, error) {
	if asset == nil || asset.URL == "" {
		return "", "", errors.New("服务端未启用该平台资源包")
	}
	origins, tok := b.orderedOrigins()
	uParsed, err := url.Parse(asset.URL)
	if err != nil {
		return "", "", err
	}
	var candidateURLs []string
	if strings.HasPrefix(uParsed.Path, "/dl/") {
		for _, orig := range origins {
			candidateURLs = append(candidateURLs, orig+uParsed.Path)
		}
		if len(candidateURLs) == 0 {
			return "", "", errors.New("尚未配置控制面服务端地址，无法下载资源包")
		}
	} else {
		candidateURLs = []string{asset.URL}
	}

	if err := os.MkdirAll(filepath.Dir(destFile), 0o700); err != nil {
		return "", "", err
	}

	var (
		dlSuccess bool
		lastErr   error
		gotSHA    string
	)
	for _, targetURL := range candidateURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "zsp-client/"+ClientVersion)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := b.downloadClient.Do(req)
		if err != nil {
			lastErr = errors.New(describeTransportErr(err))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		f, err := os.Create(destFile)
		if err != nil {
			resp.Body.Close()
			return "", "", err
		}
		hasher := sha256.New()
		total := resp.ContentLength
		if total <= 0 && asset.Size > 0 {
			total = asset.Size
		}
		pr := &progressReader{
			r:          resp.Body,
			total:      total,
			onProgress: onProgress,
		}
		_, copyErr := io.Copy(io.MultiWriter(f, hasher), pr)
		f.Close()
		resp.Body.Close()
		if copyErr != nil {
			_ = os.Remove(destFile)
			lastErr = errors.New(describeTransportErr(copyErr))
			continue
		}
		gotSHA = hex.EncodeToString(hasher.Sum(nil))
		if asset.SHA256 != "" && !strings.EqualFold(gotSHA, asset.SHA256) {
			_ = os.Remove(destFile)
			lastErr = errors.New("文件 SHA256 校验不一致")
			continue
		}
		dlSuccess = true
		break
	}
	if !dlSuccess {
		return "", "", fmt.Errorf("下载失败 (%v)", lastErr)
	}
	return uParsed.Path, gotSHA, nil
}

func (b *BackendClient) DownloadAndExtractVerifiedWithProgress(ctx context.Context, asset *protocol.ReleaseView, destDir string, onProgress func(downloaded, total int64)) error {
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	tmpArchive := filepath.Join(destDir, fmt.Sprintf(".dl-%d.tmp", time.Now().UnixNano()))
	defer os.Remove(tmpArchive)

	urlPath, _, err := b.downloadAssetToFile(ctx, asset, tmpArchive, onProgress)
	if err != nil {
		return err
	}

	lowerPath := strings.ToLower(urlPath)
	if strings.HasSuffix(lowerPath, ".zip") {
		return extractZipFlat(tmpArchive, destDir)
	}
	if strings.HasSuffix(lowerPath, ".gz") {
		return extractGzipCore(tmpArchive, destDir)
	}
	// 单个可执行文件（如直接上传了 mihomo.exe）
	exeName := filepath.Base(urlPath)
	if strings.Contains(strings.ToLower(exeName), "mihomo") {
		if runtime.GOOS == "windows" {
			exeName = "mihomo.exe"
		} else {
			exeName = "mihomo"
		}
	}
	destFile := filepath.Join(destDir, exeName)
	_ = os.Chmod(tmpArchive, 0o755)
	_ = os.Remove(destFile)
	if err := os.Rename(tmpArchive, destFile); err != nil {
		return err
	}
	return nil
}

func extractGzipCore(gzPath, destDir string) error {
	f, err := os.Open(gzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()

	exeName := "mihomo"
	if runtime.GOOS == "windows" {
		exeName = "mihomo.exe"
	}
	tmpOut := filepath.Join(destDir, "."+exeName+".tmp")
	outFile, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(outFile, io.LimitReader(gr, 200<<20))
	outFile.Close()
	if copyErr != nil {
		return copyErr
	}
	finalOut := filepath.Join(destDir, exeName)
	_ = os.Remove(finalOut)
	return os.Rename(tmpOut, finalOut)
}

func extractZipFlat(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		low := strings.ToLower(base)
		if strings.HasPrefix(low, "mihomo") && strings.HasSuffix(low, ".exe") {
			base = "mihomo.exe"
		} else if strings.HasPrefix(low, "mihomo") && runtime.GOOS != "windows" {
			base = "mihomo"
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		tmpOut := filepath.Join(destDir, "."+base+".tmp")
		outFile, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(outFile, io.LimitReader(rc, 200<<20))
		outFile.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		finalOut := filepath.Join(destDir, base)
		_ = os.Remove(finalOut)
		if err := os.Rename(tmpOut, finalOut); err != nil {
			return err
		}
	}
	return nil
}

func normalizeOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
