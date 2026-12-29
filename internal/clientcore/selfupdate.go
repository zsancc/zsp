package clientcore

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zsancc/zsp/internal/protocol"
)

const minClientExeBytes = 4096

// StagedClientUpdate 表示已后台下载并校验通过、等待原地替换的客户端新版本元数据。
type StagedClientUpdate struct {
	Version       string `json:"version"`
	MinVersion    string `json:"minVersion,omitempty"`
	Notes         string `json:"notes,omitempty"`
	PackageSHA256 string `json:"packageSha256,omitempty"`
	ExeSHA256     string `json:"exeSha256"`
	FilePath      string `json:"filePath"`
	StagedAt      int64  `json:"stagedAt"`
}

// ApplyUpdateResult 记录一次原地热替换更新的执行结果。
type ApplyUpdateResult struct {
	NewExePath  string
	BackupPath  string
	Relocated   bool
	PathChanged bool
	Version     string
}

var (
	selfSHAOnce sync.Once
	selfSHAVal  string
)

// CurrentExecutablePath 返回当前运行可执行文件的真实规范路径。
func CurrentExecutablePath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if realPath, err := filepath.EvalSymlinks(p); err == nil && realPath != "" {
		return realPath, nil
	}
	return p, nil
}

// CurrentExecutableSHA256 返回当前运行可执行文件的 SHA256（进程期内缓存），用于防止版本标错造成无限重启死循环。
func CurrentExecutableSHA256() string {
	selfSHAOnce.Do(func() {
		p, err := CurrentExecutablePath()
		if err != nil {
			return
		}
		if sum, err := ComputeFileSHA256(p); err == nil {
			selfSHAVal = sum
		}
	})
	return selfSHAVal
}

// ComputeFileSHA256 计算指定文件的十六进制小写 SHA256。
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateClientExecutableFile 校验文件是否为对应平台的合法可执行二进制。
func ValidateClientExecutableFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Size() < minClientExeBytes {
		return fmt.Errorf("更新包可执行文件不完整 (%d 字节)", st.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return err
	}
	switch ClientPlatform {
	case "windows":
		if magic[0] != 'M' || magic[1] != 'Z' {
			return errors.New("更新文件不是合法的 Windows PE (.exe) 程序")
		}
	case "android":
		if string(magic[:]) != "PK\x03\x04" {
			return errors.New("更新文件不是合法的 Android APK 安装包")
		}
	case "linux":
		if string(magic[:]) != "\x7fELF" {
			return errors.New("更新文件不是合法的 Linux ELF 程序")
		}
	}
	return nil
}

func LoadStagedClientUpdate(paths Paths) (*StagedClientUpdate, error) {
	raw, err := os.ReadFile(paths.StagedUpdateFile)
	if err != nil {
		return nil, err
	}
	var st StagedClientUpdate
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if strings.TrimSpace(st.Version) == "" || strings.TrimSpace(st.FilePath) == "" || strings.TrimSpace(st.ExeSHA256) == "" {
		return nil, errors.New("暂存更新元数据不完整")
	}
	if err := ValidateClientExecutableFile(st.FilePath); err != nil {
		return nil, err
	}
	gotSHA, err := ComputeFileSHA256(st.FilePath)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(gotSHA, st.ExeSHA256) {
		return nil, errors.New("暂存更新文件哈希校验失败")
	}
	return &st, nil
}

func SaveStagedClientUpdate(paths Paths, st *StagedClientUpdate) error {
	if st == nil {
		return nil
	}
	if err := os.MkdirAll(paths.UpdateDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := paths.StagedUpdateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, paths.StagedUpdateFile)
}

func ClearStagedClientUpdate(paths Paths) {
	if raw, err := os.ReadFile(paths.StagedUpdateFile); err == nil {
		var st StagedClientUpdate
		if json.Unmarshal(raw, &st) == nil && st.FilePath != "" {
			_ = os.Remove(st.FilePath)
		}
	}
	_ = os.Remove(paths.StagedUpdateFile)
}

// CleanupOldExecutable 清理上次原地热更新后在当前可执行文件同目录下留下的 .old 与 .new 残余文件（兼容版本号改名场景）。
func CleanupOldExecutable() {
	exePath, err := CurrentExecutablePath()
	if err != nil || exePath == "" {
		return
	}
	cleanupOldExecutableAt(exePath)
}

func isManagedBackupFileName(baseName string) bool {
	low := strings.ToLower(strings.TrimSpace(baseName))
	if !(strings.HasSuffix(low, ".old") || strings.HasSuffix(low, ".new")) {
		return false
	}
	return strings.HasPrefix(low, "zsp-client") || strings.HasPrefix(low, "zsproxy-client")
}

func cleanupOldExecutableAt(exePath string) {
	candidates := make([]string, 0, 4)
	seen := make(map[string]bool)
	add := func(p string) {
		clean := filepath.Clean(p)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		candidates = append(candidates, clean)
	}

	add(exePath + ".new")
	add(exePath + ".old")
	dir := filepath.Dir(exePath)
	if entries, err := os.ReadDir(dir); err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			if isManagedBackupFileName(ent.Name()) {
				add(filepath.Join(dir, ent.Name()))
			}
		}
	}

	for _, p := range candidates {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if strings.HasSuffix(strings.ToLower(p), ".new") {
			_ = os.Remove(p)
			continue
		}
		for i := 0; i < 10; i++ {
			if err := os.Remove(p); err == nil || os.IsNotExist(err) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
}

func sanitizeVersionFileToken(ver string) string {
	v := protocol.NormalizeVersion(ver)
	if v == "" {
		return "latest"
	}
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, v)
}

// StageClientUpdateWithProgress 从服务端下载新客户端包（支持裸 .exe 或 .zip），校验 SHA256 与可执行头后暂存就绪。
func (b *BackendClient) StageClientUpdateWithProgress(
	ctx context.Context,
	paths Paths,
	asset *protocol.ReleaseView,
	onProgress func(downloaded, total int64),
) (*StagedClientUpdate, error) {
	if asset == nil || strings.TrimSpace(asset.URL) == "" || strings.TrimSpace(asset.Version) == "" {
		return nil, errors.New("服务端未下发有效的客户端更新包信息")
	}

	// 若本地已暂存了同版本同 SHA256 且完整性校验通过的更新包，直接秒级复用不重复下载。
	if existing, err := LoadStagedClientUpdate(paths); err == nil {
		sameVer := protocol.CompareVersions(existing.Version, asset.Version) == 0
		samePkg := asset.SHA256 != "" && (strings.EqualFold(existing.PackageSHA256, asset.SHA256) || strings.EqualFold(existing.ExeSHA256, asset.SHA256))
		if sameVer && (samePkg || asset.SHA256 == "") {
			existing.MinVersion = asset.MinVersion
			existing.Notes = asset.Notes
			_ = SaveStagedClientUpdate(paths, existing)
			return existing, nil
		}
	}

	if err := os.MkdirAll(paths.UpdateDir, 0o700); err != nil {
		return nil, err
	}
	tmpDownload := filepath.Join(paths.UpdateDir, fmt.Sprintf(".client-dl-%d.tmp", time.Now().UnixNano()))
	defer os.Remove(tmpDownload)

	urlPath, pkgSHA, err := b.downloadAssetToFile(ctx, asset, tmpDownload, onProgress)
	if err != nil {
		return nil, err
	}

	ext := ""
	switch ClientPlatform {
	case "windows":
		ext = ".exe"
	case "android":
		ext = ".apk"
	}
	targetFile := filepath.Join(paths.UpdateDir, fmt.Sprintf("zsp-client-v%s%s", sanitizeVersionFileToken(asset.Version), ext))
	tmpStaged := targetFile + ".part"
	defer os.Remove(tmpStaged)

	isZip := ClientPlatform != "android" && strings.HasSuffix(strings.ToLower(urlPath), ".zip")
	if !isZip && ClientPlatform != "android" {
		if f, oErr := os.Open(tmpDownload); oErr == nil {
			var hdr [4]byte
			_, _ = io.ReadFull(f, hdr[:])
			f.Close()
			if string(hdr[:]) == "PK\x03\x04" {
				isZip = true
			}
		}
	}

	var exeSHA string
	if isZip {
		exeSHA, err = extractClientExeFromZip(tmpDownload, tmpStaged)
		if err != nil {
			return nil, err
		}
	} else {
		exeSHA, err = copyFileWithSHA256(tmpDownload, tmpStaged, 0o755)
		if err != nil {
			return nil, err
		}
	}

	if err := ValidateClientExecutableFile(tmpStaged); err != nil {
		return nil, err
	}

	// 清理其他过期的暂存更新文件
	if entries, rErr := os.ReadDir(paths.UpdateDir); rErr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, "zsp-client-") && !strings.HasSuffix(name, ".part") {
				p := filepath.Join(paths.UpdateDir, name)
				if p != targetFile {
					_ = os.Remove(p)
				}
			}
		}
	}

	_ = os.Remove(targetFile)
	if err := os.Rename(tmpStaged, targetFile); err != nil {
		return nil, err
	}

	staged := &StagedClientUpdate{
		Version:       asset.Version,
		MinVersion:    asset.MinVersion,
		Notes:         asset.Notes,
		PackageSHA256: pkgSHA,
		ExeSHA256:     exeSHA,
		FilePath:      targetFile,
		StagedAt:      time.Now().Unix(),
	}
	if err := SaveStagedClientUpdate(paths, staged); err != nil {
		return nil, err
	}
	return staged, nil
}

func extractClientExeFromZip(zipPath, destExePath string) (string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("解析客户端 zip 压缩包失败: %w", err)
	}
	defer zr.Close()

	var picked *zip.File
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := strings.ToLower(filepath.Base(f.Name))
		if runtime.GOOS == "windows" {
			if !strings.HasSuffix(base, ".exe") {
				continue
			}
			// 优先选择 zsp-client.exe，避免误选中内含的其他工具 exe
			if strings.Contains(base, "zsp") {
				picked = f
				break
			}
			if picked == nil {
				picked = f
			}
		} else {
			if picked == nil {
				picked = f
			}
		}
	}
	if picked == nil {
		return "", errors.New("压缩包内未找到客户端可执行文件")
	}

	rc, err := picked.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()

	out, err := os.OpenFile(destExePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, 256<<20))
	closeErr := out.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFileWithSHA256(src, dst string, mode os.FileMode) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, h), in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dst)
		return "", copyErr
	}
	if syncErr != nil {
		_ = os.Remove(dst)
		return "", syncErr
	}
	if closeErr != nil {
		_ = os.Remove(dst)
		return "", closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isManagedClientExeName(baseName string) bool {
	low := strings.ToLower(strings.TrimSpace(baseName))
	if low == "" || low == "." {
		return true
	}
	stem := strings.TrimSuffix(low, ".exe")
	return stem == "zsp-client" ||
		strings.HasPrefix(stem, "zsp-client-") ||
		stem == "zsproxy-client" ||
		strings.HasPrefix(stem, "zsproxy-client-")
}

func versionedClientExeBase(version string) string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("zsp-client-v%s%s", sanitizeVersionFileToken(version), ext)
}

func resolveUpdateTargetPath(currentExePath, newVersion string) string {
	cleanCur := filepath.Clean(currentExePath)
	if isManagedClientExeName(filepath.Base(cleanCur)) {
		return filepath.Join(filepath.Dir(cleanCur), versionedClientExeBase(newVersion))
	}
	return cleanCur
}

func sameExecutablePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// ApplyStagedClientUpdateToTarget 将已校验的暂存更新包原地原子替换到 targetExePath 所在目录。
// 若原程序采用标准命名（zsp-client.exe / zsp-client-v*.exe），热更新会自动同步升级为带新版本号的文件名（如 zsp-client-v2.1.3.exe）并将旧程序改为 .old（下次启动自动清理）；
// 若用户主动自定义了文件名，则保留自定义文件名原地替换；若原目录不可写，则降级托管安装到 paths.RootDir/app/ 下，不破坏任何用户数据。
func ApplyStagedClientUpdateToTarget(paths Paths, staged *StagedClientUpdate, targetExePath string) (*ApplyUpdateResult, error) {
	if staged == nil {
		return nil, errors.New("没有就绪的客户端更新包")
	}
	if err := ValidateClientExecutableFile(staged.FilePath); err != nil {
		return nil, err
	}
	gotSHA, err := ComputeFileSHA256(staged.FilePath)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(gotSHA, staged.ExeSHA256) {
		return nil, errors.New("更新包二次校验失败，已终止替换")
	}

	if strings.TrimSpace(targetExePath) == "" {
		targetExePath, err = CurrentExecutablePath()
		if err != nil {
			return nil, err
		}
	}

	destInPlace := resolveUpdateTargetPath(targetExePath, staged.Version)

	// 尝试在原目录原地原子替换（并同步更新版本号文件名）
	res, err := replaceExecutableInPlace(staged, targetExePath, destInPlace)
	if err == nil {
		ClearStagedClientUpdate(paths)
		return res, nil
	}

	// 原目录不可写时自动降级到用户可写目录 %LOCALAPPDATA%\zsp\app\zsp-client-vX.Y.Z.exe
	fallbackDir := filepath.Join(paths.RootDir, "app")
	exeBase := filepath.Base(destInPlace)
	if exeBase == "" || exeBase == "." {
		exeBase = versionedClientExeBase(staged.Version)
	}
	fallbackPath := filepath.Join(fallbackDir, exeBase)
	if sameExecutablePath(fallbackPath, targetExePath) {
		return nil, fmt.Errorf("原地替换客户端失败: %w", err)
	}
	if res2, err2 := replaceExecutableInPlace(staged, fallbackPath, fallbackPath); err2 == nil {
		res2.Relocated = true
		res2.PathChanged = true
		ClearStagedClientUpdate(paths)
		return res2, nil
	} else {
		return nil, fmt.Errorf("原地替换失败 (%v)，回退目录安装亦失败 (%v)", err, err2)
	}
}

func replaceExecutableInPlace(staged *StagedClientUpdate, currentExePath, destExePath string) (*ApplyUpdateResult, error) {
	newPath := destExePath + ".new"

	// 1. 先复制到目标同卷 .new 文件并实时二次校验 SHA256（解决跨盘符无法 Rename 问题）
	copiedSHA, err := copyFileWithSHA256(staged.FilePath, newPath, 0o755)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(copiedSHA, staged.ExeSHA256) {
		_ = os.Remove(newPath)
		return nil, errors.New("写入目标卷后 SHA256 校验不一致")
	}

	if sameExecutablePath(currentExePath, destExePath) {
		oldPath := currentExePath + ".old"
		_ = os.Remove(oldPath)

		hadOriginal := false
		if _, statErr := os.Stat(currentExePath); statErr == nil {
			hadOriginal = true
			if err := os.Rename(currentExePath, oldPath); err != nil {
				_ = os.Remove(newPath)
				return nil, fmt.Errorf("重命名旧程序失败: %w", err)
			}
		}

		if err := os.Rename(newPath, destExePath); err != nil {
			_ = os.Remove(newPath)
			if hadOriginal {
				_ = os.Rename(oldPath, currentExePath)
			}
			return nil, fmt.Errorf("切换到新程序失败: %w", err)
		}

		return &ApplyUpdateResult{
			NewExePath:  destExePath,
			BackupPath:  oldPath,
			PathChanged: false,
			Version:     staged.Version,
		}, nil
	}

	// 跨版本文件名升级（例如 zsp-client-v2.1.2.exe -> zsp-client-v2.1.3.exe，或旧 zsp-client.exe -> zsp-client-v2.1.3.exe）
	curOld := currentExePath + ".old"
	destOld := destExePath + ".old"
	_ = os.Remove(curOld)
	_ = os.Remove(destOld)

	hadDest := false
	if _, statErr := os.Stat(destExePath); statErr == nil {
		hadDest = true
		if err := os.Rename(destExePath, destOld); err != nil {
			_ = os.Remove(newPath)
			return nil, fmt.Errorf("备份同名目标程序失败: %w", err)
		}
	}

	if err := os.Rename(newPath, destExePath); err != nil {
		_ = os.Remove(newPath)
		if hadDest {
			_ = os.Rename(destOld, destExePath)
		}
		return nil, fmt.Errorf("落盘新版本程序失败: %w", err)
	}

	if _, statErr := os.Stat(currentExePath); statErr == nil {
		if err := os.Rename(currentExePath, curOld); err != nil {
			// 若无法移走当前旧程序，立刻回滚新版本文件避免目录残留双份程序
			_ = os.Remove(destExePath)
			if hadDest {
				_ = os.Rename(destOld, destExePath)
			}
			return nil, fmt.Errorf("归档旧版本程序失败: %w", err)
		}
	}
	if hadDest {
		_ = os.Remove(destOld)
	}

	return &ApplyUpdateResult{
		NewExePath:  destExePath,
		BackupPath:  curOld,
		PathChanged: true,
		Version:     staged.Version,
	}, nil
}

// CheckStartupStagedUpdate 在进程初始化最早期检查是否存在已校验就绪且高于当前版本的暂存更新。
// 返回 nil 表示无需启动期替换（已清理过期或同二进制的无效暂存）。
func CheckStartupStagedUpdate(paths Paths) *StagedClientUpdate {
	staged, err := LoadStagedClientUpdate(paths)
	if err != nil {
		return nil
	}
	if protocol.CompareVersions(staged.Version, ClientVersion) <= 0 {
		ClearStagedClientUpdate(paths)
		return nil
	}
	selfSHA := CurrentExecutableSHA256()
	if selfSHA != "" && strings.EqualFold(selfSHA, staged.ExeSHA256) {
		ClearStagedClientUpdate(paths)
		return nil
	}
	return staged
}
