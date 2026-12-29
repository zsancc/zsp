package clientcore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadAndFilterCoreLog(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "mihomo.log")

	// 1. 不存在的文件应返回空快照且不报错
	emptySnap, err := ReadCoreLog(logPath, DefaultLogTailBytes, "", "")
	if err != nil {
		t.Fatalf("missing log file should not error: %v", err)
	}
	if emptySnap.TotalBytes != 0 || emptySnap.Content != "" {
		t.Fatalf("unexpected non-empty snapshot: %+v", emptySnap)
	}

	sample := strings.Join([]string{
		`time="2026-12-08T21:03:48+08:00" level=info msg="[TCP] 198.18.0.1:5012 --> challenges.cloudflare.com:443 match GeoSite(cloudflare) using PROXY[us-node-mieru]"`,
		`time="2026-12-08T21:03:49+08:00" level=warning msg="[UDP] dial PROXY (match Match) 198.18.0.1:61200 --> challenges.cloudflare.com:443 error: i/o timeout"`,
		`time="2026-12-08T21:03:50+08:00" level=error msg="[mieru] session closed with EOF"`,
		`FATA[0012] listen tcp 127.0.0.1:16888: bind: address already in use`,
		`time="2026-12-08T21:03:51+08:00" level=info msg="[TCP] 198.18.0.1:5099 --> github.com:443 match DomainSuffix using PROXY"`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}

	allSnap, err := ReadCoreLog(logPath, DefaultLogTailBytes, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if allSnap.TotalLines != 5 || allSnap.MatchLines != 5 || allSnap.Truncated {
		t.Fatalf("unexpected allSnap: %+v", allSnap)
	}

	// 2. 级别过滤：error 必须同时命中 level=error 和 FATA[...]
	errSnap, err := ReadCoreLog(logPath, DefaultLogTailBytes, "error", "")
	if err != nil {
		t.Fatal(err)
	}
	if errSnap.MatchLines != 2 || !strings.Contains(errSnap.Content, "mieru") || !strings.Contains(errSnap.Content, "address already in use") {
		t.Fatalf("unexpected error filter snapshot: %+v", errSnap)
	}

	warnSnap, err := ReadCoreLog(logPath, DefaultLogTailBytes, "warn", "")
	if err != nil {
		t.Fatal(err)
	}
	if warnSnap.MatchLines != 1 || !strings.Contains(warnSnap.Content, "i/o timeout") {
		t.Fatalf("unexpected warn filter snapshot: %+v", warnSnap)
	}

	// 3. 空格多词不区分大小写 AND 筛选
	kwSnap, err := ReadCoreLog(logPath, DefaultLogTailBytes, "", "CLOUDFLARE udp")
	if err != nil {
		t.Fatal(err)
	}
	if kwSnap.MatchLines != 1 || !strings.Contains(kwSnap.Content, "i/o timeout") {
		t.Fatalf("unexpected keyword filter snapshot: %+v", kwSnap)
	}

	// 4. 尾读截断应自动丢弃不完整的首残行
	big := strings.Repeat("time=\"2026-12-08T21:00:00+08:00\" level=info msg=\"padding line 0123456789\"\n", 200) +
		"time=\"2026-12-08T21:59:59+08:00\" level=error msg=\"final tail marker\"\n"
	if err := os.WriteFile(logPath, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	truncSnap, err := ReadCoreLog(logPath, 512, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !truncSnap.Truncated {
		t.Fatalf("expected Truncated=true for tail read")
	}
	if !strings.HasPrefix(truncSnap.Content, `time="2026-12-08T21:`) {
		t.Fatalf("expected truncated first partial line to be trimmed cleanly, got head: %q", truncSnap.Content[:min(60, len(truncSnap.Content))])
	}
	if !strings.Contains(truncSnap.Content, "final tail marker") {
		t.Fatalf("tail marker missing from truncated log")
	}
}

func TestClearCoreLogWhileWriterOpen(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "mihomo.log")

	// 模拟运行中的 Mihomo 进程持续以 O_APPEND 持有该文件写入句柄
	writer, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	if _, err := writer.WriteString("time=\"2026-12-08T21:00:00+08:00\" level=info msg=\"before clear\"\n"); err != nil {
		t.Fatal(err)
	}
	if err := ClearCoreLog(logPath); err != nil {
		t.Fatalf("ClearCoreLog failed while append writer open: %v", err)
	}
	afterClear, err := ReadCoreLog(logPath, DefaultLogTailBytes, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if afterClear.TotalBytes != 0 || afterClear.Content != "" {
		t.Fatalf("expected empty log after clear, got %+v", afterClear)
	}

	if _, err := writer.WriteString("time=\"2026-12-08T21:01:00+08:00\" level=info msg=\"after clear\"\n"); err != nil {
		t.Fatal(err)
	}
	afterWrite, err := ReadCoreLog(logPath, DefaultLogTailBytes, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if afterWrite.MatchLines != 1 || !strings.Contains(afterWrite.Content, "after clear") {
		t.Fatalf("expected subsequent append writes after clear to appear cleanly, got %+v", afterWrite)
	}
}
