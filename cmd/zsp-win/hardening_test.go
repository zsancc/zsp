//go:build windows

package main

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestBuildAutoStartTaskXML(t *testing.T) {
	exe := `C:\Program Files\ZSP & Tools\zsp-client.exe`
	raw := buildAutoStartTaskXML(exe, "S-1-5-21-1000-2000-3000-1001", `HOST\User&1`)
	if len(raw) < 4 || raw[0] != 0xFF || raw[1] != 0xFE {
		t.Fatalf("expected UTF-16LE BOM, got prefix %x", raw[:min(4, len(raw))])
	}
	u16 := make([]uint16, (len(raw)-2)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[2+i*2:])
	}
	text := string(utf16.Decode(u16))
	// 去除 <?xml ...?> 声明后使用标准 Go xml.Unmarshal 验证合法性
	body := text[strings.Index(text, "<Task"):]

	var parsed struct {
		Triggers struct {
			LogonTrigger struct {
				Enabled bool   `xml:"Enabled"`
				UserId  string `xml:"UserId"`
				Delay   string `xml:"Delay"`
			} `xml:"LogonTrigger"`
		} `xml:"Triggers"`
		Principals struct {
			Principal struct {
				UserId    string `xml:"UserId"`
				LogonType string `xml:"LogonType"`
				RunLevel  string `xml:"RunLevel"`
			} `xml:"Principal"`
		} `xml:"Principals"`
		Settings struct {
			DisallowStartIfOnBatteries bool   `xml:"DisallowStartIfOnBatteries"`
			StopIfGoingOnBatteries     bool   `xml:"StopIfGoingOnBatteries"`
			ExecutionTimeLimit         string `xml:"ExecutionTimeLimit"`
		} `xml:"Settings"`
		Actions struct {
			Exec struct {
				Command          string `xml:"Command"`
				Arguments        string `xml:"Arguments"`
				WorkingDirectory string `xml:"WorkingDirectory"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("generated task XML invalid: %v\n%s", err, text)
	}
	if parsed.Principals.Principal.RunLevel != "HighestAvailable" {
		t.Fatalf("expected HighestAvailable, got %q", parsed.Principals.Principal.RunLevel)
	}
	if parsed.Settings.DisallowStartIfOnBatteries || parsed.Settings.StopIfGoingOnBatteries {
		t.Fatalf("laptop battery flags must both be false: %+v", parsed.Settings)
	}
	if parsed.Settings.ExecutionTimeLimit != "PT0S" {
		t.Fatalf("expected ExecutionTimeLimit=PT0S, got %q", parsed.Settings.ExecutionTimeLimit)
	}
	if parsed.Actions.Exec.Command != exe || parsed.Actions.Exec.Arguments != "--minimized" {
		t.Fatalf("unexpected Exec action: %+v", parsed.Actions.Exec)
	}
	if parsed.Triggers.LogonTrigger.UserId != `HOST\User&1` {
		t.Fatalf("trigger UserId XML unescape mismatch: %q", parsed.Triggers.LogonTrigger.UserId)
	}
	if parsed.Triggers.LogonTrigger.Delay != "PT3S" {
		t.Fatalf("expected LogonTrigger Delay=PT3S, got %q", parsed.Triggers.LogonTrigger.Delay)
	}
	// 确认 XSD 元素顺序：<UserId> 严格在 <Delay> 之前
	if strings.Index(body, "<UserId>") > strings.Index(body, "<Delay>") {
		t.Fatalf("LogonTrigger XSD violation: <UserId> must precede <Delay>\n%s", body)
	}
}

func TestShouldRefreshAutoStartXML(t *testing.T) {
	legacyNoDelay := `<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>HOST\User</UserId></LogonTrigger></Triggers>
  <Actions Context="Author"><Exec><Command>C:\Apps\ZSP\zsp-client-v2.2.1.exe</Command><Arguments>--minimized</Arguments></Exec></Actions>
</Task>`
	if !shouldRefreshAutoStartXML(legacyNoDelay, `C:\Apps\ZSP\zsp-client-v2.2.1.exe`) {
		t.Fatal("expected legacy XML without <Delay> to trigger refresh")
	}
	if !shouldRefreshAutoStartXML(legacyNoDelay, `C:\Apps\ZSP\zsp-client-v2.2.3.exe`) {
		t.Fatal("expected newer exe in same directory to trigger refresh")
	}
	if shouldRefreshAutoStartXML(legacyNoDelay, `C:\Temp\zsp-client-v2.2.3.exe`) {
		t.Fatal("must NOT hijack autostart task when running from a different directory")
	}
	freshBytes := buildAutoStartTaskXML(`C:\Apps\ZSP\zsp-client-v2.2.3.exe`, "S-1-5-21-1-2-3-1001", `HOST\User`)
	freshText := decodeSchtasksXMLOutput(freshBytes)
	if shouldRefreshAutoStartXML(freshText, `C:\Apps\ZSP\zsp-client-v2.2.3.exe`) {
		t.Fatal("fresh up-to-date task XML should not require refresh")
	}
}

func TestEscapeWinArgs(t *testing.T) {
	got := escapeWinArgs([]string{"--minimized", `--path=C:\My Folder\zsp client.exe`})
	if !strings.Contains(got, "--minimized") {
		t.Fatalf("missing --minimized: %q", got)
	}
	if !strings.Contains(got, `"--path=C:\My Folder\zsp client.exe"`) {
		t.Fatalf("expected spaced argument properly quoted, got: %q", got)
	}
}

func TestUpdateRelaunchLaunchesBeforeQuitting(t *testing.T) {
	// 1. 正常路径：必须严格按 release_mutex -> launch -> quit 顺序执行，绝不可先发退出消息杀掉 main() 再拉起新版
	var order []string
	var launchedExe string
	var launchedArgs []string
	ok := completeUpdateRelaunch(
		`C:\App\zsp-client-v2.1.7.exe`,
		[]string{"--updated-from-pid=1234", "--auto-resume"},
		func() { order = append(order, "release_mutex") },
		func(exe string, args ...string) error {
			order = append(order, "launch")
			launchedExe = exe
			launchedArgs = append([]string{}, args...)
			return nil
		},
		func() { order = append(order, "quit") },
		func(err error) { t.Fatalf("unexpected onLaunchFail: %v", err) },
	)
	if !ok {
		t.Fatal("expected completeUpdateRelaunch to succeed")
	}
	wantOrder := []string{"release_mutex", "launch", "quit"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("relaunch order = %v, want %v", order, wantOrder)
	}
	if launchedExe != `C:\App\zsp-client-v2.1.7.exe` || len(launchedArgs) != 2 || launchedArgs[1] != "--auto-resume" {
		t.Fatalf("unexpected launch target: exe=%q args=%v", launchedExe, launchedArgs)
	}

	// 2. 失败路径：若拉起新版进程失败，绝不可关闭旧窗口导致双空退出，必须触发失败回调恢复互斥锁并提示用户
	var failOrder []string
	var failErr error
	okFail := completeUpdateRelaunch(
		`C:\App\zsp-client-v2.1.7.exe`,
		[]string{"--updated-from-pid=1234"},
		func() { failOrder = append(failOrder, "release_mutex") },
		func(string, ...string) error {
			failOrder = append(failOrder, "launch")
			return errors.New("access denied")
		},
		func() { failOrder = append(failOrder, "quit") },
		func(err error) {
			failOrder = append(failOrder, "on_fail")
			failErr = err
		},
	)
	if okFail {
		t.Fatal("expected completeUpdateRelaunch to return false when launch fails")
	}
	if failErr == nil || !strings.Contains(failErr.Error(), "access denied") {
		t.Fatalf("expected onLaunchFail to receive launch error, got %v", failErr)
	}
	wantFailOrder := []string{"release_mutex", "launch", "on_fail"}
	if !reflect.DeepEqual(failOrder, wantFailOrder) {
		t.Fatalf("failure order = %v, want %v (must NOT call quit)", failOrder, wantFailOrder)
	}
}
