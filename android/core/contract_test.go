package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	mcfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	mrules "github.com/metacubex/mihomo/rules"
	mrulecommon "github.com/metacubex/mihomo/rules/common"
	mcrypto "github.com/zsancc/mirai/pkg/crypto"
	miraiserver "github.com/zsancc/mirai/pkg/server"
	"github.com/zsancc/zsp/internal/clientcore"
	"github.com/zsancc/zsp/internal/configmerge"
	"github.com/zsancc/zsp/internal/protocol"
)

// TestAndroidJSONContractMatchesKotlinParser 固化 Go 端序列化字段与 Android CoreJsonParser 的精确大小写契约，防止节点字段大小写漂移导致列表键重复崩溃。
func TestAndroidJSONContractMatchesKotlinParser(t *testing.T) {
	snap := clientcore.StatusSnapshot{
		Authorized:   true,
		SelectedNode: "hk-1",
		Nodes: []clientcore.NodeStatus{
			{Name: "hk-1", DelayMS: 42, Selected: true, UpBytes: 100, DownBytes: 200},
			{Name: "us-2", DelayMS: 168, Selected: false},
		},
		Billing: &protocol.BillingSummary{
			State:        "active",
			MonthlyQuota: 1024,
			UsedBytes:    256,
		},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal StatusSnapshot failed: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	nodes, ok := obj["Nodes"].([]any)
	if !ok || len(nodes) != 2 {
		t.Fatalf("expected 2 nodes under key Nodes, got %v", obj["Nodes"])
	}
	n0 := nodes[0].(map[string]any)
	if n0["name"] != "hk-1" || n0["delayMs"] != float64(42) || n0["selected"] != true {
		t.Fatalf("NodeStatus JSON keys mismatch: %v", n0)
	}
	bill := obj["Billing"].(map[string]any)
	if bill["monthlyQuota"] != float64(1024) || bill["usedBytes"] != float64(256) {
		t.Fatalf("BillingSummary JSON keys mismatch: %v", bill)
	}
}

// TestEmbeddedMihomoSupportsMiraiAndMieruCoexistence 实测 Android 单内核同时兼容官方 Mieru 与原生 Mirai v1.0.4 双栈协议。
func TestEmbeddedMihomoSupportsMiraiAndMieruCoexistence(t *testing.T) {
	// 1. 验证原有官方 Mieru 协议依然 100% 正常解析
	mieruProxy, err := adapter.ParseProxy(map[string]any{
		"name":         "legacy-mieru",
		"type":         "mieru",
		"server":       "203.0.113.10",
		"port":         8443,
		"transport":    "TCP",
		"username":     "device-1",
		"password":     "00000000-0000-4000-8000-000000000001",
		"multiplexing": "MULTIPLEXING_LOW",
	})
	if err != nil {
		t.Fatalf("legacy mieru ParseProxy failed: %v", err)
	}
	if mieruProxy.Type() != C.Mieru {
		t.Fatalf("expected C.Mieru, got %v", mieruProxy.Type())
	}

	// 2. 启动本地真实 TCP+UDP 回显靶机与真实 mirai-server (v1.0.4)
	tcpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEcho.Close()
	go func() {
		for {
			c, err := tcpEcho.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("UDP:"), buf[:n]...), from)
		}
	}()

	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk := protocol.DeriveDeviceMiraiPSK("android-core-test-secret", 42)
	srv, err := miraiserver.New(miraiserver.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		UDPCCMode:     "mirai",
		Users:         []miraiserver.UserConfig{{ID: "device-42", PSK: psk}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(tcpLn) }()

	udpPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeUDP(udpPC) }()

	// 3. 用 Android 内嵌 Mihomo 解析 type: mirai 出站并实测 TCP + UDP 双栈数据转发
	miraiProxy, err := adapter.ParseProxy(map[string]any{
		"name":       "zsp-mirai",
		"type":       "mirai",
		"server":     "127.0.0.1",
		"port":       tcpLn.Addr().(*net.TCPAddr).Port,
		"udp-port":   udpPC.LocalAddr().(*net.UDPAddr).Port,
		"transport":  "auto",
		"public-key": mcrypto.EncodeKeyHex(pub),
		"user-id":    "device-42",
		"psk":        psk,
		"cipher":     "aes-256-gcm",
		"udp":        true,
		"udp-cc":     "mirai",
	})
	if err != nil {
		t.Fatalf("mirai ParseProxy failed: %v", err)
	}
	defer miraiProxy.Close()
	if miraiProxy.Type() != C.Mirai {
		t.Fatalf("expected C.Mirai, got %v", miraiProxy.Type())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// TCP 穿透校验
	tcpAP := tcpEcho.Addr().(*net.TCPAddr).AddrPort()
	c, err := miraiProxy.DialContext(ctx, &C.Metadata{
		NetWork: C.TCP,
		DstIP:   tcpAP.Addr(),
		DstPort: tcpAP.Port(),
	})
	if err != nil {
		t.Fatalf("mirai DialContext failed: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello-mirai-android")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "hello-mirai-android" {
		t.Fatalf("mirai TCP echo mismatch: got=%q err=%v", string(buf[:n]), err)
	}

	// UDP Datagram 穿透校验
	udpAP := udpEcho.LocalAddr().(*net.UDPAddr).AddrPort()
	pc, err := miraiProxy.ListenPacketContext(ctx, &C.Metadata{
		NetWork: C.UDP,
		DstIP:   udpAP.Addr(),
		DstPort: udpAP.Port(),
	})
	if err != nil {
		t.Fatalf("mirai ListenPacketContext failed: %v", err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(udpAP.Addr(), udpAP.Port()))); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "UDP:ping" {
		t.Fatalf("mirai UDP echo mismatch: got=%q err=%v", string(buf[:n]), err)
	}
}

// startTestTCPForwarder 启动极简本地 TCP 转发器，用于测试多跳端口转发场景而不依赖服务端模块。
func startTestTCPForwarder(t *testing.T, target string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go func(src net.Conn) {
				defer src.Close()
				dst, err := net.DialTimeout("tcp", target, 2*time.Second)
				if err != nil {
					return
				}
				defer dst.Close()
				go io.Copy(dst, src)
				_, _ = io.Copy(src, dst)
			}(in)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

// startTestUDPForwarder 启动极简本地 UDP 转发器，验证 Mirai 多端口 UDP 跳跃能力。
func startTestUDPForwarder(t *testing.T, listenPort int, target string) (int, func()) {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: listenPort})
	if err != nil {
		t.Fatal(err)
	}
	dstAddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		_ = front.Close()
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp4", nil, dstAddr)
	if err != nil {
		_ = front.Close()
		t.Fatal(err)
	}
	var lastClient *net.UDPAddr
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			lastClient = from
			_, _ = back.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if lastClient != nil {
				_, _ = front.WriteToUDP(buf[:n], lastClient)
			}
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port, func() {
		_ = front.Close()
		_ = back.Close()
	}
}

// TestEmbeddedMihomoMiraiThroughL4ForwarderEndToEnd 真实网络包端到端验证：
// Mihomo(Mirai v1.0.4) -> 四层转发 (TCP + 双端口 UDP 跳跃) -> mirai-server (v1.0.4) -> TCP/UDP 靶机。
func TestEmbeddedMihomoMiraiThroughL4ForwarderEndToEnd(t *testing.T) {
	// 1. 启动目标回显靶机
	tcpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEcho.Close()
	go func() {
		for {
			c, err := tcpEcho.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(append([]byte("REL-UDP:"), buf[:n]...), from)
		}
	}()

	// 2. 启动落地 mirai-server (v1.0.4)
	priv, pub, err := mcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	psk := protocol.DeriveDeviceMiraiPSK("relay-e2e-secret", 77)
	srv, err := miraiserver.New(miraiserver.Config{
		PrivateKeyHex: mcrypto.EncodeKeyHex(priv),
		PublicKeyHex:  mcrypto.EncodeKeyHex(pub),
		UDPCCMode:     "mirai",
		Users:         []miraiserver.UserConfig{{ID: "device-77", PSK: psk}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	landingTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(landingTCP) }()

	landingUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeUDP(landingUDP) }()

	// 3. 启动本地四层转发器（1 个主口 TCP+UDP 与 1 个额外 UDP 跳跃口）
	natMainPort, closeTCP := startTestTCPForwarder(t, landingTCP.Addr().String())
	defer closeTCP()
	_, closeUDP1 := startTestUDPForwarder(t, natMainPort, landingUDP.LocalAddr().String())
	defer closeUDP1()
	natHopPort, closeUDP2 := startTestUDPForwarder(t, 0, landingUDP.LocalAddr().String())
	defer closeUDP2()

	// 4. 客户端 Mihomo-Mirai 仅连接 NAT 入口与跳跃口（完全不直连落地端口！）
	proxy, err := adapter.ParseProxy(map[string]any{
		"name":       "nat-relayed-mirai",
		"type":       "mirai",
		"server":     "127.0.0.1",
		"port":       natMainPort,
		"udp-ports":  fmt.Sprintf("%d,%d", natMainPort, natHopPort),
		"transport":  "auto",
		"public-key": mcrypto.EncodeKeyHex(pub),
		"user-id":    "device-77",
		"psk":        psk,
		"cipher":     "aes-256-gcm",
		"udp":        true,
		"udp-cc":     "mirai",
	})
	if err != nil {
		t.Fatalf("ParseProxy nat-relayed-mirai failed: %v", err)
	}
	defer proxy.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 验证经 NAT 中转的 TCP 流（经 Mirai UDP 承载）
	tcpAP := tcpEcho.Addr().(*net.TCPAddr).AddrPort()
	c, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: tcpAP.Addr(), DstPort: tcpAP.Port()})
	if err != nil {
		t.Fatalf("relayed mirai DialContext failed: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("mirai-via-zsp-relay")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "mirai-via-zsp-relay" {
		t.Fatalf("relayed TCP echo mismatch: got=%q err=%v", string(buf[:n]), err)
	}

	// 验证经 NAT 中转的原生 UDP Datagram
	udpAP := udpEcho.LocalAddr().(*net.UDPAddr).AddrPort()
	pc, err := proxy.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: udpAP.Addr(), DstPort: udpAP.Port()})
	if err != nil {
		t.Fatalf("relayed mirai ListenPacketContext failed: %v", err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("hop-ping"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(udpAP.Addr(), udpAP.Port()))); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "REL-UDP:hop-ping" {
		t.Fatalf("relayed UDP echo mismatch: got=%q err=%v", string(buf[:n]), err)
	}
}

// TestGeneratedRuntimeConfigParsesWithRealMihomo 使用真实 Mihomo 内核解析器验证生成的运行时 YAML、有序 nameserver-policy 与精准 QUIC 规则语法。
func TestGeneratedRuntimeConfigParsesWithRealMihomo(t *testing.T) {
	serverYAML, _, err := configmerge.ComposeServerConfig(configmerge.ComposeInput{
		BaseYAML:    configmerge.DefaultServerBaseYAML,
		ServiceURLs: []string{"https://panel.example.com"},
		GlobalRule: configmerge.ServerRoutingPolicy{
			DomainRules: []configmerge.DomainRule{
				{Domain: "youtube.com", Match: "suffix", Action: "PROXY"},
				{Domain: "example.cn", Match: "suffix", Action: "DIRECT"},
			},
			ExtraRules: []string{"IP-CIDR,198.51.100.0/24,PROXY,no-resolve"},
		},
		Nodes: []configmerge.NodeSpec{
			{ID: 1, Name: "Mirai-01", Protocol: "mirai", Server: "203.0.113.10", Port: 8443, CredentialMode: "managed", Params: map[string]any{"transport": "auto"}},
		},
		Identity: configmerge.DeviceIdentity{Secret: "mihomo-parse-test", UserID: 1, DeviceID: 1},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}
	runtimeYAML, err := configmerge.BuildClientRuntime(serverYAML, configmerge.ClientOverrides{
		Mode:              "rule",
		DisableQUIC:       true,
		ControlPlaneURLs:  []string{"https://panel.example.com"},
		OutboundInterface: "eth0",
	})
	if err != nil {
		t.Fatalf("BuildClientRuntime failed: %v", err)
	}

	rawCfg, err := mcfg.UnmarshalRawConfig([]byte(runtimeYAML))
	if err != nil {
		t.Fatalf("real Mihomo UnmarshalRawConfig failed: %v\nYAML:\n%s", err, runtimeYAML)
	}
	if rawCfg.Tun.StrictRoute {
		t.Fatalf("expected Tun.StrictRoute=false, got true")
	}
	if !rawCfg.Sniffer.OverrideDest {
		t.Fatalf("expected Sniffer.OverrideDest=true, got false")
	}
	if !rawCfg.DNS.FallbackFilter.GeoIP || rawCfg.DNS.FallbackFilter.GeoIPCode != "CN" {
		t.Fatalf("expected FallbackFilter geoip=true geoip-code=CN, got %+v", rawCfg.DNS.FallbackFilter)
	}

	// 验证真实 Mihomo OrderedMap 读到的 nameserver-policy 键顺序：显式域名 < geosite:cn,private < geosite:geolocation-!cn
	var policyOrder []string
	for pair := rawCfg.DNS.NameServerPolicy.Oldest(); pair != nil; pair = pair.Next() {
		policyOrder = append(policyOrder, pair.Key)
	}
	idxOf := func(key string) int {
		for i, k := range policyOrder {
			if k == key {
				return i
			}
		}
		return -1
	}
	idxZsp := idxOf("panel.example.com")
	idxCN := idxOf("geosite:cn,private")
	idxNotCN := idxOf("geosite:geolocation-!cn")
	if idxZsp < 0 || idxCN < 0 || idxNotCN < 0 || !(idxZsp < idxCN && idxCN < idxNotCN) {
		t.Fatalf("Mihomo OrderedMap nameserver-policy order invalid: zsp=%d cn=%d notcn=%d order=%v", idxZsp, idxCN, idxNotCN, policyOrder)
	}

	// 用真实 Mihomo 规则解析器逐条解析所有非 GeoSite/GeoIP 规则（含精准 QUIC AND 规则）并验证匹配行为
	var parsedRules []C.Rule
	for _, line := range rawCfg.Rule {
		up := strings.ToUpper(line)
		if strings.Contains(up, "GEOSITE,") || strings.Contains(up, "GEOIP,") {
			continue // 单元测试环境无外部 geosite.dat/geoip.dat，其余规则（含 AND 逻辑组合）全部真实解析
		}
		tp, payload, target, params := mrulecommon.ParseRulePayload(line, true)
		rule, parseErr := mrules.ParseRule(tp, payload, target, params, nil)
		if parseErr != nil {
			t.Fatalf("real Mihomo ParseRule failed for %q: %v", line, parseErr)
		}
		parsedRules = append(parsedRules, rule)
	}

	matchTarget := func(md *C.Metadata) string {
		for _, r := range parsedRules {
			if ok, adapter := r.Match(md, C.RuleMatchHelper{}); ok {
				return adapter
			}
		}
		return ""
	}

	// 1. 国内自定义直连域名 UDP 443 必须直连放行，绝不被 DisableQUIC 误杀
	if got := matchTarget(&C.Metadata{NetWork: C.UDP, Host: "cdn.example.cn", DstPort: 443}); got != "DIRECT" {
		t.Fatalf("expected domestic direct UDP 443 -> DIRECT, got %q", got)
	}
	// 2. 显式 PROXY 域名 UDP 443 必须被精准 QUIC 规则 REJECT，TCP 443 走 PROXY
	if got := matchTarget(&C.Metadata{NetWork: C.UDP, Host: "www.youtube.com", DstPort: 443}); got != "REJECT" {
		t.Fatalf("expected proxied youtube.com UDP 443 -> REJECT, got %q", got)
	}
	if got := matchTarget(&C.Metadata{NetWork: C.TCP, Host: "www.youtube.com", DstPort: 443}); got != "PROXY" {
		t.Fatalf("expected proxied youtube.com TCP 443 -> PROXY, got %q", got)
	}
	// 3. 显式 PROXY IP-CIDR UDP 443 也必须精准 REJECT
	if got := matchTarget(&C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("198.51.100.42"), DstPort: 443}); got != "REJECT" {
		t.Fatalf("expected proxied CIDR UDP 443 -> REJECT, got %q", got)
	}
}
