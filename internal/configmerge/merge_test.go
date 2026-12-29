package configmerge

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"github.com/zsancc/zsp/internal/protocol"
)

func TestThreeLayerInheritanceAndGlobalMode(t *testing.T) {
	nodes := []NodeSpec{
		{
			ID:             1,
			Name:           "HK-Mieru-01",
			Protocol:       "mieru",
			Server:         "hk1.example.com",
			Port:           8443,
			CredentialMode: "managed",
			Params: map[string]any{
				"transport":    "UDP",
				"multiplexing": "MULTIPLEXING_LOW",
				"username":     protocol.PlaceholderDevName,
				"password":     protocol.PlaceholderUUID,
				"udp":          true,
			},
		},
		{
			ID:             2,
			Name:           "JP-Reality-01",
			Protocol:       "vless",
			Server:         "jp1.example.com",
			Port:           443,
			CredentialMode: "managed",
			Params: map[string]any{
				"uuid": protocol.PlaceholderUUID,
				"tls":  true,
			},
		},
	}

	serverYAML, hashes, err := ComposeServerConfig(ComposeInput{
		BaseYAML: DefaultServerBaseYAML,
		GlobalRule: ServerRoutingPolicy{
			DomainRules: []DomainRule{
				{Domain: "api.sub.example.cn", Match: "exact", Action: "PROXY"},
				{Domain: "baidu.com", Match: "suffix", Action: "DIRECT"},
			},
		},
		GroupRule: ServerRoutingPolicy{
			DNSAddressMode:   "redir-host",
			FakeIPExclusions: []string{"corp.internal"},
			DomainRules: []DomainRule{
				// 宽泛分组规则不应排在全局更具体的子域规则 api.sub.example.cn 前面将其吞没！
				{Domain: "example.cn", Match: "suffix", Action: "DIRECT"},
			},
			CustomYAML: "tun:\n  mtu: 1380\n",
		},
		Nodes: nodes,
		Identity: DeviceIdentity{
			Secret:     "unit-test-secret",
			UserID:     10,
			DeviceID:   42,
			DeviceName: "Win11-PC",
		},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}
	if len(hashes) != 2 {
		t.Fatalf("expected 2 node hashes, got %d", len(hashes))
	}
	expectedUUID := protocol.DeriveDeviceUUID("unit-test-secret", 42)
	if !strings.Contains(serverYAML, expectedUUID) {
		t.Fatalf("expected derived device uuid %s in serverYAML", expectedUUID)
	}
	if !strings.Contains(serverYAML, "device-42") {
		t.Fatalf("expected device-42 username in serverYAML")
	}

	// 验证绕过大陆模式继承分组 redir-host 与 mtu: 1380，且具体子域规则排在宽泛后缀规则前
	ruleModeYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{
		Mode:           "rule",
		SelectedNode:   "JP-Reality-01",
		MixedPort:      16888,
		ControllerPort: 19090,
		DirectDomains:  []string{"my-local.dev"},
	})
	if err != nil {
		t.Fatalf("BuildClientRuntime (rule) failed: %v", err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(ruleModeYAML), &parsed); err != nil {
		t.Fatalf("unmarshal runtime yaml: %v", err)
	}
	dnsMap := parsed["dns"].(map[string]any)
	if dnsMap["enhanced-mode"] != "redir-host" {
		t.Fatalf("expected group inherited redir-host, got %v", dnsMap["enhanced-mode"])
	}
	tunMap := parsed["tun"].(map[string]any)
	if tunMap["mtu"] != 1380 {
		t.Fatalf("expected group inherited mtu 1380, got %v", tunMap["mtu"])
	}
	rules := toStringSlice(parsed["rules"])
	idxSub := indexOfRule(rules, "DOMAIN,api.sub.example.cn,PROXY")
	idxParent := indexOfRule(rules, "DOMAIN-SUFFIX,example.cn,DIRECT")
	if idxSub < 0 || idxParent < 0 || idxSub >= idxParent {
		t.Fatalf("expected specific subdomain rule before parent suffix rule, got idxSub=%d idxParent=%d, rules=%v", idxSub, idxParent, rules)
	}
	if ExtractNodeNames(ruleModeYAML)[0] != "JP-Reality-01" {
		t.Fatalf("expected selected node JP-Reality-01 to be first")
	}

	// 验证客户端第 3 层本地覆盖（覆盖回 fake-ip、MTU 1340，并切为真「全局模式」）
	globalYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{
		Mode:               "global",
		DNSMode:            "fake-ip",
		TunMTU:             1340,
		DisableQUIC:        true,
		CustomYAMLOverride: "sniffer:\n  enable: false\n",
	})
	if err != nil {
		t.Fatalf("BuildClientRuntime (global) failed: %v", err)
	}
	var globalParsed map[string]any
	_ = yaml.Unmarshal([]byte(globalYAML), &globalParsed)
	if globalParsed["dns"].(map[string]any)["enhanced-mode"] != "fake-ip" {
		t.Fatalf("expected client override fake-ip")
	}
	if globalParsed["tun"].(map[string]any)["mtu"] != 1340 {
		t.Fatalf("expected client override mtu 1340")
	}
	if globalParsed["sniffer"].(map[string]any)["enable"] != false {
		t.Fatalf("expected custom yaml override sniffer.enable=false")
	}
	globalRules := toStringSlice(globalParsed["rules"])
	if indexOfRule(globalRules, "DOMAIN-SUFFIX,baidu.com,DIRECT") != -1 {
		t.Fatalf("global mode must NOT leak server direct rules like baidu.com! rules=%v", globalRules)
	}
	if indexOfRule(globalRules, "GEOSITE,cn,DIRECT") != -1 {
		t.Fatalf("global mode must NOT contain GEOSITE,cn,DIRECT")
	}
	idxLoopback := indexOfRule(globalRules, "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
	idxLAN192 := indexOfRule(globalRules, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
	idxLAN10 := indexOfRule(globalRules, "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
	idxQuic := indexOfRule(globalRules, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
	if idxLoopback < 0 || idxLAN192 < 0 || idxLAN10 < 0 || idxQuic < 0 {
		t.Fatalf("expected private LAN bypass rules and QUIC reject rule in globalRules, got %v", globalRules)
	}
	if idxLAN192 >= idxQuic || idxLAN10 >= idxQuic || idxLoopback >= idxQuic {
		t.Fatalf("private LAN bypass rules MUST strictly precede DisableQUIC in global mode! rules=%v", globalRules)
	}
}

func TestControlPlaneBypassInGlobalModeAndExtraRules(t *testing.T) {
	nodes := []NodeSpec{
		{
			ID: 1, Name: "US-Mieru", Protocol: "mieru", Server: "us1.node.example", Port: 9443,
			CredentialMode: "managed", Params: map[string]any{"transport": "UDP", "username": "{{device_name}}", "password": "{{device_uuid}}"},
		},
	}
	serverYAML, _, err := ComposeServerConfig(ComposeInput{
		BaseYAML:    DefaultServerBaseYAML,
		ServiceURLs: []string{"https://panel.example.com", "https://203.0.113.50:8443"},
		GlobalRule: ServerRoutingPolicy{
			DomainRules: []DomainRule{
				{Domain: "ads.tracker.net", Match: "suffix", Action: "REJECT"},
			},
			ExtraRules: []string{"GEOSITE,category-ads-all,REJECT"},
		},
		Nodes:    nodes,
		Identity: DeviceIdentity{Secret: "test-secret-123456", UserID: 1, DeviceID: 1},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}
	if !strings.Contains(serverYAML, "DOMAIN-SUFFIX,ads.tracker.net,REJECT") {
		t.Fatalf("expected REJECT domain rule in serverYAML")
	}

	// 即使客户端切换到「全局代理」模式且节点故障，控制面主备域名与公网 IP 也必须置顶走 DIRECT 防死锁！
	globalYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{
		Mode:             "global",
		ControlPlaneURLs: []string{"https://panel.example.com", "https://backup-ctrl.example.org", "https://203.0.113.50:8443"},
	})
	if err != nil {
		t.Fatalf("BuildClientRuntime failed: %v", err)
	}
	var parsed map[string]any
	_ = yaml.Unmarshal([]byte(globalYAML), &parsed)
	rules := toStringSlice(parsed["rules"])
	if indexOfRule(rules, "DOMAIN,panel.example.com,DIRECT") == -1 {
		t.Fatalf("expected control plane domain panel.example.com DIRECT in global mode, got %v", rules)
	}
	if indexOfRule(rules, "DOMAIN,backup-ctrl.example.org,DIRECT") == -1 {
		t.Fatalf("expected manual backup domain DIRECT in global mode, got %v", rules)
	}
	if indexOfRule(rules, "IP-CIDR,203.0.113.50/32,DIRECT,no-resolve") == -1 {
		t.Fatalf("expected control plane IP /32 DIRECT in global mode, got %v", rules)
	}
	dnsMap := parsed["dns"].(map[string]any)
	filter := toStringSlice(dnsMap["fake-ip-filter"])
	if indexOfRule(filter, "panel.example.com") == -1 || indexOfRule(filter, "us1.node.example") == -1 {
		t.Fatalf("expected control plane and node host in fake-ip-filter, got %v", filter)
	}

	cleaned, err := ValidateExtraRules([]string{"- geosite, category-ads-all, REJECT", "# comment", ""})
	if err != nil || len(cleaned) != 1 || cleaned[0] != "GEOSITE,category-ads-all,REJECT" {
		t.Fatalf("ValidateExtraRules unexpected result: %v, err=%v", cleaned, err)
	}
	if _, err := ValidateExtraRules([]string{"just-a-domain.com"}); err == nil {
		t.Fatalf("expected ValidateExtraRules to reject bare domain without rule type")
	}
}

func TestLanRouteExclusionAndPhysicalUplinkPinning(t *testing.T) {
	// 模拟数据库中存有旧版精简 BaseYAML（不含 route-exclude-address、不含短主机名 fake-ip-filter、且误在引导 DNS 带了 #PROXY）
	legacyBaseYAML := `mixed-port: 16888
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  default-nameserver:
    - 223.5.5.5
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query#PROXY
  direct-nameserver:
    - https://1.12.12.12/dns-query#GLOBAL&h3=true
  nameserver:
    - https://cloudflare-dns.com/dns-query#PROXY
tun:
  enable: true
  device: Mihomo
  stack: mixed
  mtu: 1360
  auto-route: true
  auto-detect-interface: true
rules:
  - GEOSITE,cn,DIRECT
  - MATCH,PROXY
`
	nodes := []NodeSpec{
		{
			ID: 1, Name: "HK-Hy2", Protocol: "hysteria2", Server: "hy2.edge.example", Port: 443,
			CredentialMode: "managed",
			Params: map[string]any{
				"password":     protocol.PlaceholderUUID,
				"routing-mark": 6666,
			},
		},
	}
	serverYAML, _, err := ComposeServerConfig(ComposeInput{
		BaseYAML:    legacyBaseYAML,
		ServiceURLs: []string{"https://panel.example.com"},
		GlobalRule: ServerRoutingPolicy{
			// 即使管理员配置了宽泛的 22/3389 端口代理规则，也绝不能排在局域网直连规则前面劫持内网 SSH/远程桌面！
			ExtraRules: []string{
				"DST-PORT,22,PROXY",
				"DST-PORT,3389,PROXY",
			},
		},
		Nodes:    nodes,
		Identity: DeviceIdentity{Secret: "lan-safety-secret", UserID: 1, DeviceID: 7},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}

	for _, mode := range []string{"rule", "global"} {
		rtYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{
			Mode:              mode,
			MixedPort:         16888,
			ControllerPort:    19090,
			DisableQUIC:       true,
			OutboundInterface: "以太网",
			ControlPlaneURLs:  []string{"https://panel.example.com"},
			ProxyDomains:      []string{"lan"},
		})
		if err != nil {
			t.Fatalf("BuildClientRuntime (%s) failed: %v", mode, err)
		}
		var root map[string]any
		if err := yaml.Unmarshal([]byte(rtYAML), &root); err != nil {
			t.Fatalf("unmarshal (%s): %v", mode, err)
		}

		// 1. 校验物理出口网卡绑定与关闭盲目 auto-detect-interface
		if root["interface-name"] != "以太网" {
			t.Fatalf("[%s] expected root interface-name=以太网, got %v", mode, root["interface-name"])
		}
		tunMap := root["tun"].(map[string]any)
		if tunMap["device"] != "ZSP" {
			t.Fatalf("[%s] expected tun.device upgraded from Mihomo to ZSP, got %v", mode, tunMap["device"])
		}
		if tunMap["auto-detect-interface"] != false {
			t.Fatalf("[%s] expected tun.auto-detect-interface=false when OutboundInterface is pinned, got %v", mode, tunMap["auto-detect-interface"])
		}
		proxies := root["proxies"].([]any)
		p0 := proxies[0].(map[string]any)
		if p0["interface-name"] != "以太网" {
			t.Fatalf("[%s] expected proxy[0].interface-name=以太网, got %v", mode, p0["interface-name"])
		}
		if _, hasMark := p0["routing-mark"]; hasMark {
			t.Fatalf("[%s] expected routing-mark stripped on Windows physical uplink binding", mode)
		}

		// 2. 校验操作系统内核路由层 route-exclude-address 完整覆盖全部私网/回环/CGNAT
		excludes := toStringSlice(tunMap["route-exclude-address"])
		for _, mustCIDR := range []string{
			"127.0.0.0/8",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"169.254.0.0/16",
			"100.64.0.0/10",
			"::1/128",
			"fc00::/7",
			"fe80::/10",
		} {
			if indexOfRule(excludes, mustCIDR) < 0 {
				t.Fatalf("[%s] missing %s in tun.route-exclude-address: %v", mode, mustCIDR, excludes)
			}
		}

		// 3. 校验规则层：在绕过大陆与全局模式下，全部局域网/回环规则必须排在最顶端，优先于端口代理规则与 QUIC 拦截规则！
		rules := toStringSlice(root["rules"])
		for _, lanRule := range []string{
			"DOMAIN,localhost,DIRECT",
			"DOMAIN-SUFFIX,lan,DIRECT",
			"DOMAIN-SUFFIX,local,DIRECT",
			"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
			"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
			"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
			"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
			"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
			"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
		} {
			idx := indexOfRule(rules, lanRule)
			if idx < 0 {
				t.Fatalf("[%s] missing LAN bypass rule %s in %v", mode, lanRule, rules)
			}
			for _, afterRule := range []string{
				"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
				"DST-PORT,22,PROXY",
				"DST-PORT,3389,PROXY",
				"MATCH,PROXY",
			} {
				if afterIdx := indexOfRule(rules, afterRule); afterIdx >= 0 && idx >= afterIdx {
					t.Fatalf("[%s] LAN rule %s (idx %d) MUST precede %s (idx %d)", mode, lanRule, idx, afterRule, afterIdx)
				}
			}
		}

		// 4. 校验 DNS Fake-IP 短主机名保护、引导 DNS 去 #PROXY 防死锁与物理网卡绑定
		dnsMap := root["dns"].(map[string]any)
		filters := toStringSlice(dnsMap["fake-ip-filter"])
		for _, f := range []string{"*", "*.lan", "*.local", "hy2.edge.example", "panel.example.com"} {
			if indexOfRule(filters, f) < 0 {
				t.Fatalf("[%s] missing %q in fake-ip-filter: %v", mode, f, filters)
			}
		}
		defNS := toStringSlice(dnsMap["default-nameserver"])
		if len(defNS) == 0 || defNS[0] != "udp://223.5.5.5#%E4%BB%A5%E5%A4%AA%E7%BD%91" {
			t.Fatalf("[%s] expected default-nameserver pinned to physical interface, got %v", mode, defNS)
		}
		proxyNS := toStringSlice(dnsMap["proxy-server-nameserver"])
		if len(proxyNS) == 0 || proxyNS[0] != "https://223.5.5.5/dns-query#%E4%BB%A5%E5%A4%AA%E7%BD%91" {
			t.Fatalf("[%s] expected proxy-server-nameserver sanitized of #PROXY and pinned to physical interface, got %v", mode, proxyNS)
		}
		directNS := toStringSlice(dnsMap["direct-nameserver"])
		if len(directNS) == 0 || directNS[0] != "https://1.12.12.12/dns-query#%E4%BB%A5%E5%A4%AA%E7%BD%91&h3=true" {
			t.Fatalf("[%s] expected direct-nameserver sanitized and options preserved, got %v", mode, directNS)
		}
		mainNS := toStringSlice(dnsMap["nameserver"])
		if len(mainNS) == 0 || mainNS[0] != "https://cloudflare-dns.com/dns-query#PROXY" {
			t.Fatalf("[%s] expected overseas nameserver #PROXY preserved untouched, got %v", mode, mainNS)
		}
		policyMap := dnsMap["nameserver-policy"].(map[string]any)
		nodePolicy := toStringSlice(policyMap["hy2.edge.example"])
		if len(nodePolicy) == 0 || !strings.Contains(nodePolicy[0], "#%E4%BB%A5%E5%A4%AA%E7%BD%91") {
			t.Fatalf("[%s] expected node server hostname in nameserver-policy pinned to physical interface, got %v", mode, nodePolicy)
		}
	}
}

func TestDefaultMixedPort(t *testing.T) {
	if DefaultMixedPort != 17890 {
		t.Fatalf("expected DefaultMixedPort 17890, got %d", DefaultMixedPort)
	}
	var base map[string]any
	if err := yaml.Unmarshal([]byte(DefaultServerBaseYAML), &base); err != nil {
		t.Fatalf("unmarshal DefaultServerBaseYAML: %v", err)
	}
	if base["mixed-port"] != 17890 {
		t.Fatalf("expected DefaultServerBaseYAML mixed-port=17890, got %v", base["mixed-port"])
	}
	serverYAML, _, err := ComposeServerConfig(ComposeInput{
		BaseYAML: "",
		Nodes: []NodeSpec{
			{
				ID: 1, Name: "HK-Mieru-01", Protocol: "mieru", Server: "hk.example.com", Port: 55697,
				CredentialMode: "managed",
				Params: map[string]any{
					"username": protocol.PlaceholderDevName,
					"password": protocol.PlaceholderUUID,
				},
			},
		},
		Identity: DeviceIdentity{Secret: "default-port-test", UserID: 1, DeviceID: 1},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}
	rtYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{
		Mode:           "rule",
		ControllerPort: 19090,
	})
	if err != nil {
		t.Fatalf("BuildClientRuntime failed: %v", err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(rtYAML), &parsed); err != nil {
		t.Fatalf("unmarshal runtime yaml: %v", err)
	}
	if parsed["mixed-port"] != 17890 {
		t.Fatalf("expected runtime default mixed-port=17890, got %v", parsed["mixed-port"])
	}
}

func TestEasyTierP2PBypassSTUNAndSafeCustomYAML(t *testing.T) {
	// 1. 校验 ValidateBypassCIDRs 规范化与安全拦截（禁止 0.0.0.0/0、::/0 与 Fake-IP 保留段）
	cleanedCIDRs, err := ValidateBypassCIDRs([]string{
		"# EasyTier 信令与对端网段示例",
		"- 203.0.113.10 # 示例 IP",
		"198.51.100.42/24",
		"240e:1234::1",
		"203.0.113.10/32", // 重复自动去重
	})
	if err != nil {
		t.Fatalf("ValidateBypassCIDRs unexpected error: %v", err)
	}
	wantCIDRs := []string{"203.0.113.10/32", "198.51.100.0/24", "240e:1234::1/128"}
	if len(cleanedCIDRs) != len(wantCIDRs) {
		t.Fatalf("ValidateBypassCIDRs got %v, want %v", cleanedCIDRs, wantCIDRs)
	}
	for i := range wantCIDRs {
		if cleanedCIDRs[i] != wantCIDRs[i] {
			t.Fatalf("ValidateBypassCIDRs[%d] = %q, want %q", i, cleanedCIDRs[i], wantCIDRs[i])
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "198.18.0.1/16", "198.18.0.212", "relay.example.com"} {
		if _, err := ValidateBypassCIDRs([]string{bad}); err == nil {
			t.Fatalf("expected ValidateBypassCIDRs to reject %q", bad)
		}
	}

	// 2. 校验三层合成：STUN 默认排除 Fake-IP + 直连 DNS、DirectDomains 直连 DNS、BypassCIDRs 进 route-exclude-address 与规则层、DirectProcesses 与安全 CustomYAML 合并
	nodes := []NodeSpec{
		{
			ID: 1, Name: "US-Mieru", Protocol: "mieru", Server: "us1.node.example", Port: 9443,
			CredentialMode: "managed", Params: map[string]any{"transport": "UDP", "username": "{{device_name}}", "password": "{{device_uuid}}"},
		},
	}
	serverYAML, _, err := ComposeServerConfig(ComposeInput{
		BaseYAML: DefaultServerBaseYAML,
		GlobalRule: ServerRoutingPolicy{
			BypassCIDRs:      []string{"203.0.113.10"},
			FakeIPExclusions: []string{"server-real.example.org"},
			DomainRules: []DomainRule{
				{Domain: "relay.example.com", Match: "suffix", Action: "DIRECT"},
			},
		},
		GroupRule: ServerRoutingPolicy{
			BypassCIDRs: []string{"198.51.100.42/24"},
		},
		Nodes:    nodes,
		Identity: DeviceIdentity{Secret: "easytier-test-secret", UserID: 1, DeviceID: 9},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}

	for _, mode := range []string{"rule", "global"} {
		rtYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{
			Mode:              mode,
			DisableQUIC:       true,
			OutboundInterface: "以太网",
			DirectDomains:     []string{"=my-signaling.example.net"},
			RealIPDomains:     []string{"=my-signaling.example.net"},
			BypassCIDRs:       []string{"223.6.6.6"},
			DirectProcesses:   []string{"easytier-core.exe", "PROCESS-NAME,easytier-gui.exe,DIRECT"},
			CustomYAMLOverride: strings.Join([]string{
				"rules:",
				"  - DST-PORT,11010,DIRECT",
				"tun:",
				"  route-exclude-address:",
				"    - 119.29.29.29/32",
				"dns:",
				"  fake-ip-filter:",
				"    - custom-real.example.test",
			}, "\n"),
		})
		if err != nil {
			t.Fatalf("BuildClientRuntime (%s) failed: %v", mode, err)
		}

		var root map[string]any
		if err := yaml.Unmarshal([]byte(rtYAML), &root); err != nil {
			t.Fatalf("unmarshal (%s): %v", mode, err)
		}

		// 校验 tun.route-exclude-address 完整保留并合并私网 + 全局 + 分组 + 本地 + CustomYAML
		tunMap := root["tun"].(map[string]any)
		excludes := toStringSlice(tunMap["route-exclude-address"])
		for _, wantEx := range []string{"100.64.0.0/10", "203.0.113.10/32", "198.51.100.0/24", "223.6.6.6/32", "119.29.29.29/32"} {
			if indexOfRule(excludes, wantEx) < 0 {
				t.Fatalf("[%s] missing %s in tun.route-exclude-address: %v", mode, wantEx, excludes)
			}
		}

		// 校验 fake-ip-filter 默认包含 STUN 且 CustomYAML 未冲毁服务端 FakeIPExclusions
		dnsMap := root["dns"].(map[string]any)
		ff := toStringSlice(dnsMap["fake-ip-filter"])
		for _, wantFF := range []string{"+.stun.*.*", "+.stun.*.*.*", "stun1.*.*.*", "+.server-real.example.org", "my-signaling.example.net", "custom-real.example.test"} {
			if indexOfRule(ff, wantFF) < 0 {
				t.Fatalf("[%s] missing %q in fake-ip-filter: %v", mode, wantFF, ff)
			}
		}

		// 校验 STUN 与直连域名均自动写入 nameserver-policy 并绑定到物理网卡直连 DoH
		policyMap := dnsMap["nameserver-policy"].(map[string]any)
		for _, wantPol := range []string{"+.stun.*.*", "+.stun.*.*.*", "+.relay.example.com", "my-signaling.example.net"} {
			vals := toStringSlice(policyMap[wantPol])
			if len(vals) == 0 || !strings.Contains(vals[0], "#%E4%BB%A5%E5%A4%AA%E7%BD%91") {
				t.Fatalf("[%s] expected direct nameserver-policy for %q pinned to physical NIC, got %v", mode, wantPol, vals)
			}
		}

		// 校验规则链优先级：BypassCIDRs 与 DirectProcesses 必须严格高于 DisableQUIC 与 MATCH,PROXY，且 rule 模式下 CustomYAML rules 不冲毁服务端 GEOSITE,cn,DIRECT
		rules := toStringSlice(root["rules"])
		idxQuic := indexOfRule(rules, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
		idxMatch := indexOfRule(rules, "MATCH,PROXY")
		if idxQuic < 0 || idxMatch < 0 {
			t.Fatalf("[%s] missing QUIC reject or MATCH,PROXY in rules: %v", mode, rules)
		}
		for _, mustTop := range []string{
			"IP-CIDR,203.0.113.10/32,DIRECT,no-resolve",
			"IP-CIDR,198.51.100.0/24,DIRECT,no-resolve",
			"IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
			"IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
			"PROCESS-NAME,easytier-core.exe,DIRECT",
			"PROCESS-NAME,easytier-gui.exe,DIRECT",
			"DST-PORT,11010,DIRECT",
		} {
			idx := indexOfRule(rules, mustTop)
			if idx < 0 || idx >= idxQuic || idx >= idxMatch {
				t.Fatalf("[%s] expected %q before QUIC (%d) and MATCH (%d), got idx=%d, rules=%v", mode, mustTop, idxQuic, idxMatch, idx, rules)
			}
		}
		if mode == "rule" {
			idxCN := indexOfRule(rules, "GEOSITE,cn,DIRECT")
			idxNotCN := indexOfRule(rules, "GEOSITE,geolocation-!cn,PROXY")
			idxGeoIP := indexOfRule(rules, "GEOIP,CN,DIRECT")
			if idxCN < 0 || idxNotCN < 0 || idxGeoIP < 0 {
				t.Fatalf("[rule] CustomYAML rules must NOT wipe server GEOSITE/GEOIP rules: %v", rules)
			}
			if idxCN >= idxQuic || idxGeoIP >= idxQuic {
				t.Fatalf("[rule] domestic DIRECT rules (GEOSITE,cn=%d, GEOIP,CN=%d) MUST precede blanket DisableQUIC (%d) so domestic QUIC is not broken: %v", idxCN, idxGeoIP, idxQuic, rules)
			}
			idxNotCNQuic := indexOfRule(rules, "AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,geolocation-!cn)),REJECT")
			if idxNotCNQuic < 0 || idxNotCNQuic >= idxNotCN || idxNotCNQuic <= idxCN {
				t.Fatalf("[rule] expected scoped QUIC reject for GEOSITE,geolocation-!cn between GEOSITE,cn (%d) and GEOSITE,geolocation-!cn (%d), got %d: %v", idxCN, idxNotCN, idxNotCNQuic, rules)
			}
		}
	}

	// 3. 校验 ExtractEffectiveBypassCIDRs（供 Android VpnService 复用三层合并绕过网段）
	effectiveAndroidBypass := ExtractEffectiveBypassCIDRs(serverYAML, ClientOverrides{
		BypassCIDRs:        []string{"223.6.6.6"},
		CustomYAMLOverride: "tun:\n  route-exclude-address:\n    - 119.29.29.29/32\n",
	})
	for _, wantEx := range []string{"100.64.0.0/10", "203.0.113.10/32", "198.51.100.0/24", "223.6.6.6/32", "119.29.29.29/32"} {
		if indexOfRule(effectiveAndroidBypass, wantEx) < 0 {
			t.Fatalf("ExtractEffectiveBypassCIDRs missing %s: %v", wantEx, effectiveAndroidBypass)
		}
	}
}

func TestDNSLeakPreventionStrictRouteAndLegacyYAMLUpgrade(t *testing.T) {
	// 1. 验证默认配置具备 tun.strict-route=false（避免 Windows WFP 静默丢弃端口 53 导致 11 秒 AAAA/NXDOMAIN DNS 冻结）、
	//    sniffer.override-destination=true + 私网/特殊域名跳过保护，以及国内优先 DoH + 海外 #PROXY fallback + 有序 nameserver-policy。
	serverYAML, _, err := ComposeServerConfig(ComposeInput{
		BaseYAML:    DefaultServerBaseYAML,
		ServiceURLs: []string{"https://panel.example.com"},
		GlobalRule: ServerRoutingPolicy{
			DomainRules: []DomainRule{
				{Domain: "youtube.com", Match: "suffix", Action: "PROXY"},
				{Domain: "domestic.example.cn", Match: "suffix", Action: "DIRECT"},
			},
		},
		Nodes: []NodeSpec{
			{ID: 1, Name: "Mirai-01", Protocol: "mirai", Server: "203.0.113.10", Port: 8443, CredentialMode: "managed", Params: map[string]any{"transport": "auto"}},
		},
		Identity: DeviceIdentity{Secret: "test-secret", UserID: 1, DeviceID: 1},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}

	deskYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{
		Mode:              "rule",
		MixedPort:         17890,
		DisableQUIC:       true,
		ControlPlaneURLs:  []string{"https://panel.example.com"},
		OutboundInterface: "以太网",
	})
	if err != nil {
		t.Fatalf("BuildClientRuntime desktop failed: %v", err)
	}
	var deskRoot map[string]any
	if err := yaml.Unmarshal([]byte(deskYAML), &deskRoot); err != nil {
		t.Fatal(err)
	}
	if tunMap := deskRoot["tun"].(map[string]any); tunMap["strict-route"] != false {
		t.Fatalf("expected desktop default tun.strict-route=false, got %v", tunMap["strict-route"])
	}
	if snfMap := deskRoot["sniffer"].(map[string]any); snfMap["override-destination"] != true {
		t.Fatalf("expected default sniffer.override-destination=true, got %v", snfMap["override-destination"])
	}

	// 验证国内主 DNS 绑定物理网卡直连、海外 fallback 保留 #PROXY、fallback-filter 启用 geoip-code:CN
	dnsMap := deskRoot["dns"].(map[string]any)
	mainNS := toStringSlice(dnsMap["nameserver"])
	fallbackNS := toStringSlice(dnsMap["fallback"])
	if len(mainNS) == 0 || !strings.Contains(mainNS[0], "223.5.5.5") || !strings.Contains(mainNS[0], "#%E4%BB%A5%E5%A4%AA%E7%BD%91") {
		t.Fatalf("expected domestic primary nameserver pinned to physical NIC, got %v", mainNS)
	}
	if len(fallbackNS) == 0 || !strings.Contains(fallbackNS[0], "#PROXY") {
		t.Fatalf("expected overseas #PROXY fallback nameserver, got %v", fallbackNS)
	}
	ffMap, ok := toStringKeyMap(dnsMap["fallback-filter"])
	if !ok || ffMap["geoip"] != true || ffMap["geoip-code"] != "CN" {
		t.Fatalf("expected fallback-filter geoip:true geoip-code:CN, got %+v", ffMap)
	}

	// 验证 nameserver-policy 序列化键顺序：显式域名（含 panel.example.com / stun1.*）严格排在 geosite:cn,private 之前，
	// geosite:cn,private 严格排在宽泛兜底 geosite:geolocation-!cn 之前（绝不被字母序倒挂覆盖）
	idxZspPol := strings.Index(deskYAML, "panel.example.com:")
	idxCNPol := strings.Index(deskYAML, "geosite:cn,private:")
	idxNotCNPol := strings.Index(deskYAML, "geosite:geolocation-!cn:")
	if idxZspPol < 0 || idxCNPol < 0 || idxNotCNPol < 0 || !(idxZspPol < idxCNPol && idxCNPol < idxNotCNPol) {
		t.Fatalf("unexpected nameserver-policy YAML ordering: zsp=%d cn=%d notcn=%d\n%s", idxZspPol, idxCNPol, idxNotCNPol, deskYAML)
	}

	// 验证规则链：国内直连规则（含自定义 DIRECT、GEOSITE,cn、GEOIP,CN）绝不被 DisableQUIC 误杀，而显式 PROXY 与 MATCH,PROXY 均精准拦 QUIC
	rules := toStringSlice(deskRoot["rules"])
	idxDomesticDirect := indexOfRule(rules, "DOMAIN-SUFFIX,domestic.example.cn,DIRECT")
	idxYTQuic := indexOfRule(rules, "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtube.com)),REJECT")
	idxYTProxy := indexOfRule(rules, "DOMAIN-SUFFIX,youtube.com,PROXY")
	idxGeoCN := indexOfRule(rules, "GEOSITE,cn,DIRECT")
	idxNotCNQuic := indexOfRule(rules, "AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,geolocation-!cn)),REJECT")
	idxNotCN := indexOfRule(rules, "GEOSITE,geolocation-!cn,PROXY")
	idxGeoIPCN := indexOfRule(rules, "GEOIP,CN,DIRECT")
	idxBlanketQuic := indexOfRule(rules, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
	idxMatch := indexOfRule(rules, "MATCH,PROXY")
	if idxDomesticDirect < 0 || idxYTQuic < 0 || idxYTProxy < 0 || idxGeoCN < 0 || idxNotCNQuic < 0 || idxNotCN < 0 || idxGeoIPCN < 0 || idxBlanketQuic < 0 || idxMatch < 0 {
		t.Fatalf("missing expected rules in rule chain: %v", rules)
	}
	if !(idxYTQuic < idxYTProxy && idxDomesticDirect < idxBlanketQuic && idxGeoCN < idxNotCNQuic && idxNotCNQuic < idxNotCN && idxNotCN < idxGeoIPCN && idxGeoIPCN < idxBlanketQuic && idxBlanketQuic < idxMatch) {
		t.Fatalf("unexpected rule chain ordering: %v", rules)
	}

	// Android VpnService (TunFileDescriptor > 0) 必须强制 strict-route=false
	andYAML, err := BuildClientRuntime(serverYAML, ClientOverrides{Mode: "rule", TunFileDescriptor: 42})
	if err != nil {
		t.Fatalf("BuildClientRuntime android failed: %v", err)
	}
	var andRoot map[string]any
	_ = yaml.Unmarshal([]byte(andYAML), &andRoot)
	if tunMap := andRoot["tun"].(map[string]any); tunMap["strict-route"] != false {
		t.Fatalf("expected android VpnService tun.strict-route=false, got %v", tunMap["strict-route"])
	}

	// 2. 验证 v2.2.1 遗留基础 YAML（strict-route: true + 旧版 #PROXY 主 DNS + GEOIP,CN,DIRECT,no-resolve）自动无损升级，并保留管理员自定义项
	legacyV221YAML := `mixed-port: 17890
log-level: warning
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    TLS:
      ports: [443]
dns:
  enable: true
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  nameserver:
    - https://cloudflare-dns.com/dns-query#PROXY
    - https://dns.google/dns-query#PROXY
  nameserver-policy:
    "geosite:cn,private":
      - https://223.5.5.5/dns-query
    "custom.example.org":
      - https://223.5.5.5/dns-query
tun:
  enable: true
  device: ZSP
  stack: mixed
  mtu: 1380
  auto-route: true
  strict-route: true
rules:
  - DOMAIN-SUFFIX,custom.example.org,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,PROXY
`
	upgraded, changed := UpgradeBaseYAMLForWindowsDNSAndDomesticRouting(legacyV221YAML)
	if !changed {
		t.Fatalf("expected legacy v2.2.1 YAML to be upgraded")
	}
	var upRoot map[string]any
	if err := yaml.Unmarshal([]byte(upgraded), &upRoot); err != nil {
		t.Fatal(err)
	}
	if upRoot["log-level"] != "warning" {
		t.Fatalf("custom log-level lost after upgrade: %v", upRoot["log-level"])
	}
	if upRoot["tun"].(map[string]any)["mtu"] != 1380 || upRoot["tun"].(map[string]any)["strict-route"] != false {
		t.Fatalf("unexpected upgraded tun: %+v", upRoot["tun"])
	}
	upSnf := upRoot["sniffer"].(map[string]any)
	if upSnf["override-destination"] != true {
		t.Fatalf("expected upgraded override-destination=true, got %v", upSnf["override-destination"])
	}
	if len(toStringSlice(upSnf["skip-dst-address"])) == 0 || len(toStringSlice(upSnf["skip-domain"])) == 0 {
		t.Fatalf("expected upgraded skip-dst-address and skip-domain, got %+v", upSnf)
	}
	upDNS := upRoot["dns"].(map[string]any)
	if !strings.Contains(toStringSlice(upDNS["nameserver"])[0], "223.5.5.5") {
		t.Fatalf("expected upgraded domestic nameserver, got %v", upDNS["nameserver"])
	}
	if len(toStringSlice(upDNS["fallback"])) == 0 || !strings.Contains(toStringSlice(upDNS["fallback"])[0], "#PROXY") {
		t.Fatalf("expected upgraded #PROXY fallback, got %v", upDNS["fallback"])
	}
	if upPol, ok := toStringKeyMap(upDNS["nameserver-policy"]); !ok || upPol["custom.example.org"] == nil || upPol["geosite:geolocation-!cn"] == nil {
		t.Fatalf("expected upgraded nameserver-policy preserving custom entry + geosite:geolocation-!cn, got %+v", upDNS["nameserver-policy"])
	}
	upRules := toStringSlice(upRoot["rules"])
	if indexOfRule(upRules, "DOMAIN-SUFFIX,custom.example.org,DIRECT") < 0 ||
		indexOfRule(upRules, "GEOSITE,geolocation-!cn,PROXY") < 0 ||
		indexOfRule(upRules, "GEOIP,CN,DIRECT") < 0 ||
		indexOfRule(upRules, "GEOIP,CN,DIRECT,no-resolve") >= 0 {
		t.Fatalf("unexpected upgraded rules: %v", upRules)
	}
	// 幂等性：再次执行不应产生变更
	if _, changedAgain := UpgradeBaseYAMLForWindowsDNSAndDomesticRouting(upgraded); changedAgain {
		t.Fatalf("expected second upgrade pass to be idempotent no-op")
	}

	// 3. 桌面端面对未升级的旧服务端 YAML（缺少 strict-route 字段），客户端合并层默认回落 strict-route: false，同时允许显式覆盖为 true
	legacyNoStrict := "tun:\n  enable: true\n  device: ZSP\nproxies:\n  - name: n1\n    type: ss\n    server: 203.0.113.1\n    port: 443\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [n1]\n"
	deskFromLegacy, err := BuildClientRuntime(legacyNoStrict, ClientOverrides{Mode: "rule"})
	if err != nil {
		t.Fatal(err)
	}
	var legDesk map[string]any
	_ = yaml.Unmarshal([]byte(deskFromLegacy), &legDesk)
	if legDesk["tun"].(map[string]any)["strict-route"] != false {
		t.Fatalf("expected desktop client fallback tun.strict-route=false for legacy server yaml, got %v", legDesk["tun"])
	}
	wantTrue := true
	deskExplicitTrue, err := BuildClientRuntime(legacyNoStrict, ClientOverrides{Mode: "rule", StrictRoute: &wantTrue})
	if err != nil {
		t.Fatal(err)
	}
	var legDeskTrue map[string]any
	_ = yaml.Unmarshal([]byte(deskExplicitTrue), &legDeskTrue)
	if legDeskTrue["tun"].(map[string]any)["strict-route"] != true {
		t.Fatalf("expected explicit StrictRoute=true override to be respected, got %v", legDeskTrue["tun"])
	}
}

func indexOfRule(rules []string, target string) int {
	for i, r := range rules {
		if r == target {
			return i
		}
	}
	return -1
}
