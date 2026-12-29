package configmerge

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
	"github.com/zsancc/zsp/internal/protocol"
)

const ProxyGroupName = "PROXY"

// DomainRule 结构化的精确/后缀域名分流规则。
type DomainRule struct {
	Domain string `json:"domain" yaml:"domain"`
	Match  string `json:"match" yaml:"match"`   // "exact" | "suffix"
	Action string `json:"action" yaml:"action"` // "PROXY" | "DIRECT" | "REJECT"
	Source string `json:"source,omitempty" yaml:"-"`
}

// ServerRoutingPolicy 服务端全局或分组级附加策略。
type ServerRoutingPolicy struct {
	DNSAddressMode   string       `json:"dnsAddressMode,omitempty"` // "" | "fake-ip" | "redir-host"
	FakeIPExclusions []string     `json:"fakeIpExclusions,omitempty"`
	BypassCIDRs      []string     `json:"bypassCidrs,omitempty"` // 操作系统内核路由级绕过 TUN 的 IP/CIDR 网段（不经过 TUN 虚拟网卡，不改源端口）
	DomainRules      []DomainRule `json:"domainRules,omitempty"`
	ExtraRules       []string     `json:"extraRules,omitempty"`
	CustomYAML       string       `json:"customYaml,omitempty"` // 分组级 Mihomo 键值覆盖
}

// NodeSpec 单个出站节点定义。
type NodeSpec struct {
	ID             int64
	Name           string
	Protocol       string
	Server         string
	Port           int
	CredentialMode string // "managed" | "external"
	Params         map[string]any
}

// DeviceIdentity 当前拉取配置的设备凭证上下文。
type DeviceIdentity struct {
	Secret     string
	UserID     int64
	DeviceID   int64
	DeviceName string
}

// ComposeInput 服务端合成第 1 层（全局基础）+ 第 2 层（分组覆盖与节点）的输入。
type ComposeInput struct {
	BaseYAML    string
	GlobalRule  ServerRoutingPolicy
	GroupRule   ServerRoutingPolicy
	Nodes       []NodeSpec
	ServiceURLs []string // 控制面主备服务地址，自动生成直连与防 DNS 死锁保护规则
	Identity    DeviceIdentity
	CleanMeta   bool // 为第三方标准 Mihomo 订阅输出时移除内部元数据块
}

// RenderNodeProxies 将节点列表结合当前设备身份渲染成 Mihomo proxies 数组项。
func RenderNodeProxies(nodes []NodeSpec, id DeviceIdentity) ([]map[string]any, error) {
	if len(nodes) == 0 {
		return nil, errors.New("当前分组没有可用节点，请管理员添加或启用节点")
	}
	devUUID := protocol.DeriveDeviceUUID(id.Secret, id.DeviceID)
	devMiraiPSK := protocol.DeriveDeviceMiraiPSK(id.Secret, id.DeviceID)
	devLabel := fmt.Sprintf("device-%d", id.DeviceID)
	if id.DeviceID <= 0 {
		devUUID = protocol.DeriveLegacyUserUUID(id.Secret, id.UserID)
		devMiraiPSK = protocol.DeriveLegacyUserMiraiPSK(id.Secret, id.UserID)
		devLabel = fmt.Sprintf("user-%d", id.UserID)
	}

	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		item := cloneMap(n.Params)
		item["name"] = n.Name
		proto := n.Protocol
		if proto == "shadowsocks" {
			proto = "ss"
		}
		item["type"] = proto
		item["server"] = n.Server
		item["port"] = n.Port

		if n.CredentialMode == "managed" {
			for _, key := range []string{"uuid", "password"} {
				if v, ok := item[key].(string); ok && (v == protocol.PlaceholderUUID || v == protocol.LegacyUserUUID) {
					item[key] = devUUID
				}
			}
			for _, key := range []string{"username", "user-id"} {
				if v, ok := item[key].(string); ok && v == protocol.PlaceholderDevName {
					item[key] = devLabel
				}
			}
			if v, ok := item["psk"].(string); ok && v == protocol.PlaceholderMiraiPSK {
				item["psk"] = devMiraiPSK
			}
		}
		out = append(out, item)
	}
	return out, nil
}

// ComposeServerConfig 执行第 1 层（全局基础配置）+ 第 2 层（分组节点与策略覆盖）合成。
func ComposeServerConfig(in ComposeInput) (string, []string, error) {
	baseText := strings.TrimSpace(in.BaseYAML)
	if baseText == "" {
		baseText = DefaultServerBaseYAML
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(baseText), &root); err != nil || root == nil {
		return "", nil, fmt.Errorf("服务端基础 Mihomo YAML 解析失败: %w", err)
	}

	// 应用分组级自定义 YAML 覆盖（第 2 层覆盖第 1 层）
	if strings.TrimSpace(in.GroupRule.CustomYAML) != "" {
		var groupMap map[string]any
		if err := yaml.Unmarshal([]byte(in.GroupRule.CustomYAML), &groupMap); err != nil {
			return "", nil, fmt.Errorf("分组自定义 YAML 解析失败: %w", err)
		}
		deepMerge(root, groupMap)
	}

	proxies, err := RenderNodeProxies(in.Nodes, in.Identity)
	if err != nil {
		return "", nil, err
	}

	nodeHashes := make([]string, 0, len(proxies))
	proxyNames := make([]string, 0, len(proxies))
	proxySeq := make([]any, 0, len(proxies))
	for _, p := range proxies {
		encoded, err := yaml.Marshal(p)
		if err != nil {
			return "", nil, err
		}
		nodeHashes = append(nodeHashes, protocol.SHA256Hex(encoded))
		proxyNames = append(proxyNames, fmt.Sprint(p["name"]))
		proxySeq = append(proxySeq, p)
	}

	root["proxies"] = proxySeq
	root["proxy-groups"] = []any{
		map[string]any{
			"name":    ProxyGroupName,
			"type":    "select",
			"proxies": proxyNames,
		},
	}

	// 合并全局域名规则与分组域名规则：同域名同匹配类型分组优先，整体按域名特异性从细到粗排序！
	mergedDomains := mergeAndSortDomainRules(in.GlobalRule.DomainRules, in.GroupRule.DomainRules)

	// DNS 模式与 Fake-IP 真实域名排除合并
	dnsMap := ensureSubMap(root, "dns")
	dnsMap["enable"] = true
	dnsMode := in.GroupRule.DNSAddressMode
	if dnsMode == "" {
		dnsMode = in.GlobalRule.DNSAddressMode
	}
	if dnsMode == "fake-ip" || dnsMode == "redir-host" {
		dnsMap["enhanced-mode"] = dnsMode
	}
	ensureDefaultFakeIPFilters(dnsMap)
	mergedExclusions := append([]string{}, in.GlobalRule.FakeIPExclusions...)
	mergedExclusions = append(mergedExclusions, in.GroupRule.FakeIPExclusions...)
	ctrlHosts, ctrlRules := extractControlBypass(in.ServiceURLs)
	bootstrapDirectHosts := append([]string{}, ctrlHosts...)
	bootstrapDirectHosts = append(bootstrapDirectHosts, DefaultSTUNDNSBypassPatterns...)
	bootstrapDirectHosts = append(bootstrapDirectHosts, directDomainNameserverPatterns(mergedDomains)...)
	for _, h := range ctrlHosts {
		mergedExclusions = append(mergedExclusions, "="+h)
	}
	for _, n := range in.Nodes {
		srvHost := strings.ToLower(strings.TrimSpace(n.Server))
		if srvHost != "" && net.ParseIP(srvHost) == nil {
			mergedExclusions = append(mergedExclusions, "="+srvHost)
			bootstrapDirectHosts = append(bootstrapDirectHosts, srvHost)
		}
	}
	applyFakeIPExclusions(dnsMap, mergedExclusions)
	sanitizeBootstrapNameservers(dnsMap)
	applyDirectNameserverPolicy(dnsMap, bootstrapDirectHosts)
	orderNameserverPolicy(dnsMap)

	// 合并服务端全局与分组级 TUN 路由排除网段，并在内核路由层 + 规则层同步生效
	serverBypassCIDRs := sanitizeBypassCIDRs(append(append([]string{}, in.GlobalRule.BypassCIDRs...), in.GroupRule.BypassCIDRs...))
	if tunSub, ok := toStringKeyMap(root["tun"]); ok {
		ensurePrivateRouteExclusions(tunSub)
		appendRouteExclusions(tunSub, serverBypassCIDRs)
		root["tun"] = tunSub
	}

	baseTail := toStringSlice(root["rules"])
	if len(baseTail) == 0 {
		baseTail = append([]string{}, PrivateBypassRules...)
		baseTail = append(baseTail, "GEOSITE,cn,DIRECT", "GEOSITE,geolocation-!cn,PROXY", "GEOIP,CN,DIRECT", "MATCH,PROXY")
	}

	seenCompose := make(map[string]bool)
	finalRules := make([]string, 0, len(PrivateBypassRules)+len(ctrlRules)+len(serverBypassCIDRs)+len(mergedDomains)+len(in.GroupRule.ExtraRules)+len(in.GlobalRule.ExtraRules)+len(baseTail))
	addComposeRule := func(r string) {
		r = strings.TrimSpace(r)
		if r != "" && !seenCompose[r] {
			seenCompose[r] = true
			finalRules = append(finalRules, r)
		}
	}
	// 最高优先级第 1 顺位：回环与全部局域网/内网直连放行 + 控制面自愈直连 + 管理员配置的绕过 TUN 网段，杜绝任何宽泛端口或后缀规则劫持！
	for _, pr := range PrivateBypassRules {
		addComposeRule(pr)
	}
	for _, cr := range ctrlRules {
		addComposeRule(cr)
	}
	for _, cidr := range serverBypassCIDRs {
		addComposeRule(formatBypassCIDRRule(cidr))
	}
	for _, dr := range mergedDomains {
		prefix := "DOMAIN-SUFFIX"
		if dr.Match == "exact" {
			prefix = "DOMAIN"
		}
		action := strings.ToUpper(strings.TrimSpace(dr.Action))
		if action == "" {
			action = ProxyGroupName
		}
		addComposeRule(fmt.Sprintf("%s,%s,%s", prefix, dr.Domain, action))
	}
	for _, raw := range in.GroupRule.ExtraRules {
		if r := strings.TrimSpace(raw); r != "" {
			addComposeRule(r)
		}
	}
	for _, raw := range in.GlobalRule.ExtraRules {
		if r := strings.TrimSpace(raw); r != "" {
			addComposeRule(r)
		}
	}
	tailStart := len(finalRules)
	for _, bt := range baseTail {
		addComposeRule(bt)
	}
	if !hasMatchRule(finalRules) {
		addComposeRule("MATCH,PROXY")
	}
	root["rules"] = finalRules

	if !in.CleanMeta {
		root["x-zsp-meta"] = map[string]any{
			"tail-start": tailStart,
		}
	} else {
		delete(root, "x-zsp-meta")
	}

	outBytes, err := yaml.Marshal(root)
	if err != nil {
		return "", nil, err
	}
	return string(outBytes), nodeHashes, nil
}

// ClientOverrides 定义第 3 层：客户端本地个性化配置覆盖（默认全继承服务端，按需覆盖）。
type ClientOverrides struct {
	Mode               string   `json:"mode"`               // "rule" (绕过大陆) | "global" (全局代理)
	SelectedNode       string   `json:"selectedNode"`       // 当前选中的节点名称
	MixedPort          int      `json:"mixedPort"`          // 本地混合代理端口，默认 17890
	AllowLan           bool     `json:"allowLan"`           // 是否允许局域网连接
	ControllerPort     int      `json:"controllerPort"`     // Mihomo 控制接口端口
	ControllerSecret   string   `json:"controllerSecret"`   // Mihomo 控制接口密钥
	DNSListenPort      int      `json:"dnsListenPort"`      // 本地 DNS 监听端口
	TunEnable          *bool    `json:"tunEnable"`          // nil 继承服务端（默认 true）
	TunStack           string   `json:"tunStack"`           // "" (继承) | "mixed" | "system" | "gvisor"
	TunMTU             int      `json:"tunMtu"`             // 0 (继承服务端 1360) | 1280..1500
	StrictRoute        *bool    `json:"strictRoute"`        // nil 继承 | true | false
	DNSMode            string   `json:"dnsMode"`            // "" (继承) | "fake-ip" | "redir-host"
	DisableQUIC        bool     `json:"disableQuic"`        // 屏蔽 UDP 443 强制回退 TCP HTTP/2
	RealIPDomains      []string `json:"realIpDomains"`               // 本地追加的 Fake-IP 排除域名
	ProxyDomains       []string `json:"proxyDomains"`                // 本地最高优先级强制代理域名
	DirectDomains      []string `json:"directDomains"`               // 本地最高优先级强制直连域名
	BypassCIDRs        []string `json:"bypassCidrs,omitempty"`       // 本地绕过 TUN 内核路由的 IP/CIDR 网段（直出物理网卡，不重写源端口）
	DirectProcesses    []string `json:"directProcesses,omitempty"`   // 本地全模式最高优先级直连进程名（如 easytier-core.exe）
	ControlPlaneURLs   []string `json:"controlPlaneUrls"`            // 客户端控制面主备入口，在 TUN/全局模式下强制直连防死锁
	OutboundInterface  string   `json:"outboundInterface,omitempty"` // 显式绑定的真实物理出口网卡名（杜绝虚拟网卡重入回环）
	TunFileDescriptor  int      `json:"tunFileDescriptor,omitempty"` // Android VpnService 传入的外部 TUN fd（>0 时自动切换 gvisor + 关闭内核自动路由）
	CustomYAMLOverride string   `json:"customYamlOverride"`          // 高级本地 YAML 键值覆盖
}

// BuildClientRuntime 执行第 3 层客户端本地覆盖合成，输出可直接交给 Mihomo 启动或热重载的最终配置。
func BuildClientRuntime(serverYAML string, ov ClientOverrides) (string, error) {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(serverYAML), &root); err != nil || root == nil {
		return "", fmt.Errorf("解析服务端配置失败: %w", err)
	}

	tailStart := 0
	if meta, ok := toStringKeyMap(root["x-zsp-meta"]); ok {
		if v, ok := toInt(meta["tail-start"]); ok && v >= 0 {
			tailStart = v
		}
	}
	delete(root, "x-zsp-meta")

	// 1. 先合并用户自定义高级 YAML 覆盖（保留服务端 rules、tun.route-exclude-address 与 dns.fake-ip-filter 做并集/前置合并，避免单字段覆盖冲毁整条服务端规则链！）
	var customRules []string
	var customRouteExcludes []string
	var customFakeIPFilters []string
	baseServerRouteExcludes := extractSubStringSlice(root, "tun", "route-exclude-address")
	baseServerFakeIPFilters := extractSubStringSlice(root, "dns", "fake-ip-filter")
	if strings.TrimSpace(ov.CustomYAMLOverride) != "" {
		var customMap map[string]any
		if err := yaml.Unmarshal([]byte(ov.CustomYAMLOverride), &customMap); err != nil {
			return "", fmt.Errorf("本地自定义 YAML 覆盖语法错误: %w", err)
		}
		// 禁止本地自定义 YAML 篡改代理节点凭证与控制句柄
		delete(customMap, "proxies")
		delete(customMap, "proxy-groups")
		if rawRules, ok := customMap["rules"]; ok {
			customRules = toStringSlice(rawRules)
			delete(customMap, "rules")
		}
		if cTun, ok := toStringKeyMap(customMap["tun"]); ok {
			if rawEx, hasEx := cTun["route-exclude-address"]; hasEx {
				customRouteExcludes = toStringSlice(rawEx)
				delete(cTun, "route-exclude-address")
				customMap["tun"] = cTun
			}
		}
		if cDNS, ok := toStringKeyMap(customMap["dns"]); ok {
			if rawFF, hasFF := cDNS["fake-ip-filter"]; hasFF {
				customFakeIPFilters = toStringSlice(rawFF)
				delete(cDNS, "fake-ip-filter")
				customMap["dns"] = cDNS
			}
		}
		deepMerge(root, customMap)
	}

	// 2. 应用选中节点置顶
	if err := preferSelectedNode(root, ov.SelectedNode); err != nil {
		return "", err
	}

	// 3. 端口与控制接口设置
	mixedPort := ov.MixedPort
	if mixedPort <= 0 || mixedPort > 65535 {
		mixedPort = DefaultMixedPort
	}
	root["mixed-port"] = mixedPort
	root["allow-lan"] = ov.AllowLan
	if ov.AllowLan {
		root["bind-address"] = "*"
	} else {
		root["bind-address"] = "127.0.0.1"
	}
	root["mode"] = "rule" // 统一走编译后的精确规则链，确保局域网保留与本地覆盖始终生效
	root["geo-auto-update"] = false
	if ov.ControllerPort > 0 {
		root["external-controller"] = fmt.Sprintf("127.0.0.1:%d", ov.ControllerPort)
	}
	if ov.ControllerSecret != "" {
		root["secret"] = ov.ControllerSecret
	}

	profile := ensureSubMap(root, "profile")
	profile["store-fake-ip"] = true
	profile["store-selected"] = false

	// 4. TUN 模式继承与本地覆盖
	tunMap := ensureSubMap(root, "tun")
	tunEnabled := true
	if v, ok := tunMap["enable"].(bool); ok {
		tunEnabled = v
	}
	if ov.TunEnable != nil {
		tunEnabled = *ov.TunEnable
	}
	tunMap["enable"] = tunEnabled
	if devName, ok := tunMap["device"].(string); !ok || strings.TrimSpace(devName) == "" || strings.EqualFold(strings.TrimSpace(devName), "Mihomo") {
		tunMap["device"] = "ZSP"
	}
	if _, exists := tunMap["stack"]; !exists {
		tunMap["stack"] = "mixed"
	}
	if ov.TunStack == "mixed" || ov.TunStack == "system" || ov.TunStack == "gvisor" {
		tunMap["stack"] = ov.TunStack
	}
	if _, exists := tunMap["mtu"]; !exists {
		tunMap["mtu"] = 1360
	}
	if ov.TunMTU >= 1280 && ov.TunMTU <= 1500 {
		tunMap["mtu"] = ov.TunMTU
	}
	if _, exists := tunMap["auto-route"]; !exists {
		tunMap["auto-route"] = true
	}
	if _, exists := tunMap["auto-detect-interface"]; !exists {
		tunMap["auto-detect-interface"] = true
	}
	if ov.StrictRoute != nil {
		tunMap["strict-route"] = *ov.StrictRoute
	} else if _, exists := tunMap["strict-route"]; !exists {
		// 桌面端 TUN 默认关闭 strict-route：Windows 下 sing-tun 的 strict-route 会通过 WFP 静默丢弃非 TUN 网卡端口 53，
		// 导致 Windows 系统多网卡 AAAA/NXDOMAIN 查询每次重试阻塞 11 秒且无法负缓存；
		// 反 GFW DNS 污染由 sniffer.override-destination: true + 连接/断开自动刷新 DNS 缓存闭环保障。
		tunMap["strict-route"] = false
	}
	tunMap["dns-hijack"] = []string{"any:53", "tcp://any:53"}
	clientBypassCIDRs := sanitizeBypassCIDRs(ov.BypassCIDRs)
	customBypassCIDRs := sanitizeBypassCIDRs(customRouteExcludes)
	allExtraBypassCIDRs := mergeUniqueStrings(extractCustomPublicCIDRs(baseServerRouteExcludes), customBypassCIDRs, clientBypassCIDRs)

	if ov.TunFileDescriptor > 0 {
		// Android 非 Root VpnService 场景：由系统 VpnService 接管路由与防环，Mihomo 仅通过用户态 gVisor 栈读写传入 fd，彻底避开 Android 14+ netlink 限制
		tunMap["file-descriptor"] = ov.TunFileDescriptor
		tunMap["auto-route"] = false
		tunMap["auto-detect-interface"] = false
		tunMap["auto-redirect"] = false
		tunMap["strict-route"] = false
		tunMap["stack"] = "gvisor"
		tunMap["inet4-address"] = []string{"172.19.0.1/30"}
		tunMap["inet6-address"] = []string{"fdfe:dcba:9876::1/126"}
		delete(tunMap, "route-exclude-address")
	} else {
		ensurePrivateRouteExclusions(tunMap)
		appendRouteExclusions(tunMap, customBypassCIDRs)
		appendRouteExclusions(tunMap, clientBypassCIDRs)
	}

	// 若客户端已探测/指定真实物理出口网卡，显式绑定所有 DIRECT 与节点出站并关闭盲目自动探测，彻底杜绝双网卡/虚拟网卡重入死锁！
	outIface := strings.TrimSpace(ov.OutboundInterface)
	if outIface != "" {
		root["interface-name"] = outIface
		tunMap["auto-detect-interface"] = false
		bindProxiesToInterface(root, outIface)
	}

	// 5. DNS 继承与本地覆盖
	dnsMap := ensureSubMap(root, "dns")
	dnsMap["enable"] = true
	if _, exists := dnsMap["enhanced-mode"]; !exists {
		dnsMap["enhanced-mode"] = "fake-ip"
	}
	if ov.DNSMode == "fake-ip" || ov.DNSMode == "redir-host" {
		dnsMap["enhanced-mode"] = ov.DNSMode
	}
	if ov.DNSListenPort > 0 {
		dnsMap["listen"] = fmt.Sprintf("127.0.0.1:%d", ov.DNSListenPort)
	}
	if len(customFakeIPFilters) > 0 {
		dnsMap["fake-ip-filter"] = mergeUniqueStrings(baseServerFakeIPFilters, toStringSlice(dnsMap["fake-ip-filter"]), customFakeIPFilters)
	}
	ensureDefaultFakeIPFilters(dnsMap)
	ctrlHosts, ctrlRules := extractControlBypass(ov.ControlPlaneURLs)
	proxyHosts := extractProxyServerHosts(root)
	cleanedDirectDomains := cleanDomainList(ov.DirectDomains)
	cleanedProxyDomains := cleanDomainList(ov.ProxyDomains)
	bootstrapHosts := append([]string{}, ctrlHosts...)
	bootstrapHosts = append(bootstrapHosts, DefaultSTUNDNSBypassPatterns...)
	bootstrapHosts = append(bootstrapHosts, proxyHosts...)
	var localRules []DomainRule
	for _, d := range cleanedProxyDomains {
		localRules = append(localRules, DomainRule{Domain: d.domain, Match: d.match, Action: ProxyGroupName})
	}
	for _, d := range cleanedDirectDomains {
		localRules = append(localRules, DomainRule{Domain: d.domain, Match: d.match, Action: "DIRECT"})
	}
	sortDomainRules(localRules)
	bootstrapHosts = append(bootstrapHosts, directDomainNameserverPatterns(localRules)...)

	realIPMerged := append([]string{}, ov.RealIPDomains...)
	for _, h := range ctrlHosts {
		realIPMerged = append(realIPMerged, "="+h)
	}
	for _, h := range proxyHosts {
		realIPMerged = append(realIPMerged, "="+h)
	}
	applyFakeIPExclusions(dnsMap, realIPMerged)
	sanitizeBootstrapNameservers(dnsMap)
	applyDirectNameserverPolicy(dnsMap, bootstrapHosts)
	if outIface != "" {
		pinDNSResolversToInterface(dnsMap, outIface)
	}
	orderNameserverPolicy(dnsMap)

	// 6. 路由规则合成（无论「全局模式」还是「绕过大陆模式」，本机回环、局域网/内网、控制面、绕过 TUN 网段与直连进程永远排在最顶端！）
	serverRules := toStringSlice(root["rules"])
	if tailStart > len(serverRules) {
		tailStart = len(serverRules)
	}
	directProcesses := CleanProcessNames(ov.DirectProcesses)

	compiled := make([]string, 0, len(PrivateBypassRules)+len(ctrlRules)+len(allExtraBypassCIDRs)+len(directProcesses)+len(customRules)+len(localRules)+len(serverRules)+16)
	seenRule := make(map[string]bool)
	appendUniqueRule := func(r string) {
		r = strings.TrimSpace(r)
		if r != "" && !seenRule[r] {
			seenRule[r] = true
			compiled = append(compiled, r)
		}
	}
	// 铁律 1：本机回环 (127.0.0.0/8) 与所有局域网/内网/CGNAT 网段 (10/172.16/192.168/169.254/100.64) 永远最高优先级直连！
	for _, pr := range PrivateBypassRules {
		appendUniqueRule(pr)
	}
	// 铁律 2：控制面主备入口最高优先级走物理网卡直连，杜绝坏节点把同步更新通道锁死
	for _, cr := range ctrlRules {
		appendUniqueRule(cr)
	}
	// 铁律 3：绕过 TUN 网段（全局/分组/本地）在规则层同步最高优先级直连，保证混合端口与 TUN 行为一致
	for _, cidr := range allExtraBypassCIDRs {
		appendUniqueRule(formatBypassCIDRRule(cidr))
	}
	// 铁律 4：本地直连进程（如 easytier-core.exe）全模式最高优先级直连，排在 QUIC 拦截与代理规则之前
	for _, proc := range directProcesses {
		appendUniqueRule(fmt.Sprintf("PROCESS-NAME,%s,DIRECT", proc))
	}
	// 本地高级 YAML 覆盖中的自定义规则（过滤 MATCH 防止短路，前置生效且不冲毁服务端规则）
	for _, cr := range customRules {
		trimmed := strings.TrimSpace(cr)
		if trimmed == "" || strings.HasPrefix(strings.ToUpper(trimmed), "MATCH,") {
			continue
		}
		appendRuleWithOptionalQUIC(trimmed, ov.DisableQUIC, appendUniqueRule)
	}
	for _, lr := range localRules {
		prefix := "DOMAIN-SUFFIX"
		if lr.Match == "exact" {
			prefix = "DOMAIN"
		}
		appendRuleWithOptionalQUIC(fmt.Sprintf("%s,%s,%s", prefix, lr.Domain, lr.Action), ov.DisableQUIC, appendUniqueRule)
	}

	if strings.EqualFold(ov.Mode, "global") {
		// 全局模式：不继承国内公网域名与 GEOSITE/GEOIP，除上述置顶局域网/控制面与本地显式规则外，其余公网流量全部走代理！
		appendRuleWithOptionalQUIC("MATCH,"+ProxyGroupName, ov.DisableQUIC, appendUniqueRule)
	} else {
		// 绕过大陆模式：完整继承服务端合成的分组+全局规则链；仅对实际走 PROXY 的规则拦截 QUIC UDP 443，绝不误伤国内直连站点（如 B 站视频 CDN）
		for _, sr := range serverRules {
			appendRuleWithOptionalQUIC(sr, ov.DisableQUIC, appendUniqueRule)
		}
		if !hasMatchRule(compiled) {
			appendRuleWithOptionalQUIC("MATCH,"+ProxyGroupName, ov.DisableQUIC, appendUniqueRule)
		}
	}
	root["rules"] = compiled
	_ = tailStart

	out, err := yaml.Marshal(root)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ExtractEffectiveBypassCIDRs 汇总三层配置中生效的全部内核路由级 TUN 绕过网段
// （内置私网/CGNAT + 服务端全局/分组 BypassCIDRs + 客户端本地 BypassCIDRs + CustomYAML 中的 route-exclude-address）。
// 供 Android VpnService 等外部路由平台与 Windows Wintun 共用同一权威来源。
func ExtractEffectiveBypassCIDRs(serverYAML string, ov ClientOverrides) []string {
	var serverExcludes []string
	if strings.TrimSpace(serverYAML) != "" {
		var root map[string]any
		if yaml.Unmarshal([]byte(serverYAML), &root) == nil && root != nil {
			serverExcludes = extractSubStringSlice(root, "tun", "route-exclude-address")
		}
	}
	var customExcludes []string
	if strings.TrimSpace(ov.CustomYAMLOverride) != "" {
		var customMap map[string]any
		if yaml.Unmarshal([]byte(ov.CustomYAMLOverride), &customMap) == nil && customMap != nil {
			customExcludes = extractSubStringSlice(customMap, "tun", "route-exclude-address")
		}
	}
	return mergeUniqueStrings(
		PrivateRouteExcludeCIDRs,
		sanitizeBypassCIDRs(serverExcludes),
		sanitizeBypassCIDRs(customExcludes),
		sanitizeBypassCIDRs(ov.BypassCIDRs),
	)
}

// UpgradeLegacyBaseYAMLForDNSLeak 用于服务端一次性平滑升级旧版数据库里持久化的基础 YAML：
// 1. 将早期默认写入的 sniffer.override-destination: false 升级为 true（并补齐私网与特殊域名跳过保护），
//    防止浏览器残留缓存/本地路由 DNS 泄漏出被污染的假 IP 后被原样发往海外黑洞 IP 导致 YouTube 等站点无法访问；
// 2. 若 tun 未显式设置 strict-route，补齐 tun.strict-route: false，避免 Windows WFP 静默丢弃非 TUN 端口 53 触发 11 秒 DNS 冻结。
// 仅修改这两项且保留管理员其余所有自定义配置。
func UpgradeLegacyBaseYAMLForDNSLeak(rawYAML string) (string, bool) {
	trimmed := strings.TrimSpace(rawYAML)
	if trimmed == "" {
		return DefaultServerBaseYAML, true
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(trimmed), &root); err != nil || root == nil {
		return rawYAML, false
	}
	changed := false
	if snf, ok := toStringKeyMap(root["sniffer"]); ok {
		if ov, exists := snf["override-destination"].(bool); exists && !ov {
			snf["override-destination"] = true
			if len(toStringSlice(snf["skip-domain"])) == 0 {
				snf["skip-domain"] = []string{"Mijia Cloud", "+.push.apple.com"}
			}
			if len(toStringSlice(snf["skip-dst-address"])) == 0 {
				snf["skip-dst-address"] = []string{
					"127.0.0.0/8",
					"10.0.0.0/8",
					"172.16.0.0/12",
					"192.168.0.0/16",
					"169.254.0.0/16",
					"100.64.0.0/10",
				}
			}
			root["sniffer"] = snf
			changed = true
		}
	}
	if tunSub, ok := toStringKeyMap(root["tun"]); ok {
		if _, exists := tunSub["strict-route"]; !exists {
			tunSub["strict-route"] = false
			root["tun"] = tunSub
			changed = true
		}
	}
	if !changed {
		return rawYAML, false
	}
	out, err := yaml.Marshal(root)
	if err != nil {
		return rawYAML, false
	}
	return string(out), true
}

// UpgradeBaseYAMLForWindowsDNSAndDomesticRouting 用于服务端一次性无损升级既有数据库里的基础 YAML（v2.2.2）：
// 1. 保留并补齐 sniffer.override-destination: true + 私网/特殊域名跳过保护（确保 YouTube 等海外站点自愈不回退）；
// 2. 将 v2.2.1 引入的 tun.strict-route: true 回正为 false，根治 Windows 下 WFP 静默丢弃非 TUN 端口 53 引发的 11 秒 AAAA/NXDOMAIN DNS 冻结；
// 3. 若 dns 仍沿用旧默认（nameserver 指向 #PROXY 且未配置 fallback），自动升级为「国内 DoH 主解析 + 海外 #PROXY fallback + geoip-code:CN 过滤 + geosite:geolocation-!cn 策略」，
//    并保留管理员自定义的其他 nameserver-policy 项；
// 4. 若 rules 尾部仍沿用旧默认 GEOIP,CN,DIRECT,no-resolve（在 fake-ip + override-destination 下失效导致未入 geosite:cn 的国内小站绕路海外），
//    无损升级为 GEOSITE,geolocation-!cn,PROXY + GEOIP,CN,DIRECT，保留管理员其余自定义规则。
func UpgradeBaseYAMLForWindowsDNSAndDomesticRouting(rawYAML string) (string, bool) {
	trimmed := strings.TrimSpace(rawYAML)
	if trimmed == "" {
		return DefaultServerBaseYAML, true
	}
	var root map[string]any
	if err := yaml.Unmarshal([]byte(trimmed), &root); err != nil || root == nil {
		return rawYAML, false
	}
	changed := false

	if snf, ok := toStringKeyMap(root["sniffer"]); ok {
		if ov, exists := snf["override-destination"].(bool); exists && !ov {
			snf["override-destination"] = true
			if len(toStringSlice(snf["skip-domain"])) == 0 {
				snf["skip-domain"] = []string{"Mijia Cloud", "+.push.apple.com"}
			}
			if len(toStringSlice(snf["skip-dst-address"])) == 0 {
				snf["skip-dst-address"] = []string{
					"127.0.0.0/8",
					"10.0.0.0/8",
					"172.16.0.0/12",
					"192.168.0.0/16",
					"169.254.0.0/16",
					"100.64.0.0/10",
				}
			}
			root["sniffer"] = snf
			changed = true
		}
	}

	if tunSub, ok := toStringKeyMap(root["tun"]); ok {
		if sr, exists := tunSub["strict-route"].(bool); !exists || sr {
			tunSub["strict-route"] = false
			root["tun"] = tunSub
			changed = true
		}
	}

	if dnsSub, ok := toStringKeyMap(root["dns"]); ok {
		nsList := toStringSlice(dnsSub["nameserver"])
		fbList := toStringSlice(dnsSub["fallback"])
		if len(fbList) == 0 && len(nsList) > 0 && allDNSUseProxyTag(nsList) {
			domesticNS := toStringSlice(dnsSub["direct-nameserver"])
			if len(domesticNS) == 0 {
				domesticNS = []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
			}
			dnsSub["nameserver"] = domesticNS
			dnsSub["fallback"] = nsList
			if _, hasFilter := dnsSub["fallback-filter"]; !hasFilter {
				dnsSub["fallback-filter"] = map[string]any{
					"geoip":      true,
					"geoip-code": "CN",
					"ipcidr":     []string{"240.0.0.0/4", "0.0.0.0/32"},
				}
			}
			pol := ensureSubMap(dnsSub, "nameserver-policy")
			if _, exists := pol["geosite:cn,private"]; !exists {
				pol["geosite:cn,private"] = domesticNS
			}
			if _, exists := pol["geosite:geolocation-!cn"]; !exists {
				pol["geosite:geolocation-!cn"] = nsList
			}
			orderNameserverPolicy(dnsSub)
			root["dns"] = dnsSub
			changed = true
		}
	}

	if rules := toStringSlice(root["rules"]); len(rules) > 0 {
		hasGeoNotCN := false
		hasGeoIPResolve := false
		legacyGeoIPIdx := -1
		for i, r := range rules {
			up := strings.ToUpper(strings.TrimSpace(r))
			if up == "GEOSITE,GEOLOCATION-!CN,PROXY" {
				hasGeoNotCN = true
			}
			if up == "GEOIP,CN,DIRECT" {
				hasGeoIPResolve = true
			}
			if up == "GEOIP,CN,DIRECT,NO-RESOLVE" {
				legacyGeoIPIdx = i
			}
		}
		if legacyGeoIPIdx >= 0 && !hasGeoNotCN && !hasGeoIPResolve {
			nextRules := make([]string, 0, len(rules)+1)
			nextRules = append(nextRules, rules[:legacyGeoIPIdx]...)
			nextRules = append(nextRules, "GEOSITE,geolocation-!cn,PROXY", "GEOIP,CN,DIRECT")
			nextRules = append(nextRules, rules[legacyGeoIPIdx+1:]...)
			root["rules"] = nextRules
			changed = true
		}
	}

	if !changed {
		return rawYAML, false
	}
	out, err := yaml.Marshal(root)
	if err != nil {
		return rawYAML, false
	}
	return string(out), true
}

// InspectRuntimeTunConfig 从合成后的运行时 YAML 中读取实际生效的 tun.enable 与 tun.device。
func InspectRuntimeTunConfig(yamlText string) (enabled bool, device string) {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &root); err != nil || root == nil {
		return false, ""
	}
	tunMap, ok := toStringKeyMap(root["tun"])
	if !ok {
		return false, ""
	}
	if b, ok := tunMap["enable"].(bool); ok && !b {
		return false, ""
	}
	dev := strings.TrimSpace(fmt.Sprint(tunMap["device"]))
	if dev == "" || dev == "<nil>" {
		dev = "ZSP"
	}
	return true, dev
}

// ExtractNodeNames 从合成后的 YAML 中提取 PROXY 选择组的节点名列表。
func ExtractNodeNames(yamlText string) []string {
	var root map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &root); err != nil {
		return nil
	}
	groups, ok := root["proxy-groups"].([]any)
	if ok {
		for _, g := range groups {
			gm, ok := toStringKeyMap(g)
			if ok && fmt.Sprint(gm["name"]) == ProxyGroupName {
				return toStringSlice(gm["proxies"])
			}
		}
	}
	proxies, ok := root["proxies"].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, p := range proxies {
		if pm, ok := toStringKeyMap(p); ok {
			if name := strings.TrimSpace(fmt.Sprint(pm["name"])); name != "" {
				out = append(out, name)
			}
		}
	}
	return out
}

func preferSelectedNode(root map[string]any, wanted string) error {
	groups, ok := root["proxy-groups"].([]any)
	if !ok || len(groups) == 0 {
		return errors.New("配置缺少 proxy-groups")
	}
	for i, g := range groups {
		gm, ok := toStringKeyMap(g)
		if !ok || fmt.Sprint(gm["name"]) != ProxyGroupName {
			continue
		}
		names := toStringSlice(gm["proxies"])
		if len(names) == 0 {
			return errors.New("PROXY 选择组内没有可用节点")
		}
		if wanted != "" {
			for idx, n := range names {
				if n == wanted && idx > 0 {
					names = append([]string{wanted}, append(names[:idx], names[idx+1:]...)...)
					break
				}
			}
		}
		gm["proxies"] = names
		groups[i] = gm
		root["proxy-groups"] = groups
		return nil
	}
	return errors.New("配置缺少 PROXY 选择组")
}

type parsedDomain struct {
	domain string
	match  string
}

func cleanDomainList(items []string) []parsedDomain {
	seen := make(map[string]bool)
	var out []parsedDomain
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		match := "suffix"
		if after, ok := strings.CutPrefix(s, "="); ok {
			match = "exact"
			s = after
		} else if after, ok := strings.CutPrefix(s, "DOMAIN,"); ok {
			match = "exact"
			s = after
		} else if after, ok := strings.CutPrefix(s, "DOMAIN-SUFFIX,"); ok {
			s = after
		}
		s = strings.TrimPrefix(s, "+.")
		s = strings.TrimPrefix(s, "*.")
		s = strings.Trim(s, ".")
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || strings.ContainsAny(s, ", \t\r\n") {
			continue
		}
		key := match + ":" + s
		if !seen[key] {
			seen[key] = true
			out = append(out, parsedDomain{domain: s, match: match})
		}
	}
	return out
}

func applyFakeIPExclusions(dnsMap map[string]any, domains []string) {
	cleaned := cleanDomainList(domains)
	if len(cleaned) == 0 {
		return
	}
	mode := strings.ToLower(fmt.Sprint(dnsMap["fake-ip-filter-mode"]))
	if mode == "whitelist" {
		return
	}
	existing := toStringSlice(dnsMap["fake-ip-filter"])
	seen := make(map[string]bool, len(existing))
	for _, item := range existing {
		seen[item] = true
	}
	var prepended []string
	for _, d := range cleaned {
		var formatted string
		if mode == "rule" {
			if d.match == "exact" {
				formatted = fmt.Sprintf("DOMAIN,%s,real-ip", d.domain)
			} else {
				formatted = fmt.Sprintf("DOMAIN-SUFFIX,%s,real-ip", d.domain)
			}
			if !seen[formatted] {
				seen[formatted] = true
				prepended = append(prepended, formatted)
			}
		} else {
			if d.match == "exact" {
				formatted = d.domain
			} else {
				formatted = "+." + d.domain
			}
			if !seen[formatted] {
				seen[formatted] = true
				existing = append(existing, formatted)
			}
		}
	}
	if mode == "rule" {
		dnsMap["fake-ip-filter"] = append(prepended, existing...)
	} else {
		dnsMap["fake-ip-filter"] = existing
	}
}

// mergeAndSortDomainRules 合并全局与分组域名规则：
// 1) 同一 (domain, match) 若分组有定义则覆盖全局定义；
// 2) 合并后统一按域名层级数从多到少、长度从长到短、exact 优先于 suffix 排序，
//    确保更具体的子域名规则永远排在宽泛后缀规则之前，不会被宽泛规则短路吞没！
func mergeAndSortDomainRules(global, group []DomainRule) []DomainRule {
	byKey := make(map[string]DomainRule, len(global)+len(group))
	normalize := func(r DomainRule, src string) (string, DomainRule, bool) {
		items := cleanDomainList([]string{r.Domain})
		if len(items) == 0 {
			return "", DomainRule{}, false
		}
		match := strings.ToLower(strings.TrimSpace(r.Match))
		if match != "exact" {
			match = "suffix"
		}
		action := strings.ToUpper(strings.TrimSpace(r.Action))
		if action != "DIRECT" && action != "REJECT" {
			action = ProxyGroupName
		}
		dr := DomainRule{Domain: items[0].domain, Match: match, Action: action, Source: src}
		return match + ":" + dr.Domain, dr, true
	}
	for _, r := range global {
		if k, dr, ok := normalize(r, "global"); ok {
			byKey[k] = dr
		}
	}
	for _, r := range group {
		if k, dr, ok := normalize(r, "group"); ok {
			byKey[k] = dr
		}
	}
	out := make([]DomainRule, 0, len(byKey))
	for _, dr := range byKey {
		out = append(out, dr)
	}
	sortDomainRules(out)
	return out
}

func sortDomainRules(rules []DomainRule) {
	sort.Slice(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		aLabels := strings.Count(a.Domain, ".") + 1
		bLabels := strings.Count(b.Domain, ".") + 1
		if aLabels != bLabels {
			return aLabels > bLabels
		}
		if len(a.Domain) != len(b.Domain) {
			return len(a.Domain) > len(b.Domain)
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		if a.Match != b.Match {
			return a.Match == "exact"
		}
		return false
	})
}

func hasMatchRule(rules []string) bool {
	for _, r := range rules {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(r)), "MATCH,") {
			return true
		}
	}
	return false
}

func ensureSubMap(parent map[string]any, key string) map[string]any {
	if existing, ok := toStringKeyMap(parent[key]); ok {
		parent[key] = existing
		return existing
	}
	m := make(map[string]any)
	parent[key] = m
	return m
}

func deepMerge(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := toStringKeyMap(v); ok {
			if dstMap, ok := toStringKeyMap(dst[k]); ok {
				deepMerge(dstMap, srcMap)
				dst[k] = dstMap
				continue
			}
		}
		dst[k] = v
	}
}

func cloneMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		if sub, ok := toStringKeyMap(v); ok {
			out[k] = cloneMap(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

func toStringKeyMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case orderedYAMLMap:
		out := make(map[string]any, len(m.values))
		for k, val := range m.values {
			out[k] = val
		}
		return out, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[fmt.Sprint(k)] = val
		}
		return out, true
	default:
		return nil, false
	}
}

func toStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return append([]string{}, s...)
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			out = append(out, fmt.Sprint(item))
		}
		return out
	default:
		return nil
	}
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func extractControlBypass(rawURLs []string) (domainHosts []string, directRules []string) {
	seenHost := make(map[string]bool)
	seenRule := make(map[string]bool)
	for _, raw := range rawURLs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "://") {
			s = "https://" + s
		}
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				continue
			}
			var r string
			if v4 := ip.To4(); v4 != nil {
				r = fmt.Sprintf("IP-CIDR,%s/32,DIRECT,no-resolve", v4.String())
			} else {
				r = fmt.Sprintf("IP-CIDR6,%s/128,DIRECT,no-resolve", ip.String())
			}
			if !seenRule[r] {
				seenRule[r] = true
				directRules = append(directRules, r)
			}
			continue
		}
		if !seenHost[host] {
			seenHost[host] = true
			domainHosts = append(domainHosts, host)
		}
		r := fmt.Sprintf("DOMAIN,%s,DIRECT", host)
		if !seenRule[r] {
			seenRule[r] = true
			directRules = append(directRules, r)
		}
	}
	return domainHosts, directRules
}

func applyDirectNameserverPolicy(dnsMap map[string]any, hosts []string) {
	if len(hosts) == 0 {
		return
	}
	directNS := toStringSlice(dnsMap["direct-nameserver"])
	if len(directNS) == 0 {
		directNS = toStringSlice(dnsMap["default-nameserver"])
	}
	if len(directNS) == 0 {
		directNS = []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	}
	policy := ensureSubMap(dnsMap, "nameserver-policy")
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, exists := policy[h]; !exists {
			policy[h] = directNS
		}
	}
}

func ensurePrivateRouteExclusions(tunMap map[string]any) {
	existing := toStringSlice(tunMap["route-exclude-address"])
	seen := make(map[string]bool, len(existing)+len(PrivateRouteExcludeCIDRs))
	out := make([]string, 0, len(existing)+len(PrivateRouteExcludeCIDRs))
	for _, cidr := range PrivateRouteExcludeCIDRs {
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	for _, raw := range existing {
		c := strings.TrimSpace(raw)
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	tunMap["route-exclude-address"] = out
}

func ensureDefaultFakeIPFilters(dnsMap map[string]any) {
	mode := strings.ToLower(strings.TrimSpace(fmt.Sprint(dnsMap["fake-ip-filter-mode"])))
	if mode == "whitelist" || mode == "rule" {
		return
	}
	existing := toStringSlice(dnsMap["fake-ip-filter"])
	seen := make(map[string]bool, len(existing)+len(DefaultFakeIPFilters))
	for _, item := range existing {
		seen[strings.TrimSpace(item)] = true
	}
	for _, def := range DefaultFakeIPFilters {
		if !seen[def] {
			seen[def] = true
			existing = append(existing, def)
		}
	}
	dnsMap["fake-ip-filter"] = existing
}

func sanitizeBootstrapNameservers(dnsMap map[string]any) {
	// 节点引导解析 (proxy-server-nameserver) 与直连解析 (direct-nameserver) 绝不能标记 #PROXY 依赖尚未连通的代理自身！
	for _, key := range []string{"proxy-server-nameserver", "direct-nameserver"} {
		list := toStringSlice(dnsMap[key])
		if len(list) == 0 {
			continue
		}
		cleaned := make([]string, 0, len(list))
		for _, item := range list {
			base, frag, hasFrag := strings.Cut(strings.TrimSpace(item), "#")
			if !hasFrag {
				cleaned = append(cleaned, base)
				continue
			}
			firstOpt, rest, hasAmp := strings.Cut(frag, "&")
			if strings.EqualFold(firstOpt, "PROXY") || strings.EqualFold(firstOpt, "GLOBAL") {
				if hasAmp && rest != "" {
					cleaned = append(cleaned, base+"#"+rest)
				} else {
					cleaned = append(cleaned, base)
				}
			} else {
				cleaned = append(cleaned, item)
			}
		}
		dnsMap[key] = cleaned
	}
}

func extractProxyServerHosts(root map[string]any) []string {
	proxies, ok := root["proxies"].([]any)
	if !ok {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, p := range proxies {
		pm, ok := toStringKeyMap(p)
		if !ok {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(fmt.Sprint(pm["server"])))
		if host == "" || host == "<nil>" || net.ParseIP(host) != nil {
			continue
		}
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}

func bindProxiesToInterface(root map[string]any, iface string) {
	proxies, ok := root["proxies"].([]any)
	if !ok {
		return
	}
	for i, p := range proxies {
		pm, ok := toStringKeyMap(p)
		if !ok {
			continue
		}
		pm["interface-name"] = iface
		delete(pm, "routing-mark")
		proxies[i] = pm
	}
	root["proxies"] = proxies
}

func pinDNSResolversToInterface(dnsMap map[string]any, iface string) {
	escapedIface := url.PathEscape(iface)
	for _, key := range []string{
		"default-nameserver",
		"proxy-server-nameserver",
		"direct-nameserver",
		"nameserver",
		"fallback",
	} {
		if val, exists := dnsMap[key]; exists && val != nil {
			dnsMap[key] = pinDNSValue(val, escapedIface)
		}
	}
	for _, key := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
		if policyMap, ok := toStringKeyMap(dnsMap[key]); ok {
			for k, v := range policyMap {
				policyMap[k] = pinDNSValue(v, escapedIface)
			}
			dnsMap[key] = policyMap
		}
	}
}

func pinDNSValue(v any, escapedIface string) any {
	switch val := v.(type) {
	case string:
		return pinSingleDNSServer(val, escapedIface)
	case []string:
		out := make([]string, len(val))
		for i, s := range val {
			out[i] = pinSingleDNSServer(s, escapedIface)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = pinDNSValue(item, escapedIface)
		}
		return out
	default:
		return v
	}
}

func pinSingleDNSServer(raw string, escapedIface string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "system") || strings.HasPrefix(strings.ToLower(s), "dhcp://") {
		return s
	}
	base, frag, hasFrag := strings.Cut(s, "#")
	firstOpt := ""
	restOpts := ""
	if hasFrag {
		firstOpt, restOpts, _ = strings.Cut(frag, "&")
		up := strings.ToUpper(strings.TrimSpace(firstOpt))
		if up == "PROXY" || up == "DIRECT" || up == "GLOBAL" {
			return s
		}
	}
	options := ""
	if hasFrag {
		if strings.Contains(firstOpt, "=") {
			options = "&" + frag
		} else if restOpts != "" {
			options = "&" + restOpts
		}
	}
	source := base
	if !strings.Contains(source, "://") {
		source = "udp://" + source
	}
	return source + "#" + escapedIface + options
}

// ValidateExtraRules 清洗并校验管理员输入的高级附加 Mihomo 规则（如 IP-CIDR / GEOSITE / PROCESS-NAME 等）。
func ValidateExtraRules(lines []string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for idx, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(s, "- "); ok {
			s = strings.TrimSpace(after)
		}
		parts := strings.Split(s, ",")
		if len(parts) < 2 || strings.Contains(parts[0], ":") {
			return nil, fmt.Errorf("第 %d 条高级规则 %q 格式无效（纯域名请填在左侧域名框，高级规则格式示例：GEOSITE,category-ads-all,REJECT 或 IP-CIDR,1.2.3.0/24,PROXY,no-resolve）", idx+1, s)
		}
		ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
		if ruleType == "" {
			return nil, fmt.Errorf("第 %d 条高级规则缺少规则类型", idx+1)
		}
		parts[0] = ruleType
		for i := 1; i < len(parts); i++ {
			parts[i] = strings.TrimSpace(parts[i])
		}
		norm := strings.Join(parts, ",")
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

var fakeIPv4ReservedPrefix = netip.MustParsePrefix("198.18.0.0/15")

// ValidateBypassCIDRs 校验并规范化 TUN 路由排除 IP/CIDR 列表（单 IP 自动补 /32 或 /128，拒绝 0.0.0.0/0、::/0 与 Fake-IP 保留段）。
func ValidateBypassCIDRs(lines []string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for idx, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(s, "- "); ok {
			s = strings.TrimSpace(after)
		}
		// 去掉行尾注释（如 "203.0.113.10/32 # 示例"）
		if hashIdx := strings.Index(s, "#"); hashIdx >= 0 {
			s = strings.TrimSpace(s[:hashIdx])
		}
		if s == "" {
			continue
		}
		var pfx netip.Prefix
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("第 %d 行绕过 TUN 网段 %q 格式无效（示例：203.0.113.10 或 198.51.100.0/24）", idx+1, s)
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				pfx = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
			} else {
				pfx = p.Masked()
			}
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("第 %d 行绕过 TUN 地址 %q 格式无效（仅支持 IP 或 CIDR 网段，域名请填在强制直连/真实 IP 页签）", idx+1, s)
			}
			addr = addr.Unmap()
			if addr.Is4() {
				pfx = netip.PrefixFrom(addr, 32)
			} else {
				pfx = netip.PrefixFrom(addr, 128)
			}
		}
		if pfx.Bits() == 0 {
			return nil, fmt.Errorf("第 %d 行不允许排除全网路由 %s（会导致 TUN 失效）", idx+1, pfx.String())
		}
		if pfx.Addr().Is4() && pfx.Overlaps(fakeIPv4ReservedPrefix) {
			return nil, fmt.Errorf("第 %d 行 %s 与 Mihomo Fake-IP 段 (198.18.0.0/15) 冲突，排除后将导致域名无法解析", idx+1, pfx.String())
		}
		norm := pfx.String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

// sanitizeBypassCIDRs 对已持久化的绕过 TUN 列表做容错清洗（跳过无效项而非阻断配置渲染）。
func sanitizeBypassCIDRs(lines []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range lines {
		one, err := ValidateBypassCIDRs([]string{raw})
		if err != nil || len(one) == 0 {
			continue
		}
		if !seen[one[0]] {
			seen[one[0]] = true
			out = append(out, one[0])
		}
	}
	return out
}

// CleanProcessNames 清洗直连进程名列表（支持直接填 easytier-core.exe 或误贴入 PROCESS-NAME,easytier-core.exe,DIRECT）。
func CleanProcessNames(lines []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(s, "- "); ok {
			s = strings.TrimSpace(after)
		}
		if hashIdx := strings.Index(s, "#"); hashIdx >= 0 {
			s = strings.TrimSpace(s[:hashIdx])
		}
		if strings.HasPrefix(strings.ToUpper(s), "PROCESS-NAME,") {
			parts := strings.Split(s, ",")
			if len(parts) >= 2 {
				s = strings.TrimSpace(parts[1])
			}
		}
		if s == "" || strings.ContainsAny(s, ",\r\n") {
			continue
		}
		key := strings.ToLower(s)
		if !seen[key] {
			seen[key] = true
			out = append(out, s)
		}
	}
	return out
}

func formatBypassCIDRRule(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err == nil && p.Addr().Is6() {
		return fmt.Sprintf("IP-CIDR6,%s,DIRECT,no-resolve", p.Masked().String())
	}
	return fmt.Sprintf("IP-CIDR,%s,DIRECT,no-resolve", cidr)
}

func appendRouteExclusions(tunMap map[string]any, cidrs []string) {
	if len(cidrs) == 0 {
		return
	}
	tunMap["route-exclude-address"] = mergeUniqueStrings(toStringSlice(tunMap["route-exclude-address"]), cidrs)
}

func extractSubStringSlice(root map[string]any, section, key string) []string {
	sub, ok := toStringKeyMap(root[section])
	if !ok {
		return nil
	}
	return toStringSlice(sub[key])
}

func mergeUniqueStrings(lists ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, list := range lists {
		for _, item := range list {
			s := strings.TrimSpace(item)
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func extractCustomPublicCIDRs(routeExcludes []string) []string {
	priv := make(map[string]bool, len(PrivateRouteExcludeCIDRs))
	for _, p := range PrivateRouteExcludeCIDRs {
		priv[p] = true
	}
	var out []string
	for _, c := range sanitizeBypassCIDRs(routeExcludes) {
		if !priv[c] {
			out = append(out, c)
		}
	}
	return out
}

// directDomainNameserverPatterns 从排序后的域名规则中提取适合写入 dns.nameserver-policy 的直连域名模式，
// 若某直连后缀下存在更具体的 PROXY 子域规则，则跳过该宽泛后缀以免在 redir-host 模式下污染其代理子域解析。
func directDomainNameserverPatterns(rules []DomainRule) []string {
	var proxyDomains []string
	for _, r := range rules {
		if strings.EqualFold(r.Action, ProxyGroupName) {
			proxyDomains = append(proxyDomains, strings.ToLower(r.Domain))
		}
	}
	var out []string
	for _, r := range rules {
		if !strings.EqualFold(r.Action, "DIRECT") {
			continue
		}
		dom := strings.ToLower(strings.TrimSpace(r.Domain))
		if dom == "" {
			continue
		}
		if r.Match == "exact" {
			out = append(out, dom)
			continue
		}
		hasMoreSpecificProxy := false
		for _, pd := range proxyDomains {
			if pd == dom || strings.HasSuffix(pd, "."+dom) {
				hasMoreSpecificProxy = true
				break
			}
		}
		if !hasMoreSpecificProxy {
			out = append(out, "+."+dom)
		}
	}
	return out
}

// orderedYAMLMap 保证序列化到 YAML 时的键顺序严格可控（用于 Mihomo 按声明顺序匹配的 dns.nameserver-policy）。
type orderedYAMLMap struct {
	keys   []string
	values map[string]any
}

func (m orderedYAMLMap) MarshalYAML() (any, error) {
	node := &yaml.Node{Kind: yaml.MappingNode}
	for _, k := range m.keys {
		var keyNode yaml.Node
		if err := keyNode.Encode(k); err != nil {
			return nil, err
		}
		var valNode yaml.Node
		if err := valNode.Encode(m.values[k]); err != nil {
			return nil, err
		}
		node.Content = append(node.Content, &keyNode, &valNode)
	}
	return node, nil
}

func nameserverPolicyTier(key string) int {
	low := strings.ToLower(strings.TrimSpace(key))
	if low == "geosite:geolocation-!cn" {
		return 2
	}
	if strings.HasPrefix(low, "geosite:") || strings.HasPrefix(low, "rule-set:") {
		return 1
	}
	return 0
}

// orderNameserverPolicy 按优先级分层排序 dns.nameserver-policy：
// 第 0 层：精确域名 / 通配符域名（控制面、节点域名、STUN、自定义直连域名）；
// 第 1 层：具体类别 geosite / rule-set（如 geosite:cn,private）；
// 第 2 层：宽泛海外兜底 geosite:geolocation-!cn。
// 彻底防止 Go map 按字母序序列化时 geosite:geolocation-!cn 排在 zsp.* 或 stun* 之前造成误匹配。
func orderNameserverPolicy(dnsMap map[string]any) {
	pol, ok := toStringKeyMap(dnsMap["nameserver-policy"])
	if !ok || len(pol) == 0 {
		return
	}
	keys := make([]string, 0, len(pol))
	for k := range pol {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ti, tj := nameserverPolicyTier(keys[i]), nameserverPolicyTier(keys[j])
		if ti != tj {
			return ti < tj
		}
		return keys[i] < keys[j]
	})
	dnsMap["nameserver-policy"] = orderedYAMLMap{keys: keys, values: pol}
}

func allDNSUseProxyTag(servers []string) bool {
	count := 0
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		count++
		_, frag, hasFrag := strings.Cut(s, "#")
		if !hasFrag {
			return false
		}
		firstOpt, _, _ := strings.Cut(frag, "&")
		if !strings.EqualFold(strings.TrimSpace(firstOpt), ProxyGroupName) {
			return false
		}
	}
	return count > 0
}

func appendRuleWithOptionalQUIC(rule string, disableQUIC bool, appendFn func(string)) {
	if disableQUIC {
		if qRule := quicRejectRuleForProxyRule(rule); qRule != "" {
			appendFn(qRule)
		}
	}
	appendFn(rule)
}

// quicRejectRuleForProxyRule 仅为实际命中 PROXY 的规则生成对应的 UDP 443 QUIC 阻断规则，
// 确保所有 DIRECT 规则（含局域网、控制面、国内 B 站等视频 CDN、自定义直连域名与 GEOIP,CN）的 UDP 443 直通不被误杀。
func quicRejectRuleForProxyRule(rule string) string {
	trimmed := strings.TrimSpace(rule)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, ",")
	tp := strings.ToUpper(strings.TrimSpace(parts[0]))
	if tp == "MATCH" {
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[1]), ProxyGroupName) {
			return "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
		}
		return ""
	}
	switch tp {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "GEOSITE", "GEOIP", "IP-CIDR", "IP-CIDR6":
		if len(parts) < 3 || !strings.EqualFold(strings.TrimSpace(parts[2]), ProxyGroupName) {
			return ""
		}
		payload := strings.TrimSpace(parts[1])
		if payload == "" {
			return ""
		}
		subParts := []string{tp, payload}
		for _, extra := range parts[3:] {
			if e := strings.TrimSpace(extra); e != "" {
				subParts = append(subParts, e)
			}
		}
		return fmt.Sprintf("AND,((NETWORK,UDP),(DST-PORT,443),(%s)),REJECT", strings.Join(subParts, ","))
	default:
		return ""
	}
}
