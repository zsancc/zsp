package configmerge

// DefaultMixedPort 是客户端与服务端基础配置统一的默认本地 HTTP/SOCKS5 混合代理端口。
const DefaultMixedPort = 17890

// DefaultServerBaseYAML 是服务端开箱即用的全局默认 Mihomo 基础配置。
// 管理员可在 Web 后台直接可视化调整或编辑整段基础 YAML，所有分组与客户端自动继承。
// 已内置关键网络保护：
//   1. tun.mtu = 1360 + stack = mixed + strict-route = false（消除分片黑洞与 CF 验证死循环；关闭 Windows WFP 静默丢弃端口 53 的 strict-route 以根治 Windows 多网卡/IPv6 AAAA 与 NXDOMAIN 11 秒 DNS 冻结）
//   2. tun.route-exclude-address 操作系统内核路由级局域网/回环/CGNAT(Tailscale/EasyTier) 排除（确保 127/10/172.16/192.168/100.64 入站与出站及已建立远程桌面连接永不进 TUN）
//   3. sniffer.enable = true 且 override-destination = true（配合私网与 Apple/米家跳过保护，将浏览器缓存或本地路由 DNS 泄漏出的 GFW 污染假 IP 自动覆写为真实 TLS/HTTP/QUIC SNI 域名交由远端节点纯净解析）
//   4. 国内优先 DoH + 海外 #PROXY fallback + geoip-code:CN 过滤 + GEOSITE,cn / GEOSITE,geolocation-!cn / GEOIP,CN 规则链（国内站点与未收录小站零绕路、海外站点零本地 DNS 延迟与零污染）
const DefaultServerBaseYAML = `mixed-port: 17890
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: info
ipv6: false
unified-delay: true
tcp-concurrent: true
geo-auto-update: false

profile:
  store-selected: false
  store-fake-ip: true

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - Mijia Cloud
    - "+.push.apple.com"
  skip-dst-address:
    - 127.0.0.0/8
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
    - 169.254.0.0/16
    - 100.64.0.0/10

dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:11053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: blacklist
  fake-ip-filter:
    - "*"
    - "*.lan"
    - "*.local"
    - "*.internal"
    - "*.home.arpa"
    - "*.localdomain"
    - "localhost.ptlogin2.qq.com"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "time.*.com"
    - "ntp.*.org"
    - "+.pool.ntp.org"
    - "+.stun.*.*"
    - "+.stun.*.*.*"
    - "+.stun.*.*.*.*"
    - "+.stun.*.*.*.*.*"
    - "stun1.*.*.*"
    - "stun2.*.*.*"
    - "stun3.*.*.*"
    - "stun4.*.*.*"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  fallback:
    - https://cloudflare-dns.com/dns-query#PROXY
    - https://dns.google/dns-query#PROXY
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4
      - 0.0.0.0/32
  nameserver-policy:
    "geosite:cn,private":
      - https://223.5.5.5/dns-query
      - https://1.12.12.12/dns-query
    "geosite:geolocation-!cn":
      - https://cloudflare-dns.com/dns-query#PROXY
      - https://dns.google/dns-query#PROXY

tun:
  enable: true
  device: ZSP
  stack: mixed
  mtu: 1360
  auto-route: true
  strict-route: false
  auto-detect-interface: true
  dns-hijack:
    - any:53
    - tcp://any:53
  route-exclude-address:
    - 127.0.0.0/8
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
    - 169.254.0.0/16
    - 100.64.0.0/10
    - 224.0.0.0/4
    - 255.255.255.255/32
    - ::1/128
    - fc00::/7
    - fe80::/10
    - ff00::/8

rules:
  - DOMAIN,localhost,DIRECT
  - DOMAIN-SUFFIX,localhost,DIRECT
  - DOMAIN-SUFFIX,local,DIRECT
  - DOMAIN-SUFFIX,lan,DIRECT
  - DOMAIN-SUFFIX,internal,DIRECT
  - DOMAIN-SUFFIX,home.arpa,DIRECT
  - DOMAIN-SUFFIX,localdomain,DIRECT
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,255.255.255.255/32,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - GEOSITE,geolocation-!cn,PROXY
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
`

// PrivateRouteExcludeCIDRs 在操作系统内核路由表层直接从 TUN 全局路由中挖除所有局域网、回环、链路本地、CGNAT(Tailscale/校园内网)与组播地址。
// 这样不论是主动出站、外部局域网/远程桌面主动连入本机的回包（Inbound SYN-ACK/ACK），还是开启代理前已建立的内网长连接，都完全不经过 TUN 虚拟网卡！
var PrivateRouteExcludeCIDRs = []string{
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
	"224.0.0.0/4",
	"255.255.255.255/32",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

// DefaultFakeIPFilters 防止局域网无点短主机名（如 Windows 机器名 / SMB NAS）、私有后缀及 STUN 打洞域名被分配 198.18.x.x Fake-IP。
var DefaultFakeIPFilters = []string{
	"*",
	"*.lan",
	"*.local",
	"*.internal",
	"*.home.arpa",
	"*.localdomain",
	"localhost.ptlogin2.qq.com",
	"+.msftconnecttest.com",
	"+.msftncsi.com",
	"time.*.com",
	"ntp.*.org",
	"+.pool.ntp.org",
	"+.stun.*.*",
	"+.stun.*.*.*",
	"+.stun.*.*.*.*",
	"+.stun.*.*.*.*.*",
	"stun1.*.*.*",
	"stun2.*.*.*",
	"stun3.*.*.*",
	"stun4.*.*.*",
}

// DefaultSTUNDNSBypassPatterns 默认将标准 STUN 探测域名绑定至国内直连 DNS 解析，避免 EasyTier / WebRTC / 游戏联机打洞时 STUN 经代理 DNS 返回错位地域 IP。
var DefaultSTUNDNSBypassPatterns = []string{
	"+.stun.*.*",
	"+.stun.*.*.*",
	"+.stun.*.*.*.*",
	"+.stun.*.*.*.*.*",
	"stun1.*.*.*",
	"stun2.*.*.*",
	"stun3.*.*.*",
	"stun4.*.*.*",
}

// PrivateBypassRules 无论在「绕过大陆」还是「全局模式」下，均强制置于 rules 最顶端最高优先级，
// 确保即便应用程序显式通过本地 HTTP/SOCKS5 混合端口发起局域网请求也 100% 直连放行。
var PrivateBypassRules = []string{
	"DOMAIN,localhost,DIRECT",
	"DOMAIN-SUFFIX,localhost,DIRECT",
	"DOMAIN-SUFFIX,local,DIRECT",
	"DOMAIN-SUFFIX,lan,DIRECT",
	"DOMAIN-SUFFIX,internal,DIRECT",
	"DOMAIN-SUFFIX,home.arpa,DIRECT",
	"DOMAIN-SUFFIX,localdomain,DIRECT",
	"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
	"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
	"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
	"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
	"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
	"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
	"IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
	"IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
	"IP-CIDR6,::1/128,DIRECT,no-resolve",
	"IP-CIDR6,fc00::/7,DIRECT,no-resolve",
	"IP-CIDR6,fe80::/10,DIRECT,no-resolve",
}
