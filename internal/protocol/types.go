package protocol

// ApiErrorEnvelope 统一的服务端错误返回结构。
type ApiErrorEnvelope struct {
	Service string         `json:"service"`
	Error   ApiErrorDetail `json:"error"`
}

type ApiErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// RedeemRequest 客户端授权码兑换请求（幂等支持）。
type RedeemRequest struct {
	Code          string `json:"code"`
	RequestID     string `json:"requestId"`
	Credential    string `json:"credential"`
	DeviceName    string `json:"deviceName"`
	Platform      string `json:"platform"`
	Arch          string `json:"arch"`
	ClientVersion string `json:"clientVersion"`
}

type RedeemResponse struct {
	Token      string       `json:"token"`
	PublicKey  string       `json:"publicKey"`
	User       UserView     `json:"user"`
	ServiceURL []string     `json:"serviceUrls"`
	Permit     SignedPermit `json:"permit"`
}

type UserView struct {
	ID         int64           `json:"id"`
	DeviceID   int64           `json:"deviceId"`
	DeviceName string          `json:"deviceName"`
	Name       string          `json:"name"`
	Group      string          `json:"group"`
	MaxConns   int64           `json:"maxConns"`
	ExpireAt   string          `json:"expireAt,omitempty"`
	Billing    *BillingSummary `json:"billing,omitempty"`
}

// BillingSummary 周期流量与套餐提醒摘要（超额/到期状态清晰传达给前端）。
type BillingSummary struct {
	StartOn      string `json:"startOn,omitempty"`
	EndOn        string `json:"endOn,omitempty"`
	CycleStart   string `json:"cycleStart,omitempty"`
	CycleEnd     string `json:"cycleEnd,omitempty"`
	MonthlyQuota int64  `json:"monthlyQuota"`
	UsedBytes    int64  `json:"usedBytes"`
	State        string `json:"state"` // unconfigured | active | exceeded | expired
	HardBlock    bool   `json:"hardBlock"`
}

type ReleaseView struct {
	Version    string `json:"version"`
	MinVersion string `json:"minVersion,omitempty"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size,omitempty"`
	Notes      string `json:"notes,omitempty"`
}

// ManifestResponse 客户端定时巡检接口响应（即使流量超额也允许检查客户端/内核更新）。
type ManifestResponse struct {
	Permit        SignedPermit    `json:"permit"`
	ConfigETag    string          `json:"configEtag"`
	ConfigVersion int64           `json:"configVersion"`
	User          UserView        `json:"user"`
	Billing       *BillingSummary `json:"billing,omitempty"`
	Client        *ReleaseView    `json:"client,omitempty"`
	Core          *ReleaseView    `json:"core,omitempty"`
	Geo           *ReleaseView    `json:"geo,omitempty"`
}

// ConfigResponse 服务端合成后的客户端配置下发结构。
type ConfigResponse struct {
	Permit     SignedPermit `json:"permit"`
	Version    int64        `json:"version"`
	ETag       string       `json:"etag"`
	Group      string       `json:"group"`
	MaxConns   int64        `json:"maxConns"`
	YAML       string       `json:"yaml"`
}

type NodeUsageGrant struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Grant string `json:"grant"`
}

// Permit 离线许可载荷（Ed25519 签名保护）。
type Permit struct {
	ServiceURLs      []string         `json:"serviceUrls"`
	UsageNodes       []NodeUsageGrant `json:"usageNodes"`
	TokenHash        string           `json:"tokenHash"`
	Group            string           `json:"group"`
	IssuedAt         int64            `json:"issuedAt"`
	ValidUntil       int64            `json:"validUntil"`
	ConfigVersion    int64            `json:"configVersion"`
	ConfigHash       string           `json:"configHash,omitempty"`
	MinClientVersion string           `json:"minClientVersion,omitempty"`
	AllowedNodes     []string         `json:"allowedNodes"`
	QuotaNotice      string           `json:"quotaNotice,omitempty"`
}

type SignedPermit struct {
	Payload   string `json:"payload"`
	PublicKey string `json:"publicKey"`
	Signature string `json:"signature"`
}

// TrafficReport 幂等分钟桶代理流量上报。
type TrafficReport struct {
	MeterID       string        `json:"meterId"`
	Buckets       []UsageBucket `json:"buckets"`
	ClientVersion string        `json:"clientVersion,omitempty"`
	CoreVersion   string        `json:"coreVersion,omitempty"`
}

type UsageBucket struct {
	BucketStart   int64  `json:"bucketStart"`
	NodeID        int64  `json:"nodeId"` // 0 表示账户纯代理总流量，>0 表示对应节点流量
	Grant         string `json:"grant,omitempty"`
	UplinkTotal   int64  `json:"uplinkTotal"`
	DownlinkTotal int64  `json:"downlinkTotal"`
}

type TrafficAck struct {
	MeterID string     `json:"meterId"`
	Buckets []UsageAck `json:"buckets"`
}

type UsageAck struct {
	BucketStart   int64 `json:"bucketStart"`
	NodeID        int64 `json:"nodeId"`
	UplinkTotal   int64 `json:"uplinkTotal"`
	DownlinkTotal int64 `json:"downlinkTotal"`
}
