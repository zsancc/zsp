//go:build windows

package clientcore

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"
)

func TestWindowsMibIPInterfaceRowLayoutAndReadOnlyProbe(t *testing.T) {
	var row mibIPInterfaceRow
	if sz := unsafe.Sizeof(row); sz != 168 {
		t.Fatalf("expected sizeof(MIB_IPINTERFACE_ROW) == 168, got %d", sz)
	}
	if off := unsafe.Offsetof(row.InterfaceLuid); off != 8 {
		t.Fatalf("expected InterfaceLuid offset 8, got %d", off)
	}
	if off := unsafe.Offsetof(row.ForwardingEnabled); off != 41 {
		t.Fatalf("expected ForwardingEnabled offset 41, got %d", off)
	}
	if off := unsafe.Offsetof(row.SitePrefixLength); off != 144 {
		t.Fatalf("expected SitePrefixLength offset 144, got %d", off)
	}
	if off := unsafe.Offsetof(row.Metric); off != 148 {
		t.Fatalf("expected Metric offset 148, got %d", off)
	}
	if off := unsafe.Offsetof(row.NlMtu); off != 152 {
		t.Fatalf("expected NlMtu offset 152, got %d", off)
	}
	if off := unsafe.Offsetof(row.Connected); off != 156 {
		t.Fatalf("expected Connected offset 156, got %d", off)
	}

	// GUID <-> [16]byte 无损往返校验
	var raw [16]byte
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	if got := guidToBytes(bytesToGUID(raw)); got != raw {
		t.Fatalf("GUID roundtrip mismatch: got %v, want %v", got, raw)
	}

	// Loopback (IfIndex=1) 在所有 Windows 机器上始终存在，只读验证原生 IP Helper 调用
	var loopLuid uint64
	r0, _, _ := procConvertInterfaceIndexToLuid.Call(1, uintptr(unsafe.Pointer(&loopLuid)))
	if r0 == 0 {
		loopRow, err := getIPv4InterfaceRow(loopLuid)
		if err != nil {
			t.Fatalf("getIPv4InterfaceRow(loopback) failed: %v", err)
		}
		if loopRow.NlMtu == 0 {
			t.Fatalf("expected non-zero loopback NlMtu, got 0")
		}
		fa, err := readAdapterByLuid(loopLuid)
		if err != nil || fa == nil {
			t.Fatalf("readAdapterByLuid(loopback) failed: %v", err)
		}
		gotBack, err := (nativeWindowsForwardingBackend{}).ReadAdapter(fa.ID)
		if err != nil || gotBack == nil || gotBack.ID != fa.ID {
			t.Fatalf("native ReadAdapter roundtrip failed: got=%+v err=%v", gotBack, err)
		}
	}

	// 只读探测当前宿主机的物理默认出口网卡
	uplink, foreignTun, err := DetectPhysicalUplinkAndConflicts("ZSP")
	if err != nil {
		t.Logf("DetectPhysicalUplinkAndConflicts skipped/offline: %v", err)
		return
	}
	if uplink.Name == "" {
		t.Fatalf("expected non-empty physical uplink name")
	}
	t.Logf("Detected physical uplink=%q (forwarding=%v), active foreign global TUN=%q", uplink.Name, uplink.Forwarding, foreignTun)
}

func makeIPv4RouteRow(ifIndex uint32, cidr string) mibIPForwardRow {
	p := netip.MustParsePrefix(cidr)
	addr := p.Addr().As4()
	bits := p.Bits()
	var maskU32 uint32
	if bits > 0 {
		maskU32 = ^uint32(0) << (32 - bits)
	}
	var maskBytes [4]byte
	binary.BigEndian.PutUint32(maskBytes[:], maskU32)
	return mibIPForwardRow{
		ForwardIfIndex: ifIndex,
		ForwardDest:    binary.LittleEndian.Uint32(addr[:]),
		ForwardMask:    binary.LittleEndian.Uint32(maskBytes[:]),
	}
}

func TestGlobalRouteOwnershipDetection(t *testing.T) {
	// 1. 传统 0.0.0.0/0 全局路由
	if !interfaceOwnsGlobalPublicRoutes([]mibIPForwardRow{makeIPv4RouteRow(10, "0.0.0.0/0")}, 10) {
		t.Fatalf("expected 0.0.0.0/0 to own global public routes")
	}
	// 2. Clash/Sing-Box 0.0.0.0/1 + 128.0.0.0/1 二分全局路由
	if !interfaceOwnsGlobalPublicRoutes([]mibIPForwardRow{
		makeIPv4RouteRow(11, "0.0.0.0/1"),
		makeIPv4RouteRow(11, "128.0.0.0/1"),
	}, 11) {
		t.Fatalf("expected 0.0.0.0/1 + 128.0.0.0/1 to own global public routes")
	}
	// 3. ZSP 开启 route-exclude-address 挖除私网后的拆分公网路由前缀
	if !interfaceOwnsGlobalPublicRoutes([]mibIPForwardRow{
		makeIPv4RouteRow(12, "1.0.0.0/8"),
		makeIPv4RouteRow(12, "128.0.0.0/3"),
	}, 12) {
		t.Fatalf("expected route-exclude-address split public prefixes to own global public routes")
	}
	// 4. Tailscale (100.64.0.0/10) 与 VMware/局域网 (192.168.0.0/16) 绝不能误判为全局 TUN！
	if interfaceOwnsGlobalPublicRoutes([]mibIPForwardRow{
		makeIPv4RouteRow(5, "100.64.0.0/10"),
		makeIPv4RouteRow(5, "192.168.31.0/24"),
	}, 5) {
		t.Fatalf("Tailscale / LAN routes must NOT be flagged as owning global public routes")
	}
}
