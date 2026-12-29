package configmerge

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBuildClientRuntimeAndroidTunFileDescriptor(t *testing.T) {
	serverYAML, _, err := ComposeServerConfig(ComposeInput{
		BaseYAML: DefaultServerBaseYAML,
		Nodes: []NodeSpec{
			{
				ID:             1,
				Name:           "hk-mieru",
				Protocol:       "trojan",
				Server:         "203.0.113.10",
				Port:           443,
				CredentialMode: "external",
				Params:         map[string]any{"password": "secret"},
			},
		},
	})
	if err != nil {
		t.Fatalf("ComposeServerConfig failed: %v", err)
	}

	out, err := BuildClientRuntime(serverYAML, ClientOverrides{
		Mode:              "rule",
		SelectedNode:      "hk-mieru",
		ControllerPort:    19090,
		ControllerSecret:  "sec",
		DNSListenPort:     11053,
		TunFileDescriptor: 3,
	})
	if err != nil {
		t.Fatalf("BuildClientRuntime failed: %v", err)
	}

	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("unmarshal runtime yaml failed: %v", err)
	}
	tunMap, ok := toStringKeyMap(parsed["tun"])
	if !ok {
		t.Fatalf("missing tun block:\n%s", out)
	}
	if fd, ok := toInt(tunMap["file-descriptor"]); !ok || fd != 3 {
		t.Fatalf("expected tun.file-descriptor=3, got %v", tunMap["file-descriptor"])
	}
	if tunMap["stack"] != "gvisor" {
		t.Fatalf("expected tun.stack=gvisor on Android fd mode, got %v", tunMap["stack"])
	}
	if tunMap["auto-route"] != false || tunMap["auto-detect-interface"] != false {
		t.Fatalf("expected auto-route=false and auto-detect-interface=false on Android, got %v / %v", tunMap["auto-route"], tunMap["auto-detect-interface"])
	}
	if mtu, ok := toInt(tunMap["mtu"]); !ok || mtu != 1360 {
		t.Fatalf("expected golden default mtu=1360, got %v", tunMap["mtu"])
	}
	if !strings.Contains(out, "172.19.0.1/30") {
		t.Fatalf("expected Android TUN subnet 172.19.0.1/30 in runtime yaml:\n%s", out)
	}
}
