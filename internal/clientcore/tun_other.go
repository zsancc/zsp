//go:build !windows

package clientcore

import "time"

func KillStaleCoreByPath(_ string) int {
	return 0
}

func RecoverStaleTunPlatformState(_ Paths) {}

func PrepareTunUplinkSession(_ Paths, _ string) (*ForwardingLease, string, error) {
	return nil, "", nil
}

func SwitchTunUplinkIfNeeded(_ Paths, _, _ string, _ *CoreProcess) (string, bool, error) {
	return "", false, nil
}

func WaitTunInterfaceReady(_ string, _ time.Duration, _ <-chan struct{}) error {
	return nil
}

func EnsureLanFirewallRule(_ string) error {
	return nil
}

func FlushSystemDNSCache() {}
