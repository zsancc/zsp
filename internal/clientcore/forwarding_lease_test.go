package clientcore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeForwardingBackend struct {
	rows   map[[16]byte]*ForwardingAdapter
	calls  []forwardingCall
	failOn *forwardingCall
}

type forwardingCall struct {
	id      [16]byte
	enabled bool
}

func newFakeForwardingBackend() *fakeForwardingBackend {
	return &fakeForwardingBackend{
		rows: map[[16]byte]*ForwardingAdapter{
			makeTestGUID(1): {ID: makeTestGUID(1), Name: "nic-1", Forwarding: true},
			makeTestGUID(2): {ID: makeTestGUID(2), Name: "nic-2", Forwarding: true},
			makeTestGUID(3): {ID: makeTestGUID(3), Name: "nic-3", Forwarding: true},
		},
	}
}

func makeTestGUID(seed byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = seed
	}
	return id
}

func (f *fakeForwardingBackend) ReadAdapter(id [16]byte) (*ForwardingAdapter, error) {
	a, ok := f.rows[id]
	if !ok || a == nil {
		return nil, nil
	}
	cp := *a
	return &cp, nil
}

func (f *fakeForwardingBackend) SetForwarding(id [16]byte, enabled bool) error {
	if f.failOn != nil && f.failOn.id == id && f.failOn.enabled == enabled {
		return errors.New("simulated iphlpapi failure")
	}
	f.calls = append(f.calls, forwardingCall{id: id, enabled: enabled})
	if a, ok := f.rows[id]; ok && a != nil {
		a.Forwarding = enabled
	}
	return nil
}

func TestForwardingLeaseOnlySelectedUplinksChangeAndReleaseRestores(t *testing.T) {
	backend := newFakeForwardingBackend()
	jPath := filepath.Join(t.TempDir(), "windows-tun-forwarding.json")

	lease, err := AcquireForwardingLease(backend, jPath, []ForwardingAdapter{
		{ID: makeTestGUID(1), Name: "nic-1", Forwarding: true},
		{ID: makeTestGUID(3), Name: "nic-3", Forwarding: true},
		{ID: makeTestGUID(1), Name: "nic-1", Forwarding: true},
	})
	if err != nil {
		t.Fatalf("AcquireForwardingLease failed: %v", err)
	}
	if backend.rows[makeTestGUID(1)].Forwarding || backend.rows[makeTestGUID(3)].Forwarding {
		t.Fatalf("expected selected uplinks forwarding disabled during TUN session")
	}
	if !backend.rows[makeTestGUID(2)].Forwarding {
		t.Fatalf("unselected adapter nic-2 must remain untouched")
	}
	if _, err := os.Stat(jPath); err != nil {
		t.Fatalf("expected durable journal to exist while lease is active: %v", err)
	}

	if err := lease.Release(); err != nil {
		t.Fatalf("lease.Release failed: %v", err)
	}
	if !backend.rows[makeTestGUID(1)].Forwarding || !backend.rows[makeTestGUID(3)].Forwarding {
		t.Fatalf("expected original forwarding=true restored on release")
	}
	if _, err := os.Stat(jPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected journal deleted after clean release")
	}
}

func TestForwardingLeaseOriginallyDisabledNeverTouched(t *testing.T) {
	backend := newFakeForwardingBackend()
	backend.rows[makeTestGUID(1)].Forwarding = false
	jPath := filepath.Join(t.TempDir(), "windows-tun-forwarding.json")

	lease, err := AcquireForwardingLease(backend, jPath, []ForwardingAdapter{
		{ID: makeTestGUID(1), Name: "nic-1", Forwarding: false},
	})
	if err != nil {
		t.Fatalf("AcquireForwardingLease failed: %v", err)
	}
	if err := lease.Release(); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
	if backend.rows[makeTestGUID(1)].Forwarding {
		t.Fatalf("originally disabled adapter must NEVER be enabled on disconnect")
	}
	if len(backend.calls) != 0 {
		t.Fatalf("expected zero SetForwarding calls, got %d", len(backend.calls))
	}
	if _, err := os.Stat(jPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no journal created when forwarding was already disabled")
	}
}

func TestForwardingLeaseSecondFailureRollsBackFirst(t *testing.T) {
	backend := newFakeForwardingBackend()
	backend.failOn = &forwardingCall{id: makeTestGUID(3), enabled: false}
	jPath := filepath.Join(t.TempDir(), "windows-tun-forwarding.json")

	_, err := AcquireForwardingLease(backend, jPath, []ForwardingAdapter{
		{ID: makeTestGUID(1), Name: "nic-1", Forwarding: true},
		{ID: makeTestGUID(3), Name: "nic-3", Forwarding: true},
	})
	if err == nil {
		t.Fatalf("expected AcquireForwardingLease to fail when second adapter fails")
	}
	if !backend.rows[makeTestGUID(1)].Forwarding {
		t.Fatalf("expected nic-1 rolled back to forwarding=true after nic-3 failure")
	}
	if _, err := os.Stat(jPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected journal cleaned up after rollback")
	}
}

func TestForwardingLeaseCrashRecoveryByGUIDAndRemovedAdapterSafety(t *testing.T) {
	backend := newFakeForwardingBackend()
	jPath := filepath.Join(t.TempDir(), "windows-tun-forwarding.json")

	lease, err := AcquireForwardingLease(backend, jPath, []ForwardingAdapter{
		{ID: makeTestGUID(1), Name: "nic-1", Forwarding: true},
	})
	if err != nil {
		t.Fatalf("AcquireForwardingLease failed: %v", err)
	}

	// 模拟恢复失败时保留日志供下次启动重试
	backend.failOn = &forwardingCall{id: makeTestGUID(1), enabled: true}
	if err := lease.Release(); err == nil {
		t.Fatalf("expected Release error when restore fails")
	}
	if _, err := os.Stat(jPath); err != nil {
		t.Fatalf("expected journal retained when restore fails")
	}

	// 模拟进程崩溃重启且网卡被用户改名，仍按 GUID 精确恢复
	backend.failOn = nil
	backend.rows[makeTestGUID(1)].Name = "renamed-uplink"
	if err := RecoverForwardingLease(backend, jPath); err != nil {
		t.Fatalf("RecoverForwardingLease failed: %v", err)
	}
	if !backend.rows[makeTestGUID(1)].Forwarding {
		t.Fatalf("expected renamed adapter restored by GUID")
	}

	// 模拟原网卡拔除、新网卡复用同名 "nic-1"，绝不误开启新网卡转发
	_, err = AcquireForwardingLease(backend, jPath, []ForwardingAdapter{
		{ID: makeTestGUID(1), Name: "nic-1", Forwarding: true},
	})
	if err != nil {
		t.Fatalf("second AcquireForwardingLease failed: %v", err)
	}
	delete(backend.rows, makeTestGUID(1))
	backend.rows[makeTestGUID(4)] = &ForwardingAdapter{
		ID:         makeTestGUID(4),
		Name:       "nic-1",
		Forwarding: false,
	}
	if err := RecoverForwardingLease(backend, jPath); err != nil {
		t.Fatalf("RecoverForwardingLease after removal failed: %v", err)
	}
	if backend.rows[makeTestGUID(4)].Forwarding {
		t.Fatalf("replacement adapter with same name but different GUID must NOT be modified")
	}
}
