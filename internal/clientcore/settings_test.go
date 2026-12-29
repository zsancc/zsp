package clientcore

import (
	"os"
	"testing"
)

func TestLoadStateDefaultAndLegacyMixedPortMigration(t *testing.T) {
	t.Run("fresh install uses 17890", func(t *testing.T) {
		paths := ResolvePaths(t.TempDir())
		st := LoadState(paths)
		if st.Prefs.MixedPort != 17890 {
			t.Fatalf("expected default MixedPort 17890, got %d", st.Prefs.MixedPort)
		}
		if st.PrefsVersion != currentPrefsVersion {
			t.Fatalf("expected PrefsVersion %d, got %d", currentPrefsVersion, st.PrefsVersion)
		}
	})

	t.Run("legacy state with 16888 migrates once to 17890", func(t *testing.T) {
		paths := ResolvePaths(t.TempDir())
		legacy := `{"primaryServerUrl":"https://panel.example.com","prefs":{"mode":"rule","mixedPort":16888}}`
		if err := os.WriteFile(paths.StateFile, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		st := LoadState(paths)
		if st.Prefs.MixedPort != 17890 {
			t.Fatalf("expected migrated MixedPort 17890, got %d", st.Prefs.MixedPort)
		}
		if st.PrefsVersion != currentPrefsVersion {
			t.Fatalf("expected PrefsVersion %d after migration, got %d", currentPrefsVersion, st.PrefsVersion)
		}
		// 迁移后用户主动再改回 16888 并保存，应尊重用户显式配置，不再覆盖
		st.Prefs.MixedPort = 16888
		if err := SaveState(paths, st); err != nil {
			t.Fatal(err)
		}
		reloaded := LoadState(paths)
		if reloaded.Prefs.MixedPort != 16888 {
			t.Fatalf("expected explicit post-migration port 16888 preserved, got %d", reloaded.Prefs.MixedPort)
		}
	})

	t.Run("legacy custom port is preserved", func(t *testing.T) {
		paths := ResolvePaths(t.TempDir())
		legacy := `{"primaryServerUrl":"https://panel.example.com","prefs":{"mode":"rule","mixedPort":10809}}`
		if err := os.WriteFile(paths.StateFile, []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		st := LoadState(paths)
		if st.Prefs.MixedPort != 10809 {
			t.Fatalf("expected custom port 10809 preserved, got %d", st.Prefs.MixedPort)
		}
	})

	t.Run("invalid port falls back to 17890", func(t *testing.T) {
		paths := ResolvePaths(t.TempDir())
		bad := `{"prefsVersion":1,"prefs":{"mode":"rule","mixedPort":0}}`
		if err := os.WriteFile(paths.StateFile, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		st := LoadState(paths)
		if st.Prefs.MixedPort != 17890 {
			t.Fatalf("expected invalid port fallback to 17890, got %d", st.Prefs.MixedPort)
		}
	})
}
