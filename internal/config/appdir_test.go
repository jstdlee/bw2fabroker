package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppDirsWorkingDirectoryBeforeConfig(t *testing.T) {
	wd := t.TempDir()
	cfgDir := t.TempDir()
	t.Chdir(wd)
	t.Setenv("BROKER_APP_DIR", "")
	t.Setenv("BROKER_CONFIG", filepath.Join(cfgDir, "config.toml"))

	dirs := AppDirs()
	wdAt, cfgAt := -1, -1
	for i, d := range dirs {
		if d == wd {
			wdAt = i
		}
		if d == cfgDir {
			cfgAt = i
		}
	}
	if wdAt < 0 || cfgAt < 0 || wdAt >= cfgAt {
		t.Fatalf("working dir %d config dir %d in %v", wdAt, cfgAt, dirs)
	}
}

func TestLoadDotEnvFromFillsGaps(t *testing.T) {
	freeEnv(t, "DOTENV_GAP_A")
	freeEnv(t, "DOTENV_GAP_B")
	first := t.TempDir()
	second := t.TempDir()
	if err := os.WriteFile(filepath.Join(first, DotEnvName), []byte("DOTENV_GAP_A=from-first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, DotEnvName), []byte("DOTENV_GAP_A=from-second\nDOTENV_GAP_B=filled\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, n, err := LoadDotEnvFrom(first, second)
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(first, DotEnvName) {
		t.Fatalf("path %q", got)
	}
	if n != 2 {
		t.Fatalf("count %d", n)
	}
	if os.Getenv("DOTENV_GAP_A") != "from-first" || os.Getenv("DOTENV_GAP_B") != "filled" {
		t.Fatalf("A=%q B=%q", os.Getenv("DOTENV_GAP_A"), os.Getenv("DOTENV_GAP_B"))
	}
}
