package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeSession struct {
	status    string
	unlocked  bool
	logins    int
	unlocks   []string
	statusErr error
	loginErr  error
	unlockErr error
}

func (f *fakeSession) Status(context.Context) (string, error) {
	return f.status, f.statusErr
}

func (f *fakeSession) LoginAPIKey(context.Context, string, string) error {
	f.logins++
	return f.loginErr
}

func (f *fakeSession) Unlock(_ context.Context, master string) error {
	f.unlocks = append(f.unlocks, master)
	if f.unlockErr != nil {
		return f.unlockErr
	}
	f.unlocked = true
	return nil
}

func (f *fakeSession) Unlocked() bool { return f.unlocked }

func TestOpenVaultFromEnv(t *testing.T) {
	env := map[string]string{
		"BW_CLIENTID":        "user.abc",
		"BW_CLIENTSECRET":    "secret",
		"BW_MASTER_PASSWORD": "master",
	}
	getenv := func(k string) string { return env[k] }

	t.Run("logs in and unlocks", func(t *testing.T) {
		bw := &fakeSession{status: "unauthenticated"}
		if err := openVault(context.Background(), bw, getenv); err != nil {
			t.Fatal(err)
		}
		if bw.logins != 1 || len(bw.unlocks) != 1 || bw.unlocks[0] != "master" {
			t.Fatalf("logins %d unlocks %v", bw.logins, bw.unlocks)
		}
	})

	t.Run("locked profile only unlocks", func(t *testing.T) {
		bw := &fakeSession{status: "locked"}
		if err := openVault(context.Background(), bw, getenv); err != nil {
			t.Fatal(err)
		}
		if bw.logins != 0 || len(bw.unlocks) != 1 {
			t.Fatalf("logins %d unlocks %v", bw.logins, bw.unlocks)
		}
	})

	t.Run("already unlocked", func(t *testing.T) {
		bw := &fakeSession{status: "locked", unlocked: true}
		if err := openVault(context.Background(), bw, getenv); err != nil {
			t.Fatal(err)
		}
		if bw.logins != 0 || len(bw.unlocks) != 0 {
			t.Fatalf("logins %d unlocks %v", bw.logins, bw.unlocks)
		}
	})

	t.Run("missing api key", func(t *testing.T) {
		bw := &fakeSession{status: "unauthenticated"}
		err := openVault(context.Background(), bw, func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), "BW_CLIENTID") {
			t.Fatalf("err %v", err)
		}
		if bw.logins != 0 {
			t.Fatal("logged in without a key")
		}
	})

	t.Run("missing master password", func(t *testing.T) {
		bw := &fakeSession{status: "locked"}
		err := openVault(context.Background(), bw, func(k string) string {
			if k == "BW_MASTER_PASSWORD" {
				return ""
			}
			return "x"
		})
		if err == nil || !strings.Contains(err.Error(), "BW_MASTER_PASSWORD") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("login failure", func(t *testing.T) {
		bw := &fakeSession{status: "unauthenticated", loginErr: errors.New("bw login refused")}
		err := openVault(context.Background(), bw, getenv)
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("unlock failure", func(t *testing.T) {
		bw := &fakeSession{status: "locked", unlockErr: errors.New("bw unlock failed")}
		err := openVault(context.Background(), bw, getenv)
		if err == nil || !strings.Contains(err.Error(), "unlock failed") {
			t.Fatalf("err %v", err)
		}
	})
}
