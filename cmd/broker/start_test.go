package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
)

type fakeEmail struct{ err error }

func (f fakeEmail) Probe(context.Context) error { return f.err }

type fakeVault struct {
	st  string
	err error
}

func (f fakeVault) Status(context.Context) (string, error) { return f.st, f.err }

// TestCheckHealthOnceClassifies checks that checkHealthOnce reports the right failure text and
// records the relay outcome: fine is empty, and every negative vault state plus a relay failure
// is named.
func TestCheckHealthOnceClassifies(t *testing.T) {
	for _, c := range []struct {
		name     string
		email    fakeEmail
		vault    fakeVault
		wantNote bool // the relay outcome recorded as passing
		want     string
	}{
		{"all fine", fakeEmail{nil}, fakeVault{st: "unlocked"}, true, ""},
		{"relay fails", fakeEmail{errors.New("the relay answered 503")}, fakeVault{st: "unlocked"}, false,
			"notify probe failed: the relay answered 503"},
		{"vault unauthenticated", fakeEmail{nil}, fakeVault{st: "unauthenticated"}, true,
			"vault unauthenticated: bw is not logged in"},
		{"vault locked", fakeEmail{nil}, fakeVault{st: "locked"}, true, "vault locked"},
		{"vault unreachable", fakeEmail{nil}, fakeVault{err: errors.New("bw: exit 1")}, true,
			"vault did not answer: bw: exit 1"},
		{"both fail", fakeEmail{errors.New("refused")}, fakeVault{st: "locked"}, false,
			"notify probe failed: refused; vault locked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var noteOK bool
			got := checkHealthOnce(c.email, c.vault,
				func(ok bool, _ error) { noteOK = ok },
				slog.New(slog.DiscardHandler))
			if got != c.want {
				t.Fatalf("checkHealthOnce = %q, want %q", got, c.want)
			}
			if noteOK != c.wantNote {
				t.Fatalf("relay outcome recorded ok=%v, want %v", noteOK, c.wantNote)
			}
		})
	}
}
