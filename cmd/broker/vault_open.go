package main

import (
	"context"
	"errors"
	"fmt"
)

// vaultSession is the part of the Bitwarden CLI the startup path uses.
type vaultSession interface {
	Status(ctx context.Context) (string, error)
	LoginAPIKey(ctx context.Context, clientID, clientSecret string) error
	Unlock(ctx context.Context, master string) error
	Unlocked() bool
}

// openVault logs in and unlocks from the environment. It does not prompt.
// BW_CLIENTID and BW_CLIENTSECRET log in an unauthenticated profile.
// BW_MASTER_PASSWORD unlocks it. Both come from the working directory .env.
func openVault(ctx context.Context, bw vaultSession, getenv func(string) string) error {
	st, err := bw.Status(ctx)
	if err != nil {
		return fmt.Errorf("bitwarden: %w", err)
	}
	if st == "unauthenticated" {
		id, secret := getenv("BW_CLIENTID"), getenv("BW_CLIENTSECRET")
		if id == "" || secret == "" {
			return errors.New("vault is not logged in; set BW_CLIENTID and BW_CLIENTSECRET in the working directory .env")
		}
		if err := bw.LoginAPIKey(ctx, id, secret); err != nil {
			return err
		}
	}
	if bw.Unlocked() {
		return nil
	}
	pw := getenv("BW_MASTER_PASSWORD")
	if pw == "" {
		return errors.New("vault is locked; set BW_MASTER_PASSWORD in the working directory .env")
	}
	if err := bw.Unlock(ctx, pw); err != nil {
		return err
	}
	return nil
}
