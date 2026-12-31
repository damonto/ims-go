package ims

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	usim "github.com/damonto/wwan-go/sim"
	usimcard "github.com/damonto/wwan-go/sim/card"
)

// After SIM loading, registration, background entitlement and SMS-PP can
// share the reader. Serialize only the live card commands, never HTTP or SIP.
type sessionReader struct {
	usimcard.Reader
	busy chan struct{}
}

func (r *sessionReader) acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r.busy <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-r.busy
			return err
		}
		return nil
	}
}

func (r *sessionReader) Authenticate3G(ctx context.Context, req usimcard.AuthenticateRequest) ([]byte, error) {
	if err := r.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-r.busy }()
	return r.Reader.Authenticate3G(ctx, req)
}

func (r *sessionReader) SMSPPDownload(ctx context.Context, req usimcard.SMSPPDownloadRequest) (usimcard.SMSPPDownloadResponse, error) {
	if err := r.acquire(ctx); err != nil {
		return usimcard.SMSPPDownloadResponse{}, err
	}
	defer func() { <-r.busy }()
	return r.Reader.SMSPPDownload(ctx, req)
}

// Embed the card so optional SIM capabilities (including AKA identity
// storage and SMS-PP) are preserved.
type sessionCard struct {
	*usim.Card

	identityMu   sync.Mutex
	reauthIssued time.Time
}

// wwan-go clones the state on read and write. Keep the issue time with
// the same card across all access attempts, including ePDG failover.
func (c *sessionCard) AKAIdentityStateWithTime() (usim.AKAIdentityState, time.Time) {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	return c.Card.AKAIdentityState(), c.reauthIssued
}

func (c *sessionCard) SetAKAIdentityStateWithTime(state usim.AKAIdentityState, issued time.Time) {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	c.Card.SetAKAIdentityState(state)
	c.reauthIssued = issued
}

func loadSessionCard(ctx context.Context, reader usimcard.Reader, logger *slog.Logger) (*sessionCard, error) {
	if reader == nil {
		return nil, errors.New("reader is nil")
	}
	sim := &sessionReader{Reader: reader, busy: make(chan struct{}, 1)}
	card, err := usim.New(ctx, sim, logger)
	if err != nil {
		return nil, err
	}
	return &sessionCard{Card: card}, nil
}

// Parsing errors from the SIM library can include the entire AKA response,
// including key material. Allow errors.Is/As without formatting its payload.
type simAuthError struct{ cause error }

func (e *simAuthError) Error() string { return "SIM authentication failed" }
func (e *simAuthError) Unwrap() error { return e.cause }

func (c *sessionCard) AKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error) {
	result, err := c.Card.AKA(ctx, rand, autn)
	if err != nil {
		return usim.AKAResult{}, &simAuthError{err}
	}
	return result, nil
}

func (c *sessionCard) EAPAKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error) {
	result, err := c.Card.EAPAKA(ctx, rand, autn)
	if err != nil {
		return usim.AKAResult{}, &simAuthError{err}
	}
	return result, nil
}
