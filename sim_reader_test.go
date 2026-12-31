package ims

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	swutunnel "github.com/damonto/ims-go/swu/tunnel"
	usim "github.com/damonto/wwan-go/sim"
	usimcard "github.com/damonto/wwan-go/sim/card"
)

func TestSessionCardRedactsMalformedAKA(t *testing.T) {
	reader := newReaderStubForUSIMLoad()
	var readErr error
	reader.authenticate3G = func(context.Context, usimcard.AuthenticateRequest) ([]byte, error) {
		return []byte{0xdb, 4, 0xde, 0xad, 0xbe, 0xef, 16}, readErr
	}
	card, err := loadSessionCard(t.Context(), reader, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := card.Close(); err != nil {
			t.Error(err)
		}
	})
	for name, authenticate := range map[string]func(context.Context, []byte, []byte) (usim.AKAResult, error){
		"AKA":    card.AKA,
		"EAPAKA": card.EAPAKA,
	} {
		t.Run(name, func(t *testing.T) {
			readErr = nil
			challenge := make([]byte, 16)
			_, err := authenticate(t.Context(), challenge, challenge)
			if err == nil || strings.Contains(strings.ToUpper(err.Error()), "DEADBEEF") {
				t.Fatal("malformed response was accepted or leaked")
			}
			readErr = context.Canceled
			if _, err := authenticate(t.Context(), challenge, challenge); !errors.Is(err, readErr) {
				t.Fatalf("lost reader error: %v", err)
			}
		})
	}
}

func TestSessionReaderSerializesLiveCardCommands(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader := &sessionReader{Reader: &readerStub{}, busy: make(chan struct{}, 1)}
		if err := reader.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := reader.Authenticate3G(ctx, usimcard.AuthenticateRequest{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		if _, err := reader.SMSPPDownload(ctx, usimcard.SMSPPDownloadRequest{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		<-reader.busy
	})
}

func TestSIMTraceOnlyAtDebug(t *testing.T) {
	for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
		t.Run(level.String(), func(t *testing.T) {
			var logs strings.Builder
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: level}))
			card, err := loadSessionCard(t.Context(), newReaderStubForUSIMLoad(), logger)
			if err != nil {
				t.Fatal(err)
			}
			if err := card.Close(); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(logs.String(), card.IMSI()) != (level == slog.LevelDebug) {
				t.Errorf("unexpected SIM identity visibility at %v", level)
			}
		})
	}
}

func TestSessionCardKeepsReauthTimeWithState(t *testing.T) {
	var storage swutunnel.TimedAKAIdentityStorage = &sessionCard{Card: new(usim.Card)}
	issued := time.Now()
	state := usim.AKAIdentityState{ReauthIdentity: "once", MK: []byte{1}, KAut: []byte{2}, KEncr: []byte{3}}
	storage.SetAKAIdentityStateWithTime(state, issued)
	state.MK[0] = 0
	snapshot, when := storage.AKAIdentityStateWithTime()
	if !snapshot.HasReauth() || snapshot.MK[0] != 1 || !when.Equal(issued) {
		t.Fatal("authentication state or issue time changed after write")
	}
	snapshot.MK[0] = 0
	if got, _ := storage.AKAIdentityStateWithTime(); got.MK[0] != 1 {
		t.Fatal("read exposed mutable authentication state")
	}
	storage.SetAKAIdentityStateWithTime(usim.AKAIdentityState{Pseudonym: "alias"}, time.Time{})
	if got, when := storage.AKAIdentityStateWithTime(); got.HasReauth() || got.Pseudonym != "alias" || !when.IsZero() {
		t.Fatal("consumed identity or issue time retained")
	}
}
