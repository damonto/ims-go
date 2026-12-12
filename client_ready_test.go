package ims

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/damonto/ims-go/lte"
	usimcard "github.com/damonto/wwan-go/sim/card"
)

func TestStateDuringFirstConnect(t *testing.T) {
	pdnErr := errors.New("stop after SIM setup")
	cfg := withTestIPSecAlgorithms(Config{
		Logger:   testLogger(),
		Terminal: TerminalInfo{ID: " " + testIMEI + " "},
		Access: VoLTE(lte.Config{
			AccessNetworkInfo: testVoLTEPANI,
			PDN: imsPDNProviderFunc(func(context.Context, lte.PDNRequest) (lte.PDNSession, error) {
				return nil, pdnErr
			}),
		}),
	})
	reader := newReaderStubForUSIMLoad()
	listApplications := reader.listApplications
	loading := make(chan struct{})
	resume := make(chan struct{})
	var firstLoad sync.Once
	reader.listApplications = func(ctx context.Context) ([]usimcard.Application, error) {
		firstLoad.Do(func() { close(loading) })
		select {
		case <-resume:
			return listApplications(ctx)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	client, err := New(reader, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeClientAfterTest(t, client)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- client.Connect(ctx) }()
	select {
	case <-loading:
	case err := <-result:
		t.Fatalf("Connect() returned before SIM load: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if state := client.State(); !state.Connecting || state.TerminalID != testIMEI {
		t.Errorf("State() during SIM load = %+v", state)
	}
	close(resume)
	if got := client.State().TerminalID; got != testIMEI {
		t.Errorf("State().TerminalID = %q, want %q", got, testIMEI)
	}
	select {
	case err := <-result:
		if !errors.Is(err, pdnErr) {
			t.Fatalf("Connect() error = %v, want %v", err, pdnErr)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
