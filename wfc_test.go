package ims

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	ts43 "github.com/damonto/ts43-go"

	"github.com/damonto/ims-go/wfcsetup"
)

func TestWFCSetupReportsDeniedResultWithError(t *testing.T) {
	card := plmnTestCard{mcc: "311", mnc: "480"}
	var got []wfcsetup.Result
	cfg := Config{OnWFCSetup: func(r wfcsetup.Result) { got = append(got, r) }}
	err := new(Client).checkWFCSetup(t.Context(), &cfg, card, wfcsetup.PurposeActivation)
	if !errors.Is(err, wfcsetup.ErrNotImplemented) {
		t.Fatalf("checkWFCSetup() = %v, want unsupported Verizon flow", err)
	}
	if len(got) != 1 || got[0].Scheme != wfcsetup.SchemeVZW || got[0].Action != wfcsetup.ActionDenied {
		t.Fatalf("received %d callbacks, want one Verizon denial", len(got))
	}
}

func TestWFCReconnectHonorsRetryAfter(t *testing.T) {
	const retry = 30 * time.Minute
	err := &wfcsetup.Error{
		Err: wfcsetup.ErrPending,
		Result: wfcsetup.Result{
			Scheme: wfcsetup.SchemeO2UK, Action: wfcsetup.ActionWait, Pending: true, RetryAfter: retry,
		},
	}
	delay := new(Client).reconnectDelay(errors.Join(err, errors.New("access closed")), newReconnectBackoff(time.Second, time.Minute), nil)
	if delay != retry {
		t.Fatalf("reconnectDelay() = %v, want %v", delay, retry)
	}
}

func TestWFCActivationActions(t *testing.T) {
	result := wfcsetup.Result{Entitled: true, Scheme: wfcsetup.SchemeTelus, Action: wfcsetup.ActionOpenWebsheet, Websheet: &wfcsetup.Websheet{URL: "https://example.invalid/private", Data: "private"}}
	err := wfcSetupResultError(result)
	if !errors.Is(err, wfcsetup.ErrUserActionRequired) || strings.Contains(err.Error(), "private") {
		t.Fatalf("action %v", err)
	}
	copy := result.Clone()
	copy.Websheet.URL = ""
	if result.Websheet.URL == "" {
		t.Fatal("shared websheet")
	}
	result.OptionalWebsheet = true
	if err := wfcSetupResultError(result); err != nil {
		t.Fatal(err)
	}
}

func TestWFCCountryCode(t *testing.T) {
	for _, tc := range []struct {
		name, mcc, number, want string
	}{
		{"UK national", "234", "1234567890", "1234567890"},
		{"Canadian NANP", "302", "1234567890", "+11234567890"},
		{"US international", "310", "+44123", "+44123"},
		{"invalid", "310", "123@bad", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := wfcSetupPublicMSISDN(tc.number, tc.mcc); got != tc.want {
				t.Errorf("public MSISDN = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWFCSetupRespectsConfiguredIdentity(t *testing.T) {
	const identity = "sip:configured@ims.example.test"
	cfg := Config{IMS: ServiceConfig{HomeDomain: "ims.example.test", PublicIdentity: identity}}
	applyWFCSetupMSISDN(&cfg, "5551234567", "310")
	if got := cfg.IMS.PublicIdentity; got != identity {
		t.Fatalf("explicit public identity changed to %q", got)
	}
}

func TestO2RefreshSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStandaloneClient(t)
		const interval = 24 * time.Hour
		c.recordO2Decision(&wfcsetup.Result{Entitled: true, RefreshAfter: interval}, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		last := time.Now()
		calls := 0
		c.runWFCRefresh(ctx, func(ctx context.Context) error {
			calls++
			want := interval
			if calls >= 2 && calls <= 6 {
				want = 30 * time.Minute
			}
			if elapsed := time.Since(last); elapsed != want {
				t.Fatalf("check %d after %v, want %v", calls, elapsed, want)
			}
			last = time.Now()
			if calls <= 6 {
				return wfcsetup.ErrPending
			}
			result := wfcsetup.Result{Entitled: true}
			c.recordO2Decision(&result, nil)
			if result.RefreshAfter != interval {
				t.Fatal("lost previous O2 polling interval")
			}
			if calls == 8 {
				cancel()
			}
			return nil
		})
		if calls != 8 || c.state.wfcRefreshRetries != 0 {
			t.Fatalf("calls=%d retries=%d", calls, c.state.wfcRefreshRetries)
		}
	})
}

func TestO2BackgroundCheckStopsWithConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStandaloneClient(t)
		c.recordO2Decision(&wfcsetup.Result{Entitled: true, RefreshAfter: time.Hour}, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.runWFCRefresh(ctx, func(ctx context.Context) error {
				close(started)
				<-ctx.Done()
				return ctx.Err()
			})
		}()
		<-started
		cancel()
		<-done
		if c.state.wfcRefreshRetries != 0 {
			t.Fatal("cancellation counted as failure")
		}
	})
}

func TestFailedWFCRecheckCannotSkipActivation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	var profiles ts43.WFCConfigs
	data := fmt.Sprintf(`[
		{"mccmnc":"00101","carrierName":"test","entitlementServer":%[1]q,"skipActivation":true},
		{"mccmnc":"001001","carrierName":"test","entitlementServer":%[1]q,"skipActivation":true}
	]`, server.URL)
	if err := profiles.UnmarshalJSON([]byte(data)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		cached bool
	}{
		{"first SIM load", false},
		{"cached SIM", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := withTestIPSecAlgorithms(Config{Terminal: TerminalInfo{ID: testIMEI}, Access: VoWiFi(VoWiFiConfig{}), WFC: &profiles})
			client, err := New(newReaderStubForUSIMLoad(), &cfg)
			if err != nil {
				t.Fatal(err)
			}
			closeClientAfterTest(t, client)
			if tc.cached {
				if err := client.ensureReady(t.Context(), wfcsetup.PurposeActivation, 0); err != nil {
					t.Fatalf("initial activation should be skipped: %v", err)
				}
			}
			if err := client.ensureReady(t.Context(), wfcsetup.PurposeActivationRecheck, 0); err == nil {
				t.Fatal("explicit entitlement check unexpectedly succeeded")
			}
			if err := client.ensureReady(t.Context(), wfcsetup.PurposeActivation, 0); err == nil {
				t.Fatal("ordinary reconnect bypassed the failed entitlement recheck")
			}
		})
	}
}
