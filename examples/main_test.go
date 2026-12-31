//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/damonto/ims-go/wfcsetup"
)

func TestTCPAPDUFrameRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
	}{
		{"select", []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00}},
		{"status", []byte{0x90, 0x00}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := writeTCPAPDUFrame(&buf, tt.payload); err != nil {
				t.Fatalf("writeTCPAPDUFrame() error = %v", err)
			}

			got, err := readTCPAPDUFrame(&buf)
			if err != nil {
				t.Fatalf("readTCPAPDUFrame() error = %v", err)
			}
			if !bytes.Equal(got, tt.payload) {
				t.Fatalf("readTCPAPDUFrame() = %X, want %X", got, tt.payload)
			}
		})
	}
}

func TestReadTCPAPDUFrameRejectsInvalidFrames(t *testing.T) {
	tests := []struct {
		name    string
		frame   []byte
		wantErr string
	}{
		{
			name:    "empty payload",
			frame:   frameHeader(0),
			wantErr: "payload is empty",
		},
		{
			name:    "oversized payload",
			frame:   frameHeader(maxTCPAPDUFrameLength + 1),
			wantErr: "exceeds limit",
		},
		{
			name:    "truncated payload",
			frame:   append(frameHeader(3), 0x90, 0x00),
			wantErr: "reading APDU frame payload",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readTCPAPDUFrame(bytes.NewReader(tt.frame))
			if err == nil {
				t.Fatal("readTCPAPDUFrame() error = nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("readTCPAPDUFrame() error = %q, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestTCPAPDUTransmitterTransmit(t *testing.T) {
	req := []byte{0x00, 0xA4, 0x04, 0x04, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02}
	resp := []byte{0x61, 0x0F}
	client, server := net.Pipe()
	serverErr := make(chan error, 1)
	t.Cleanup(func() {
		// Keep both ends open until Transmit has cleared its deadline.
		if err := errors.Join(client.Close(), server.Close()); err != nil {
			t.Errorf("closing test pipe: %v", err)
		}
		if err := <-serverErr; err != nil {
			t.Errorf("server error = %v", err)
		}
	})

	go func() {
		serverErr <- func() error {
			got, err := readTCPAPDUFrame(server)
			if err != nil {
				return err
			}
			if !bytes.Equal(got, req) {
				return fmt.Errorf("server request = %X, want %X", got, req)
			}
			return writeTCPAPDUFrame(server, resp)
		}()
	}()

	tx := &tcpAPDUTransmitter{
		conn:    client,
		timeout: time.Second,
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	got, err := tx.Transmit(ctx, req)
	if err != nil {
		t.Fatalf("Transmit() error = %v", err)
	}
	if !bytes.Equal(got, resp) {
		t.Fatalf("Transmit() = %X, want %X", got, resp)
	}
}

func TestTCPAPDUErrorOmitsRequest(t *testing.T) {
	client, server := net.Pipe()
	tx := &tcpAPDUTransmitter{conn: client, timeout: time.Second}
	done := make(chan error, 1)
	go func() {
		_, err := readTCPAPDUFrame(server)
		done <- errors.Join(err, server.Close())
	}()
	_, err := tx.Transmit(t.Context(), []byte{0xde, 0xad, 0xbe, 0xef})
	if closeErr := errors.Join(tx.Close(), <-done); closeErr != nil {
		t.Error(closeErr)
	}
	if !errors.Is(err, io.EOF) || strings.Contains(strings.ToUpper(err.Error()), "DEADBEEF") {
		t.Fatal("unexpected error or exposed APDU")
	}
}

func TestWFCUserActionFromError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want wfcUserAction
		ok   bool
	}{
		{
			name: "nsds websheet",
			err: &wfcsetup.Error{
				Err: wfcsetup.ErrUserActionRequired,
				Result: wfcsetup.Result{
					Scheme:  wfcsetup.SchemeNSDS,
					Carrier: "AT&T",
					Websheet: &wfcsetup.Websheet{
						URL:        "https://example.test/e911",
						Data:       "token=abc",
						Title:      "Wi-Fi Calling",
						ClientName: "WiFiCallingWebViewController",
					},
				},
			},
			want: wfcUserAction{
				Source:     "nsds",
				Carrier:    "AT&T",
				URL:        "https://example.test/e911",
				Data:       "token=abc",
				Title:      "Wi-Fi Calling",
				ClientName: "WiFiCallingWebViewController",
			},
			ok: true,
		},
		{
			name: "ts43 web flow",
			err: &wfcsetup.Error{
				Err: wfcsetup.ErrUserActionRequired,
				Result: wfcsetup.Result{
					Scheme:  wfcsetup.SchemeTS43,
					Carrier: "Carrier",
					Websheet: &wfcsetup.Websheet{
						URL:   "https://example.test/flow",
						Data:  "session=1",
						Title: "Wi-Fi Calling",
					},
				},
			},
			want: wfcUserAction{
				Source:  "ts43",
				Carrier: "Carrier",
				URL:     "https://example.test/flow",
				Data:    "session=1",
				Title:   "Wi-Fi Calling",
			},
			ok: true,
		},
		{
			name: "other error",
			err:  errors.New("boom"),
			ok:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := wfcUserActionFromError(tt.err)
			if ok != tt.ok {
				t.Fatalf("wfcUserActionFromError() ok = %v, want %v", ok, tt.ok)
			}
			if got != tt.want {
				t.Fatalf("wfcUserActionFromError() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestConnectWithWFCServiceFlow(t *testing.T) {
	carrierErr := errors.New("test carrier error")
	tests := []struct {
		name        string
		errors      []error
		wantCalls   int
		wantErr     error
		portalErr   error
		wantRecheck bool
	}{
		{
			name: "polls after user action",
			errors: []error{
				&wfcsetup.Error{
					Err: wfcsetup.ErrUserActionRequired,
					Result: wfcsetup.Result{
						Scheme:   wfcsetup.SchemeNSDS,
						Websheet: &wfcsetup.Websheet{URL: "https://example.test/e911"},
					},
				},
				nil,
			},
			wantCalls:   2,
			wantRecheck: true,
		},
		{
			name: "pending recheck returns without restarting activation",
			errors: []error{&wfcsetup.Error{Err: wfcsetup.ErrUserActionRequired, Result: wfcsetup.Result{
				Websheet: &wfcsetup.Websheet{URL: "https://example.test/e911"},
			}}, wfcsetup.ErrPending},
			wantCalls:   2,
			wantErr:     wfcsetup.ErrPending,
			wantRecheck: true,
		},
		{
			name: "cancel does not recheck entitlement",
			errors: []error{&wfcsetup.Error{Err: wfcsetup.ErrUserActionRequired, Result: wfcsetup.Result{
				Websheet: &wfcsetup.Websheet{URL: "https://example.test/e911"},
			}}},
			wantCalls: 1,
			portalErr: context.Canceled,
			wantErr:   context.Canceled,
		},
		{
			name: "polls after pending retry",
			errors: []error{
				&wfcsetup.Error{
					Err: wfcsetup.ErrPending,
					Result: wfcsetup.Result{
						Pending:    true,
						RetryAfter: time.Nanosecond,
					},
				},
				nil,
			},
			wantCalls: 2,
		},
		{
			name:      "returns non user action error",
			errors:    []error{carrierErr},
			wantCalls: 1,
			wantErr:   carrierErr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			nextError := func() error {
				if calls >= len(tt.errors) {
					t.Fatalf("connect calls = %d, want at most %d", calls+1, len(tt.errors))
				}
				err := tt.errors[calls]
				calls++
				return err
			}
			var rechecked bool
			err := connectWithWFCServiceFlow(t.Context(), func(context.Context) error {
				return nextError()
			}, func(context.Context) error {
				rechecked = true
				return nextError()
			}, time.Nanosecond, func(context.Context, wfcUserAction) error {
				return tt.portalErr
			})
			if rechecked != tt.wantRecheck {
				t.Fatalf("rechecked = %t, want %t", rechecked, tt.wantRecheck)
			}
			if calls != tt.wantCalls {
				t.Fatalf("connect calls = %d, want %d", calls, tt.wantCalls)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("connectWithWFCServiceFlow() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseWFCServiceFlowCallback(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		want    bool
		wantErr bool
	}{
		{
			name: "done command",
			line: "DONE",
			want: true,
		},
		{
			name: "dismiss command",
			line: "DISMISS",
		},
		{
			name: "javascript entitlement changed",
			line: "VoWiFiWebServiceFlow.entitlementChanged()",
			want: true,
		},
		{
			name: "javascript dismiss",
			line: "VoWiFiWebServiceFlow.dismissFlow()",
		},
		{
			name: "Google controller close requests recheck",
			line: "WiFiCallingWebViewController.CloseWebView()",
			want: true,
		},
		{
			name: "Google controller cancel",
			line: "WiFiCallingWebViewController.cancelButtonPressed()",
		},
		{
			name: "carrier adapter account status",
			line: `VOWIFI_CALLBACK {"event":"phoneServicesAccountStatusChanged","resultCode":"success"}`,
			want: true,
		},
		{
			name: "adapter json",
			line: `TS43_VOWIFI_CALLBACK {"event":"entitlementChanged","href":"https://example.test"}`,
			want: true,
		},
		{
			name:    "unknown",
			line:    "status",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseWFCServiceFlowCallback(tt.line)
			if tt.wantErr {
				if err == nil {
					t.Fatal("parseWFCServiceFlowCallback() error = nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("parseWFCServiceFlowCallback() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("parseWFCServiceFlowCallback() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestServeTCPAPDUConnForwardsAPDU(t *testing.T) {
	var logs strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	req := []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00}
	resp := []byte{0x90, 0x00}
	client, server := net.Pipe()

	tx := &fakeAPDUTransmitter{
		wantReq: req,
		resp:    resp,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- serveTCPAPDUConn(ctx, server, tx, time.Second)
	}()

	if err := writeTCPAPDUFrame(client, req); err != nil {
		t.Fatalf("writeTCPAPDUFrame() error = %v", err)
	}
	got, err := readTCPAPDUFrame(client)
	if err != nil {
		t.Fatalf("readTCPAPDUFrame() error = %v", err)
	}
	if !bytes.Equal(got, resp) {
		t.Fatalf("readTCPAPDUFrame() = %X, want %X", got, resp)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client.Close() error = %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("serveTCPAPDUConn() error = %v", err)
	}
	for _, data := range [][]byte{req, resp} {
		if !strings.Contains(logs.String(), fmt.Sprintf("apdu=%X", data)) {
			t.Errorf("missing APDU debug trace for %X", data)
		}
	}
}

func frameHeader(length uint32) []byte {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], length)
	return header[:]
}

type fakeAPDUTransmitter struct {
	wantReq []byte
	resp    []byte
	closed  bool
}

func (f *fakeAPDUTransmitter) Transmit(_ context.Context, req []byte) ([]byte, error) {
	if !bytes.Equal(req, f.wantReq) {
		return nil, fmt.Errorf("Transmit() request = %X, want %X", req, f.wantReq)
	}
	if f.resp == nil {
		return nil, errors.New("missing fake response")
	}
	return append([]byte(nil), f.resp...), nil
}

func (f *fakeAPDUTransmitter) Close() error {
	f.closed = true
	return nil
}
