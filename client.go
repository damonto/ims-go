// Package ims provides IMS registration, SMS, USSD, and voice over VoWiFi and VoLTE.
package ims

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	imsussd "github.com/damonto/ims-go/ims/ussd"
	usim "github.com/damonto/wwan-go/sim"
	usimcard "github.com/damonto/wwan-go/sim/card"
)

// Card provides subscriber identity and SIM-backed authentication.
type Card interface {
	ICCID() string
	IMSI() string
	MCC() string
	MNC() string
	MNCLength() int
	GID1() string
	GID2() string
	SPN() string
	SMSC() string
	AKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error)
	EAPAKA(ctx context.Context, rand, autn []byte) (usim.AKAResult, error)
}

// Client owns one IMS connection and its services. Use New to construct it.
// State and progress can be read while Connect or Close is running.
// A Client must not be copied.
type Client struct {
	// The first successful SIM setup publishes cfg and card together under
	// state.mu. Connection setup and services use them unchanged thereafter.
	cfg             Config
	card            Card
	reader          usimcard.Reader
	logger          *slog.Logger
	interfaceByName func(string) (*net.Interface, error)

	state      clientState
	pcscfRetry pcscfRetryState

	events           eventHub
	sms              SMSClient
	ussd             USSDClient
	voice            VoiceClient
	smsSeq           atomic.Uint64
	smsMemoryGateway atomic.Pointer[string]
	smsReportsMu     sync.Mutex
	smsReports       map[byte][]smsReportLink
	ussdSessions     map[*imsussd.Session]*USSDSession
}

// New takes ownership of reader. The SIM state is loaded by Connect(ctx), so
// callers can cancel the first connect attempt with ctx.
// On construction failure it closes reader before returning the error.
// The returned Client closes the underlying reader when Close is called.
func New(reader usimcard.Reader, cfg *Config) (*Client, error) {
	if reader == nil {
		return nil, errors.New("creating client: reader is nil")
	}
	raw := cloneConfig(cfg)
	if raw.Logger == nil {
		raw.Logger = slog.Default()
	}
	raw = raw.trimmed()
	if err := raw.validate(); err != nil {
		return nil, errors.Join(fmt.Errorf("creating client: %w", err), wrapCloseError(closeActionReader, reader.Close()))
	}
	if raw.Terminal.ID == "" {
		return nil, errors.Join(errors.New("creating client: terminal id is empty"), wrapCloseError(closeActionReader, reader.Close()))
	}
	client := newClient(raw)
	client.reader = reader
	return client, nil
}

func newClient(cfg Config) *Client {
	client := &Client{
		cfg:             cfg,
		logger:          cfg.Logger.With("component", "ims-go"),
		interfaceByName: net.InterfaceByName,
		state: clientState{
			terminalID: cfg.Terminal.ID,
			done:       make(chan struct{}),
			status:     StatusIdle,
		},
		events:       newEventHub(),
		smsReports:   make(map[byte][]smsReportLink),
		ussdSessions: make(map[*imsussd.Session]*USSDSession),
	}
	client.sms.client = client
	client.ussd.client = client
	client.voice.client = client
	return client
}

// SMS returns the client's SMS service, which survives reconnects.
func (c *Client) SMS() *SMSClient {
	return &c.sms
}

// USSD returns the client's USSD service, which survives reconnects.
func (c *Client) USSD() *USSDClient {
	return &c.ussd
}

// Voice returns the client's voice service, which survives reconnects.
func (c *Client) Voice() *VoiceClient {
	return &c.voice
}
