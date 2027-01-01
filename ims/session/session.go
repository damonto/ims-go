// Package session provides SIP transports, transactions, and message dispatch.
package session

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/damonto/ims-go/ims/sip"
)

const (
	sipStatusOK                          = 200
	sipStatusTrying                      = 100
	sipStatusBadRequest                  = 400
	sipStatusMethodNotAllowed            = 405
	sipStatusBadExtension                = 420
	sipStatusLoopDetected                = 482
	sipStatusCallTransactionDoesNotExist = 481
	sipStatusRequestTerminated           = 487
	sipDatagramRequestLimit              = 1300
	closeWaitTimeout                     = 5 * time.Second
	sipWriteTimeout                      = 5 * time.Second
)

type Config struct {
	Transport             string
	Logger                *slog.Logger
	TransactionTimers     TransactionTimers
	ResponseDecorator     func(*sip.Message)
	OpenReliableTransport func(context.Context) (Transport, error)
}

func (c Config) Normalized() (Config, error) {
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	timers, err := c.TransactionTimers.Normalized()
	if err != nil {
		return Config{}, err
	}
	c.TransactionTimers = timers
	return c, nil
}

// Stack dispatches SIP messages and coordinates transactions across transports.
// Construct it with Open and do not copy it. Cancel Run and close the stack
// when the session ends.
type Stack struct {
	cfg    Config
	logger *slog.Logger

	mu             sync.Mutex
	sendGate       chan struct{}
	reliableMu     sync.Mutex
	readMu         sync.Mutex
	readWG         sync.WaitGroup
	readClosed     bool
	readers        map[Transport]*transportReader
	transportErrs  chan struct{}
	transportQueue []inboundMessage
	inbound        chan inboundMessage
	primary        Transport
	aux            []Transport
	active         map[Transport]struct{}
	attachments    map[Transport]*transportAttachment
	responseRoutes map[Transport]Transport
	dialogs        map[string][]*dialogEntry
	transactions   map[string]*clientTransaction
	serverTxs      map[string]*serverTransaction
	stunPending    map[[12]byte]stunPendingTransaction
	stunMapped     map[Transport]string
	crlfPending    map[Transport]chan error
	txChanged      chan struct{}
	inboundWatches map[*InboundWatch]struct{}
	processors     []*processorEntry
	startedCh      chan struct{}
	closedCh       chan struct{}
	closed         bool
	started        bool
	startErr       error
	running        bool
	primaryErr     error

	responseDecorator func(*sip.Message)
	notifyOnce        sync.Once
}

// Open starts reading from primary. On success the stack owns primary and
// can exchange registration messages before Run starts.
func Open(c Config, primary Transport) (*Stack, error) {
	if primary == nil {
		return nil, errors.New("opening session: primary transport is nil")
	}
	c, err := c.Normalized()
	if err != nil {
		return nil, err
	}
	stack := &Stack{
		sendGate:       make(chan struct{}, 1),
		cfg:            c,
		logger:         c.Logger.With("component", "ims-session"),
		transportErrs:  make(chan struct{}, 1),
		inbound:        make(chan inboundMessage, 16),
		readers:        make(map[Transport]*transportReader),
		primary:        primary,
		active:         map[Transport]struct{}{primary: {}},
		attachments:    make(map[Transport]*transportAttachment),
		responseRoutes: make(map[Transport]Transport),
		dialogs:        make(map[string][]*dialogEntry),
		transactions:   make(map[string]*clientTransaction),
		serverTxs:      make(map[string]*serverTransaction),
		stunPending:    make(map[[12]byte]stunPendingTransaction),
		stunMapped:     make(map[Transport]string),
		crlfPending:    make(map[Transport]chan error),
		txChanged:      make(chan struct{}),
		inboundWatches: make(map[*InboundWatch]struct{}),
		startedCh:      make(chan struct{}),
		closedCh:       make(chan struct{}),
	}
	stack.startReadLoop(primary)
	return stack, nil
}

func (s *Stack) TransactionTimers() TransactionTimers {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.TransactionTimers
}

// PrimaryTransport returns the transport used for new client transactions.
func (s *Stack) PrimaryTransport() Transport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.primary
}

func (s *Stack) LocalAddr() net.Addr {
	return s.PrimaryTransport().LocalAddr()
}

func (s *Stack) RemoteAddr() net.Addr {
	return s.PrimaryTransport().RemoteAddr()
}

func (s *Stack) ensureOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("session is closed")
	}
	return nil
}

func (s *Stack) isRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

type packetDirection string

const (
	packetSent     packetDirection = "send"
	packetReceived packetDirection = "recv"
)

// Trace the wire representation, including peer-specific formatting that
// would be lost by serializing the parsed message a second time.
func (s *Stack) logSIPPacket(ctx context.Context, direction packetDirection, msg sip.Message, packet []byte, peer net.Addr) {
	if !s.logger.Enabled(ctx, slog.LevelDebug) {
		return
	}
	addrKey := "target_addr"
	if direction == packetReceived {
		addrKey = "source_addr"
	}
	method := msg.Method()
	if !msg.IsRequest() {
		method = sip.CSeqMethod(msg.Header("CSeq"))
	}
	s.logger.DebugContext(ctx, "sip message",
		"direction", direction, addrKey, peer,
		"start_line", msg.StartLine, "method", method, "status", msg.StatusCode(),
		"bytes", len(packet), "body_bytes", len(msg.Body), "sip_message", string(packet))
}
