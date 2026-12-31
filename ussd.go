package ims

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	imsussd "github.com/damonto/ims-go/ims/ussd"
)

const maxPendingUSSDResults = 16
const ussdCleanupTimeout = 3 * time.Second

var (
	ErrUSSDNotStarted     = errors.New("ussd session is not started")
	ErrUSSDAlreadyStarted = errors.New("ussd session is already started")
	ErrUSSDClosed         = errors.New("ussd session is closed")
	ErrUSSDInProgress     = errors.New("ussd session operation in progress")
)

type USSDResult struct {
	Message    imsussd.Message
	HasMessage bool
	Closed     bool
	ReceivedAt time.Time
}

type IncomingUSSD struct {
	Session    *USSDSession
	Message    imsussd.Message
	ReceivedAt time.Time
}

type USSDClient struct {
	client *Client
}

type USSDSession struct {
	client *Client

	mu      sync.Mutex
	low     *imsussd.Session
	results chan USSDResult
	closed  bool
	busy    bool
}

func (s *USSDClient) Start() (*USSDSession, error) {
	if _, err := s.client.currentUSSDClient(); err != nil {
		return nil, fmt.Errorf("starting USSD: %w", err)
	}
	return newUSSDSession(s.client), nil
}

func (s *USSDSession) Send(ctx context.Context, code string) (USSDResult, error) {
	if err := s.beginSend(); err != nil {
		return USSDResult{}, fmt.Errorf("sending USSD: %w", err)
	}
	defer s.finishOperation()

	service, err := s.client.currentUSSDClient()
	if err != nil {
		return USSDResult{}, fmt.Errorf("sending USSD: %w", err)
	}

	s.client.logger.Info("sending USSD")
	low, err := service.Start(ctx, code)
	if err != nil {
		return USSDResult{}, err
	}
	s.mu.Lock()
	s.low = low
	s.mu.Unlock()
	go s.watchLowEvents(low.Events())

	result, err := s.awaitResult(ctx)
	if err != nil {
		s.cleanupLowSession(ctx, low)
		return USSDResult{}, fmt.Errorf("sending USSD: %w", err)
	}
	s.client.logger.Info("USSD result", "closed", result.Closed, "request", result.Message.Request, "notify", result.Message.Notify, "final", result.Message.Final, "error_code", result.Message.ErrorCode)
	return result, nil
}

func (s *USSDSession) cleanupLowSession(ctx context.Context, low *imsussd.Session) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ussdCleanupTimeout)
	defer cancel()
	if err := low.End(cleanupCtx, ""); err != nil {
		s.client.logger.Debug("cleaning up USSD session", "err", err)
	}
	low.CloseLocal()
	s.markClosed()
}

// Receive waits for the next message or session termination without sending
// input. Use it after an automatically acknowledged notification. Canceling
// the wait leaves the session open. Only one operation may run at a time.
func (s *USSDSession) Receive(ctx context.Context) (USSDResult, error) {
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		return USSDResult{}, ErrUSSDInProgress
	}
	if s.low == nil {
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return USSDResult{}, ErrUSSDClosed
		}
		return USSDResult{}, ErrUSSDNotStarted
	}
	s.busy = true
	s.mu.Unlock()
	defer s.finishOperation()
	return s.awaitResult(ctx)
}

// Results delivers subsequent messages and closes when the session ends.
// A slow consumer may miss intermediate messages. The buffer reserves room
// for the final result. Closing before Send also closes this channel.
// Use a single consumer. Reading Results consumes the same messages as Receive
// and Reply. Use Respond to send user input when consuming this stream.
func (s *USSDSession) Results() <-chan USSDResult { return s.results }

// Respond sends input without consuming the next message. The Results consumer
// receives the carrier's response. Concurrent send operations are rejected.
func (s *USSDSession) Respond(ctx context.Context, text string) error {
	low, err := s.beginActive()
	if err != nil {
		return fmt.Errorf("replying USSD: %w", err)
	}
	defer s.finishOperation()
	return low.Reply(ctx, text)
}

func (s *USSDSession) Reply(ctx context.Context, text string) (USSDResult, error) {
	low, err := s.beginActive()
	if err != nil {
		return USSDResult{}, fmt.Errorf("replying USSD: %w", err)
	}
	defer s.finishOperation()

	if err := low.Reply(ctx, text); err != nil {
		return USSDResult{}, err
	}

	result, err := s.awaitResult(ctx)
	if err != nil {
		return USSDResult{}, fmt.Errorf("replying USSD: %w", err)
	}
	s.client.logger.Info("USSD reply result", "closed", result.Closed, "request", result.Message.Request, "notify", result.Message.Notify, "final", result.Message.Final, "error_code", result.Message.ErrorCode)
	return result, nil
}

func (s *USSDSession) Close(ctx context.Context) (USSDResult, error) {
	low, err := s.beginClose()
	if err != nil {
		return USSDResult{}, fmt.Errorf("closing USSD: %w", err)
	}
	defer s.finishOperation()

	if low != nil {
		if err := low.End(ctx, ""); err != nil {
			return USSDResult{}, err
		}
	}
	s.markClosed()
	if low == nil {
		// An unsent session has no event reader to close Results.
		close(s.results)
	}
	s.client.logger.Info("USSD closed")
	return USSDResult{Closed: true, ReceivedAt: time.Now()}, nil
}

func (c *Client) currentUSSDClient() (*imsussd.Endpoint, error) {
	return currentIMSEndpoint(c, func(ims imsStack) *imsussd.Endpoint { return ims.ussd })
}

func (c *Client) handleUSSD(low *imsussd.Session, msg imsussd.Message) {
	// The endpoint enqueues the INVITE message before this callback and
	// handles retransmissions itself. IncomingUSSD carries that first message.
	events := low.Events()
	<-events
	wrapper := newUSSDSession(c)
	wrapper.low = low
	go wrapper.watchLowEvents(events)

	c.emitIncomingUSSD(IncomingUSSD{
		Session:    wrapper,
		Message:    msg,
		ReceivedAt: time.Now(),
	})
}

func newUSSDSession(client *Client) *USSDSession {
	return &USSDSession{
		client:  client,
		results: make(chan USSDResult, maxPendingUSSDResults+1),
	}
}

// The attached dialog closes events on teardown. Only this reader sends
// results, so it can leave the last slot available even for a stalled caller.
func (s *USSDSession) watchLowEvents(events <-chan imsussd.Message) {
	defer close(s.results)
	for msg := range events {
		if msg.Final {
			s.markClosed()
			s.results <- ussdResultFromMessage(msg)
			return
		}
		if len(s.results) < maxPendingUSSDResults {
			s.results <- ussdResultFromMessage(msg)
		} else {
			s.client.logger.Debug("dropping USSD result")
		}
	}
	s.markClosed()
	s.results <- USSDResult{Closed: true, ReceivedAt: time.Now()}
}

func (s *USSDSession) awaitResult(ctx context.Context) (USSDResult, error) {
	select {
	case result, ok := <-s.results:
		if !ok {
			return USSDResult{}, ErrUSSDClosed
		}
		return result, nil
	case <-ctx.Done():
		return USSDResult{}, ctx.Err()
	}
}

func (s *USSDSession) beginSend() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.busy {
		return ErrUSSDInProgress
	}
	if s.closed {
		return ErrUSSDClosed
	}
	if s.low != nil {
		return ErrUSSDAlreadyStarted
	}

	s.busy = true
	return nil
}

func (s *USSDSession) beginActive() (*imsussd.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.busy {
		return nil, ErrUSSDInProgress
	}
	if s.closed {
		return nil, ErrUSSDClosed
	}
	if s.low == nil {
		return nil, ErrUSSDNotStarted
	}

	s.busy = true
	return s.low, nil
}

func (s *USSDSession) beginClose() (*imsussd.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.busy {
		return nil, ErrUSSDInProgress
	}
	if s.closed {
		return nil, ErrUSSDClosed
	}

	s.busy = true
	return s.low, nil
}

func (s *USSDSession) finishOperation() {
	s.mu.Lock()
	s.busy = false
	s.mu.Unlock()
}

func (s *USSDSession) markClosed() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func ussdResultFromMessage(msg imsussd.Message) USSDResult {
	return USSDResult{
		Message:    msg,
		HasMessage: hasUSSDMessage(msg),
		Closed:     msg.Final,
		ReceivedAt: time.Now(),
	}
}

func hasUSSDMessage(msg imsussd.Message) bool {
	return strings.TrimSpace(msg.Text) != "" ||
		strings.TrimSpace(msg.Language) != "" ||
		msg.ErrorCode != 0 ||
		msg.Request ||
		msg.Notify ||
		msg.Final
}
