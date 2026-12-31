package ims

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// ClientStatus identifies the most recently reported connection phase.
type ClientStatus string

const (
	StatusIdle           ClientStatus = "idle"
	StatusConnecting     ClientStatus = "connecting"
	StatusAuthenticating ClientStatus = "authenticating"
	StatusRegistered     ClientStatus = "registered"
	StatusReconnecting   ClientStatus = "reconnecting"
	StatusClosed         ClientStatus = "closed"
	StatusFailed         ClientStatus = "failed"
)

var (
	ErrClientClosed       = errors.New("client is closed")
	ErrClientConnecting   = errors.New("client is connecting")
	ErrClientReconnecting = errors.New("client is reconnecting")
	ErrClientFailed       = errors.New("client failed")
	ErrClientNotConnected = errors.New("client is not connected")
)

// ConnectionError captures the client state when a service was unavailable.
type ConnectionError struct {
	State ClientState
	Err   error
}

func (e *ConnectionError) Error() string {
	if e.State.Status == "" {
		return e.Err.Error()
	}
	return fmt.Sprintf("%s: status %s", e.Err, e.State.Status)
}

func (e *ConnectionError) Unwrap() error {
	return e.Err
}

func (e *ConnectionError) Is(target error) bool {
	if errors.Is(e.Err, target) {
		return true
	}
	return target == ErrClientNotConnected && clientUnavailableError(e.State) != nil
}

func (e *ConnectionError) Status() ClientStatus {
	return e.State.Status
}

func clientUnavailableError(state ClientState) error {
	if state.Active {
		return nil
	}
	if state.Closed || state.Status == StatusClosed {
		return ErrClientClosed
	}
	if state.Reconnecting || state.Status == StatusReconnecting {
		return ErrClientReconnecting
	}
	if state.Connecting || state.Status == StatusConnecting || state.Status == StatusAuthenticating {
		return ErrClientConnecting
	}
	if state.Status == StatusFailed {
		return ErrClientFailed
	}
	return ErrClientNotConnected
}

// ClientState is a point-in-time snapshot. Active indicates that an access
// connection exists, even while individual IMS services are being restored.
type ClientState struct {
	Status       ClientStatus
	TerminalID   string
	Active       bool
	Connecting   bool
	Reconnecting bool
	Closed       bool
	LastError    error
}

type clientState struct {
	wfcRefreshAt       time.Time
	wfcRefreshInterval time.Duration
	wfcRefreshRetries  int
	wfcRecheckRequired bool
	terminalID         string
	done               chan struct{}
	mu                 sync.Mutex
	status             ClientStatus
	lastErr            error
	progress           ConnectionProgress
	closed             bool
	connecting         bool
	closingAccess      bool
	reconnecting       bool
	active             *activeConn
	closeWG            sync.WaitGroup
	closeOnce          sync.Once
	closeErr           error // Published by closeOnce to all concurrent Close callers.
	swuBackoff         swuBackoffGate
	swuPDNTypes        swuPDNTypeRestrictionGate
	reconnectSeq       atomic.Uint64
}

// State returns the current connection state, including during initial SIM setup.
func (c *Client) State() ClientState {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	return c.state.snapshotLocked()
}

func (s *clientState) snapshotLocked() ClientState {
	status := s.status
	if status == "" {
		status = StatusIdle
	}
	return ClientState{
		Status:       status,
		TerminalID:   s.terminalID,
		Active:       s.active != nil,
		Connecting:   s.connecting,
		Reconnecting: s.reconnecting,
		Closed:       s.closed,
		LastError:    s.lastErr,
	}
}

func (s *clientState) transitionStatus(status ClientStatus, err error) ClientState {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case status != "":
		s.status = status
	case s.status == "":
		s.status = StatusIdle
	}
	if err != nil {
		s.lastErr = err
	}
	return s.snapshotLocked()
}

func (s *clientState) connectionError(err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connectionErrorLocked(err)
}

func (s *clientState) connectionErrorLocked(err error) error {
	state := s.snapshotLocked()
	if err == nil {
		err = clientUnavailableError(state)
	}
	return &ConnectionError{
		State: state,
		Err:   err,
	}
}

func (s *clientState) currentActive() (*activeConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		return nil, s.connectionErrorLocked(nil)
	}
	return s.active, nil
}

func (s *clientState) reserveConnect(internal bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClientClosed
	}
	if s.active != nil {
		return errors.New("already connected")
	}
	if s.connecting || s.closingAccess || (!internal && s.reconnecting) {
		return errors.New("connection in progress")
	}
	s.connecting = true
	return nil
}

func (s *clientState) finishConnectAttempt() {
	s.mu.Lock()
	s.connecting = false
	s.mu.Unlock()
}

func (s *clientState) commitActive(active *activeConn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("client closed during setup")
	}
	if s.active != nil {
		return errors.New("already connected")
	}
	s.active = active
	s.connecting = false
	return nil
}

func (s *clientState) reserveCloseTask() (func(), bool) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, false
	}
	s.closeWG.Add(1)
	s.mu.Unlock()
	return func() {
		s.closeWG.Done()
	}, true
}

func (s *clientState) detachActive(active *activeConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active != active {
		return false
	}
	s.active = nil
	// Hold the connect reservation while the detached access is closing.
	s.closingAccess = true
	return true
}

func (s *clientState) finishAccessClose() {
	s.mu.Lock()
	s.closingAccess = false
	s.mu.Unlock()
}

func (s *clientState) isClosed() bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	return closed
}

func (s *clientState) startReconnectAfterAccessClose() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closingAccess = false
	if s.closed || s.reconnecting {
		return false
	}
	s.reconnecting = true
	return true
}

func (s *clientState) finishReconnect() {
	s.mu.Lock()
	s.reconnecting = false
	s.mu.Unlock()
}

func (s *clientState) beginClose() (*activeConn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, false
	}
	s.closed = true
	s.connecting = false
	s.reconnecting = false
	active := s.active
	s.active = nil
	close(s.done)
	return active, true
}

func (s *clientState) waitCloseTasks(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		s.closeWG.Wait()
		close(done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func (s *clientState) doClose(fn func() error) error {
	s.closeOnce.Do(func() {
		s.closeErr = fn()
	})
	return s.closeErr
}

func (s *clientState) nextReconnectID() uint64 {
	return s.reconnectSeq.Add(1)
}

func (s *clientState) imsSnapshot(active *activeConn) imsStack {
	s.mu.Lock()
	defer s.mu.Unlock()
	return active.ims
}

func (s *clientState) detachIMS(active *activeConn) imsStack {
	s.mu.Lock()
	defer s.mu.Unlock()
	stack := active.ims
	active.ims = imsStack{}
	// Resource cleanup can publish callbacks, so the caller closes this copy
	// only after releasing the client state lock.
	return stack
}

func (s *clientState) restoreIMS(active *activeConn, ims imsStack, access accessSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("connecting client: %w", ErrClientClosed)
	}
	if s.active != active {
		return errors.New("active connection changed")
	}
	active.ims = ims
	if access != nil {
		active.access = access
	}
	return nil
}

func (c *Client) withStateLock(fn func(*clientState)) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	fn(&c.state)
}

func currentIMSEndpoint[T any](c *Client, pick func(imsStack) *T) (*T, error) {
	active, err := c.state.currentActive()
	if err != nil {
		return nil, err
	}
	if active.tunnel != nil {
		if _, err := active.tunnel.ReadyInfo(); err != nil {
			return nil, c.state.connectionError(fmt.Errorf("%w: tunnel not ready: %w", ErrClientNotConnected, err))
		}
	}
	service := pick(c.state.imsSnapshot(active))
	if service == nil {
		return nil, c.state.connectionError(ErrClientNotConnected)
	}
	return service, nil
}
