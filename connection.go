package ims

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/damonto/ims-go/ims/registration"
	imssession "github.com/damonto/ims-go/ims/session"
	imssms "github.com/damonto/ims-go/ims/sms"
	imsussd "github.com/damonto/ims-go/ims/ussd"
	imsvoice "github.com/damonto/ims-go/ims/voice"
	swutunnel "github.com/damonto/ims-go/swu/tunnel"
	"github.com/damonto/ims-go/wfcsetup"
)

type connectionScope struct {
	done chan struct{}
	once sync.Once
}

type activeConn struct {
	progressAttempt uint64 // Owned by the connection runner after publication.
	scope           *connectionScope
	access          accessSession
	tunnel          *swutunnel.Session
	ims             imsStack // Protected by clientState.mu after publication.
}

type imsStack struct {
	sip   *imssession.Stack
	reg   *registration.Registrar
	sms   *imssms.Endpoint
	ussd  *imsussd.Endpoint
	voice *imsvoice.Endpoint
}

const (
	defaultCloseTimeout             = 5 * time.Second
	defaultReconnectDelay           = 3 * time.Second
	defaultReconnectMaxDelay        = time.Minute
	defaultIMSRegistrationRetryBase = 120 * time.Second
	defaultIMSRegistrationRetryMax  = 300 * time.Second
	reconnectAttemptTimeout         = 30 * time.Second
	initialConnectTimeout           = 2 * time.Minute
)

func newConnectionScope() *connectionScope {
	return &connectionScope{done: make(chan struct{})}
}

func (r *connectionScope) stop() {
	r.once.Do(func() {
		close(r.done)
	})
}

func (r *connectionScope) stopped() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

func (r *connectionScope) context() (context.Context, context.CancelFunc) {
	return contextWithStop(context.Background(), r.done)
}

func contextWithStop(parent context.Context, stop <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-stop:
			cancel()
		case <-done:
		}
	}()
	return ctx, func() {
		once.Do(func() {
			close(done)
			cancel()
		})
	}
}

func (s *clientState) context(parent context.Context) (context.Context, context.CancelFunc) {
	return contextWithStop(parent, s.done)
}

// Connect loads the SIM and registers with IMS. The context bounds setup only.
// Once connected, the client maintains the registration until Close or a
// terminal failure. Overlapping connection attempts are rejected.
func (c *Client) Connect(ctx context.Context) error {
	return c.connect(ctx, wfcsetup.PurposeActivation)
}

// ConnectAfterWFCActivation rechecks the carrier entitlement after a successful
// activation websheet callback before connecting to IMS.
func (c *Client) ConnectAfterWFCActivation(ctx context.Context) error {
	return c.connect(ctx, wfcsetup.PurposeActivationRecheck)
}

func (c *Client) connect(ctx context.Context, purpose wfcsetup.Purpose) error {
	done, ok := c.reserveCloseTask()
	if !ok {
		return fmt.Errorf("connecting client: %w", ErrClientClosed)
	}

	c.logger.Info("connecting client")
	active, err := c.connectOnce(ctx, false, purpose)
	if err != nil {
		done()
		return err
	}

	stack := c.state.imsSnapshot(active)
	if stack.sip == nil {
		done()
		return c.state.connectionError(ErrClientNotConnected)
	}
	progressAttempt := active.progressAttempt
	runDone := c.startConnectionRunner(active, done)
	if err := stack.sip.WaitStarted(ctx); err != nil {
		wrapped := fmt.Errorf("connecting client: waiting for IMS session start: %w", err)
		c.finishConnectionProgress(progressAttempt, wrapped)
		wrapped = errors.Join(wrapped, c.cancelConnectStart(active, runDone))
		c.emitConnectFailure(ctx, wrapped)
		return wrapped
	}
	c.finishConnectionProgress(progressAttempt, nil)
	return nil
}

// Tunnel returns the current VoWiFi tunnel information, or a zero value
// if there is no active tunnel.
func (c *Client) Tunnel() swutunnel.Info {
	active, err := c.state.currentActive()
	if err != nil || active.tunnel == nil {
		return swutunnel.Info{}
	}
	return active.tunnel.Info()
}

func (c *Client) reserveCloseTask() (func(), bool) {
	return c.state.reserveCloseTask()
}

func (c *Client) emitConnectFailure(ctx context.Context, err error) {
	if err == nil || ctx.Err() != nil || c.state.isClosed() {
		return
	}
	c.emitStatusError(StatusFailed, err)
}

func (c *Client) cancelConnectStart(active *activeConn, runDone <-chan struct{}) error {
	if active == nil || active.scope == nil {
		return nil
	}
	active.scope.stop()
	if !c.detachActive(active) {
		return nil
	}
	defer c.state.finishAccessClose()

	closeCtx, cancel := context.WithTimeout(context.Background(), defaultCloseTimeout)
	defer cancel()
	if runDone != nil {
		select {
		case <-runDone:
		case <-closeCtx.Done():
		}
	}
	return c.closeActive(active)
}

func (c *Client) detachActive(active *activeConn) bool {
	if !c.state.detachActive(active) {
		return false
	}
	c.notifyRegistrationChange()
	return true
}
