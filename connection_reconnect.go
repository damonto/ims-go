package ims

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/damonto/ims-go/ims/registration"
	swutunnel "github.com/damonto/ims-go/swu/tunnel"
	"github.com/damonto/ims-go/wfcsetup"
)

func (c *Client) reconnect(cause error) (*activeConn, error) {
	progressAttempt := c.ConnectionProgress().Attempt
	reconnectID := c.state.nextReconnectID()
	if c.cfg.usesVoWiFi() {
		c.recordSWUBackoff(cause, time.Now())
	}
	if ConnectRetryBlocked(cause) {
		return nil, cause
	}

	backoff := newReconnectBackoff(c.cfg.ReconnectDelay, c.cfg.ReconnectMaxDelay)
	registrationBackoff := newReconnectBackoff(c.cfg.IMS.RegistrationRetryBase, c.cfg.IMS.RegistrationRetryMax)
	clientCtx, stopClientCtx := c.state.context(context.Background())
	defer stopClientCtx()
	replaced := errors.Is(cause, registration.ErrRegistrationReplaced)
	if replaced && c.cfg.IMS.RegistrationGroup != nil {
		c.waitConnectionProgress(progressAttempt, stageIMSSlot, 0)
		c.logger.Info("fallback IMS flow waiting for preferred registration release", "reconnect_id", reconnectID)
		if err := c.cfg.IMS.RegistrationGroup.WaitForRegistration(
			clientCtx,
			c.cfg.IMS.RegistrationID,
			c.cfg.IMS.RegistrationPreference,
		); err != nil {
			return nil, err
		}
		c.logger.Info("preferred IMS registration released; restoring fallback flow", "reconnect_id", reconnectID)
	}
	var initialDelay time.Duration
	if replaced {
		initialDelay = ConnectRetryAfter(cause)
	} else {
		initialDelay = c.reconnectDelay(cause, backoff, registrationBackoff)
	}
	if initialDelay > 0 {
		c.waitConnectionProgress(progressAttempt, stageRetryWait, initialDelay)
	}
	c.logger.Info("reconnect scheduled", "reconnect_id", reconnectID, "delay", initialDelay, "cause", cause)
	if err := sleepContext(clientCtx, initialDelay); err != nil {
		return nil, err
	}

	for attempt := 1; ; attempt++ {
		c.logger.Info("reconnect attempt started", "reconnect_id", reconnectID, "attempt", attempt)
		active, err := c.connectOnce(clientCtx, true, wfcsetup.PurposeActivation)
		if err == nil {
			c.logger.Info("reconnect attempt succeeded", "reconnect_id", reconnectID, "attempt", attempt)
			return active, nil
		}
		if clientCtx.Err() != nil {
			return nil, clientCtx.Err()
		}
		if ConnectRetryBlocked(err) {
			return nil, err
		}

		nextDelay := c.reconnectDelay(err, backoff, registrationBackoff)
		c.waitConnectionProgress(c.ConnectionProgress().Attempt, stageRetryWait, nextDelay)
		c.logger.Warn("reconnect attempt failed", "reconnect_id", reconnectID, "attempt", attempt, "err", err, "next_delay", nextDelay)
		if err := sleepContext(clientCtx, nextDelay); err != nil {
			return nil, err
		}
	}
}

// ConnectRetryBlocked reports whether the ePDG has rejected automatic retry for
// the current access selection, including when a replacement client is used.
func ConnectRetryBlocked(err error) bool {
	_, blocked := connectRetryPolicy(err)
	return blocked
}

func (c *Client) reconnectDelay(err error, backoff, registrationBackoff *reconnectBackoff) time.Duration {
	carrierDelay := ConnectRetryAfter(err)
	if c.cfg.usesVoWiFi() && (swutunnel.ReactivationRequested(err) || swutunnel.PCSCFReselectionRequested(err)) {
		return carrierDelay
	}
	if registration.InitialRegistrationRequired(err) {
		backoff = registrationBackoff
	}
	return max(backoff.Next(), carrierDelay)
}

// ConnectRetryAfter reports the carrier-directed wait after a connection error.
// A zero result leaves the retry schedule to the caller. A group of rejected
// REGISTERs can resume at the earliest available peer, subject to independent
// constraints such as a reg-event SUBSCRIBE delay.
func ConnectRetryAfter(err error) time.Duration {
	delay, _ := connectRetryPolicy(err)
	return delay
}

// Each joined branch can carry an independent carrier instruction. Evaluate
// each before combining them so error order cannot override a longer wait
// or a terminal rejection.
func connectRetryPolicy(err error) (delay time.Duration, blocked bool) {
	for current := err; current != nil; current = errors.Unwrap(current) {
		switch e := current.(type) {
		case *pcscfRetryError:
			// The earliest available address supersedes individual REGISTER waits.
			return max(delay, time.Until(e.until)), false
		case *retryDeadline:
			return max(delay, time.Until(e.until)), false
		case *wfcsetup.Error:
			delay = max(delay, e.Result.RetryAfter)
		case interface{ Unwrap() []error }:
			for _, child := range e.Unwrap() {
				childDelay, childBlocked := connectRetryPolicy(child)
				delay = max(delay, childDelay)
				blocked = blocked || childBlocked
			}
			return delay, blocked
		}
	}
	registerDelay, _ := registration.RetryAfterDelay(err)
	tunnelDelay, _ := swutunnel.BackoffDelay(err)
	delay = max(delay, registerDelay, tunnelDelay)
	if swutunnel.BackoffDeactivated(err) || errors.Is(err, errSWUBackoffDeactivated) {
		return delay, true
	}
	if !swutunnel.AccessRejected(err) {
		return delay, false
	}
	if errors.Is(err, swutunnel.ErrNoAPNSubscription) {
		// TS 24.302 §7.2.2.2 permits retrying the same PLMN/APN once
		// its explicit timer expires, including when the timer is zero.
		policy, ok := swutunnel.BackoffPolicyFor(err)
		return delay, !ok || policy.Scope != swutunnel.BackoffScopePLMNAPN
	}
	return delay, true
}

type reconnectBackoff struct {
	next time.Duration
	max  time.Duration
}

func newReconnectBackoff(first, maxDelay time.Duration) *reconnectBackoff {
	return &reconnectBackoff{next: first, max: maxDelay}
}

func (b *reconnectBackoff) Next() time.Duration {
	delay := b.next
	if delay <= 0 {
		return 0
	}
	next := delay * 2
	if next < delay || next > b.max {
		next = b.max
	}
	b.next = next
	return delay
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (r *connectionRunner) reconnectAfterIMSFailure(cause error) bool {
	runErr := fmt.Errorf("running IMS loop: %w", cause)
	r.active.scope.stop()
	if !r.client.detachActive(r.active) {
		return false
	}

	runErr = errors.Join(runErr, r.client.closeActive(r.active))
	if r.client.cfg.usesVoWiFi() {
		r.client.clearSWUPDNTypeRestrictionAfterDisconnect(cause)
	}

	if !r.client.state.startReconnectAfterAccessClose() {
		r.client.emitStatusError(StatusFailed, runErr)
		return false
	}
	if errors.Is(cause, registration.ErrRegistrationReplaced) {
		r.client.emitStatus(StatusReconnecting)
		r.client.logger.Info("parking fallback IMS flow after preferred registration succeeded")
	} else {
		r.client.emitStatusError(StatusReconnecting, runErr)
		r.client.logger.Info("reconnecting client", "cause", cause)
	}

	next, err := r.reconnect(runErr)
	r.client.state.finishReconnect()
	if err != nil {
		r.client.handleReconnectError(err)
		return false
	}

	r.active = next
	r.client.emitStatus(StatusRegistered)
	r.client.logger.Info("client reconnected")
	return true
}

func (c *Client) handleReconnectError(err error) {
	if ConnectRetryBlocked(err) {
		c.emitStatusError(StatusFailed, err)
	}
}
