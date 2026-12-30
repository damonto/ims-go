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
	if terminalReconnectError(cause) {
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
	initialDelay := time.Duration(0)
	if !replaced {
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
		if terminalReconnectError(err) {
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

func terminalReconnectError(err error) bool {
	return swutunnel.AccessRejected(err) || swutunnel.BackoffDeactivated(err) || errors.Is(err, errSWUBackoffDeactivated)
}

func (c *Client) reconnectDelay(err error, backoff, registrationBackoff *reconnectBackoff) time.Duration {
	useSWUBackoff := c.cfg.usesVoWiFi()
	if useSWUBackoff && (swutunnel.ReactivationRequested(err) || swutunnel.PCSCFReselectionRequested(err)) {
		return 0
	}
	if registration.InitialRegistrationRequired(err) {
		backoff = registrationBackoff
	}
	delay := max(backoff.Next(), reconnectRetryAfter(err))
	if tunnelBackoff, ok := swutunnel.BackoffDelay(err); useSWUBackoff && ok {
		delay = max(delay, tunnelBackoff)
	}
	return delay
}

// A full reconnect may rediscover any failed P-CSCF, so honor every attempt.
func reconnectRetryAfter(err error) time.Duration {
	joined, ok := errors.AsType[interface {
		error
		Unwrap() []error
	}](err)
	if !ok {
		if unavailable, ok := errors.AsType[*pcscfUnavailable](err); ok {
			return max(0, time.Until(unavailable.until))
		}
		delay, _ := registration.RetryAfterDelay(err)
		return delay
	}
	var delay time.Duration
	for _, cause := range joined.Unwrap() {
		delay = max(delay, reconnectRetryAfter(cause))
	}
	return delay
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
	if terminalReconnectError(err) {
		c.emitStatusError(StatusFailed, err)
	}
}
