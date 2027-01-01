package registration

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/sip"
)

func (s *Registrar) beginDeregistration(ctx context.Context) (func(), bool, error) {
	if s.cfg.RegistrationGroup != nil {
		return s.group.beginDeregistrationForFlow(ctx, s.cfg.RegistrationID, s.cfg.RegistrationPreference)
	}
	release, err := s.group.BeginRegistration(ctx, s.cfg.RegistrationPreference)
	return release, true, err
}

func (s *Registrar) Deregister(ctx context.Context) error {
	return s.deregister(ctx, secureCleanupReset)
}

// DeregisterForShutdown removes the registration without requiring the original
// unprotected transport to remain usable. The caller must still call Close,
// including when deregistration fails.
func (s *Registrar) DeregisterForShutdown(ctx context.Context) error {
	return s.deregister(ctx, secureCleanupShutdown)
}

func (s *Registrar) deregister(ctx context.Context, mode secureCleanupMode) (retErr error) {
	defer func() {
		if retErr != nil {
			retErr = fmt.Errorf("deregistering IMS: %w", retErr)
		}
	}()

	release, ownsRegistration, err := s.beginDeregistration(ctx)
	if err != nil {
		return err
	}
	defer release()
	return s.deregisterCurrent(ctx, ownsRegistration, mode)
}

func (s *Registrar) deregisterCurrent(ctx context.Context, ownsRegistration bool, mode secureCleanupMode) error {
	s.mu.Lock()
	expiresAt := s.binding.expiresAt
	s.mu.Unlock()
	if expiresAt.IsZero() {
		return nil
	}
	// Expiry leaves the flow available for a retry. Explicit deregistration
	// still releases it, but there is no binding left to remove on the wire.
	if !time.Now().Before(expiresAt) {
		return s.clearRegistrationState(mode)
	}
	if !ownsRegistration {
		if err := s.clearRegistrationState(mode); err != nil {
			return fmt.Errorf("deleting replaced registration state: %w", err)
		}
		s.logger.Info("IMS registration already replaced by preferred flow")
		return nil
	}
	verify := s.currentSecurityVerify()
	challenge := s.currentAuthChallenge()
	challenged := false
	for range 2 {
		req, err := s.buildDeregisterMessage(ctx, verify, challenge)
		if err != nil {
			return err
		}
		resp, err := s.sess.Exchange(ctx, req)
		if err != nil {
			return err
		}
		done, err := s.handleDeregisterResponse(resp, &challenged, &challenge)
		if err != nil {
			return err
		}
		if done {
			if err := s.clearRegistrationState(mode); err != nil {
				return fmt.Errorf("deleting registration security state: %w", err)
			}
			s.logger.Info("IMS deregistered")
			return nil
		}
	}
	return errors.New("exhausted retries")
}

func (s *Registrar) retireSingleRegistration() {
	s.mu.Lock()
	if s.closed || s.registrationReplacementPending {
		s.mu.Unlock()
		return
	}
	s.registrationReplacementPending = true
	s.stopRegistrationMaintenanceLocked()
	done := s.done
	replacementDone := s.registrationReplacementDone
	// There is no dedicated protocol timer for a missing replacement NOTIFY.
	// Timer F provides a bounded watchdog consistent with other non-INVITE
	// registration transactions on this connection.
	timeout := s.sess.TransactionTimers().TF
	s.replacementWG.Go(func() {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-timer.C:
			if !s.finishRegistrationReplacement() {
				return
			}
			s.logger.Warn("network replacement notification timed out; retiring IMS flow locally")
			s.registrationCommitMu.Lock()
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				s.registrationCommitMu.Unlock()
				return
			}
			err := s.clearRegistrationState(secureCleanupReset)
			s.registrationCommitMu.Unlock()
			if err != nil {
				s.logger.Error("deleting replaced IMS registration security state", "err", err)
			}
			s.publishRegistrationEvent(ErrRegistrationReplaced)
		case <-replacementDone:
		case <-done:
		}
	})
	s.mu.Unlock()

	s.logger.Info("IMS registration replaced; waiting for network deregistration", "timeout", timeout)
}

func (s *Registrar) stopRegistrationMaintenance() {
	s.mu.Lock()
	s.stopRegistrationMaintenanceLocked()
	s.mu.Unlock()
}

func (s *Registrar) stopRegistrationMaintenanceLocked() {
	if s.registrationMaintenanceStopped {
		return
	}
	s.registrationMaintenanceStopped = true
	close(s.registrationMaintenanceStop)
	for _, cancel := range s.maintenanceCancels {
		cancel(errRegistrationStopped)
	}
}

func (s *Registrar) finishRegistrationReplacement() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.registrationReplacementPending || s.registrationReplacementFinished {
		return false
	}
	s.registrationReplacementFinished = true
	close(s.registrationReplacementDone)
	return true
}

func (s *Registrar) registrationReplacementActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.registrationReplacementPending
}

func (s *Registrar) buildDeregisterMessage(ctx context.Context, verify *security.Param, challenge security.Challenge) (sip.Message, error) {
	auth, err := s.buildRegisterAuthorization(ctx, challenge)
	if err != nil {
		return sip.Message{}, err
	}
	return s.buildDeregister(auth, verify), nil
}

func (s *Registrar) handleDeregisterResponse(resp sip.Message, challenged *bool, challenge *security.Challenge) (bool, error) {
	switch resp.StatusCode() {
	case sipStatusOK:
		return true, nil
	case sipStatusUnauthorized, sipStatusProxyAuthenticationRequired:
		if *challenged {
			return false, errors.New("repeated authentication challenge")
		}
		parsed, err := selectRegisterChallengeForResponse(resp)
		if err != nil {
			return false, err
		}
		s.storeAuthChallenge(parsed.challenge, parsed.authorizationHeader)
		*challenge = parsed.challenge
		*challenged = true
		return false, nil
	default:
		return false, fmt.Errorf("unexpected response: %w", sip.NewResponseError(resp))
	}
}
