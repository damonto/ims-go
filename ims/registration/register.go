package registration

import (
	"context"
	"errors"
	"fmt"

	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/sip"
)

func (s *Registrar) Register(ctx context.Context) (retErr error) {
	defer func() {
		if retErr != nil {
			s.reportRegisterRetryAfter(retErr)
			retErr = fmt.Errorf("registering IMS: %w", retErr)
		}
	}()

	s.reportRegisterStage(StageRegistrationSlot)
	s.logger.Info("waiting for IMS registration slot", "public_identity", s.State().PublicIdentity)
	release, err := s.beginRegistration(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if !s.isRegistered() {
			s.releaseRegistrationOwnership()
		}
		release()
	}()

	s.logger.Info("registering IMS", "public_identity", s.State().PublicIdentity)
	challengeMsg, err := s.awaitRegisterChallenge(ctx)
	if err != nil {
		return err
	}
	challenge, err := s.applyRegisterChallenge(challengeMsg)
	if err != nil {
		if !errors.Is(err, errSecurityAgreementInvalid) {
			return err
		}
		s.logger.Info("retrying initial IMS registration after invalid Security-Server", "err", err)
		s.resetRegisterTransaction()
		challengeMsg, err = s.awaitRegisterChallenge(ctx)
		if err != nil {
			return err
		}
		challenge, err = s.applyRegisterChallenge(challengeMsg)
		if err != nil {
			return err
		}
	}
	var initialAuth *security.Authorization
	resynchronized := false
	for {
		initialAuth, err = s.initialRegisterAuthorization(ctx, challenge)
		if err == nil {
			break
		}
		resp, err := s.exchangeAKAFailure(ctx, challenge, s.currentAuthorizationHeaderName(), s.CurrentFlow(), err)
		if err != nil {
			return err
		}
		if resynchronized {
			return errors.New("repeated AKA synchronization failure")
		}
		challenge, err = s.applyRegisterChallenge(resp)
		if err != nil {
			return err
		}
		resynchronized = true
	}
	if err := s.completeRegistration(ctx, challenge, initialAuth); err != nil {
		return err
	}
	state := s.State()
	s.logger.Info("IMS registration established", "public_identity", state.PublicIdentity, "register_expires", state.RegisterExpires, "service_routes", len(state.ServiceRoutes))
	return nil
}

func (s *Registrar) reportRegisterStage(stage RegisterStage) {
	if s.cfg.OnRegisterStage != nil {
		s.cfg.OnRegisterStage(stage)
	}
}

func (s *Registrar) Establish(ctx context.Context) error {
	return s.Register(ctx)
}

func (s *Registrar) beginRegistration(ctx context.Context) (func(), error) {
	return s.group.beginRegistrationForFlowUntil(
		ctx,
		s.cfg.RegistrationID,
		s.cfg.RegistrationPreference,
		s.registrationMaintenanceStop,
	)
}

func (s *Registrar) awaitRegisterChallenge(ctx context.Context) (sip.Message, error) {
	s.reportRegisterStage(StageRegisterChallenge)
	adjustedExpires := false
	natPortsAdjusted := false
	for {
		resp, err := s.sess.Exchange(ctx, s.buildRegister(nil, nil))
		if err != nil {
			if registrationTimeoutRequiresInitial(err) {
				return sip.Message{}, initialRegistrationRequiredAfterError(err)
			}
			return sip.Message{}, err
		}
		if resp.StatusCode() == sipStatusIntervalTooBrief {
			if err := s.adjustRegisterExpiresFrom423(resp, &adjustedExpires); err != nil {
				return sip.Message{}, err
			}
			continue
		}
		if initialNATPortCollisionResponse(resp) {
			if natPortsAdjusted {
				return sip.Message{}, errors.New("repeated incompatible network address response")
			}
			s.rotateInitialNATProtectedPorts()
			natPortsAdjusted = true
			continue
		}
		if !registerAuthChallengeStatus(resp.StatusCode()) {
			if resp.StatusCode() == sipStatusUseProxy {
				return sip.Message{}, pcscfReselectionRequiredError(resp)
			}
			if initialRegistrationRetryResponse(resp) {
				return sip.Message{}, initialRegistrationRequiredError(resp)
			}
			return sip.Message{}, fmt.Errorf("expected authentication challenge, got %d", resp.StatusCode())
		}
		return resp, nil
	}
}

func (s *Registrar) completeRegistration(ctx context.Context, challenge security.Challenge, initialAuth *security.Authorization) error {
	adjustedExpires := false
	rechallenged := false
	resynchronized := false
	auth := initialAuth
	var pendingSecurity *registerSecurity
	secureTransportStale := false
	committedSecurity := false
	defer func() {
		if !committedSecurity {
			if err := pendingSecurity.close(); err != nil {
				s.logger.Warn("closing pending IMS security failed", "err", err)
			}
		}
	}()
	for {
		if auth == nil {
			var err error
			auth, err = s.initialRegisterAuthorization(ctx, challenge)
			if err != nil {
				resp, err := s.exchangeAKAFailure(ctx, challenge, s.currentAuthorizationHeaderName(), s.CurrentFlow(), err)
				if err != nil {
					return err
				}
				if resynchronized {
					return errors.New("repeated AKA synchronization failure")
				}
				nextChallenge, err := s.applyRegisterChallenge(resp)
				if err != nil {
					return err
				}
				challenge = nextChallenge
				resynchronized = true
				rechallenged = true
				auth = nil
				continue
			}
		}
		if pendingSecurity == nil || secureTransportStale {
			if err := pendingSecurity.close(); err != nil {
				return fmt.Errorf("closing stale IMS security: %w", err)
			}
			if s.currentSecurityVerify() != nil {
				s.reportRegisterStage(StageIPSec)
			}
			nextSecurity, err := s.openRegisterSecurity(ctx)
			if err != nil {
				return err
			}
			pendingSecurity = nextSecurity
			secureTransportStale = false
		}
		s.reportRegisterStage(StageRegisterFinal)
		resp, err := s.exchangeProtectedRegister(ctx, pendingSecurity, auth)
		if err != nil {
			if registrationTimeoutRequiresInitial(err) {
				return initialRegistrationRequiredAfterError(err)
			}
			return err
		}
		if resp.StatusCode() == sipStatusIntervalTooBrief {
			if err := s.adjustRegisterExpiresFrom423(resp, &adjustedExpires); err != nil {
				return err
			}
			rechallenged = false
			auth = nil
			continue
		}
		if registerAuthChallengeStatus(resp.StatusCode()) {
			if rechallenged {
				return errors.New("repeated authentication challenge")
			}
			nextChallenge, err := s.applyRegisterChallenge(resp)
			if err != nil {
				return err
			}
			challenge = nextChallenge
			rechallenged = true
			secureTransportStale = s.currentSecurityVerify() != nil
			auth = nil
			continue
		}
		if resp.StatusCode() != sipStatusOK {
			if resp.StatusCode() == sipStatusUseProxy {
				return pcscfReselectionRequiredError(resp)
			}
			if initialRegistrationRetryResponse(resp) {
				return initialRegistrationRequiredError(resp)
			}
			return fmt.Errorf("expected 200, got %w", sip.NewResponseError(resp))
		}
		if err := s.verifyAuthenticationInfo(resp, auth); err != nil {
			return err
		}
		singleRegistration, err := s.validateRegisterSuccess(resp)
		if err != nil {
			return err
		}
		if err := s.commitRegisterSecurity(pendingSecurity); err != nil {
			return err
		}
		s.applyRegisterCapability(singleRegistration)
		s.applyRegisterSuccess(resp)
		committedSecurity = true
		return nil
	}
}
