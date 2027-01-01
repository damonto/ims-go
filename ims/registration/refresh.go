package registration

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
	"github.com/damonto/ims-go/ipsec"
)

func (s *Registrar) reauthenticateRefresh(ctx context.Context, challengeResp sip.Message, proposedFlow Flow) (retErr error) {
	currentFlow := s.CurrentFlow()
	var requiredMode ipsec.Mode
	if currentFlow.SecurityVerify != nil {
		requiredMode = ipsec.Mode(currentFlow.SecurityVerify.Mod)
	}
	parsed, err := parseRegisterChallenge(challengeResp, proposedFlow.SecurityClients, requiredMode)
	if err != nil {
		return err
	}
	challenge := parsed.challenge
	verify := parsed.verify
	if err := validateReauthenticationSecurityServer(currentFlow, verify); err != nil {
		return err
	}
	raw := parsed.rawSecurityServer
	authorizationHeader := parsed.authorizationHeader
	var auth *security.Authorization
	var ck, ik []byte
	var password string
	resynchronized := false
	for {
		auth, ck, ik, password, err = s.calculateRegisterAuthorization(ctx, challenge, 1)
		if err == nil {
			break
		}
		resp, err := s.exchangeAKAFailure(ctx, challenge, authorizationHeader, proposedFlow, err)
		if err != nil {
			return err
		}
		if resynchronized {
			return errors.New("repeated AKA synchronization failure")
		}
		parsed, err = parseRegisterChallenge(resp, proposedFlow.SecurityClients, requiredMode)
		if err != nil {
			return err
		}
		challenge = parsed.challenge
		verify = parsed.verify
		if err := validateReauthenticationSecurityServer(currentFlow, verify); err != nil {
			return err
		}
		raw = parsed.rawSecurityServer
		authorizationHeader = parsed.authorizationHeader
		resynchronized = true
	}

	nextFlow := proposedFlow.clone()
	nextFlow.SecurityVerify = verify
	nextFlow.SecurityServerRaw = append([]string(nil), raw...)
	if parsed.publicContactHost != "" {
		nextFlow.ContactHost = parsed.publicContactHost
	}
	if verify == nil {
		nextFlow.MessagePort = nextFlow.RegisterPort
		req := s.buildRegisterForFlowWithAuthorizationHeader(auth, nil, nextFlow, authorizationHeader)
		resp, err := s.sess.Exchange(ctx, req)
		if err != nil {
			if registrationTimeoutRequiresInitial(err) {
				return fmt.Errorf("completing AKAv2 re-authentication: %w", initialRegistrationRequiredAfterError(err))
			}
			return fmt.Errorf("completing AKAv2 re-authentication: %w", err)
		}
		if resp.StatusCode() != sipStatusOK {
			return fmt.Errorf("expected 200 after AKAv2 re-authentication, got %w", registerResponseError(resp))
		}
		grant, err := s.checkRegisterResponse(resp, nextFlow)
		if err != nil {
			return err
		}
		s.registrationCommitMu.Lock()
		if channelClosed(s.registrationMaintenanceStop) {
			s.registrationCommitMu.Unlock()
			return errRegistrationStopped
		}
		s.commitReauthentication(challenge, authorizationHeader, nextFlow, nil, nil, password)
		s.applyRegisterSuccess(resp, grant)
		s.registrationCommitMu.Unlock()
		return nil
	}
	nextFlow.MessagePort = nextFlow.SecurityClient.PortS

	outbound, err := s.dialSecureTransport(ctx, verify, nextFlow, ck, ik)
	if err != nil {
		return err
	}
	outboundAttachment, err := s.sess.AddTransport(outbound)
	if err != nil {
		return errors.Join(fmt.Errorf("adding secure IMS transport: %w", err), outbound.Close())
	}
	cleanup := []session.Attachment{outboundAttachment}
	committed := false
	defer func() {
		if !committed {
			if err := closeAttachments(cleanup); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("closing uncommitted IMS security: %w", err))
			}
		}
	}()

	inboundTransports, inboundAttachments, err := s.startSecureServerTransportsWithKeys(ctx, verify, nextFlow, ck, ik)
	if err != nil {
		return err
	}
	if len(inboundTransports) == 0 {
		return errors.New("secure inbound transport is not configured")
	}
	cleanup = append(cleanup, inboundAttachments...)

	responseAttachments, err := s.startSecureResponseTransportsWithKeys(ctx, verify, nextFlow, outbound, inboundTransports, ck, ik)
	if err != nil {
		return err
	}
	cleanup = append(cleanup, responseAttachments...)

	req := s.buildRegisterForFlowWithAuthorizationHeader(auth, verify, nextFlow, authorizationHeader)
	responseTransports := reauthResponseTransports(outbound, inboundTransports)
	newTransports := append([]session.Transport{outbound}, inboundTransports...)
	newTransports = append(newTransports, attachmentTransports(responseAttachments)...)
	newTransports = uniqueSessionTransports(newTransports)
	inboundWatch, err := s.sess.WatchTransportsInboundExcept(req, newTransports...)
	if err != nil {
		return fmt.Errorf("watching new security associations: %w", err)
	}
	defer func() {
		if !committed {
			inboundWatch.Close()
		}
	}()
	resp, err := s.sess.ExchangeWithTransport(ctx, outbound, req, session.ExchangeOptions{
		AcceptResponseTransport: acceptResponseFrom(responseTransports),
		ResponseTransports:      responseTransports,
	})
	if err != nil {
		if registrationTimeoutRequiresInitial(err) {
			return fmt.Errorf("completing re-authentication: %w", initialRegistrationRequiredAfterError(err))
		}
		return fmt.Errorf("completing re-authentication: %w", err)
	}
	if resp.StatusCode() != sipStatusOK {
		return fmt.Errorf("expected 200 after re-authentication, got %w", registerResponseError(resp))
	}
	grant, err := s.checkRegisterResponse(resp, nextFlow)
	if err != nil {
		return err
	}
	s.registrationCommitMu.Lock()
	if channelClosed(s.registrationMaintenanceStop) {
		s.registrationCommitMu.Unlock()
		return errRegistrationStopped
	}
	oldExpiresAt := s.currentSecureAssociationExpiresAt()
	oldAttachment, err := s.sess.PromotePrimary(outbound)
	if err != nil {
		s.registrationCommitMu.Unlock()
		return fmt.Errorf("promoting secure IMS transport: %w", err)
	}
	oldServerAttachments := s.replaceSecureServerAttachments(inboundAttachments)
	oldResponseAttachments := s.replaceSecureResponseAttachments(responseAttachments)
	s.commitReauthentication(challenge, authorizationHeader, nextFlow, ck, ik, password)
	s.applyRegisterSuccess(resp, grant)
	s.registrationCommitMu.Unlock()
	committed = true
	s.closeOldSecurityAfterNewInbound(
		append(append(oldServerAttachments, oldResponseAttachments...), oldAttachment),
		oldExpiresAt,
		inboundWatch,
	)
	return nil
}

func (s *Registrar) Refresh(ctx context.Context) (retErr error) {
	defer func() {
		if retErr != nil {
			s.reportRegisterRetryAfter(retErr)
			retErr = fmt.Errorf("refreshing IMS registration: %w", retErr)
		}
	}()

	release, err := s.beginRegistration(ctx)
	if err != nil {
		return err
	}
	defer release()
	operationCtx, finishOperation, err := s.beginMaintenanceOperation(ctx)
	if err != nil {
		return err
	}
	defer func() {
		finishOperation()
		if errors.Is(context.Cause(operationCtx), errRegistrationStopped) && !hasJoinedErrors(retErr) {
			retErr = errRegistrationStopped
		}
	}()
	ctx = operationCtx

	flow := s.CurrentFlow()
	if flow.SecurityVerify != nil {
		flow.SecurityClient = reauthSecurityClient(flow.SecurityClient, *flow.SecurityVerify, flow.RegisterPort)
		flow.SecurityClients, err = reauthenticationSecurityClientCapabilities(flow.SecurityClient, ipsecAlgorithmsFromConfig(s.cfg))
		if err != nil {
			return err
		}
	}
	state := refreshRegisterState{flow: flow}
	for range 6 {
		req, auth, err := s.buildRefreshRegister(ctx, state.flow)
		if err != nil {
			resp, err := s.exchangeCurrentAKAFailure(ctx, err)
			if err != nil {
				return err
			}
			done, err := s.handleRefreshRegistration(ctx, resp, &state, nil)
			if err != nil {
				return err
			}
			if done {
				return nil
			}
			continue
		}
		resp, err := s.sess.Exchange(ctx, req)
		if err != nil {
			if registrationTimeoutRequiresInitial(err) {
				return initialRegistrationRequiredAfterError(err)
			}
			return err
		}
		done, err := s.handleRefreshRegistration(ctx, resp, &state, auth)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
	return errors.New("exhausted retries")
}

func hasJoinedErrors(err error) bool {
	type joinedError interface {
		error
		Unwrap() []error
	}
	_, ok := errors.AsType[joinedError](err)
	return ok
}

func (s *Registrar) subscriptionExpiration() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.regEvent.dialog.active {
		return time.Time{}
	}
	return s.regEvent.dialog.expiresAt
}

// TS 24.229 §5.1.1.4.1 allows the UE to retain the flow for a short 503
// and reregister after Retry-After if the reg-event subscription is still valid.
func (s *Registrar) maintainRegistration(ctx context.Context) error {
	for {
		err := s.Refresh(ctx)
		response, recovery := firstResponseRecovery(err)
		if recovery == nil || response.StatusCode != sipStatusServiceUnavailable ||
			recovery.delay <= 0 || recovery.delay > s.sess.TransactionTimers().TF ||
			hasJoinedErrors(err) || s.subscriptionExpiration().IsZero() {
			return err
		}
		timer := time.NewTimer(recovery.delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-s.registrationMaintenanceStop:
			timer.Stop()
			return errRegistrationStopped
		case err := <-s.registrationEvents:
			timer.Stop()
			return err
		case <-timer.C:
		}
		if !time.Now().Before(s.subscriptionExpiration()) {
			return initialRegistrationRequiredAfterError(errors.New("registration event subscription expired during Retry-After"))
		}
	}
}

func (s *Registrar) Maintain(ctx context.Context) error {
	registerTimer := time.NewTimer(s.refreshInterval())
	defer registerTimer.Stop()
	registerTimerC := registerTimer.C
	registerRefreshChanged := (<-chan struct{})(s.registerRefreshChanged)
	subscribeTimer := time.NewTimer(s.subscribeRefreshInterval())
	defer subscribeTimer.Stop()
	subscribeTimerC := subscribeTimer.C
	subscribeRefreshChanged := (<-chan struct{})(s.regEvent.refreshChanged)
	subscribeRefreshRequests := (<-chan struct{})(s.regEvent.refreshRequests)
	maintenanceStop := (<-chan struct{})(s.registrationMaintenanceStop)
	stopMaintenance := func() {
		maintenanceStop = nil
		registerTimerC = nil
		registerRefreshChanged = nil
		subscribeTimerC = nil
		subscribeRefreshChanged = nil
		subscribeRefreshRequests = nil
		stopTimer(registerTimer)
		stopTimer(subscribeTimer)
		s.logger.Info("IMS registration maintenance stopped")
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-maintenanceStop:
			stopMaintenance()
		case err := <-s.registrationEvents:
			return err
		case <-registerRefreshChanged:
			resetTimer(registerTimer, s.refreshInterval())
		case <-subscribeRefreshChanged:
			resetTimer(subscribeTimer, s.subscribeRefreshInterval())
		case <-subscribeRefreshRequests:
			if channelClosed(s.registrationMaintenanceStop) {
				stopMaintenance()
				continue
			}
			s.refreshSubscription(ctx, true)
			resetTimer(subscribeTimer, s.subscribeRefreshInterval())
		case <-registerTimerC:
			// A NOTIFY or a concurrent REGISTER can have changed the deadline
			// while the previous timer was ready.
			if next := s.refreshInterval(); next > 0 {
				registerTimer.Reset(next)
				continue
			}
			if err := s.maintainRegistration(ctx); err != nil {
				if hasJoinedErrors(err) {
					return err
				}
				if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
					return ctx.Err()
				}
				if errors.Is(err, errRegistrationStopped) {
					stopMaintenance()
					continue
				}
				return err
			}
			s.logger.Info("IMS registration refreshed", "next_refresh", s.refreshInterval())
		case <-subscribeTimerC:
			if channelClosed(s.registrationMaintenanceStop) {
				stopMaintenance()
				continue
			}
			s.refreshSubscription(ctx, false)
			subscribeTimer.Reset(s.subscribeRefreshInterval())
		}
	}
}
