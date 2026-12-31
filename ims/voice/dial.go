package voice

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
)

var errInviteCleanupContinues = errors.New("cancelled INVITE cleanup continues")

type inviteExchangeResult struct {
	resp sip.Message
	err  error
}

func (s *Endpoint) Dial(ctx context.Context, req DialRequest) (*Call, error) {
	start, err := s.newOutgoingInvite(req)
	if err != nil {
		return nil, err
	}

	call := s.newOutgoingCall(req, start)
	if err := s.storeCall(call); err != nil {
		return nil, err
	}
	if err := call.prepareMedia(ctx); err != nil {
		s.removeCall(start.callID)
		call.setState(CallStateFailed, err.Error())
		return nil, err
	}
	s.emit(CallEvent{Call: call, CallID: start.callID, State: CallStateDialing, At: time.Now()})

	invite := start.invite
	resp, err := s.exchangeCallInvite(ctx, call, invite)
	if err != nil {
		call.stopRingbackTimer()
		closeErr := call.closeMedia()
		if errors.Is(err, errInviteCleanupContinues) {
			return nil, errors.Join(errors.New("dialing call: cancelled"), closeErr)
		}
		if call.State() == CallStateEnding {
			call.finish(CallStateEnded, "cancelled")
			return nil, errors.Join(errors.New("dialing call: cancelled"), closeErr)
		}
		s.removeCall(start.callID)
		call.setState(CallStateFailed, err.Error())
		return nil, errors.Join(fmt.Errorf("dialing call: %w", err), closeErr)
	}
	lastMinSE := 0
	for resp.StatusCode() == sipStatusSessionIntervalTooSmall && s.cfg.SessionTimer {
		minSE, ok := parseMinSessionSeconds(resp.Header("Min-SE"))
		if !ok {
			call.stopRingbackTimer()
			closeErr := call.closeMedia()
			s.removeCall(start.callID)
			call.setState(CallStateFailed, fmt.Sprintf("session timer retry: invalid Min-SE %q", resp.Header("Min-SE")))
			return nil, errors.Join(fmt.Errorf("dialing call: session timer retry: invalid Min-SE %q", resp.Header("Min-SE")), closeErr)
		}
		if minSE <= lastMinSE {
			break
		}
		lastMinSE = minSE
		resp, err = s.retryInviteWithMinSE(ctx, call, invite, resp)
		if err != nil {
			call.stopRingbackTimer()
			closeErr := call.closeMedia()
			if errors.Is(err, errInviteCleanupContinues) {
				return nil, errors.Join(errors.New("dialing call: cancelled"), closeErr)
			}
			if call.State() == CallStateEnding {
				call.finish(CallStateEnded, "cancelled")
				return nil, errors.Join(errors.New("dialing call: cancelled"), closeErr)
			}
			s.removeCall(start.callID)
			call.setState(CallStateFailed, err.Error())
			return nil, errors.Join(fmt.Errorf("dialing call: %w", err), closeErr)
		}
		invite = call.inviteRequest
	}
	call.stopRingbackTimer()
	if resp.StatusCode() < sipStatusOK || resp.StatusCode() >= sipStatusMultipleChoices {
		if call.State() == CallStateEnding {
			call.finish(CallStateEnded, "cancelled")
			return nil, errors.New("dialing call: cancelled")
		}
		closeErr := call.closeMedia()
		s.removeCall(start.callID)
		err := fmt.Errorf("dialing call: expected 2xx, got %w", sip.NewResponseError(resp))
		call.setState(CallStateFailed, err.Error())
		return nil, errors.Join(err, closeErr)
	}
	if call.State() == CallStateEnding {
		if err := call.releaseCancelledInvite2xx(); err != nil {
			call.finish(CallStateFailed, err.Error())
			return nil, fmt.Errorf("dialing call: %w", err)
		}
		call.finish(CallStateEnded, "cancelled")
		return nil, errors.New("dialing call: cancelled")
	}
	answer, answerMedia, answerErr := call.negotiateFinalResponse(resp)
	// Even an unusable answer creates a confirmed dialog (RFC 3261
	// section 13.2.2.4). ACK its own branch before releasing it with BYE.
	call.mu.Lock()
	if answerErr == nil {
		call.media = answerMedia
	}
	call.earlyDialogs = nil
	ack := call.inviteACK
	call.mu.Unlock()
	dialogErr := call.refreshDialogRegistration()
	if answerErr != nil || dialogErr != nil {
		err := errors.Join(answerErr, dialogErr)
		ackCtx, cancel := s.timeoutContext(callReleaseTimeout)
		defer cancel()
		if ackErr := s.sess.Send(ackCtx, ack); ackErr != nil {
			err = errors.Join(err, ackErr)
			return nil, errors.Join(fmt.Errorf("dialing call: %w", err), call.finishError(CallStateFailed, err.Error()))
		}
		reason := reasonMediaBearerReleased
		if answerErr != nil {
			reason = `SIP;cause=488;text="Not Acceptable Here"`
		}
		return nil, fmt.Errorf("dialing call: %w", call.releaseAcknowledgedInviteFailure(err, reason))
	}
	if err := s.sess.Send(ctx, ack); err != nil {
		call.finish(CallStateFailed, err.Error())
		return nil, fmt.Errorf("dialing call: %w", err)
	}
	if s.cfg.Preconditions && answer.Preconditions && call.confirmedQoSStatus(answerMedia) != qosStatusSendRecv {
		err := errors.New("dialing call: media resources for final response are not confirmed")
		err = call.releaseAcknowledgedInviteFailure(err, reasonMediaBearerReleased)
		return nil, err
	}

	if err := call.openMedia(ctx); err != nil {
		err = call.releaseAcknowledgedInviteFailure(err, reasonMediaBearerReleased)
		return nil, fmt.Errorf("dialing call: %w", err)
	}
	call.startMediaInactivityWatch()
	if err := call.applySessionTimerUACResponse(resp, true); err != nil {
		err = call.releaseAcknowledgedInviteFailure(err, reasonMediaBearerReleased)
		return nil, fmt.Errorf("dialing call: %w", err)
	}
	if err := call.establishMedia(CallStateConfirmed); err != nil {
		return nil, fmt.Errorf("dialing call: %w", call.releaseAcknowledgedInviteFailure(err, reasonMediaBearerReleased))
	}
	return call, nil
}

func (s *Endpoint) exchangeCallInvite(ctx context.Context, call *Call, invite sip.Message) (sip.Message, error) {
	if err := ctx.Err(); err != nil {
		return sip.Message{}, err
	}

	// The SIP transaction must survive a caller deadline after CANCEL so it can
	// consume the final INVITE response and ACK a racing 2xx. Caller values are
	// still useful for logging and tracing, so only cancellation is detached.
	exchangeCtx, cancelExchange := context.WithCancel(context.WithoutCancel(ctx))
	call.mu.Lock()
	call.inviteCancel = cancelExchange
	call.mu.Unlock()

	var timedOut atomic.Bool
	stopTimer := s.startMOCallRequestTimer(func() {
		timedOut.Store(true)
		cancelExchange()
	})
	finishExchange := func() {
		stopTimer()
		call.mu.Lock()
		call.inviteCancel = nil
		call.mu.Unlock()
		cancelExchange()
	}

	resultCh := make(chan inviteExchangeResult, 1)
	go func() {
		resp, err := s.sess.ExchangeWithOptions(exchangeCtx, invite, session.ExchangeOptions{
			OnInviteAccepted: call.acceptInviteDialog,
			OnProvisional: func(sip.Message) {
				stopTimer()
			},
		})
		resultCh <- inviteExchangeResult{resp: resp, err: err}
	}()

	select {
	case result := <-resultCh:
		finishExchange()
		if result.err != nil && timedOut.Load() {
			return sip.Message{}, errors.New("waiting for first provisional INVITE response: timeout")
		}
		return result.resp, result.err
	case <-ctx.Done():
		call.mu.Lock()
		cancelled := call.state == CallStateEnding
		call.mu.Unlock()
		if !cancelled {
			cancelExchange()
			result := <-resultCh
			finishExchange()
			if result.err != nil && timedOut.Load() {
				return sip.Message{}, errors.New("waiting for first provisional INVITE response: timeout")
			}
			return sip.Message{}, ctx.Err()
		}

		cleanup := func(done <-chan struct{}) {
			select {
			case result := <-resultCh:
				finishExchange()
				call.completeCancelledInvite(result)
			case <-done:
				cancelExchange()
				<-resultCh
				finishExchange()
			}
		}
		if !s.startBackgroundTask(cleanup) {
			cancelExchange()
			<-resultCh
			finishExchange()
		}
		return sip.Message{}, errInviteCleanupContinues
	}
}

func (c *Call) completeCancelledInvite(result inviteExchangeResult) {
	if result.err == nil && result.resp.StatusCode() >= sipStatusOK && result.resp.StatusCode() < sipStatusMultipleChoices {
		if err := c.releaseCancelledInvite2xx(); err != nil {
			c.endpoint.emitError(fmt.Errorf("cleaning up cancelled INVITE: %w", err))
			c.finish(CallStateFailed, err.Error())
			return
		}
	}
	c.finish(CallStateEnded, "cancelled")
}

func (s *Endpoint) startMOCallRequestTimer(cancel func()) func() {
	if s.cfg.MOCallRequestTimeout <= 0 {
		return func() {}
	}

	timer := time.NewTimer(s.cfg.MOCallRequestTimeout)
	var once sync.Once
	done := make(chan struct{})
	go func() {
		select {
		case <-timer.C:
			once.Do(func() {
				close(done)
				cancel()
			})
		case <-done:
		}
	}()

	return func() {
		once.Do(func() {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			close(done)
		})
	}
}

func (s *Endpoint) retryInviteWithMinSE(ctx context.Context, call *Call, invite sip.Message, resp sip.Message) (sip.Message, error) {
	minSE, ok := parseMinSessionSeconds(resp.Header("Min-SE"))
	if !ok {
		return sip.Message{}, fmt.Errorf("session timer retry: invalid Min-SE %q", resp.Header("Min-SE"))
	}

	state := s.reg.State()
	_, _, _, branch := sip.NewTransaction()
	seq := atomic.AddInt64(&s.cseq, 1)
	retry := invite
	retry.Headers = invite.Headers.Clone()
	retry.Body = append([]byte(nil), invite.Body...)
	retry.Headers.Set("Via", sip.BuildVia(sip.TransportToken(s.sess.LocalAddr()), state.ContactHost, state.MessagePort, branch))
	retry.Headers.Set("CSeq", fmt.Sprintf("%d INVITE", seq))
	retry.Headers.Set("Min-SE", strconv.Itoa(minSE))
	retry.Headers.Set("Session-Expires", sessionExpiresRequestHeader(s.cfg, retry).String())

	call.mu.Lock()
	if call.state == CallStateEnding {
		call.mu.Unlock()
		return resp, nil
	}
	call.inviteSeq = seq
	call.localCSeq = seq
	call.inviteRequest = retry
	call.inviteResponse = false
	call.cancelOnResponse = false
	call.cancelSent = false
	call.mu.Unlock()

	next, err := s.exchangeCallInvite(ctx, call, retry)
	if err != nil {
		return sip.Message{}, fmt.Errorf("session timer retry: %w", err)
	}
	return next, nil
}

type outgoingInvite struct {
	target          string
	callID          string
	sessionID       string
	localTag        string
	localURI        string
	inviteSeq       int64
	localPort       int
	offer           []byte
	media           NegotiatedMedia
	invite          sip.Message
	currentLocation bool
}

func (s *Endpoint) newOutgoingInvite(req DialRequest) (outgoingInvite, error) {
	target, err := s.initialInviteTarget(req)
	if err != nil {
		return outgoingInvite{}, err
	}

	localPort := s.reserveRTPPort()
	offer, media, err := buildSDPOffer(s.cfg, s.localIP(), localPort, req.Media)
	if err != nil {
		return outgoingInvite{}, err
	}

	callID, sessionID, tag, branch := sip.NewTransaction()
	state := s.reg.State()
	localURI := preferredIdentity(state)
	pidfURI := pidfEntityURI(s.cfg, state)
	includePIDF := includePIDFForInvite(s.cfg, req)
	includeCurrentLocation := includeCurrentLocationDiscoveryForInvite(s.cfg, req)
	inviteSeq := atomic.AddInt64(&s.cseq, 1)

	invite := sip.NewRequest("INVITE", target)
	invite.Headers.Add("Via", sip.BuildVia(sip.TransportToken(s.sess.LocalAddr()), state.ContactHost, state.MessagePort, branch))
	invite.Headers.Add("From", fmt.Sprintf("<%s>;tag=%s", localURI, tag))
	invite.Headers.Add("To", fmt.Sprintf("<%s>", target))
	invite.Headers.Add("Call-ID", callID)
	invite.Headers.Add("Session-ID", sessionID)
	invite.Headers.Add("CSeq", fmt.Sprintf("%d INVITE", inviteSeq))
	invite.Headers.Add("Accept-Contact", fmt.Sprintf(`*;+g.3gpp.icsi-ref="%s"`, mmtelICSIEncoded))
	invite.Headers.Add("P-Preferred-Service", mmtelICSI)
	invite.Headers.Add("P-Preferred-Identity", fmt.Sprintf("<%s>", localURI))
	invite.Headers.Add("P-Early-Media", "supported")
	invite.Headers.Add("Contact", requestContactValue(state))
	if includeCurrentLocation {
		invite.Headers.Add("Recv-Info", currentLocationDiscoveryInfoPackage)
	}
	invite.Headers.Add("Accept", callAcceptHeader(includePIDF, includeCurrentLocation))
	s.reg.RequestPolicy().Apply(&invite)
	addInviteFeatureTags(&invite, s.cfg)
	addInviteSessionTimer(&invite, s.cfg)
	if err := setInviteBody(&invite, s.cfg, pidfURI, includePIDF, offer); err != nil {
		return outgoingInvite{}, err
	}

	return outgoingInvite{
		target:          target,
		callID:          callID,
		sessionID:       sessionID,
		localTag:        tag,
		localURI:        localURI,
		inviteSeq:       inviteSeq,
		localPort:       localPort,
		offer:           offer,
		media:           media,
		invite:          invite,
		currentLocation: includeCurrentLocation,
	}, nil
}

func (s *Endpoint) newOutgoingCall(req DialRequest, invite outgoingInvite) *Call {
	return &Call{
		endpoint:        s,
		id:              invite.callID,
		sessionID:       invite.sessionID,
		direction:       CallDirectionOutgoing,
		state:           CallStateDialing,
		localURI:        invite.localURI,
		localTag:        invite.localTag,
		remoteURI:       invite.target,
		remoteTo:        fmt.Sprintf("<%s>", invite.target),
		targetURI:       invite.target,
		inviteSeq:       invite.inviteSeq,
		localCSeq:       invite.inviteSeq,
		inviteRequest:   invite.invite,
		localSDP:        append([]byte(nil), invite.offer...),
		localPort:       invite.localPort,
		media:           invite.media,
		earlyDialogs:    make(map[string]earlyDialog),
		rtcpSSRC:        randomRTCPSSRC(),
		emergency:       req.Emergency,
		currentLocation: invite.currentLocation,
	}
}

func (s *Endpoint) initialInviteTarget(req DialRequest) (string, error) {
	if !req.Emergency {
		target := s.targetURI(req.To)
		if target == "" {
			return "", errors.New("dialing call: target is empty")
		}
		return target, nil
	}

	target := strings.TrimSpace(req.EmergencyURN)
	if target == "" && isEmergencyServiceURN(req.To) {
		target = strings.TrimSpace(req.To)
	}
	if target == "" {
		target = emergencyServiceURNSOS
	}
	if !isEmergencyServiceURN(target) {
		return "", fmt.Errorf("dialing emergency call: invalid service urn %q", target)
	}
	return target, nil
}

func (c *Call) negotiateInviteAnswer(answer sdpOffer) (NegotiatedMedia, bool) {
	// The latest local SDP can already refer to a precondition UPDATE.
	c.mu.Lock()
	invite := c.inviteRequest
	c.mu.Unlock()
	body, ok := sdpBody(invite)
	if !ok {
		return NegotiatedMedia{}, false
	}
	return negotiateSDPAnswer(body, answer)
}

func (c *Call) negotiateFinalResponse(resp sip.Message) (sdpOffer, NegotiatedMedia, error) {
	answer, ok, err := c.answerFromFinalResponse(resp)
	if err != nil {
		return sdpOffer{}, NegotiatedMedia{}, err
	}
	if !ok {
		return sdpOffer{}, NegotiatedMedia{}, errors.New("missing answer sdp")
	}
	media, ok := c.negotiateInviteAnswer(answer)
	if !ok {
		return sdpOffer{}, NegotiatedMedia{}, errors.New("no compatible answer codec")
	}
	if err := c.acceptRemotePayloadMappings(answer); err != nil {
		return sdpOffer{}, NegotiatedMedia{}, err
	}
	return answer, media, nil
}
