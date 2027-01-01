package voice

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
)

func (c *Call) handleRequest(ctx context.Context, req session.Request) error {
	method := req.Message.RequestMethod()
	if method != sip.MethodACK && method != sip.MethodCancel {
		if status, reason := c.recordRemoteCSeq(req.Message); status != 0 {
			return c.endpoint.writeStatus(ctx, req, status, reason)
		}
	}
	switch method {
	case sip.MethodACK:
		if !c.acknowledgeInvite(req.Message) {
			c.endpoint.logger.Debug("ignoring ACK with mismatched CSeq", "call_id", c.id, "cseq", req.Message.Header("CSeq"), "invite_cseq", c.inviteSeq)
			return nil
		}
		return c.handleACK(ctx, req)
	case sip.MethodBYE:
		if c.shouldRejectOutgoingEarlyBYE() {
			return c.endpoint.writeStatus(ctx, req, sipStatusCallTransactionDoesNotExist, "Call/Transaction Does Not Exist")
		}
		if err := c.endpoint.writeStatus(ctx, req, sipStatusOK, "OK"); err != nil {
			return err
		}
		c.finish(CallStateEnded, "remote bye")
		return nil
	case sip.MethodCancel:
		c.finish(CallStateEnded, "remote cancel")
		return nil
	case sip.MethodInvite:
		return c.handleReINVITE(ctx, req)
	case sip.MethodInfo:
		return c.handleINFO(ctx, req)
	case sip.MethodPRACK:
		return c.handlePRACK(ctx, req)
	case sip.MethodUpdate:
		return c.handleSessionRefresh(ctx, req)
	default:
		return nil
	}
}

func (c *Call) shouldRejectOutgoingEarlyBYE() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.direction != CallDirectionOutgoing {
		return false
	}
	switch c.state {
	case CallStateDialing, CallStateRinging, CallStateEarlyMedia:
		return true
	case CallStateEnding:
		return c.inviteACK.StartLine == ""
	default:
		return false
	}
}

func (c *Call) acknowledgeInvite(msg sip.Message) bool {
	seq, err := sip.ParseCSeq(msg.Header("CSeq"))
	if err != nil || seq.Method.Canonical() != sip.MethodACK {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	expected := c.inviteSeq
	if c.pendingACK != nil {
		expected = c.pendingACK.cseq
	}
	if int64(seq.Number) != expected {
		return false
	}
	c.stopInviteACKLocked()
	return true
}

func (c *Call) recordRemoteCSeq(msg sip.Message) (int, string) {
	seq, err := sip.ParseCSeq(msg.Header("CSeq"))
	if err != nil {
		return sipStatusBadRequest, "Bad Request"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if int64(seq.Number) < c.minRemoteCSeq {
		return sipStatusServerInternalError, "Server Internal Error"
	}
	c.minRemoteCSeq = int64(seq.Number) + 1
	return 0, ""
}

func (c *Call) handleACK(ctx context.Context, req session.Request) error {
	c.mu.Lock()
	delayedOffer := c.delayedOffer
	prackAnsweredOffer := c.prackAnsweredOffer
	state := c.state
	localSDP := c.localSDP
	c.mu.Unlock()
	if state == CallStateConfirmed {
		// A remote re-INVITE can also be acknowledged on an outgoing call.
		c.setState(CallStateActive, "")
		return nil
	}
	if state != CallStateAnswering {
		return nil
	}
	if delayedOffer && !prackAnsweredOffer {
		if err := c.applyDelayedAnswer(ctx, req.Message, localSDP); err != nil {
			c.releaseAfterACK(err)
			return nil
		}
	}
	if err := c.establishMedia(CallStateActive); err != nil {
		c.releaseAfterACK(err)
	}
	return nil
}

func (c *Call) applyDelayedAnswer(ctx context.Context, msg sip.Message, localSDP []byte) error {
	body, ok := sdpBody(msg)
	if !ok {
		return errors.New("missing delayed-offer SDP answer")
	}
	var answer sdpOffer
	if err := answer.UnmarshalText(body); err != nil {
		return err
	}
	answerMedia, ok := negotiateSDPAnswer(localSDP, answer)
	if !ok {
		return errors.New("no compatible delayed-offer answer codec")
	}
	if err := c.acceptRemotePayloadMappings(answer); err != nil {
		return err
	}
	c.mu.Lock()
	c.media = answerMedia
	c.mu.Unlock()
	if err := c.openMedia(ctx); err != nil {
		return err
	}
	if c.endpoint.cfg.WaitMediaReady != nil && c.endpoint.cfg.WaitMediaBearer == nil {
		if err := c.confirmMediaResources(ctx, answerMedia); err != nil {
			return err
		}
	}
	c.startMediaInactivityWatch()
	return nil
}

// ACK has no response. Release the confirmed dialog without blocking
// dispatch of the BYE response.
func (c *Call) releaseAfterACK(err error) {
	c.setState(CallStateEnding, err.Error())
	c.endpoint.startBackgroundTask(func(done <-chan struct{}) {
		if closeErr := c.closeMedia(); closeErr != nil {
			c.endpoint.emitError(closeErr)
		}
		c.releaseMediaDialog(done, err.Error(), reasonMediaBearerReleased)
	})
}

func (c *Call) refreshDialogRegistration() error {
	c.mu.Lock()
	id := sip.DialogID{
		CallID:    c.id,
		LocalTag:  c.localTag,
		RemoteTag: c.remoteTag,
	}
	key := c.id
	c.mu.Unlock()

	attachment, err := c.endpoint.sess.RegisterDialog(id, key)
	if err != nil {
		return fmt.Errorf("refreshing call dialog: %w", err)
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.Join(errors.New("refreshing call dialog: call is closed"), attachment.Close())
	}
	old := c.dialogAttachment
	c.dialogAttachment = attachment
	c.mu.Unlock()

	if old != nil {
		if err := old.Close(); err != nil {
			return fmt.Errorf("refreshing call dialog: closing previous registration: %w", err)
		}
	}
	return nil
}

func (c *Call) writeInviteOK(ctx context.Context, body []byte) error {
	c.mu.Lock()
	if c.incomingRequest == nil {
		c.mu.Unlock()
		return errors.New("answering call: incoming request is missing")
	}
	req := *c.incomingRequest
	c.mu.Unlock()
	resp, err := c.buildInviteOK(req.Message, body)
	if err != nil {
		return err
	}
	// Commit to the final response before writing. A fast ACK or bearer
	// loss can run as soon as the peer sees the 200.
	c.mu.Lock()
	if c.closed || c.state != CallStateRinging || bearerStatus(c.bearerLost) != nil {
		c.mu.Unlock()
		return errors.New("answering call: call or bearer is no longer available")
	}
	c.state = CallStateAnswering
	c.initialInviteOK = resp
	wait := c.awaitInviteACKLocked(req, resp)
	if len(body) != 0 {
		c.localSDP = append([]byte(nil), body...)
	}
	c.mu.Unlock()
	if err := c.endpoint.sess.WriteResponse(ctx, req, resp); err != nil {
		c.finish(CallStateFailed, err.Error())
		return fmt.Errorf("answering call: %w", err)
	}
	if err := c.applySessionTimerUASResponse(resp); err != nil {
		c.finish(CallStateFailed, err.Error())
		return err
	}
	c.mu.Lock()
	answering := c.state == CallStateAnswering
	event := CallEvent{Call: c, CallID: c.id, State: CallStateAnswering, Hold: normalizeHoldState(c.hold), At: time.Now()}
	c.mu.Unlock()
	if answering {
		c.endpoint.emit(event)
		c.startInviteOKRetransmit(req, wait)
	}
	return nil
}

func (c *Call) buildInviteOK(msg sip.Message, body []byte) (sip.Message, error) {
	ok := sip.NewResponse(sipStatusOK, "OK")
	ok.Headers = sip.DialogResponseHeaders(msg, sipStatusOK)
	c.endpoint.addAccessNetworkInfo(&ok)
	ok.Headers = sip.UpsertHeader(ok.Headers, "To", sip.WithTag(msg.Header("To"), c.localURI, c.localTag))
	ok.Headers.Add("Session-ID", c.sessionID)
	ok.Headers.Add("Contact", contactValue(c.endpoint.reg.State()))
	ok.Headers.Add("Allow", sip.DefaultClientAllow)
	ok.Headers.Add("Accept", callAcceptHeader(false, false))
	addInviteOKSessionTimer(&ok, msg, c.endpoint.cfg)
	if len(body) != 0 {
		cfg := c.sdpConfig()
		if err := setInviteResponseBody(&ok, cfg, c.localURI, false, body); err != nil {
			return sip.Message{}, err
		}
		if cfg.Preconditions && sdpUsesPreconditions(body) {
			addTokenHeader(&ok, "Require", preconditionOption)
		}
	}
	return ok, nil
}

func (c *Call) updateRemoteAllow(msg sip.Message) {
	allow := strings.TrimSpace(msg.Header("Allow"))
	if allow == "" {
		return
	}
	c.mu.Lock()
	c.remoteAllow = allow
	c.mu.Unlock()
}

func (c *Call) updateRemoteTargetFromRequest(msg sip.Message) {
	c.updateRemoteTarget(msg)
}

func (c *Call) updateRemoteTargetFromResponse(msg sip.Message) {
	c.updateRemoteTarget(msg)
}

func (c *Call) updateRemoteTarget(msg sip.Message) {
	contact := sip.AddressURI(msg.Header("Contact"))
	allow := strings.TrimSpace(msg.Header("Allow"))
	if contact == "" && allow == "" {
		return
	}
	c.mu.Lock()
	if contact != "" {
		c.remoteURI = contact
		c.targetURI = contact
	}
	if allow != "" {
		c.remoteAllow = allow
	}
	c.mu.Unlock()
}

func (c *Call) handleResponse(ctx context.Context, msg sip.Message) error {
	c.mu.Lock()
	if c.direction != CallDirectionOutgoing || sip.CSeqNumber(msg.Header("CSeq")) != c.inviteSeq {
		c.mu.Unlock()
		return nil
	}
	if c.localTag != sip.HeaderTag(msg.Header("From")) || sip.PendingKey(msg) != sip.PendingKey(c.inviteRequest) {
		c.mu.Unlock()
		return nil
	}
	tag := sip.HeaderTag(msg.Header("To"))
	if tag != "" && c.remoteTag != "" && tag != c.remoteTag {
		snap := c.dialogSnapshot()
		c.mu.Unlock()
		ack := snap.buildACKForResponse(msg)
		c.endpoint.rememberInviteACK(msg, ack)
		bye := snap.buildBYEForResponse(msg, c.nextCSeq(), reasonUserTriggered)
		if err := c.endpoint.sess.Send(ctx, ack); err != nil {
			return fmt.Errorf("acknowledging forked call 2xx: %w", err)
		}
		resp, err := c.endpoint.sess.Exchange(ctx, bye)
		if !byeReleaseCompleted(resp, err) {
			return byeReleaseError(callActionReleaseForked2xx, resp, err)
		}
		return nil
	}
	ack := c.inviteACK
	c.mu.Unlock()
	if ack.StartLine == "" {
		return nil
	}
	if err := c.endpoint.sess.Send(ctx, ack); err != nil {
		return fmt.Errorf("acknowledging retransmitted call 2xx: %w", err)
	}
	return nil
}

func (c *Call) handleProvisionalResponse(ctx context.Context, msg sip.Message) error {
	c.mu.Lock()
	if c.direction != CallDirectionOutgoing || sip.CSeqNumber(msg.Header("CSeq")) != c.inviteSeq {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	if msg.StatusCode() == sipStatusEarlyDialogTerminated {
		c.handleEarlyDialogTerminated(msg)
		return nil
	}
	needsPRACK := false
	if isReliableProvisional(msg) {
		c.mu.Lock()
		var err error
		needsPRACK, err = c.recordReliableProvisional(msg)
		if err != nil {
			c.mu.Unlock()
			return err
		}
		if !needsPRACK {
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()
	}
	if msg.StatusCode() == sipStatusRinging {
		c.setState(CallStateRinging, "")
		c.startRingbackTimer()
	}
	c.updateRemoteAllow(msg)

	remoteTag := sip.HeaderTag(msg.Header("To"))
	var authorized bool
	var earlyTarget string
	var earlyRoutes []string
	var openEarlyMediaAfterPRACK bool
	var earlyMediaAnswer sdpOffer
	var preconditionUpdate *outgoingPreconditionUpdate
	if remoteTag != "" {
		c.mu.Lock()
		if c.earlyDialogs == nil {
			c.earlyDialogs = make(map[string]earlyDialog)
		}
		dialog := c.earlyDialogs[remoteTag]
		if dialog.remoteTarget == "" {
			dialog.remoteTarget = nonEmpty(sip.AddressURI(msg.Header("Contact")), sip.AddressURI(msg.Header("To")), c.targetURI)
			dialog.routeSet = routeSetFromResponse(msg)
		}
		if hasEarlyMediaHeader(msg) {
			dialog.earlyMediaAuthorized = earlyMediaAuthorized(msg)
		}
		authorized = dialog.earlyMediaAuthorized
		earlyTarget = dialog.remoteTarget
		earlyRoutes = make([]string, len(dialog.routeSet))
		copy(earlyRoutes, dialog.routeSet)
		c.earlyDialogs[remoteTag] = dialog
		c.mu.Unlock()
	}
	if body, ok := sdpBody(msg); ok {
		var answer sdpOffer
		if err := answer.UnmarshalText(body); err != nil {
			return fmt.Errorf("handling provisional call answer: %w", err)
		}
		if authorized && !needsPRACK {
			if err := c.openEarlyMedia(ctx, answer); err != nil {
				return err
			}
		} else if authorized {
			openEarlyMediaAfterPRACK = true
			earlyMediaAnswer = answer
		}
		c.mu.Lock()
		if remoteTag != "" {
			dialog := c.earlyDialogs[remoteTag]
			dialog.answer = answer
			dialog.hasAnswer = true
			c.earlyDialogs[remoteTag] = dialog
		}
		c.mu.Unlock()
		if c.endpoint.cfg.Preconditions && tokenHeaderContains(msg, "Require", preconditionOption) && answer.Preconditions {
			media, ok := c.negotiateInviteAnswer(answer)
			if !ok {
				return errors.New("handling provisional call answer: no compatible codec")
			}
			preconditionUpdate = &outgoingPreconditionUpdate{
				response:     cloneSIPMessage(msg),
				answer:       answer,
				media:        media,
				remoteTarget: earlyTarget,
				routes:       append([]string(nil), earlyRoutes...),
			}
		}
	} else if remoteTag != "" {
		c.mu.Lock()
		if c.earlyDialogs == nil {
			c.earlyDialogs = make(map[string]earlyDialog)
		}
		if _, ok := c.earlyDialogs[remoteTag]; !ok {
			c.earlyDialogs[remoteTag] = earlyDialog{}
		}
		c.mu.Unlock()
	}

	if !needsPRACK {
		return nil
	}
	c.mu.Lock()
	snap := c.dialogSnapshot()
	c.mu.Unlock()
	prack, err := snap.buildPRACKForResponse(msg, c.nextCSeq(), earlyTarget, earlyRoutes)
	if err != nil {
		return err
	}
	var followup *outgoingPRACKFollowup
	if openEarlyMediaAfterPRACK || preconditionUpdate != nil {
		followup = &outgoingPRACKFollowup{
			openEarlyMedia: openEarlyMediaAfterPRACK,
			earlyMedia:     earlyMediaAnswer,
			precondition:   preconditionUpdate,
		}
	}
	c.endpoint.startBackgroundTask(func(done <-chan struct{}) {
		c.sendPRACK(done, prack, followup)
	})
	return nil
}

func (c *Call) markInviteResponse() {
	c.mu.Lock()
	c.inviteResponse = true
	if !c.cancelOnResponse || c.cancelSent || c.direction != CallDirectionOutgoing {
		c.mu.Unlock()
		return
	}
	c.cancelSent = true
	snap := c.dialogSnapshot()
	c.mu.Unlock()

	cancel := snap.buildCANCEL(reasonUserTriggered)
	c.startCancelledInviteTimer()
	c.endpoint.startBackgroundTask(func(done <-chan struct{}) {
		c.sendCancel(done, cancel)
	})
}

func (c *Call) sendCancel(done <-chan struct{}, cancel sip.Message) {
	ctx, stop := contextWithDoneTimeout(done, callReleaseTimeout)
	defer stop()
	if err := c.exchangeCancel(ctx, cancel); err != nil {
		c.endpoint.emitError(err)
	}
}

func (c *Call) handleEarlyDialogTerminated(msg sip.Message) {
	remoteTag := sip.HeaderTag(msg.Header("To"))
	if remoteTag == "" {
		return
	}
	c.mu.Lock()
	if _, ok := c.earlyDialogs[remoteTag]; !ok {
		c.mu.Unlock()
		return
	}
	delete(c.earlyDialogs, remoteTag)
	id := c.id
	state := c.state
	c.mu.Unlock()
	c.endpoint.emit(CallEvent{Call: c, CallID: id, State: state, Cause: "early dialog terminated", At: time.Now()})
}

func (c *Call) answerFromFinalResponse(resp sip.Message) (sdpOffer, bool, error) {
	if answerBody, ok := sdpBody(resp); ok {
		var answer sdpOffer
		if err := answer.UnmarshalText(answerBody); err != nil {
			return sdpOffer{}, false, err
		}
		return answer, true, nil
	}
	remoteTag := sip.HeaderTag(resp.Header("To"))
	if remoteTag == "" {
		return sdpOffer{}, false, nil
	}
	c.mu.Lock()
	dialog, ok := c.earlyDialogs[remoteTag]
	c.mu.Unlock()
	if !ok || !dialog.hasAnswer {
		return sdpOffer{}, false, nil
	}
	return dialog.answer, true, nil
}

// Record the first accepted branch before the transaction dispatches any
// further 2xx. Dial still needs the early dialogs to resolve a bodyless 200.
func (c *Call) acceptInviteDialog(resp sip.Message) {
	c.mu.Lock()
	c.remoteTag = sip.HeaderTag(resp.Header("To"))
	c.remoteTo = nonEmpty(resp.Header("To"), c.remoteTo)
	c.remoteAllow = nonEmpty(resp.Header("Allow"), c.remoteAllow)
	c.remoteURI = nonEmpty(sip.AddressURI(resp.Header("Contact")), sip.AddressURI(resp.Header("To")), c.remoteURI)
	c.targetURI = c.remoteURI
	c.routeSet = reverseValues(resp.HeaderList("Record-Route"))
	snap := c.dialogSnapshot()
	c.mu.Unlock()

	ack := snap.buildACK()
	c.mu.Lock()
	c.inviteACK = ack
	c.mu.Unlock()
	c.endpoint.rememberInviteACK(resp, ack)
}

func (c *Call) releaseCancelledInvite2xx() error {
	c.mu.Lock()
	c.earlyDialogs = nil
	snap, ack := c.dialogSnapshot(), c.inviteACK
	c.mu.Unlock()
	bye := snap.buildBYE(reasonUserTriggered, c.nextCSeq())
	ctx, cancel := c.endpoint.timeoutContext(callReleaseTimeout)
	defer cancel()
	if err := c.refreshDialogRegistration(); err != nil {
		return err
	}
	if err := c.endpoint.sess.Send(ctx, ack); err != nil {
		return fmt.Errorf("acknowledging cancelled call 2xx: %w", err)
	}
	resp, err := c.endpoint.sess.Exchange(ctx, bye)
	if !byeReleaseCompleted(resp, err) {
		return byeReleaseError(callActionReleaseCancelled2xx, resp, err)
	}
	return nil
}
