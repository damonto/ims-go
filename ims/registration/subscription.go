package registration

import (
	"context"
	"errors"
	"fmt"
	"math"
	"mime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/sip"
)

type subscriptionDialog struct {
	active       bool
	callID       string
	sessionID    string
	cseq         int64
	remoteCSeq   int64
	expiresCSeq  int64
	expiresAt    time.Time
	refreshAt    time.Time
	localHeader  string
	remoteHeader string
	localTag     string
	remoteTag    string
	targetURI    string
	routeSet     []string
}

type pendingSubscription struct {
	request   sip.Message
	done      chan struct{}
	completed bool
}

type subscribeExchangeResult struct {
	response sip.Message
	err      error
}

type regInfoRegistrationEntry struct {
	AOR      string
	State    string
	Contacts map[string]regInfoContactEntry
}

type regInfoContactEntry struct {
	regInfoContact
	version int
	retryAt time.Time
}

func (s *Registrar) Subscribe(ctx context.Context) (retErr error) {
	defer func() {
		if retErr != nil {
			retErr = fmt.Errorf("subscribing IMS registration: %w", retErr)
		}
	}()

	operationCtx, finishOperation, err := s.beginMaintenanceOperation(ctx)
	if err != nil {
		return err
	}
	defer func() {
		finishOperation()
		if errors.Is(context.Cause(operationCtx), errRegistrationStopped) {
			retErr = errRegistrationStopped
		}
	}()
	return s.subscribe(operationCtx, subscribeRetries{})
}

type subscribeRetries struct {
	newDialog       bool
	adjustedExpires bool
}

func (s *Registrar) subscribe(ctx context.Context, retries subscribeRetries) error {
	if err := ctx.Err(); err != nil {
		if errors.Is(context.Cause(ctx), errRegistrationStopped) {
			return errRegistrationStopped
		}
		return err
	}
	if channelClosed(s.registrationMaintenanceStop) {
		return errRegistrationStopped
	}
	subscription, allowed := s.subscriptionForRequest()
	if !allowed {
		return nil
	}
	msg := s.buildSubscribeWithDialog(subscription)
	pending := s.beginPendingSubscription(msg, subscription.active)
	defer s.finishPendingSubscription(pending)
	resp, completedByNotify, err := s.exchangeSubscribe(ctx, msg, pending)
	if err != nil {
		if subscription.active {
			s.resetSubscription()
		}
		return err
	}
	s.registrationCommitMu.Lock()
	if channelClosed(s.registrationMaintenanceStop) {
		s.registrationCommitMu.Unlock()
		return errRegistrationStopped
	}
	if completedByNotify {
		// A terminating NOTIFY also completes an initial exchange. Its
		// retry policy affects only this subscription, not registration.
		s.registrationCommitMu.Unlock()
		return nil
	}
	if subscription.active && resp.StatusCode() != sipStatusCallTransactionDoesNotExist {
		s.applySubscribeRequestCSeq(msg)
	}
	if resp.StatusCode() == sipStatusBadEvent {
		s.setSubscribeUnsupported(true)
		s.resetSubscription()
		s.registrationCommitMu.Unlock()
		s.logger.Info("registration event subscription unavailable", "status", resp.StatusCode())
		return nil
	}
	if subscription.active && resp.StatusCode() == sipStatusCallTransactionDoesNotExist && !retries.newDialog {
		s.resetSubscription()
		s.registrationCommitMu.Unlock()
		retries.newDialog = true
		return s.subscribe(ctx, retries)
	}
	if resp.StatusCode() == sipStatusIntervalTooBrief && !retries.adjustedExpires {
		minExpires, ok := parseDeltaSeconds(resp.Header("Min-Expires"))
		if ok && minExpires <= math.MaxUint32*time.Second && minExpires > s.requestedSubscribeExpires() {
			s.mu.Lock()
			s.subscribeMinExpires = minExpires
			s.mu.Unlock()
			s.registrationCommitMu.Unlock()
			retries.adjustedExpires = true
			return s.subscribe(ctx, retries)
		}
	}
	if resp.StatusCode() == sipStatusServiceUnavailable {
		if retryAfter, ok := retryAfterDelay(resp); ok {
			s.registrationCommitMu.Unlock()
			failure := &responseRecovery{ResponseError: sip.NewResponseError(resp), delay: retryAfter}
			return fmt.Errorf("registration event subscription retry after %w", failure)
		}
	}
	if resp.StatusCode() != sipStatusOK {
		s.registrationCommitMu.Unlock()
		return fmt.Errorf("expected 200, got %w", sip.NewResponseError(resp))
	}
	s.applySubscribeDialog(msg, resp, subscription)
	s.registrationCommitMu.Unlock()
	s.logger.Info("registration event subscription active", "expires", s.currentSubscribeExpires())
	return nil
}

func (s *Registrar) exchangeSubscribe(ctx context.Context, msg sip.Message, pending *pendingSubscription) (sip.Message, bool, error) {
	if pending == nil {
		resp, err := s.sess.ExchangeWithOptions(ctx, msg, s.protectedRegisterExchangeOptions())
		return resp, false, err
	}
	exchangeCtx, cancel := context.WithCancel(ctx)
	resultCh := make(chan subscribeExchangeResult, 1)
	go func() {
		resp, err := s.sess.ExchangeWithOptions(exchangeCtx, msg, s.protectedRegisterExchangeOptions())
		resultCh <- subscribeExchangeResult{response: resp, err: err}
	}()

	select {
	case result := <-resultCh:
		cancel()
		if channelClosed(pending.done) {
			return sip.Message{}, true, nil
		}
		return result.response, false, result.err
	case <-pending.done:
		cancel()
		<-resultCh
		return sip.Message{}, true, nil
	}
}

func (s *Registrar) beginPendingSubscription(req sip.Message, active bool) *pendingSubscription {
	if active {
		return nil
	}
	pending := &pendingSubscription{request: req, done: make(chan struct{})}
	s.mu.Lock()
	s.subscribeStarted = true
	s.pendingSubscription = pending
	s.mu.Unlock()
	return pending
}

func (s *Registrar) finishPendingSubscription(pending *pendingSubscription) {
	if pending == nil {
		return
	}
	s.mu.Lock()
	if s.pendingSubscription == pending {
		s.pendingSubscription = nil
	}
	s.mu.Unlock()
}

func (s *Registrar) currentSubscribeExpires() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subscribeExpires > 0 {
		return s.subscribeExpires
	}
	return defaultIMSExpires
}

// TS 24.229 §5.1.1.3 requests 600000 seconds even if the notifier
// granted a shorter subscription. Only a 423 can raise this minimum.
func (s *Registrar) requestedSubscribeExpires() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(defaultIMSExpires, s.subscribeMinExpires)
}

func (s *Registrar) setSubscribeExpiresLocked(expires time.Duration, fromNotify bool) {
	now := time.Now()
	dialog := &s.subscription
	next := expires - min(600*time.Second, expires/2)
	if expires == 0 {
		// Do not spin if every successful SUBSCRIBE grants zero seconds.
		next = time.Second
	}
	refreshAt := now.Add(next)
	// Repeated reports of the remaining lifetime must not keep moving
	// the halfway point forward. A successful refresh starts a new period.
	if !fromNotify || dialog.refreshAt.IsZero() || refreshAt.Before(dialog.refreshAt) {
		dialog.refreshAt = refreshAt
	}
	dialog.expiresAt = now.Add(expires)
	s.subscribeExpires = expires
	s.signalSubscribeRefreshChange()
}

func (s *Registrar) signalSubscribeRefreshChange() {
	select {
	case s.subscribeRefreshChanged <- struct{}{}:
	default:
	}
}

func (s *Registrar) subscribeRefreshInterval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.subscribeRetryAt.IsZero() {
		return max(0, time.Until(s.subscribeRetryAt))
	}
	if !s.subscription.refreshAt.IsZero() {
		return max(0, time.Until(s.subscription.refreshAt))
	}
	if s.subscribeExpires > 0 {
		return refreshIntervalFor(s.subscribeExpires)
	}
	return refreshIntervalFor(defaultIMSExpires)
}

func (s *Registrar) setSubscribeUnsupported(unsupported bool) {
	s.mu.Lock()
	s.subscribeUnsupported = unsupported
	s.mu.Unlock()
}

func (s *Registrar) isSubscribeUnsupported() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subscribeUnsupported
}

func (s *Registrar) currentSubscription() subscriptionDialog {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentSubscriptionLocked()
}

func (s *Registrar) subscriptionForRequest() (subscriptionDialog, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.subscribeUnsupported || now.Before(s.subscribeRetryAt) {
		return subscriptionDialog{}, false
	}
	s.subscribeRetryAt = time.Time{}
	// Retry-After can outlast the dialog (RFC 6665 §4.1.2.2).
	if s.subscription.active && !s.subscription.expiresAt.IsZero() && !now.Before(s.subscription.expiresAt) {
		s.resetSubscriptionLocked()
	}
	return s.currentSubscriptionLocked(), true
}

func (s *Registrar) currentSubscriptionLocked() subscriptionDialog {
	subscription := s.subscription
	subscription.routeSet = append([]string(nil), subscription.routeSet...)
	return subscription
}

func (s *Registrar) resetSubscription() {
	s.mu.Lock()
	s.resetSubscriptionLocked()
	s.mu.Unlock()
}

func (s *Registrar) resetSubscriptionLocked() {
	s.subscription = subscriptionDialog{}
	s.regInfoVersion = 0
	s.regInfoVersionSet = false
	s.regInfoRegistrations = make(map[string]regInfoRegistrationEntry)
}

// RFC 6665 §4.1.3 applies these reasons to the subscription alone. In
// particular, a rejected subscription does not invalidate a REGISTER.
func (s *Registrar) terminateSubscription(state subscriptionStateHeader) {
	delay := state.retryAfter
	stop := false
	switch state.reason {
	case "deactivated", "timeout":
		delay = 0
	case "rejected", "noresource", "invariant":
		stop = true
	case "probation":
		if delay == 0 {
			// With no usable delay, allow one transaction interval before
			// retrying to avoid a tight subscribe/terminate loop.
			delay = s.sess.TransactionTimers().TF
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetSubscriptionLocked()
	s.subscribeExpires = 0
	if stop {
		s.subscribeUnsupported = true
		s.subscribeRetryAt = time.Time{}
		s.signalSubscribeRefreshChange()
		return
	}
	if !s.registeredLocked() {
		return
	}
	if delay > 0 {
		s.deferSubscriptionLocked(delay)
		return
	}
	s.requestSubscribeRefresh()
}

func (s *Registrar) deferSubscriptionLocked(delay time.Duration) {
	// A terminating NOTIFY can disable the subscription while a
	// refresh is still waiting for its final response.
	if s.subscribeUnsupported {
		return
	}
	if next := time.Now().Add(delay); next.After(s.subscribeRetryAt) {
		s.subscribeRetryAt = next
		s.signalSubscribeRefreshChange()
	}
}

func (s *Registrar) applySubscribeRequestCSeq(req sip.Message) {
	cseq := sip.CSeqNumber(req.Header("CSeq"))
	if cseq <= 0 {
		return
	}
	localTag := sip.HeaderTag(req.Header("From"))
	remoteTag := sip.HeaderTag(req.Header("To"))
	s.mu.Lock()
	if s.subscription.active &&
		s.subscription.callID == req.Header("Call-ID") &&
		s.subscription.localTag == localTag &&
		s.subscription.remoteTag == remoteTag {
		s.subscription.cseq = cseq
	}
	s.mu.Unlock()
}

func (s *Registrar) applySubscribeDialog(req, resp sip.Message, previous subscriptionDialog) {
	localHeader := req.Header("From")
	remoteHeader := resp.Header("To")
	remoteTag := sip.HeaderTag(remoteHeader)
	if remoteTag == "" {
		s.logger.Debug("registration event subscription response missing remote tag")
		return
	}
	callID := req.Header("Call-ID")
	localTag := sip.HeaderTag(localHeader)
	target := firstAddressURI(resp.HeadersByName("Contact"))
	expires, hasExpires := parseExpires(resp.Header("Expires"))

	s.mu.Lock()
	defer s.mu.Unlock()
	dialog := &s.subscription
	if dialog.active && dialog.callID == callID && dialog.localTag == localTag && dialog.remoteTag == remoteTag {
		// A refresh can change the remote target, but the route set and the
		// peer's CSeq belong to the established dialog (RFC 3261 §12.2).
		if target != "" {
			dialog.targetURI = target
		}
	} else {
		if previous.active {
			// The dialog ended while this refresh was in flight.
			return
		}
		*dialog = newSubscriptionDialog(req, remoteHeader, target, reverseHeaderValues(resp.HeaderList("Record-Route")))
	}
	dialog.cseq = sip.CSeqNumber(req.Header("CSeq"))
	// A NOTIFY received during the exchange supplies the authoritative
	// remaining lifetime (RFC 6665 §4.1.3).
	if hasExpires && dialog.expiresCSeq <= previous.remoteCSeq {
		s.setSubscribeExpiresLocked(expires, false)
	}
}

func (s *Registrar) publishRegistrationEvent(err error) {
	if err == nil {
		return
	}
	select {
	case s.registrationEvents <- err:
	default:
	}
}

func (s *Registrar) requestSubscribeRefresh() {
	if channelClosed(s.registrationMaintenanceStop) {
		return
	}
	select {
	case s.subscribeRefreshRequests <- struct{}{}:
	default:
	}
}

func (s *Registrar) refreshSubscription(ctx context.Context, requested bool) {
	s.mu.Lock()
	now := time.Now()
	// A NOTIFY can update the deadline while the timer is ready. Even
	// explicit refresh requests must wait for any 503 Retry-After.
	if now.Before(s.subscribeRetryAt) || (!requested && s.subscribeRetryAt.IsZero() && now.Before(s.subscription.refreshAt)) {
		s.mu.Unlock()
		return
	}
	s.subscription.refreshAt = time.Time{}
	s.mu.Unlock()
	if err := s.Subscribe(ctx); err != nil {
		if delay, ok := RetryAfterDelay(err); ok {
			s.mu.Lock()
			s.deferSubscriptionLocked(delay)
			s.mu.Unlock()
		}
		s.logger.Warn("refreshing registration event subscription", "err", err)
	}
}

func resetTimer(timer *time.Timer, next time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(next)
}

func stopTimer(timer *time.Timer) {
	if timer.Stop() {
		return
	}
	select {
	case <-timer.C:
	default:
	}
}

func refreshIntervalFor(expires time.Duration) time.Duration {
	interval := expires / 2
	if expires > 1200*time.Second {
		interval = expires - 600*time.Second
	}
	if interval < time.Second {
		return time.Second
	}
	return interval
}

func (s *Registrar) notifyMatchesSubscription(msg sip.Message) bool {
	s.mu.Lock()
	subscription := s.subscription
	pending := s.pendingSubscription
	started := s.subscribeStarted
	s.mu.Unlock()
	if subscription.active {
		return sip.DialogID{
			CallID:    subscription.callID,
			LocalTag:  subscription.localTag,
			RemoteTag: subscription.remoteTag,
		}.Matches(msg)
	}
	// Accept implicit registration notifications until the first
	// SUBSCRIBE. Thereafter a NOTIFY must match an outstanding dialog
	// or initial request, even between retries (RFC 6665 §4.1.3).
	if pending == nil {
		return !started
	}
	return !channelClosed(pending.done) && pendingSubscriptionMatches(pending.request, msg)
}

func pendingSubscriptionMatches(req, notify sip.Message) bool {
	return req.Header("Call-ID") != "" &&
		req.Header("Call-ID") == notify.Header("Call-ID") &&
		sip.HeaderTag(req.Header("From")) == sip.HeaderTag(notify.Header("To"))
}

func (s *Registrar) preparePendingSubscriptionNotify(msg sip.Message, state subscriptionStateHeader) *pendingSubscription {
	if state.state == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := s.pendingSubscription
	if pending == nil || pending.completed || !pendingSubscriptionMatches(pending.request, msg) {
		return nil
	}
	if state.terminated() || s.subscription.active {
		return pending
	}
	remoteHeader := msg.Header("From")
	if sip.HeaderTag(remoteHeader) == "" {
		return nil
	}
	s.subscription = newSubscriptionDialog(pending.request, remoteHeader, firstAddressURI(msg.HeadersByName("Contact")), nil)
	return pending
}

func newSubscriptionDialog(req sip.Message, remoteHeader, target string, routes []string) subscriptionDialog {
	if target == "" {
		target = sip.AddressURI(remoteHeader)
	}
	if target == "" {
		target = sip.RequestURI(req)
	}
	localHeader := req.Header("From")
	return subscriptionDialog{
		active:       true,
		callID:       req.Header("Call-ID"),
		sessionID:    req.Header("Session-ID"),
		cseq:         sip.CSeqNumber(req.Header("CSeq")),
		localHeader:  localHeader,
		remoteHeader: remoteHeader,
		localTag:     sip.HeaderTag(localHeader),
		remoteTag:    sip.HeaderTag(remoteHeader),
		targetURI:    target,
		routeSet:     routes,
	}
}

func (s *Registrar) completePendingSubscription(pending *pendingSubscription) {
	if pending == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingSubscription != pending || pending.completed {
		return
	}
	pending.completed = true
	close(pending.done)
}

func (s *Registrar) applyNotifyDialog(msg sip.Message, state subscriptionStateHeader) (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dialog := &s.subscription
	if dialog.active {
		cseq := sip.CSeqNumber(msg.Header("CSeq"))
		if cseq <= 0 || !strings.EqualFold(sip.CSeqMethod(msg.Header("CSeq")), "NOTIFY") {
			return sipStatusBadRequest, "Bad Request"
		}
		if cseq <= dialog.remoteCSeq {
			return sipStatusServerInternalError, "Server Internal Error"
		}
		if dialog.remoteCSeq == 0 {
			// The first NOTIFY establishes the route set (RFC 6665 §4.4.1).
			dialog.routeSet = msg.HeaderList("Record-Route")
		}
		if target := firstAddressURI(msg.HeadersByName("Contact")); target != "" {
			dialog.targetURI = target
		}
		dialog.remoteCSeq = cseq
	}
	if state.hasExpires && !state.terminated() {
		s.setSubscribeExpiresLocked(state.expires, true)
		dialog.expiresCSeq = dialog.remoteCSeq
	}
	return 0, ""
}

func (s *Registrar) applyRegInfoNotify(msg sip.Message, terminated bool) error {
	if !strings.EqualFold(strings.TrimSpace(msg.Header("Event")), regEventPackage) {
		return nil
	}
	contentType := strings.TrimSpace(msg.Header("Content-Type"))
	if contentType != "" && !regInfoContentTypeMatches(contentType) {
		return nil
	}
	info, ok, err := parseRegInfo(msg.Body)
	if err != nil {
		s.logger.Debug("parsing registration event body failed", "err", err)
		return nil
	}
	if !ok {
		return nil
	}
	refresh, err := s.applyRegInfo(info)
	if errors.Is(err, errInvalidRegInfo) {
		s.logger.Debug("applying registration event body failed", "err", err)
		return nil
	}
	if refresh && !terminated {
		s.requestSubscribeRefresh()
	}
	return err
}

const subscriptionStateTerminated = "terminated"

type subscriptionStateHeader struct {
	hasExpires bool
	state      string
	expires    time.Duration
	reason     string
	retryAfter time.Duration
}

func (h subscriptionStateHeader) terminated() bool {
	return strings.EqualFold(h.state, subscriptionStateTerminated)
}

func (h *subscriptionStateHeader) UnmarshalText(text []byte) error {
	state, params, _ := strings.Cut(strings.TrimSpace(string(text)), ";")
	state = strings.TrimSpace(state)
	if state == "" {
		return errors.New("parsing Subscription-State: state is empty")
	}
	expires, ok := parseExpires(sip.HeaderParam(params, "expires"))
	*h = subscriptionStateHeader{state: state, expires: expires, hasExpires: ok}
	if h.terminated() {
		h.reason = strings.ToLower(strings.TrimSpace(sip.HeaderParam(params, "reason")))
		h.retryAfter, _ = parseDeltaSeconds(sip.HeaderParam(params, "retry-after"))
	}
	return nil
}

func regInfoContentTypeMatches(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, regInfoContentType)
}

func (s *Registrar) applyRegInfo(info regInfo) (bool, error) {
	s.mu.Lock()
	var changed, versionGap bool
	var currentVersion, receivedVersion int
	defer func() {
		s.mu.Unlock()
		if changed {
			s.notifyRegistrationChange()
		}
		if versionGap {
			s.logger.Debug("registration event version gap", "current", currentVersion, "received", receivedVersion)
		}
	}()
	if s.closed {
		return false, nil
	}

	version, ok := info.version()
	if !ok {
		return false, fmtRegInfoError("version must be a 32-bit non-negative integer")
	}
	refresh := false
	if s.regInfoVersionSet {
		if version <= s.regInfoVersion {
			return false, nil
		}
		refresh = version > s.regInfoVersion+1
		if refresh {
			versionGap = true
			currentVersion = s.regInfoVersion
			receivedVersion = version
		}
	}
	if err := s.validateRegInfoIDsLocked(info); err != nil {
		return false, err
	}
	s.regInfoVersion = version
	s.regInfoVersionSet = true

	s.updateRegInfoTable(info)
	state := s.state
	// A registrar that omitted Require: outbound cannot identify the active
	// binding by reg-id because the network may omit that parameter in reginfo.
	if !s.flow.Outbound {
		state.registrationID = 0
	}
	port := s.flow.RegisterPort
	if s.flow.MessagePort != 0 {
		port = s.flow.MessagePort
	}
	contactURI := s.registerContactURI(s.flow.ContactHost, port)
	registerCallID := s.lastRegisterCallID
	registerCSeq := s.lastRegisterCSeq
	fullState := strings.EqualFold(strings.TrimSpace(info.State), regInfoStateFull)
	foundOwnContact := false
	foundActiveContact := false
	var lifetime time.Duration
	var networkTermination bool
	var networkEvent string
	var initialRequired bool
	var initialReason string
	var retryAt time.Time

	for _, reg := range s.regInfoRegistrations {
		if !samePublicIdentity(reg.AOR, state) {
			continue
		}
		registrationTerminated := reg.terminated()
		if registrationTerminated {
			initialRequired = true
			initialReason = "registration terminated"
		}
		for _, contact := range reg.Contacts {
			if !contactMatchesCurrentBinding(contact.regInfoContact, state, contactURI, registerCallID, registerCSeq) {
				continue
			}
			foundOwnContact = true
			if contact.active() {
				if registrationTerminated {
					continue
				}
				foundActiveContact = true
				// RFC 3680 §§5.1–5.2: expires is relative to the NOTIFY
				// that supplied it. A partial update can leave old rows intact.
				if contact.version != version {
					continue
				}
				// Like AOSP, keep the existing deadline for an active contact
				// with zero remaining seconds. Only termination removes it
				// early (TS 24.229 §5.1.1.7). A shortened event cannot renew it.
				expires, ok := parseExpires(contact.ExpiresAttr)
				if !ok || expires == 0 {
					continue
				}
				if strings.TrimSpace(contact.Event) == regInfoContactEventShortened && expires > time.Until(s.bindingExpiresAt) {
					continue
				}
				if lifetime == 0 || expires < lifetime {
					lifetime = expires
				}
				continue
			}
			if contact.terminated() {
				if contact.terminatedByNetwork() {
					networkTermination = true
					networkEvent = contact.Event
					continue
				}
				initialRequired = true
				initialReason = "registration contact terminated"
				if contact.retryAt.After(retryAt) {
					retryAt = contact.retryAt
				}
			}
		}
	}

	if networkTermination && !foundActiveContact {
		changed = s.setBindingExpiryLocked(time.Time{})
		return refresh, networkDeregisteredError(networkEvent)
	}
	if (initialRequired && !foundActiveContact) || (fullState && (!foundOwnContact || !foundActiveContact)) {
		changed = s.setBindingExpiryLocked(time.Time{})
		if initialReason == "" {
			initialReason = "registration event full state missing current contact"
		}
		return refresh, fmt.Errorf("%w: %s", &initialRegistrationRequired{retryAt: retryAt}, initialReason)
	}
	if lifetime > 0 && !s.bindingExpiresAt.IsZero() {
		changed = s.applyBindingLifetimeLocked(lifetime, true)
	}
	return refresh, nil
}

func (s *Registrar) validateRegInfoIDsLocked(info regInfo) error {
	contacts := make(map[string]string)
	for _, registration := range s.regInfoRegistrations {
		for contactID, contact := range registration.Contacts {
			contacts[contactID] = contact.URI
		}
	}
	for _, registration := range info.Registration {
		registrationID := strings.TrimSpace(registration.ID)
		if previous, ok := s.regInfoRegistrations[registrationID]; ok && !sameRegInfoURI(previous.AOR, registration.AOR) {
			return fmtRegInfoError("registration id changed address-of-record")
		}
		for previousID, previous := range s.regInfoRegistrations {
			if previousID != registrationID && sameRegInfoURI(previous.AOR, registration.AOR) {
				return fmtRegInfoError("address-of-record changed registration id")
			}
		}
		for _, contact := range registration.Contact {
			contactID := strings.TrimSpace(contact.ID)
			previous, ok := contacts[contactID]
			if !ok {
				continue
			}
			if !sameRegInfoURI(previous, contact.URI) {
				return fmtRegInfoError("contact id changed contact URI")
			}
		}
	}
	return nil
}

func sameRegInfoURI(left, right string) bool {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	leftLower := strings.ToLower(left)
	rightLower := strings.ToLower(right)
	if (strings.HasPrefix(leftLower, "sip:") || strings.HasPrefix(leftLower, "sips:")) &&
		(strings.HasPrefix(rightLower, "sip:") || strings.HasPrefix(rightLower, "sips:")) {
		return sameContactURI(left, right)
	}
	return strings.EqualFold(left, right)
}

func (s *Registrar) updateRegInfoTable(info regInfo) {
	if strings.EqualFold(strings.TrimSpace(info.State), regInfoStateFull) {
		s.regInfoRegistrations = make(map[string]regInfoRegistrationEntry, len(info.Registration))
	}
	for _, reg := range info.Registration {
		id := strings.TrimSpace(reg.ID)
		entry, ok := s.regInfoRegistrations[id]
		if !ok {
			entry = regInfoRegistrationEntry{
				Contacts: make(map[string]regInfoContactEntry, len(reg.Contact)),
			}
		}
		entry.AOR = strings.TrimSpace(reg.AOR)
		entry.State = strings.TrimSpace(reg.State)
		if entry.Contacts == nil {
			entry.Contacts = make(map[string]regInfoContactEntry, len(reg.Contact))
		}
		for _, contact := range reg.Contact {
			row := regInfoContactEntry{
				regInfoContact: cloneRegInfoContact(contact),
				version:        s.regInfoVersion,
			}
			// RFC 3680 §5.1 measures probation from this NOTIFY. A partial
			// update of another contact must not restart the wait.
			if strings.TrimSpace(contact.Event) == regInfoContactEventProbation {
				if delay, ok := parseDeltaSeconds(contact.RetryAfter); ok && delay > 0 {
					row.retryAt = time.Now().Add(delay)
				}
			}
			entry.Contacts[strings.TrimSpace(contact.ID)] = row
		}
		s.regInfoRegistrations[id] = entry
	}
}

func cloneRegInfoContact(contact regInfoContact) regInfoContact {
	contact.Unknown = append([]regInfoUnknownParam(nil), contact.Unknown...)
	return contact
}

func (r regInfoRegistrationEntry) terminated() bool {
	return strings.EqualFold(strings.TrimSpace(r.State), regInfoRegistrationStateTerminated)
}

func (c regInfoContact) terminatedByNetwork() bool {
	return c.terminated() && networkDeregistrationEvent(c.Event)
}

func networkDeregistrationEvent(event string) bool {
	switch strings.ToLower(strings.TrimSpace(event)) {
	case regInfoContactEventUnregistered, regInfoContactEventDeactivated, regInfoContactEventRejected:
		return true
	default:
		return false
	}
}

func contactMatchesCurrentBinding(contact regInfoContact, state State, contactURI string, registerCallID string, registerCSeq int64) bool {
	regID := contactRegistrationID(contact)
	if state.registrationID != 0 && regID != 0 && regID != state.registrationID {
		return false
	}
	if sameRegisterContactURI(contact.URI, contactURI) {
		return true
	}
	// TS 24.229 section 5.1.1.2.1 recommends a globally unique Contact user,
	// which each Registrar generates. Some IMS proxies preserve that user but
	// rewrite the host, port and parameters in reginfo. RFC 3680 section 5.1
	// makes callid, cseq and unknown-param optional, so match the unique user
	// when those other binding identifiers are unavailable.
	var got, want comparableSIPURI
	gotErr := got.UnmarshalText([]byte(contact.URI))
	wantErr := want.UnmarshalText([]byte(contactURI))
	if gotErr == nil && wantErr == nil && got.scheme == want.scheme && want.userinfo != "" && got.userinfo == want.userinfo {
		return true
	}
	instance := contactSIPInstance(contact)
	if instance != "" && strings.EqualFold(instance, currentSIPInstance(state)) {
		if state.registrationID == 0 || regID == state.registrationID {
			return true
		}
	}
	if strings.TrimSpace(contact.CallID) != strings.TrimSpace(registerCallID) {
		return false
	}
	cseq, err := strconv.ParseInt(strings.TrimSpace(contact.CSeq), 10, 64)
	return err == nil && cseq == registerCSeq
}

func contactRegistrationID(contact regInfoContact) uint32 {
	for _, param := range contact.Unknown {
		if !strings.EqualFold(strings.TrimSpace(param.Name), "reg-id") {
			continue
		}
		if regID, ok := parseRegistrationID(param.Value); ok {
			return regID
		}
	}
	return 0
}

func contactSIPInstance(contact regInfoContact) string {
	for _, param := range contact.Unknown {
		if strings.EqualFold(strings.TrimSpace(param.Name), "+sip.instance") {
			return normalizeSIPInstance(param.Value)
		}
	}
	return ""
}

func currentSIPInstance(state State) string {
	imei := strings.TrimSpace(state.IMEI)
	if imei == "" {
		return ""
	}
	return imeiURN(imei)
}

func normalizeSIPInstance(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, `"`)
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "<") && strings.HasSuffix(value, ">") {
		value = strings.TrimSpace(value[1 : len(value)-1])
	}
	const imeiURNPrefix = "urn:gsma:imei:"
	if len(value) > len(imeiURNPrefix) && strings.EqualFold(value[:len(imeiURNPrefix)], imeiURNPrefix) {
		if imei := value[len(imeiURNPrefix):]; validIMEI(imei) {
			return imeiURN(imei)
		}
	}
	return value
}

func networkDeregisteredError(event string) error {
	event = strings.TrimSpace(event)
	if event == "" {
		return errNetworkDeregistered
	}
	return fmt.Errorf("%w: %s", errNetworkDeregistered, event)
}

func samePublicIdentity(aor string, state State) bool {
	aor = strings.TrimSpace(aor)
	if aor == "" {
		return false
	}
	identities := []string{
		state.PublicIdentity,
		state.DefaultPublicID,
		state.SIPPublicID,
		state.TelPublicID,
	}
	return slices.ContainsFunc(identities, func(identity string) bool {
		if strings.HasPrefix(strings.ToLower(aor), "sip:") || strings.HasPrefix(strings.ToLower(aor), "sips:") {
			return sameContactURI(aor, identity)
		}
		return strings.EqualFold(strings.TrimSpace(identity), aor)
	})
}
