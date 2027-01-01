package registration

import (
	"encoding"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/sip"
)

func associatedURIsFromMessage(msg sip.Message) []string {
	uris := make([]string, 0)
	for _, value := range msg.HeadersByName("P-Associated-URI") {
		for _, part := range sip.SplitHeaderList(value) {
			uri := strings.TrimSpace(part)
			scheme, _ := sip.CutURIScheme(uri)
			if scheme != sip.SchemeTEL && !scheme.IsSIP() {
				uri = strings.TrimSpace(sip.AddressURI(part))
			}
			if uri != "" {
				uris = append(uris, uri)
			}
		}
	}
	return uris
}

type registerBinding struct {
	uri      string
	instance string
	regID    uint32
}

func registerResponseExpires(msg sip.Message, binding registerBinding, requested time.Duration) (time.Duration, error) {
	matched := false
	contacts := msg.HeadersByName("Contact")
	for _, value := range contacts {
		for _, part := range sip.SplitHeaderList(value) {
			if !contactMatchesRegisterBinding(part, binding) {
				continue
			}
			matched = true
			_, params := sip.AddressURIAndParams(part)
			if expires, ok := parseExpires(sip.HeaderParam(params, "expires")); ok {
				return expires, nil
			}
		}
	}
	if binding.regID != 0 && !matched {
		return 0, fmt.Errorf("%w: reg-id %d", errRegisterBindingMissing, binding.regID)
	}
	// RFC 3261 §10.2.4 lists all current bindings. Tolerate a missing
	// Contact on a single flow, but never apply another UA's lifetime.
	if !matched && len(contacts) != 0 {
		return 0, errRegisterBindingMissing
	}
	// Some peers quote the delta-seconds value. AOSP accepts that form too.
	value := strings.TrimSpace(msg.Header("Expires"))
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	if expires, ok := parseExpires(value); ok {
		return expires, nil
	}
	// Keep accepting peers that omit both lifetimes. Use the whole seconds
	// actually requested on the wire.
	return time.Duration(expiresSeconds(requested)) * time.Second, nil
}

func contactMatchesRegisterBinding(value string, binding registerBinding) bool {
	uri, params := sip.AddressURIAndParams(value)
	if uri == "" {
		return false
	}
	regID, hasRegID := parseRegistrationID(sip.HeaderParam(params, "reg-id"))
	if hasRegID && binding.regID != 0 && regID != binding.regID {
		return false
	}
	instance := normalizeSIPInstance(sip.HeaderParam(params, "+sip.instance"))
	if instance != "" && binding.instance != "" && !strings.EqualFold(instance, binding.instance) {
		return false
	}
	if registerContactURIMatches(uri, binding.uri, binding.regID == 0) {
		return true
	}
	return binding.regID != 0 && hasRegID && regID == binding.regID &&
		instance != "" && strings.EqualFold(instance, binding.instance)
}

func parseRegistrationID(value string) (uint32, bool) {
	regID, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
	return uint32(regID), err == nil
}

func sameRegisterContactURI(got, want string) bool {
	return registerContactURIMatches(got, want, false)
}

func registerContactURIMatches(got, want string, allowRewrite bool) bool {
	if sameContactURI(got, want) {
		return true
	}
	var gotURI, wantURI comparableSIPURI
	if gotURI.UnmarshalText([]byte(got)) != nil || wantURI.UnmarshalText([]byte(want)) != nil {
		return false
	}
	if gotURI.scheme != wantURI.scheme || gotURI.userinfo != wantURI.userinfo {
		return false
	}
	// Each registrar uses a unique random Contact user. A proxy may
	// rewrite its host and port, but multiple flows require a stricter match.
	if (!allowRewrite || wantURI.userinfo == "") && !sameSIPHostPort(gotURI.hostPort, wantURI.hostPort) {
		return false
	}
	gotTransport, gotHasTransport := gotURI.parameters["transport"]
	wantTransport, wantHasTransport := wantURI.parameters["transport"]
	if gotHasTransport && wantHasTransport && gotTransport != wantTransport {
		return false
	}
	// Some IMS registrars omit the transport parameter in the response.
	return true
}

func sameContactURI(got, want string) bool {
	var gotURI, wantURI comparableSIPURI
	if gotURI.UnmarshalText([]byte(got)) != nil || wantURI.UnmarshalText([]byte(want)) != nil {
		return false
	}
	return gotURI.scheme == wantURI.scheme &&
		gotURI.userinfo == wantURI.userinfo &&
		sameSIPHostPort(gotURI.hostPort, wantURI.hostPort) &&
		uriParametersMatch(gotURI.parameters, wantURI.parameters) &&
		uriComponentsMatch(gotURI.headers, wantURI.headers)
}

func sameSIPHostPort(left, right string) bool {
	leftHost, leftPort, leftErr := net.SplitHostPort(left)
	rightHost, rightPort, rightErr := net.SplitHostPort(right)
	if leftErr == nil && rightErr == nil && leftPort == rightPort {
		leftAddr, leftAddrErr := netip.ParseAddr(leftHost)
		rightAddr, rightAddrErr := netip.ParseAddr(rightHost)
		if leftAddrErr == nil && rightAddrErr == nil {
			return leftAddr == rightAddr
		}
	}
	return strings.EqualFold(left, right)
}

type comparableSIPURI struct {
	scheme     sip.URIScheme
	userinfo   string
	hostPort   string
	parameters map[string]string
	headers    map[string]string
}

var _ encoding.TextUnmarshaler = (*comparableSIPURI)(nil)

func (u *comparableSIPURI) UnmarshalText(text []byte) error {
	value := strings.TrimSpace(string(text))
	scheme, rest := sip.CutURIScheme(value)
	if scheme == "" {
		return errors.New("parsing SIP URI: scheme is missing")
	}
	if !scheme.IsSIP() {
		return errors.New("parsing SIP URI: scheme must be sip or sips")
	}
	userinfo := ""
	if at := strings.IndexByte(rest, '@'); at >= 0 {
		userinfo = normalizeURIPercentEncoding(rest[:at])
		rest = rest[at+1:]
		if userinfo == "" || rest == "" {
			return errors.New("parsing SIP URI: user or host is empty")
		}
	}
	rest, headerText, _ := strings.Cut(rest, "?")
	authority, parameterText, _ := strings.Cut(rest, ";")
	if authority == "" || strings.ContainsAny(authority, " \t\r\n") {
		return errors.New("parsing SIP URI: host is empty or contains whitespace")
	}
	hostPort := authority
	parameters, parametersOK := parseURIComponents(parameterText, ";")
	if !parametersOK {
		return errors.New("parsing SIP URI: invalid parameters")
	}
	headers, headersOK := parseURIComponents(headerText, "&")
	if !headersOK {
		return errors.New("parsing SIP URI: invalid headers")
	}
	*u = comparableSIPURI{
		scheme:     scheme,
		userinfo:   userinfo,
		hostPort:   hostPort,
		parameters: parameters,
		headers:    headers,
	}
	return nil
}

func parseURIComponents(value, separator string) (map[string]string, bool) {
	if value == "" {
		return nil, true
	}
	components := make(map[string]string)
	for component := range strings.SplitSeq(value, separator) {
		name, componentValue, hasValue := strings.Cut(strings.TrimSpace(component), "=")
		name = strings.ToLower(normalizeURIPercentEncoding(name))
		if name == "" {
			return nil, false
		}
		if _, exists := components[name]; exists {
			return nil, false
		}
		if hasValue {
			componentValue = strings.ToLower(normalizeURIPercentEncoding(strings.TrimSpace(componentValue)))
		} else {
			componentValue = ""
		}
		components[name] = componentValue
	}
	return components, true
}

func uriParametersMatch(left, right map[string]string) bool {
	for name, leftValue := range left {
		if rightValue, ok := right[name]; ok && leftValue != rightValue {
			return false
		}
	}
	for _, name := range []string{"transport", "user", "ttl", "method", "maddr"} {
		_, leftHas := left[name]
		_, rightHas := right[name]
		if leftHas != rightHas {
			return false
		}
	}
	return true
}

func uriComponentsMatch(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for name, leftValue := range left {
		if rightValue, ok := right[name]; !ok || leftValue != rightValue {
			return false
		}
	}
	return true
}

func normalizeURIPercentEncoding(value string) string {
	var normalized strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '%' || i+2 >= len(value) {
			normalized.WriteByte(value[i])
			continue
		}
		high, highOK := hexDigit(value[i+1])
		low, lowOK := hexDigit(value[i+2])
		if !highOK || !lowOK {
			normalized.WriteByte(value[i])
			continue
		}
		decoded := high<<4 | low
		if uriUnreserved(decoded) {
			normalized.WriteByte(decoded)
		} else {
			normalized.WriteByte('%')
			normalized.WriteByte("0123456789ABCDEF"[high])
			normalized.WriteByte("0123456789ABCDEF"[low])
		}
		i += 2
	}
	return normalized.String()
}

func hexDigit(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

func uriUnreserved(value byte) bool {
	return value >= 'a' && value <= 'z' ||
		value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' ||
		strings.ContainsRune("-_.!~*'()", rune(value))
}

func (s *Registrar) currentRegisterContactURI() string {
	return s.currentRegisterBinding().uri
}

func (s *Registrar) currentRegisterBinding() registerBinding {
	return s.registerBindingForFlow(s.CurrentFlow())
}

func (s *Registrar) registerBindingForFlow(flow Flow) registerBinding {
	port := flow.RegisterPort
	if flow.MessagePort != 0 {
		port = flow.MessagePort
	}
	state := s.State()
	registrationID := uint32(0)
	if s.multipleRegistration() {
		registrationID = state.registrationID
	}
	return registerBinding{
		uri:      s.registerContactURI(flow.ContactHost, port),
		instance: currentSIPInstance(state),
		regID:    registrationID,
	}
}

func (s *Registrar) setAssociatedURIsLocked(uris []string) bool {
	changed := !slices.Equal(s.state.AssociatedURIs, uris)
	s.state.AssociatedURIs = uris
	if len(uris) == 0 {
		return changed
	}
	s.state.DefaultPublicID = uris[0]
	s.state.SIPPublicID = ""
	s.state.TelPublicID = ""
	for _, uri := range uris {
		scheme, _ := sip.CutURIScheme(uri)
		if scheme.IsSIP() && s.state.SIPPublicID == "" {
			s.state.SIPPublicID = uri
		}
		if scheme == sip.SchemeTEL && s.state.TelPublicID == "" {
			s.state.TelPublicID = uri
		}
	}
	return changed
}

func (s *Registrar) applyServiceRoutes(msg sip.Message) {
	routes := serviceRoutesFromMessage(msg)
	s.mu.Lock()
	s.flow.ServiceRoutes = append([]string(nil), routes...)
	s.mu.Unlock()
}

func serviceRoutesFromMessage(msg sip.Message) []string {
	routes := make([]string, 0)
	for _, value := range msg.HeadersByName("Service-Route") {
		for _, route := range sip.SplitHeaderList(value) {
			scheme, _ := sip.CutURIScheme(sip.AddressURI(route))
			if scheme.IsSIP() {
				routes = append(routes, route)
			}
		}
	}
	return routes
}

// A shortened binding changes the renewal time, not the duration requested
// in the next REGISTER (TS 24.229 §§5.1.1.4.1, 5.1.1.5A).
func (s *Registrar) requestedRegisterExpires() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requestedExpires
}

func expiresSeconds(expires time.Duration) int64 {
	return max(1, int64(expires/time.Second))
}

func (s *Registrar) refreshInterval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.binding.refreshAt.IsZero() {
		return refreshIntervalFor(s.cfg.RegisterExpires)
	}
	return max(0, time.Until(s.binding.refreshAt))
}

type registerGrant struct {
	expires            time.Duration
	singleRegistration bool
}

// Match the binding before a single-registration fallback drops the reg-id
// used for this request (TS 24.229 §5.1.1.4.1, RFC 3261 §10.2.4).
func (s *Registrar) checkRegisterResponse(msg sip.Message, flow Flow) (registerGrant, error) {
	binding := s.registerBindingForFlow(flow)
	expires, err := registerResponseExpires(msg, binding, s.requestedRegisterExpires())
	if err != nil {
		if binding.regID == 0 && errors.Is(err, errRegisterBindingMissing) {
			s.setRegistered(false)
			return registerGrant{}, initialRegistrationRequiredAfterError(err)
		}
		return registerGrant{}, err
	}
	if expires == 0 {
		// An explicit zero also invalidates a previously active binding.
		// Do not promote the proposed flow or displace another owner.
		s.setRegistered(false)
		return registerGrant{}, initialRegistrationRequiredAfterError(errors.New("REGISTER granted a zero lifetime"))
	}
	return registerGrant{
		expires:            expires,
		singleRegistration: s.cfg.RegistrationGroup != nil && (binding.regID == 0 || !msg.HeaderHasToken("Require", "outbound")),
	}, nil
}

func (s *Registrar) applyRegisterCapability(singleRegistration bool) {
	outbound := !singleRegistration && s.multipleRegistration()
	if !singleRegistration {
		s.mu.Lock()
		s.flow.Outbound = outbound
		s.mu.Unlock()
		return
	}
	previousRetire := s.group.setSingleRegistrationOwner(s.cfg.RegistrationID, s.cfg.RegistrationPreference, s.retireSingleRegistration)
	s.mu.Lock()
	s.flow.Outbound = false
	s.mu.Unlock()
	if previousRetire != nil {
		previousRetire()
	}
	s.logger.Info("IMS registrar does not support multiple registration; using one preferred flow", "registration_id", s.cfg.RegistrationID)
}

func (s *Registrar) applyRegisterSuccess(msg sip.Message, grant registerGrant) {
	s.applyRegisterCapability(grant.singleRegistration)
	// Reginfo versions belong to the subscription, which survives a REGISTER
	// refresh (RFC 3680 §5.2). A duplicate NOTIFY must not move the new deadline.
	s.rememberRegisterTransaction(msg)
	s.applyServiceRoutes(msg)
	s.applyAuthenticationInfo(msg)
	uris := associatedURIsFromMessage(msg)
	s.mu.Lock()
	identitiesChanged := s.setAssociatedURIsLocked(uris)
	changed := s.applyBindingLifetimeLocked(grant.expires, false)
	s.mu.Unlock()
	s.extendActiveSecureAssociationLifetime(s.secureAssociationExpiresAt(time.Now(), grant.expires))
	s.applyRegisterKeepAlive(msg)
	if changed || identitiesChanged {
		s.notifyRegistrationChange()
	}
}

func (s *Registrar) clearRegistrationState(mode secureCleanupMode) error {
	secureErr := s.clearSecureResources(mode)
	s.resetRegistrationState()
	return secureErr
}

func (s *Registrar) resetRegistrationState() {
	flow := s.CurrentFlow()
	nextFlow := newFlow(flow.ContactHost, flow.RegisterPort, ipsecAlgorithmsFromConfig(s.cfg))
	callID, sessionID, tag, _ := sip.NewTransaction()

	s.mu.Lock()
	changed := s.setBindingExpiryLocked(time.Time{})
	s.state.AssociatedURIs = nil
	s.state.DefaultPublicID = s.state.PublicIdentity
	s.state.SIPPublicID = ""
	s.state.TelPublicID = ""
	s.state.RegisterExpires = s.cfg.RegisterExpires
	s.requestedExpires = s.cfg.RegisterExpires
	s.state.Flow = Flow{}
	s.state.ServiceRoutes = nil
	s.state.SecurityClient = nextFlow.SecurityClient
	s.state.SecurityClients = append(security.Params(nil), nextFlow.SecurityClients...)
	s.state.SecurityVerify = nil
	s.state.ContactHost = nextFlow.ContactHost
	s.state.RegisterPort = nextFlow.RegisterPort
	s.state.MessagePort = nextFlow.MessagePort
	s.flow = nextFlow
	s.authCK = nil
	s.authIK = nil
	s.authNonce = ""
	s.authRealm = ""
	s.authAlgorithm = ""
	s.authQOP = ""
	s.authOpaque = ""
	s.authHeader = ""
	s.authNonceCount = 0
	s.authDigestNonce = ""
	s.authDigestAlgorithm = ""
	s.authDigestPassword = ""
	s.callID = callID
	s.sessionID = sessionID
	s.tag = tag
	s.cseq = 0
	s.lastRegisterCallID = ""
	s.lastRegisterCSeq = 0
	s.regEvent.expires = 0
	s.regEvent.minExpires = 0
	s.regEvent.retryAt = time.Time{}
	s.regEvent.unsupported = false
	s.regEvent.started = false
	s.regEvent.dialog = subscriptionDialog{}
	s.regEvent.version = 0
	s.regEvent.versionSet = false
	s.regEvent.registrations = make(map[string]regInfoRegistrationEntry)
	s.mu.Unlock()
	s.releaseRegistrationOwnership()
	if changed {
		s.notifyRegistrationChange()
	}
}

func (s *Registrar) rememberRegisterTransaction(msg sip.Message) {
	callID := strings.TrimSpace(msg.Header("Call-ID"))
	cseq := sip.CSeqNumber(msg.Header("CSeq"))
	if callID == "" || cseq <= 0 {
		return
	}
	s.mu.Lock()
	s.lastRegisterCallID = callID
	s.lastRegisterCSeq = cseq
	s.mu.Unlock()
}

func (s *Registrar) setRegistered(registered bool) {
	s.mu.Lock()
	var changed bool
	if registered {
		changed = s.applyBindingLifetimeLocked(s.state.RegisterExpires, false)
	} else {
		s.state.RegisterExpires = 0
		changed = s.setBindingExpiryLocked(time.Time{})
	}
	s.mu.Unlock()
	if !registered {
		s.releaseRegistrationOwnership()
	}
	if changed {
		s.notifyRegistrationChange()
	}
}

type bindingLifetime struct {
	refreshAt time.Time
	expiresAt time.Time
	cancel    chan struct{}
}

func (binding *bindingLifetime) renew(now time.Time, expires time.Duration, fromNotify bool) time.Time {
	expiresAt := now.Add(expires)
	refreshAt := expiresAt.Add(-min(600*time.Second, expires/2))
	// A NOTIFY reports remaining time. Halving it again on every update
	// could postpone renewal indefinitely (TS 24.229 §5.1.1.4.1).
	if !fromNotify || !now.Before(binding.expiresAt) || refreshAt.Before(binding.refreshAt) {
		binding.refreshAt = refreshAt
	}
	return expiresAt
}

func (binding *bindingLifetime) setExpiry(expiresAt time.Time, watch bool) (changed bool, cancel <-chan struct{}) {
	now := time.Now()
	registered := now.Before(expiresAt)
	changed = registered != now.Before(binding.expiresAt)
	binding.expiresAt = expiresAt
	if !registered {
		binding.refreshAt = time.Time{}
	}
	if binding.cancel != nil {
		close(binding.cancel)
		binding.cancel = nil
		// Clearing a binding can race its pending expiry notification.
		changed = changed || !registered
	}
	if registered && watch {
		binding.cancel = make(chan struct{})
	}
	return changed, binding.cancel
}

// A 423 changes the requested duration without renewing the current binding.
// Only a successful REGISTER or a fresh reginfo lifetime moves the deadline.
func (s *Registrar) applyBindingLifetimeLocked(expires time.Duration, fromNotify bool) bool {
	if s.closed || s.registrationMaintenanceStopped {
		return false
	}
	expiresAt := s.binding.renew(time.Now(), expires, fromNotify)
	s.state.RegisterExpires = expires
	changed := s.setBindingExpiryLocked(expiresAt)
	// Coalesce updates. Maintain always reads the latest absolute deadline.
	select {
	case s.registerRefreshChanged <- struct{}{}:
	default:
	}
	return changed
}

// setBindingExpiryLocked reports whether listeners need a new snapshot.
// A zero time clears the binding. An elapsed deadline retains the flow for
// a pending Retry-After without extending the binding (RFC 3261 §10.2.2).
func (s *Registrar) setBindingExpiryLocked(expiresAt time.Time) bool {
	changed, cancel := s.binding.setExpiry(expiresAt, s.cfg.OnRegistrationChange != nil)
	if cancel == nil {
		return changed
	}
	timer := time.NewTimer(time.Until(expiresAt))
	// A replaced flow stops refreshing while it awaits the network NOTIFY.
	// Its deadline still applies until renewal, explicit removal, or Close.
	s.maintenanceWG.Go(func() {
		defer timer.Stop()
		select {
		case <-cancel:
			return
		case <-timer.C:
		}
		s.mu.Lock()
		if s.binding.cancel != cancel {
			s.mu.Unlock()
			return
		}
		s.binding.cancel = nil
		s.mu.Unlock()
		s.notifyRegistrationChange()
	})
	return changed
}

func (s *Registrar) releaseRegistrationOwnership() {
	// A later initial registration probes outbound support again because the
	// selected S-CSCF can change after disconnect or P-CSCF reselection.
	s.group.releaseSingleRegistration(s.cfg.RegistrationID)
}

func (s *Registrar) isRegistered() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registeredLocked()
}

// Snapshots must be accurate even before the expiry notification runs.
func (s *Registrar) registeredLocked() bool {
	return time.Now().Before(s.binding.expiresAt)
}
