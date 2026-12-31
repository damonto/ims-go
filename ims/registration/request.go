package registration

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/damonto/ims-go/ims/pidf"
	"github.com/damonto/ims-go/ims/security"
	"github.com/damonto/ims-go/ims/sip"
)

func (s *Registrar) buildRegister(auth *security.Authorization, verify *security.Param) sip.Message {
	return s.buildRegisterForFlow(auth, verify, s.CurrentFlow())
}

func (s *Registrar) buildRegisterForFlow(auth *security.Authorization, verify *security.Param, flow Flow) sip.Message {
	return s.buildRegisterForFlowWithAuthorizationHeader(auth, verify, flow, s.currentAuthorizationHeaderName())
}

func (s *Registrar) buildRegisterForFlowWithAuthorizationHeader(auth *security.Authorization, verify *security.Param, flow Flow, authorizationHeader string) sip.Message {
	contactPort := flow.RegisterPort
	viaPort := contactPort
	if registerUsesProtectedPort(auth, verify) {
		contactPort = flow.SecurityClient.PortS
		viaPort = flow.SecurityClient.PortC
		if sip.TransportToken(s.sess.LocalAddr()) == "UDP" {
			viaPort = flow.SecurityClient.PortS
		}
	}
	legacyAuthorization := ""
	if auth == nil {
		legacyAuthorization = s.initialAuthorizationValue()
	}
	return s.buildRegisterRequestForFlow(auth, legacyAuthorization, verify, flow, s.registerContactValueForFlow(flow, contactPort), expiresSeconds(s.requestedRegisterExpires()), viaPort, authorizationHeader)
}

func (s *Registrar) buildDeregister(auth *security.Authorization, verify *security.Param) sip.Message {
	flow := s.CurrentFlow()
	contactPort := flow.RegisterPort
	viaPort := flow.RegisterPort
	if registerUsesProtectedPort(auth, verify) {
		contactPort = flow.SecurityClient.PortS
		viaPort = flow.SecurityClient.PortC
		if sip.TransportToken(s.sess.LocalAddr()) == "UDP" {
			viaPort = flow.SecurityClient.PortS
		}
	}
	contact := "*"
	if s.cfg.RegistrationGroup != nil {
		contact = s.registerContactValueForFlow(flow, contactPort) + ";expires=0"
	}
	return s.buildRegisterRequestForFlow(auth, "", verify, flow, contact, 0, viaPort, s.currentAuthorizationHeaderName())
}

func (s *Registrar) registerRealm(auth *security.Authorization) string {
	realm := strings.TrimPrefix(s.State().RegisterURI, "sip:")
	if auth == nil || strings.TrimSpace(auth.Realm) == "" {
		return realm
	}
	return auth.Realm
}

func (s *Registrar) initialAuthorizationValue() string {
	return (security.Authorization{
		Nonce:              "",
		URI:                s.State().RegisterURI,
		Response:           "",
		Username:           s.State().PrivateIdentity,
		Realm:              s.registerRealm(nil),
		Algorithm:          s.cfg.AuthAlgorithm,
		IntegrityProtected: registerInitialIntegrityProtectedValue(s.cfg.AuthAlgorithm),
	}).String()
}

func (s *Registrar) nextRegisterTransaction() (int64, string, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cseq++
	if s.cseq > maxSIPCSeq {
		callID, sessionID, tag, _ := sip.NewTransaction()
		s.callID = callID
		s.sessionID = sessionID
		s.tag = tag
		s.cseq = 1
	}
	return s.cseq, s.callID, s.sessionID, s.tag
}

func (s *Registrar) nextStandaloneCSeq() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cseq++
	if s.cseq > maxSIPCSeq {
		s.cseq = 1
	}
	return s.cseq
}

func (s *Registrar) resetRegisterTransaction() {
	callID, sessionID, tag, _ := sip.NewTransaction()
	s.mu.Lock()
	s.callID = callID
	s.sessionID = sessionID
	s.tag = tag
	s.cseq = 0
	s.mu.Unlock()
}

func (s *Registrar) buildRegisterRequestForFlow(auth *security.Authorization, legacyAuthorization string, verify *security.Param, flow Flow, contact string, expiresSeconds int64, viaPort int, authorizationHeader string) sip.Message {
	_, _, _, branch := sip.NewTransaction()
	state := s.State()
	cseq, callID, sessionID, tag := s.nextRegisterTransaction()
	state.Flow = flow.clone()
	state.SecurityClient = flow.SecurityClient
	state.SecurityClients = append(security.Params(nil), flow.SecurityClients...)
	state.SecurityVerify = nil
	if flow.SecurityVerify != nil {
		verifyCopy := *flow.SecurityVerify
		state.SecurityVerify = &verifyCopy
	}
	state.ContactHost = flow.ContactHost
	state.RegisterPort = flow.RegisterPort
	state.MessagePort = flow.MessagePort
	msg := sip.NewRequest("REGISTER", state.RegisterURI)
	msg.Headers.Add("To", fmt.Sprintf("<%s>", state.PublicIdentity))
	msg.Headers.Add("From", fmt.Sprintf("<%s>;tag=%s", state.PublicIdentity, tag))
	msg.Headers.Add("Expires", strconv.FormatInt(expiresSeconds, 10))
	if registerUsesIPSec(auth, verify, authorizationAlgorithm(legacyAuthorization, s.cfg.AuthAlgorithm)) {
		verifyValue := securityVerifyValueForFlow(flow, verify)
		sip.SecurityAgreement{Verify: verifyValue, Required: true}.Apply(&msg)
		msg.Headers.Add("Security-Client", state.Flow.SecurityClientValue())
	}
	msg.Headers.Add("Call-ID", callID)
	msg.Headers.Add("Session-ID", sessionID)
	msg.Headers.Add("Contact", contact)
	supported := "path"
	if s.multipleRegistration() {
		supported += ",outbound"
	}
	msg.Headers.Add("Supported", supported)
	if auth != nil {
		msg.Headers.Add(registerAuthorizationHeaderName(authorizationHeader), auth.String())
	} else if legacyAuthorization != "" {
		msg.Headers.Add("Authorization", legacyAuthorization)
	}
	msg.Headers.Add("CSeq", fmt.Sprintf("%d REGISTER", cseq))
	transport := sip.TransportToken(s.sess.LocalAddr())
	msg.Headers.Add("Via", sip.BuildViaWithOptions(transport, state.ContactHost, viaPort, branch, sip.ViaOptions{
		Keep: true,
	}))
	accessNetworkInfo := s.CurrentAccessNetworkInfo()
	if !registerCanCarryAccessNetworkInfo(accessNetworkInfo, auth, verify, flow) {
		accessNetworkInfo = ""
	}
	sip.ClientRequestPolicy{
		UserAgent:         state.UserAgent,
		AccessNetworkInfo: accessNetworkInfo,
	}.Apply(&msg)
	if s.includePIDFForRegister() {
		s.setRegisterPIDFBody(&msg, state)
	}
	return msg
}

func registerCanCarryAccessNetworkInfo(accessNetworkInfo string, auth *security.Authorization, verify *security.Param, flow Flow) bool {
	if auth != nil || verify != nil || flow.SecurityVerify != nil {
		return true
	}
	// LTE PANI is valid on the bootstrap REGISTER and is required by some
	// carrier SBCs. Keep the old delayed behavior for Wi-Fi PANI, whose
	// bootstrap semantics vary between deployments.
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(accessNetworkInfo)), "3GPP-")
}

func registerUsesIPSec(auth *security.Authorization, verify *security.Param, algorithm string) bool {
	if verify != nil {
		return true
	}
	if auth != nil {
		return !registerUsesTLSAKA(auth.Algorithm)
	}
	return !registerUsesTLSAKA(algorithm)
}

func registerUsesProtectedPort(auth *security.Authorization, verify *security.Param) bool {
	if verify != nil {
		return true
	}
	if auth == nil {
		return false
	}
	return !registerUsesTLSAKA(auth.Algorithm)
}

func authorizationAlgorithm(authorization, fallback string) string {
	if authorization == "" {
		return fallback
	}
	for _, field := range splitAuthorizationFields(authorization) {
		name, value, ok := strings.Cut(strings.TrimSpace(field), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "algorithm") {
			return strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	return fallback
}

func splitAuthorizationFields(value string) []string {
	if strings.HasPrefix(strings.ToLower(value), "digest ") {
		value = value[len("Digest "):]
	}
	fields := make([]string, 0, strings.Count(value, ",")+1)
	start := 0
	inQuotes := false
	for i := range len(value) {
		switch value[i] {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if inQuotes {
				continue
			}
			fields = append(fields, value[start:i])
			start = i + 1
		}
	}
	fields = append(fields, value[start:])
	return fields
}

func registerInitialIntegrityProtectedValue(algorithm string) string {
	if registerUsesTLSAKA(algorithm) {
		return "tls-connected"
	}
	return "no"
}

func registerIntegrityProtectedValue(algorithm string) string {
	if registerUsesTLSAKA(algorithm) {
		return "tls-connected"
	}
	return "yes"
}

func registerUsesTLSAKA(algorithm string) bool {
	return strings.EqualFold(strings.TrimSpace(algorithm), security.AlgorithmAKAv2SHA256)
}

func securityServerSupportsTLS(values []string) bool {
	var params security.Params
	for _, value := range values {
		if err := params.UnmarshalText([]byte(value)); err != nil {
			continue
		}
		for _, param := range params {
			if strings.EqualFold(param.Mechanism, "tls") {
				return true
			}
		}
	}
	return false
}

func (s *Registrar) includePIDFForRegister() bool {
	return s.cfg.GeolocationCountry != "" && pidf.Enabled(s.cfg.GeolocationPIDFRegister, s.cfg.CellularAccess, false)
}

func (s *Registrar) setRegisterPIDFBody(msg *sip.Message, state State) {
	locationID := "pidf-" + sip.RandomAlphaNum(16)
	msg.Headers.Add("Geolocation", "<cid:"+locationID+">")
	msg.Headers.Add("Geolocation-Routing", "yes")
	msg.Headers.Add("Content-Type", "application/pidf+xml")
	msg.Headers.Add("Content-ID", "<"+locationID+">")
	msg.Headers.Add("Content-Disposition", "render;handling=optional")
	msg.Body = pidf.Build(registerPIDFEntityURI(state), state.GeolocationCountry)
}

func registerPIDFEntityURI(state State) string {
	if state.UseTelURIForPIDFXML {
		if uri := strings.TrimSpace(state.TelPublicID); uri != "" {
			return uri
		}
	}
	if uri := strings.TrimSpace(state.SIPPublicID); uri != "" {
		return uri
	}
	if uri := strings.TrimSpace(state.DefaultPublicID); uri != "" {
		return uri
	}
	return state.PublicIdentity
}

func (s *Registrar) buildSubscribe() sip.Message {
	return s.buildSubscribeWithDialog(subscriptionDialog{})
}

func (s *Registrar) buildSubscribeWithDialog(subscription subscriptionDialog) sip.Message {
	state := s.State()
	publicID := subscribePublicIdentity(state)
	callID := subscription.callID
	sessionID := subscription.sessionID
	localTag := subscription.localTag
	newCallID, newSessionID, newTag, branch := sip.NewTransaction()
	if callID == "" {
		callID = newCallID
	}
	if sessionID == "" {
		sessionID = newSessionID
	}
	if localTag == "" {
		localTag = newTag
	}
	cseq := subscription.cseq
	if cseq > 0 {
		cseq++
	} else {
		cseq = s.nextStandaloneCSeq()
	}
	requestURI := publicID
	if subscription.active && strings.TrimSpace(subscription.targetURI) != "" {
		requestURI = subscription.targetURI
	}
	msg := sip.NewRequest("SUBSCRIBE", requestURI)
	msg.Headers.Add("Accept", regInfoContentType)
	msg.Headers.Add("Expires", strconv.FormatInt(expiresSeconds(s.requestedSubscribeExpires()), 10))
	msg.Headers.Add("Event", regEventPackage)
	msg.Headers.Add("From", subscribeHeaderWithTag(subscription.localHeader, publicID, localTag))
	msg.Headers.Add("To", subscribeHeaderWithTag(subscription.remoteHeader, publicID, subscription.remoteTag))
	msg.Headers.Add("Call-ID", callID)
	msg.Headers.Add("Session-ID", sessionID)
	msg.Headers.Add("Contact", s.subscribeContactValue())
	msg.Headers.Add("CSeq", fmt.Sprintf("%d SUBSCRIBE", cseq))
	msg.Headers.Add("Via", sip.BuildVia(sip.TransportToken(s.sess.LocalAddr()), state.ContactHost, s.messagePort(), branch))
	if subscription.active {
		s.StrictDialogRequestPolicy(subscription.routeSet).Apply(&msg)
	} else {
		s.RequestPolicy().Apply(&msg)
	}
	return msg
}

func subscribePublicIdentity(state State) string {
	if state.DefaultPublicID != "" {
		return state.DefaultPublicID
	}
	return state.PublicIdentity
}

func subscribeHeaderWithTag(headerValue, fallbackURI, tag string) string {
	if strings.TrimSpace(tag) == "" {
		if strings.TrimSpace(headerValue) != "" {
			return headerValue
		}
		return fmt.Sprintf("<%s>", fallbackURI)
	}
	return sip.WithTag(headerValue, fallbackURI, tag)
}

func (s *Registrar) messagePort() int {
	flow := s.CurrentFlow()
	if flow.MessagePort != 0 {
		return flow.MessagePort
	}
	return flow.RegisterPort
}

func (s *Registrar) subscribeContactValue() string {
	return fmt.Sprintf("<%s>;text", s.State().RequestContactURI())
}

func firstAddressURI(values []string) string {
	for _, value := range values {
		if uri := strings.TrimSpace(sip.AddressURI(value)); uri != "" {
			return uri
		}
	}
	return ""
}

func reverseHeaderValues(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for i := len(values) - 1; i >= 0; i-- {
		if value := strings.TrimSpace(values[i]); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func (s *Registrar) registerContactValueForFlow(flow Flow, port int) string {
	params := []string{
		`audio`,
		`+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`,
		`+g.3gpp.mid-call`,
		`+g.3gpp.ps2cs-srvcc-orig-pre-alerting`,
		`+g.3gpp.smsip`,
		`+g.3gpp.smsip-msisdn-less`,
		`+g.3gpp.srvcc-alerting`,
	}
	if s.cfg.NetworkInitiatedUSSD {
		params = append(params, "+g.3gpp.nw-init-ussi")
	}
	if s.cfg.IMEI != "" {
		params = append(params, fmt.Sprintf(`+sip.instance="<%s>"`, imeiURN(s.cfg.IMEI)))
	}
	if s.multipleRegistration() {
		params = append(params,
			"reg-id="+strconv.FormatUint(uint64(s.cfg.RegistrationID), 10),
			"q="+formatRegistrationPreference(s.cfg.RegistrationPreference),
		)
	}
	params = append(params, "text")
	return fmt.Sprintf("<%s>;%s", s.registerContactURI(flow.ContactHost, port), strings.Join(params, ";"))
}

func (s *Registrar) multipleRegistration() bool {
	return s.cfg.RegistrationGroup != nil && s.group.multipleRegistrationEnabled()
}

func formatRegistrationPreference(preference int) string {
	if preference >= 1000 {
		return "1.0"
	}
	fraction := strings.TrimRight(fmt.Sprintf("%03d", preference), "0")
	return "0." + fraction
}

func contactURI(host string, port int) string {
	return "sip:" + net.JoinHostPort(host, strconv.Itoa(port))
}

func (s *Registrar) localContactURI(host string, port int) string {
	uri := contactURI(host, port)
	if strings.EqualFold(sip.TransportToken(s.sess.LocalAddr()), "TCP") {
		return uri + ";transport=tcp"
	}
	return uri
}

func (s *Registrar) registerContactURI(host string, port int) string {
	uri := s.localContactURI(host, port)
	return "sip:" + s.contactUser + "@" + strings.TrimPrefix(uri, "sip:")
}
