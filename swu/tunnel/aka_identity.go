package tunnel

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/damonto/ims-go/eapaka"
	usim "github.com/damonto/wwan-go/sim"
)

// TimedAKAIdentityStorage lets a Card persist the state and its issue time
// together across restarts. A zero or future issue time invalidates fast
// reauthentication. Pseudonyms have a separate lifetime (RFC 4187 §4.1.1.10).
// Implementations must copy mutable key material and protect it at rest.
// Cards without this capability use full authentication. The issuance time
// belongs to the card, even when a new tunnel config is used on reconnect.
type TimedAKAIdentityStorage interface {
	AKAIdentityStateWithTime() (usim.AKAIdentityState, time.Time)
	SetAKAIdentityStateWithTime(usim.AKAIdentityState, time.Time)
}

type akaIdentityType uint8

const (
	akaIdentityUnknown akaIdentityType = iota
	akaIdentityPermanent
	akaIdentityPseudonym
	akaIdentityFastReauth
)

func (t akaIdentityType) String() string {
	switch t {
	case akaIdentityPermanent:
		return "permanent"
	case akaIdentityPseudonym:
		return "pseudonym"
	case akaIdentityFastReauth:
		return "fast_reauth"
	default:
		return "unknown"
	}
}

type akaIdentitySelection struct {
	identity     string
	realm        string
	identityType akaIdentityType
	state        usim.AKAIdentityState
}

const (
	mccDigitCount      = 3
	mncShortDigitCount = 2
	mncLongDigitCount  = 3
)

func cloneAKAIdentityState(state usim.AKAIdentityState) usim.AKAIdentityState {
	return usim.AKAIdentityState{
		Pseudonym:      state.Pseudonym,
		ReauthIdentity: state.ReauthIdentity,
		Counter:        state.Counter,
		MK:             append([]byte(nil), state.MK...),
		KEncr:          append([]byte(nil), state.KEncr...),
		KAut:           append([]byte(nil), state.KAut...),
	}
}

func loadAKAIdentityState(card Card, lifetime time.Duration) usim.AKAIdentityState {
	storage, ok := card.(TimedAKAIdentityStorage)
	if !ok {
		return usim.AKAIdentityState{}
	}
	state, issued := storage.AKAIdentityStateWithTime()
	age := time.Since(issued)
	if state.HasReauth() && !issued.IsZero() && age >= 0 && age < lifetime {
		return cloneAKAIdentityState(state)
	}
	// Discard expired or incomplete reauthentication material, while
	// retaining a usable pseudonym for full authentication (RFC 4187 §4.1.1.8).
	if state.ReauthIdentity != "" || state.Counter != 0 || len(state.MK)+len(state.KEncr)+len(state.KAut) != 0 || !issued.IsZero() {
		state = withoutAKAReauthState(state)
		storage.SetAKAIdentityStateWithTime(state, time.Time{})
	}
	return state
}

func normalizedAKAReauthIdentity(state usim.AKAIdentityState, realm string) (string, bool) {
	if !state.HasReauth() {
		return "", false
	}
	identity := normalizeAKAIdentity(state.ReauthIdentity, realm)
	return identity, identity != ""
}

func normalizedAKAPseudonym(state usim.AKAIdentityState, realm string) (string, bool) {
	if !state.HasPseudonym() {
		return "", false
	}
	identity := normalizeAKAIdentity(state.Pseudonym, realm)
	return identity, identity != ""
}

func akaPermanentIdentity(card Card, realm string, eapType byte) string {
	prefix := "0"
	if eapType == eapTypeAKAPrime {
		prefix = "6"
	}
	return normalizeAKAIdentity(prefix+card.IMSI(), realm)
}

func storeAKAIdentityState(card Card, state usim.AKAIdentityState) bool {
	storage, ok := card.(TimedAKAIdentityStorage)
	if !ok {
		return false
	}
	var issued time.Time
	if state.HasReauth() {
		issued = time.Now()
	}
	storage.SetAKAIdentityStateWithTime(cloneAKAIdentityState(state), issued)
	return true
}

func withoutAKAReauthState(state usim.AKAIdentityState) usim.AKAIdentityState {
	return usim.AKAIdentityState{Pseudonym: state.Pseudonym}
}

func discardStoredAKAReauthState(card Card, state usim.AKAIdentityState) bool {
	return storeAKAIdentityState(card, withoutAKAReauthState(state))
}

func withoutAKATemporaryIdentities(state usim.AKAIdentityState) usim.AKAIdentityState {
	state = withoutAKAReauthState(state)
	state.Pseudonym = ""
	return state
}

func discardStoredAKATemporaryIdentities(card Card, state usim.AKAIdentityState) bool {
	return storeAKAIdentityState(card, withoutAKATemporaryIdentities(state))
}

func normalizeAKAIdentity(identity, realm string) string {
	identity = strings.TrimSpace(identity)
	if identity == "" || strings.Contains(identity, "@") {
		return identity
	}
	if realm == "" {
		return identity
	}
	return identity + "@" + realm
}

func isASCIIDigits(value string) bool {
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func normalizedPLMNDigits(card Card) (string, string, error) {
	mcc := strings.TrimSpace(card.MCC())
	if len(mcc) != mccDigitCount || !isASCIIDigits(mcc) {
		return "", "", fmt.Errorf("mcc %q must be 3 digits", mcc)
	}

	mnc := strings.TrimSpace(card.MNC())
	if !isASCIIDigits(mnc) {
		return "", "", fmt.Errorf("mnc %q must be 2 or 3 digits", mnc)
	}
	switch len(mnc) {
	case mncShortDigitCount:
		mnc = "0" + mnc
	case mncLongDigitCount:
	default:
		return "", "", fmt.Errorf("mnc %q must be 2 or 3 digits", mnc)
	}
	return mcc, mnc, nil
}

func selectInitialAKAIdentity(card Card, lifetime time.Duration) (akaIdentitySelection, error) {
	mcc, mnc, err := normalizedPLMNDigits(card)
	if err != nil {
		return akaIdentitySelection{}, err
	}
	realm := fmt.Sprintf("nai.epc.mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)
	state := loadAKAIdentityState(card, lifetime)
	if identity, ok := normalizedAKAReauthIdentity(state, realm); ok {
		return akaIdentitySelection{
			identity:     identity,
			realm:        realm,
			identityType: akaIdentityFastReauth,
			state:        state,
		}, nil
	}
	if identity, ok := normalizedAKAPseudonym(state, realm); ok {
		return akaIdentitySelection{
			identity:     identity,
			realm:        realm,
			identityType: akaIdentityPseudonym,
			state:        state,
		}, nil
	}
	return akaIdentitySelection{
		identity:     akaPermanentIdentity(card, realm, eapTypeAKA),
		realm:        realm,
		identityType: akaIdentityPermanent,
		state:        state,
	}, nil
}

func identityRequestType(attrs []eapaka.AKAAttribute) (byte, bool, error) {
	requestType := byte(0)
	requests := 0
	extended := false
	for _, attr := range attrs {
		switch attr.Type {
		case akaAttrPermanentIDReq, akaAttrFullAuthIDReq, akaAttrAnyIDReq:
			if len(attr.Value) != 2 {
				return 0, false, fmt.Errorf("selecting aka identity: invalid identity request attribute length %d", len(attr.Value))
			}
			requests++
			if requests == 1 {
				requestType = attr.Type
				continue
			}
			return 0, false, errors.New("selecting aka identity: duplicate or conflicting identity request attributes")
		case akaAttrMAC, akaAttrIV, akaAttrEncryptedData:
			return 0, false, fmt.Errorf("selecting aka identity: forbidden attribute %d", attr.Type)
		default:
			if attr.Type >= akaSkippableAttributeStart && !isKnownAKAAttribute(attr.Type) {
				extended = true
				continue
			}
			return 0, false, fmt.Errorf("selecting aka identity: unexpected attribute %d", attr.Type)
		}
	}
	if requests != 1 {
		return 0, false, errors.New("selecting aka identity: expected exactly one identity request attribute")
	}
	return requestType, extended, nil
}

func isKnownAKAAttribute(attrType byte) bool {
	switch attrType {
	case akaAttrRAND,
		akaAttrAUTN,
		akaAttrRES,
		akaAttrAUTS,
		akaAttrPadding,
		akaAttrMAC,
		akaAttrNotification,
		akaAttrPermanentIDReq,
		akaAttrAnyIDReq,
		akaAttrIdentity,
		akaAttrFullAuthIDReq,
		akaAttrCounter,
		akaAttrCounterTooSmall,
		akaAttrNonceS,
		akaAttrClientErrorCode,
		akaAttrKDFInput,
		akaAttrKDF,
		akaAttrIV,
		akaAttrEncryptedData,
		akaAttrNextPseudonym,
		akaAttrNextReauthID,
		akaAttrCheckcode,
		akaAttrResultInd,
		akaAttrBidding,
		akaAttrIPMSInd,
		akaAttrIPMSRes,
		akaAttrTrustInd:
		return true
	default:
		return false
	}
}

func selectAKAIdentity(card Card, realm string, state usim.AKAIdentityState, requestType, eapType byte) (string, error) {
	if requestType == akaAttrPermanentIDReq {
		return akaPermanentIdentity(card, realm, eapType), nil
	}
	if requestType == akaAttrFullAuthIDReq {
		if identity, ok := normalizedAKAPseudonym(state, realm); ok {
			return identity, nil
		}
		return akaPermanentIdentity(card, realm, eapType), nil
	}
	if requestType != akaAttrAnyIDReq {
		return "", fmt.Errorf("selecting aka identity: unsupported request type %d", requestType)
	}
	if identity, ok := normalizedAKAReauthIdentity(state, realm); ok {
		return identity, nil
	}
	if identity, ok := normalizedAKAPseudonym(state, realm); ok {
		return identity, nil
	}
	return akaPermanentIdentity(card, realm, eapType), nil
}

func (f *akaAuthFlow) validateIdentityRequest(requestType byte) error {
	switch {
	case f.identityRounds >= 3:
		return errors.New("validating aka identity request: too many identity rounds")
	case f.lastIdentityReq == akaAttrPermanentIDReq:
		return errors.New("validating aka identity request: AT_PERMANENT_ID_REQ must be the final identity request")
	case f.lastIdentityReq == akaAttrAnyIDReq && requestType == akaAttrAnyIDReq:
		return errors.New("validating aka identity request: AT_ANY_ID_REQ is only valid in the first round")
	case f.lastIdentityReq == akaAttrFullAuthIDReq && (requestType == akaAttrAnyIDReq || requestType == akaAttrFullAuthIDReq):
		return errors.New("validating aka identity request: AT_ANY_ID_REQ or AT_FULLAUTH_ID_REQ cannot follow AT_FULLAUTH_ID_REQ")
	default:
		return nil
	}
}

func (f *akaAuthFlow) recordIdentityRequest(requestType byte, extended bool) {
	f.identityRounds++
	f.lastIdentityReq = requestType
	f.identityExtended = f.identityExtended || extended
}

func (f *akaAuthFlow) recordIdentityExchange(request, response []byte) {
	f.identityPackets = append(f.identityPackets, append([]byte(nil), request...), append([]byte(nil), response...))
}
