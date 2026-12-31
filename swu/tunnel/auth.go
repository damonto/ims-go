package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/damonto/ims-go/eapaka"
	"github.com/damonto/ims-go/swu/ike"
	usim "github.com/damonto/wwan-go/sim"
)

type akaAuthFlow struct {
	session                   *Session
	reportStage               func(ConnectStage)
	card                      Card
	authenticateAKA           AKAAuthenticator
	imei                      string
	identity                  string
	realm                     string
	eapIdentity               string
	reauthIdentity            string
	crypto                    *ikeCrypto
	initiatorSPI              uint64
	responderSPI              uint64
	ikeInitRequest            []byte
	ikeInitResponse           []byte
	initiatorNonce            []byte
	responderNonce            []byte
	idrRaw                    []byte
	idiRaw                    []byte
	ikePeer                   *net.UDPAddr
	useNATT                   bool
	ikeFragmentationSupported bool

	currentState  usim.AKAIdentityState
	pendingState  usim.AKAIdentityState
	nextRequestID uint32

	identityRounds   int
	lastIdentityReq  byte
	identityPackets  [][]byte
	identityExtended bool

	currentAuthKey []byte
	currentEncrKey []byte
	currentEAPType byte
	currentCounter uint16
	fastReauth     bool

	akaPrimeNetworkName              string
	allowAKAPrimeNetworkNameMismatch bool
	akaPrimeKDFOffer                 []uint16

	akaAuthenticated         bool
	requestedIdentityType    byte
	protectedSuccessExpected bool
	protectedSuccessReceived bool
	ipmsIndication           bool
	ipmsIndicated            bool
	notificationReceived     bool
}

type akaResponse struct {
	data      []byte
	afterSend error
}

type akaAuthResult struct {
	finalPayloads []ike.Payload
	nextMessageID uint32
	responderAPN  string
}

func (f *akaAuthFlow) clientErrorResponse(identifier byte, cause error) (akaResponse, error) {
	eapType := eapTypeAKA
	if f.currentEAPType == eapTypeAKAPrime {
		eapType = eapTypeAKAPrime
	}
	data, err := eapaka.BuildClientErrorPacketForType(identifier, eapType, akaClientErrorUnableToProcessPacket)
	if err != nil {
		return akaResponse{}, fmt.Errorf("building client error response: %w", err)
	}
	return akaResponse{
		data:      data,
		afterSend: cause,
	}, nil
}

func (s *Session) authenticateEAPAKA(ctx context.Context, state *connectState, idiRaw []byte, firstServerPayloads []ike.Payload) (akaAuthResult, error) {
	idrRaw, responderAPN, err := responderIDRawFromPayloads(firstServerPayloads, s.cfg.APN, s.cfg.RequestDefaultAPN)
	if err != nil {
		return akaAuthResult{}, err
	}
	ikePeer, useNATT := s.connectIKEPeer(state)
	flow := akaAuthFlow{
		session:                          s,
		reportStage:                      state.reportStage,
		card:                             state.card,
		authenticateAKA:                  AKAAuthenticator(state.input.AuthenticateAKA),
		imei:                             state.imei,
		identity:                         state.identity,
		realm:                            state.realm,
		eapIdentity:                      state.identity,
		crypto:                           state.crypto,
		initiatorSPI:                     state.initiatorSPI,
		responderSPI:                     state.responderSPI,
		ikeInitRequest:                   state.ikeInitRequest,
		ikeInitResponse:                  state.ikeInitResponse,
		initiatorNonce:                   state.nonceI,
		responderNonce:                   state.responderNonce,
		idrRaw:                           idrRaw,
		idiRaw:                           idiRaw,
		ikePeer:                          cloneUDPAddr(ikePeer),
		useNATT:                          useNATT,
		ikeFragmentationSupported:        state.ikeFragmentationSupported,
		currentState:                     cloneAKAIdentityState(state.initialAKAState),
		pendingState:                     cloneAKAIdentityState(state.initialAKAState),
		nextRequestID:                    2,
		akaPrimeNetworkName:              s.cfg.AKAPrimeNetworkName,
		allowAKAPrimeNetworkNameMismatch: s.cfg.AllowAKAPrimeNetworkNameMismatch,
		ipmsIndication:                   s.cfg.EnableIPMSIndication,
	}
	if reauthIdentity, ok := normalizedAKAReauthIdentity(state.initialAKAState, state.realm); ok {
		flow.reauthIdentity = reauthIdentity
	}
	finalPayloads, nextMessageID, err := flow.run(ctx, firstServerPayloads)
	if err != nil {
		return akaAuthResult{}, err
	}
	return akaAuthResult{
		finalPayloads: finalPayloads,
		nextMessageID: nextMessageID,
		responderAPN:  responderAPN,
	}, nil
}

func (f *akaAuthFlow) run(ctx context.Context, serverPayloads []ike.Payload) ([]ike.Payload, uint32, error) {
	for {
		eapPayload := ike.FindEAPPayload(serverPayloads)
		if eapPayload == nil {
			return nil, 0, errors.New("eap payload is missing")
		}
		var eapPacket eapaka.EAPPacket
		if err := eapPacket.UnmarshalBinary(eapPayload.Data); err != nil {
			return nil, 0, fmt.Errorf("parsing eap packet: %w", err)
		}
		logEAPPacket(f.logger(), "received EAP packet", "inbound", f.nextRequestID-1, eapPayload.Data)
		switch eapPacket.Code {
		case eapCodeSuccess:
			return f.finishSuccess(ctx, serverPayloads)
		case eapCodeFailure:
			return nil, 0, eapaka.ErrEAPFailure
		case eapCodeRequest:
			if eapPacket.IsIdentityRequest() {
				nextPayloads, err := f.handleEAPIdentityRequest(ctx, serverPayloads, eapPacket.Identifier)
				if err != nil {
					return nil, 0, err
				}
				serverPayloads = nextPayloads
				continue
			}
			if eapPacket.Type == eapTypeNak {
				return nil, 0, errors.New("received invalid eap request nak")
			}
			if eapPacket.Type == eapTypeNotification {
				nextPayloads, err := f.handleEAPNotificationRequest(ctx, serverPayloads, eapPacket.Identifier)
				if err != nil {
					return nil, 0, err
				}
				serverPayloads = nextPayloads
				continue
			}
			if eapPacket.Type != eapTypeAKA && eapPacket.Type != eapTypeAKAPrime {
				nextPayloads, err := f.handleUnsupportedEAPRequest(ctx, serverPayloads, eapPacket.Identifier, eapPacket.Type)
				if err != nil {
					return nil, 0, err
				}
				serverPayloads = nextPayloads
				continue
			}
			nextPayloads, err := f.handleRequest(ctx, serverPayloads, eapPayload.Data, eapPacket.Identifier, eapPacket.Type)
			if err != nil {
				return nil, 0, err
			}
			serverPayloads = nextPayloads
		default:
			return nil, 0, fmt.Errorf("unexpected eap code %d", eapPacket.Code)
		}
	}
}

func (f *akaAuthFlow) buildEAPNakResponse(identifier byte) (akaResponse, error) {
	data, err := eapaka.BuildEAPNakResponse(identifier, eapTypeAKAPrime, eapTypeAKA)
	if err != nil {
		return akaResponse{}, fmt.Errorf("building eap nak response: %w", err)
	}
	return akaResponse{data: data}, nil
}

func (f *akaAuthFlow) buildEAPNotificationResponse(identifier byte) (akaResponse, error) {
	data, err := eapaka.BuildEAPNotificationResponse(identifier)
	if err != nil {
		return akaResponse{}, fmt.Errorf("building eap notification response: %w", err)
	}
	return akaResponse{data: data}, nil
}

func (f *akaAuthFlow) handleEAPNotificationRequest(ctx context.Context, serverPayloads []ike.Payload, identifier byte) ([]ike.Payload, error) {
	response, err := f.buildEAPNotificationResponse(identifier)
	if err != nil {
		return nil, err
	}
	nextPayloads, err := f.exchangeResponse(ctx, serverPayloads, response.data)
	if err != nil {
		return nil, err
	}
	f.nextRequestID++
	return nextPayloads, response.afterSend
}

func (f *akaAuthFlow) handleUnsupportedEAPRequest(ctx context.Context, serverPayloads []ike.Payload, identifier, requestType byte) ([]ike.Payload, error) {
	f.logger().Debug("received unsupported EAP request type", "eap_type", requestType)
	response, err := f.buildEAPNakResponse(identifier)
	if err != nil {
		return nil, err
	}
	nextPayloads, err := f.exchangeResponse(ctx, serverPayloads, response.data)
	if err != nil {
		return nil, err
	}
	f.nextRequestID++
	return nextPayloads, response.afterSend
}

func (f *akaAuthFlow) buildEAPIdentityResponse(identifier byte) (akaResponse, error) {
	data, err := eapaka.BuildEAPIdentityResponse(identifier, f.eapIdentity)
	if err != nil {
		return akaResponse{}, fmt.Errorf("building eap identity response: %w", err)
	}
	return akaResponse{data: data}, nil
}

func (f *akaAuthFlow) handleEAPIdentityRequest(ctx context.Context, serverPayloads []ike.Payload, identifier byte) ([]ike.Payload, error) {
	response, err := f.buildEAPIdentityResponse(identifier)
	if err != nil {
		return nil, err
	}
	nextPayloads, err := f.exchangeResponse(ctx, serverPayloads, response.data)
	if err != nil {
		return nil, err
	}
	f.nextRequestID++
	return nextPayloads, response.afterSend
}

func (f *akaAuthFlow) handleRequest(ctx context.Context, serverPayloads []ike.Payload, eapData []byte, identifier, eapType byte) ([]ike.Payload, error) {
	f.currentEAPType = eapType
	var message eapaka.AKAMessage
	if err := message.UnmarshalBinary(eapData); err != nil {
		response, buildErr := f.clientErrorResponse(identifier, fmt.Errorf("parsing aka message: %w", err))
		if buildErr != nil {
			return nil, buildErr
		}
		nextPayloads, exchangeErr := f.exchangeResponse(ctx, serverPayloads, response.data)
		if exchangeErr != nil {
			return nil, exchangeErr
		}
		f.nextRequestID++
		return nextPayloads, response.afterSend
	}

	response, err := f.buildResponse(ctx, message, eapData)
	if err != nil {
		return nil, err
	}
	nextPayloads, err := f.exchangeResponse(ctx, serverPayloads, response.data)
	if err != nil {
		return nil, err
	}
	f.nextRequestID++
	if response.afterSend != nil {
		return nil, response.afterSend
	}
	return nextPayloads, nil
}

func (f *akaAuthFlow) buildResponse(ctx context.Context, message eapaka.AKAMessage, eapData []byte) (akaResponse, error) {
	switch message.Subtype {
	case akaSubtypeIdentity:
		return f.buildIdentityResponse(message, eapData)
	case akaSubtypeChallenge:
		return f.buildChallengeResponse(ctx, message, eapData)
	case akaSubtypeReauthentication:
		return f.buildReauthenticationResponse(message, eapData)
	case akaSubtypeNotification:
		return f.buildNotificationResponse(message, eapData)
	default:
		return f.clientErrorResponse(message.Identifier, fmt.Errorf("handling aka request: unsupported aka subtype %d", message.Subtype))
	}
}

func (f *akaAuthFlow) buildIdentityResponse(message eapaka.AKAMessage, eapData []byte) (akaResponse, error) {
	requestType, extended, err := identityRequestType(message.Attributes)
	if err != nil {
		return f.clientErrorResponse(message.Identifier, fmt.Errorf("selecting aka identity: %w", err))
	}
	if err := f.validateIdentityRequest(requestType); err != nil {
		return f.clientErrorResponse(message.Identifier, fmt.Errorf("validating aka identity request: %w", err))
	}
	identityResponse, err := selectAKAIdentity(f.card, f.realm, f.currentState, requestType, message.EAPType)
	if err != nil {
		return f.clientErrorResponse(message.Identifier, fmt.Errorf("selecting aka identity: %w", err))
	}
	var data []byte
	if message.EAPType == eapTypeAKAPrime {
		data, err = eapaka.BuildAKAPrimeIdentityResponse(message.Identifier, identityResponse)
	} else {
		data, err = eapaka.BuildAKAIdentityResponse(message.Identifier, identityResponse)
	}
	if err != nil {
		return akaResponse{}, fmt.Errorf("building aka identity response: %w", err)
	}
	f.eapIdentity = identityResponse
	if reauthIdentity, ok := normalizedAKAReauthIdentity(f.currentState, f.realm); ok && requestType == akaAttrAnyIDReq && identityResponse == reauthIdentity {
		f.reauthIdentity = reauthIdentity
		discardStoredAKAReauthState(f.card, f.currentState)
	}
	f.recordIdentityRequest(requestType, extended)
	f.recordIdentityExchange(eapData, data)
	return akaResponse{data: data}, nil
}
