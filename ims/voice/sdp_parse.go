package voice

import (
	"encoding"
	"errors"
	"fmt"
	"net"
	"strings"
)

var (
	_ encoding.TextUnmarshaler = (*sdpOffer)(nil)
	_ encoding.TextUnmarshaler = (*MediaDescription)(nil)
)

type sdpPreconditionFailureError struct {
	preconditionType string
	statusType       qosScope
	direction        qosStatus
	strength         qosStrength
}

func (e *sdpPreconditionFailureError) Error() string {
	return fmt.Sprintf("parsing voice SDP: unsupported mandatory %s precondition", e.preconditionType)
}

// UnmarshalText decodes an SDP body into its audio media description.
func (d *MediaDescription) UnmarshalText(text []byte) error {
	*d = MediaDescription{}
	var offer sdpOffer
	if err := offer.UnmarshalText(text); err != nil {
		return err
	}
	*d = mediaDescriptionFromSDP(offer)
	return nil
}

func (o *sdpOffer) UnmarshalText(text []byte) error {
	*o = sdpOffer{
		RawSDP:             append([]byte(nil), text...),
		Codecs:             make(map[int]AudioCodecConfig),
		FMTP:               make(map[int]string),
		UnknownLocalStatus: make(map[string]qosStatus),
		Direction:          MediaDirectionSendRecv,
		AudioIndex:         -1,
	}
	var mediaPayloads map[int]struct{}
	inAudio := false
	seenMedia := false
	sessionDirection := MediaDirectionSendRecv
	var sessionIP net.IP
	lines := strings.FieldsFunc(string(text), func(r rune) bool { return r == '\n' || r == '\r' })
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "c="):
			ip, err := parseConnectionLine(line)
			if err != nil {
				return err
			}
			if !seenMedia {
				sessionIP = append(net.IP(nil), ip...)
				o.RemoteIP = append(net.IP(nil), ip...)
			} else if inAudio {
				o.RemoteIP = ip
			}
		case !seenMedia && (strings.HasPrefix(line, "t=") || strings.HasPrefix(line, "r=") || strings.HasPrefix(line, "z=")):
			o.TimeDescriptions = append(o.TimeDescriptions, line)
		case strings.HasPrefix(line, "m=audio ") && o.AudioIndex < 0:
			var audio sdpAudioLine
			if err := audio.UnmarshalText([]byte(line)); err != nil {
				return err
			}
			media, err := parseMediaLine(line)
			if err != nil {
				return err
			}
			o.Media = append(o.Media, media)
			o.AudioIndex = len(o.Media) - 1
			seenMedia = true
			inAudio = true
			o.Direction = sessionDirection
			if len(sessionIP) > 0 {
				o.RemoteIP = append(net.IP(nil), sessionIP...)
			}
			o.RemotePort = audio.Port
			o.Profile = audio.Protocol
			o.Payloads = audio.Payloads
			mediaPayloads = make(map[int]struct{}, len(audio.Payloads))
			for _, payload := range audio.Payloads {
				mediaPayloads[payload] = struct{}{}
			}
		case strings.HasPrefix(line, "m="):
			inAudio = false
			seenMedia = true
			media, err := parseMediaLine(line)
			if err != nil {
				return err
			}
			o.Media = append(o.Media, media)
		case strings.HasPrefix(line, "a=rtpmap:"):
			if !inAudio {
				continue
			}
			payloadType, codec, err := parseRTPMap(line)
			if err != nil {
				return err
			}
			if mediaPayloads == nil {
				continue
			}
			if _, ok := mediaPayloads[payloadType]; ok {
				o.Codecs[payloadType] = codec
			}
		case strings.HasPrefix(line, "a=fmtp:"):
			if !inAudio {
				continue
			}
			payloadType, fmtp := parseFMTP(line)
			if _, ok := mediaPayloads[payloadType]; ok {
				o.FMTP[payloadType] = strings.TrimSpace(fmtp)
			}
		case strings.HasPrefix(line, "a=ptime:"):
			if inAudio {
				ptime, err := parseSDPDuration(strings.TrimPrefix(line, "a=ptime:"))
				if err != nil {
					return fmt.Errorf("parsing voice SDP: invalid ptime: %w", err)
				}
				o.PTime = ptime
			}
		case strings.HasPrefix(line, "a=maxptime:"):
			if inAudio {
				maxptime, err := parseSDPDuration(strings.TrimPrefix(line, "a=maxptime:"))
				if err != nil {
					return fmt.Errorf("parsing voice SDP: invalid maxptime: %w", err)
				}
				o.MaxPTime = maxptime
			}
		case strings.HasPrefix(line, "a=rtcp:"):
			if !inAudio {
				continue
			}
			port, ip, err := parseRTCPAttribute(line)
			if err != nil {
				return err
			}
			o.RemoteRTCPPort = port
			o.RemoteRTCPIP = ip
		case strings.EqualFold(line, "a=rtcp-mux"):
			if inAudio {
				o.RTCPMux = true
			}
		case isSDPDirectionLine(line):
			direction := MediaDirection(strings.TrimPrefix(strings.ToLower(line), "a="))
			if inAudio {
				o.Direction = direction
			} else if !seenMedia {
				sessionDirection = direction
			}
		case isPreconditionAttribute(line):
			if inAudio {
				if err := o.applyPrecondition(line); err != nil {
					return err
				}
			}
		case strings.HasPrefix(line, "b="):
			if !inAudio {
				continue
			}
			modifier, value, ok, err := parseRTCPBandwidth(line)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			switch modifier {
			case rtcpBandwidthSender:
				o.RTCPSenderBandwidth = new(value)
			case rtcpBandwidthReceiver:
				o.RTCPReceiverBandwidth = new(value)
			}
		}
	}
	if o.AudioIndex < 0 || o.RemotePort == 0 {
		return errors.New("parsing voice SDP: audio media line is missing")
	}
	if o.RemoteIP == nil {
		return errors.New("parsing voice SDP: connection line is missing")
	}
	if o.PTime > 0 && o.MaxPTime > 0 && o.PTime > o.MaxPTime {
		return errors.New("parsing voice SDP: ptime exceeds maxptime")
	}
	applyStaticRTPPayloads(o)
	for payloadType, fmtp := range o.FMTP {
		codec, ok := o.Codecs[payloadType]
		if !ok {
			continue
		}
		if (codec.Name == CodecAMR || codec.Name == CodecAMRWB) && !supportedAMRLayout(fmtp) {
			delete(o.Codecs, payloadType)
			delete(o.FMTP, payloadType)
			continue
		}
		if codec.Name == CodecTelephoneEvent && !validTelephoneEventFMTP(fmtp) {
			// A malformed optional telephone-event format must not reject the
			// audio offer; discard only that payload instead of treating it as
			// the RFC 4733 default event set.
			delete(o.Codecs, payloadType)
			delete(o.FMTP, payloadType)
			continue
		}
		o.Codecs[payloadType] = applyCodecFMTP(codec, fmtp)
	}
	return nil
}

func isPreconditionAttribute(line string) bool {
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) == 0 {
		return false
	}
	return strings.HasPrefix(fields[0], "a=curr:") ||
		strings.HasPrefix(fields[0], "a=des:") ||
		strings.HasPrefix(fields[0], "a=conf:")
}

type preconditionKind string

const (
	preconditionCurrent preconditionKind = "curr"
	preconditionDesired preconditionKind = "des"
	preconditionConfirm preconditionKind = "conf"
)

func (o *sdpOffer) applyPrecondition(line string) error {
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) == 0 {
		return errors.New("parsing voice SDP: empty precondition attribute")
	}
	attribute := strings.TrimPrefix(fields[0], "a=")
	parts := strings.SplitN(attribute, ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return errors.New("parsing voice SDP: invalid precondition attribute")
	}
	kind, preconditionType := preconditionKind(parts[0]), parts[1]
	if preconditionType != "qos" {
		return o.applyUnknownPrecondition(kind, preconditionType, fields)
	}

	o.Preconditions = true
	switch kind {
	case preconditionCurrent:
		scope, status, ok := parseCurrentQoS(line)
		if !ok {
			return qosPreconditionParseError(fields)
		}
		switch scope {
		case qosScopeLocal:
			o.LocalQoSStatus = status
		case qosScopeRemote:
			o.RemoteQoSStatus = status
		}
	case preconditionDesired:
		strength, scope, direction, ok := parseDesiredQoS(line)
		if !ok {
			return qosPreconditionParseError(fields)
		}
		o.DesiredQoS.set(scope, direction, strength)
	case preconditionConfirm:
		scope, direction, ok := parseQoSConfirmation(line)
		if !ok {
			return qosPreconditionParseError(fields)
		}
		if scope == qosScopeRemote {
			o.RemoteQoSConfirmation = true
			o.QoSConfirmation = direction
		}
	default:
		return errors.New("parsing voice SDP: invalid QoS precondition attribute")
	}
	return nil
}

func (o *sdpOffer) applyUnknownPrecondition(kind preconditionKind, preconditionType string, fields []string) error {
	switch kind {
	case preconditionCurrent:
		if len(fields) != 3 || !qosScope(fields[1]).segmented() || normalizedQoSStatus(qosStatus(fields[2])) != qosStatus(fields[2]) {
			return errors.New("parsing voice SDP: invalid unknown current-status precondition")
		}
		if qosScope(fields[1]) == qosScopeLocal {
			o.UnknownLocalStatus[preconditionType] = qosStatus(fields[2])
		}
	case preconditionDesired:
		if len(fields) != 4 || !qosStrength(fields[1]).validDesired() || !qosStatus(fields[3]).directional() {
			return errors.New("parsing voice SDP: invalid unknown desired-status precondition")
		}
		if qosStrength(fields[1]) != qosStrengthMandatory {
			return nil
		}
		if qosScope(fields[2]) != qosScopeLocal {
			return &sdpPreconditionFailureError{
				preconditionType: preconditionType,
				statusType:       qosScope(fields[2]),
				direction:        qosStatus(fields[3]),
				strength:         qosStrengthUnknown,
			}
		}
		o.UnknownLocalMandatory = append(o.UnknownLocalMandatory, sdpUnknownPrecondition{
			preconditionType: preconditionType,
			direction:        qosStatus(fields[3]),
		})
	case preconditionConfirm:
		if len(fields) != 3 {
			return errors.New("parsing voice SDP: invalid unknown confirm-status precondition")
		}
	default:
		return errors.New("parsing voice SDP: invalid unknown precondition attribute")
	}
	return nil
}

func qosPreconditionParseError(fields []string) error {
	var statusType qosScope
	direction := qosStatusSendRecv
	if len(fields) >= 3 {
		statusType = qosScope(fields[len(fields)-2])
		direction = qosStatus(fields[len(fields)-1])
	}
	if statusType == qosScopeE2E {
		return &sdpPreconditionFailureError{
			preconditionType: "qos",
			statusType:       statusType,
			direction:        direction,
			strength:         qosStrengthFailure,
		}
	}
	return errors.New("parsing voice SDP: invalid QoS precondition attribute")
}

func isSDPDirectionLine(line string) bool {
	value, ok := strings.CutPrefix(strings.ToLower(line), "a=")
	return ok && MediaDirection(value).valid()
}

func parseCurrentQoS(line string) (qosScope, qosStatus, bool) {
	fields := strings.Fields(line)
	if len(fields) != 3 || !strings.EqualFold(fields[0], "a=curr:qos") {
		return "", "", false
	}
	scope := qosScope(strings.ToLower(fields[1]))
	if !scope.segmented() {
		return "", "", false
	}
	status := qosStatus(strings.ToLower(fields[2]))
	if normalizedQoSStatus(status) != status {
		return "", "", false
	}
	return scope, status, true
}

func parseDesiredQoS(line string) (qosStrength, qosScope, qosStatus, bool) {
	fields := strings.Fields(line)
	if len(fields) != 4 || !strings.EqualFold(fields[0], "a=des:qos") {
		return "", "", "", false
	}
	strength := qosStrength(strings.ToLower(fields[1]))
	if !strength.validDesired() {
		return "", "", "", false
	}
	scope := qosScope(strings.ToLower(fields[2]))
	if !scope.segmented() {
		return "", "", "", false
	}
	direction := qosStatus(strings.ToLower(fields[3]))
	if !direction.directional() {
		return "", "", "", false
	}
	return strength, scope, direction, true
}

func parseQoSConfirmation(line string) (qosScope, qosStatus, bool) {
	fields := strings.Fields(line)
	if len(fields) != 3 || !strings.EqualFold(fields[0], "a=conf:qos") {
		return "", "", false
	}
	scope := qosScope(strings.ToLower(fields[1]))
	if !scope.segmented() {
		return "", "", false
	}
	direction := qosStatus(strings.ToLower(fields[2]))
	if !direction.directional() {
		return "", "", false
	}
	return scope, direction, true
}

func parseQoSConfirmationRemote(line string) bool {
	scope, _, ok := parseQoSConfirmation(line)
	return ok && scope == qosScopeRemote
}

func applyStaticRTPPayloads(offer *sdpOffer) {
	if !strings.EqualFold(offer.Profile, defaultRTPProfile) {
		return
	}
	for _, payload := range offer.Payloads {
		if _, ok := offer.Codecs[payload]; ok {
			continue
		}
		if payload == 0 {
			offer.Codecs[payload] = AudioCodecConfig{
				Name:         CodecPCMU,
				PayloadTypes: []int{payload},
				ClockRate:    8000,
			}
		}
	}
}
