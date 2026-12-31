package voice

import (
	"context"
	"mime"
	"net"
	"slices"
	"strconv"

	"github.com/damonto/ims-go/ims/session"
	"github.com/damonto/ims-go/ims/sip"
)

func (s *Endpoint) handleOptions(ctx context.Context, req session.Request) (bool, error) {
	// Leave non-voice probes to the session's normal fallback. Telephone
	// events alone cannot carry speech.
	if !slices.ContainsFunc(s.cfg.Codecs, func(c AudioCodecConfig) bool {
		return c.Name != CodecTelephoneEvent
	}) {
		return false, nil
	}

	state := s.reg.State()
	resp := sip.NewResponse(sipStatusOK, "OK")
	resp.Headers = sip.ResponseHeaders(req.Message, sipStatusOK)
	// IR.92 §2.2.9 requires the MMTel ICSI even without an SDP body.
	resp.Headers.Add("Contact", contactValue(state))
	resp.Headers.Add("Allow", sip.DefaultClientAllow)
	resp.Headers.Add("Accept", callAcceptHeader(false, false))
	resp.Headers.Add("Accept-Encoding", "identity")
	resp.Headers.Add("Accept-Language", "*")
	resp.Headers.Add("Supported", sip.DefaultClientSupported)
	addInviteFeatureTags(&resp, s.cfg)
	if s.cfg.SessionTimer {
		addTokenHeader(&resp, "Supported", sessionTimerOption)
	}
	if optionsAcceptsSDP(req.Message) {
		// RFC 3264 §9 uses port zero for capabilities. No call, media
		// reservation or QoS negotiation is started by an OPTIONS probe.
		cfg := s.cfg
		cfg.Preconditions = false
		body, _, err := buildSDPOfferWithDirection(cfg, net.ParseIP(state.ContactHost), 0, MediaOffer{}, MediaDirectionInactive)
		if err != nil {
			return true, err
		}
		resp.Headers.Add("Content-Type", "application/sdp")
		resp.Body = body
	}
	return true, s.sess.WriteResponse(ctx, req, resp)
}

// RFC 3261 §§11.2 and 20.1 default an absent Accept to application/sdp.
// An empty field excludes all bodies. The most specific media range wins,
// including an explicit q=0 overriding a wildcard.
func optionsAcceptsSDP(msg sip.Message) bool {
	if !msg.Headers.Has("Accept") {
		return true
	}
	best := 0
	accepted := false
	for _, value := range msg.HeaderList("Accept") {
		mediaType, params, err := mime.ParseMediaType(value)
		if err != nil {
			continue
		}
		var specificity int
		switch mediaType {
		case "application/sdp":
			specificity = 3
		case "application/*":
			specificity = 2
		case "*/*":
			specificity = 1
		default:
			continue
		}
		if specificity < best {
			continue
		}
		if specificity > best {
			best = specificity
			accepted = false
		}
		q, present := params["q"]
		if !present {
			accepted = true
			continue
		}
		quality, err := strconv.ParseFloat(q, 64)
		if err == nil && quality > 0 && quality <= 1 {
			accepted = true
		}
	}
	return accepted
}
