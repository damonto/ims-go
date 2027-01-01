package lte

import (
	"context"
	"net"
)

// IMSPDNProvider opens the IMS packet data network used by a VoLTE client.
type IMSPDNProvider interface {
	// OpenIMSPDN returns a new session with usable host interface addresses
	// and routing. The caller owns the returned session. The provider rolls
	// back partial setup on failure, including when ctx is canceled.
	// The session remains usable after the setup context ends.
	// A client closes its current session before opening another one.
	OpenIMSPDN(ctx context.Context, req PDNRequest) (PDNSession, error)
}

// PDNType identifies the IP address families requested for an IMS PDN.
type PDNType string

const (
	PDNTypeIPv4   PDNType = "ipv4"
	PDNTypeIPv6   PDNType = "ipv6"
	PDNTypeIPv4v6 PDNType = DefaultPDNType
)

// PDNRequest contains the normalized IMS APN and IP family preference.
type PDNRequest struct {
	APN     string
	PDNType string // ipv4, ipv6, or ipv4v6
}

// PDNSession owns the resources of one configured IMS PDN.
type PDNSession interface {
	// Info returns a detached snapshot of the configured network.
	Info() PDNInfo
	// Close releases the session's host network and modem resources.
	// It is safe to call more than once.
	Close() error
}

// VoiceFlow identifies the negotiated RTP stream on an IMS PDN.
type VoiceFlow struct {
	LocalIP    net.IP
	LocalPort  int
	RemoteIP   net.IP
	RemotePort int
}

// VoiceBearerProvider is optionally implemented by a PDNSession with modem
// feedback for dedicated voice bearers. WaitVoiceBearer must honor ctx while
// waiting for establishment. On success it returns a non-nil channel owned by
// the PDN, closed on loss of this bearer or PDN shutdown. The channel remains
// valid after ctx is canceled and can be shared by flows on the same bearer.
type VoiceBearerProvider interface {
	WaitVoiceBearer(ctx context.Context, flow VoiceFlow) (lost <-chan struct{}, err error)
}
