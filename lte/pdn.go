package lte

import "context"

// IMSPDNProvider opens the IMS packet data network used by a VoLTE client.
type IMSPDNProvider interface {
	// OpenIMSPDN returns a new session with usable host interface addresses
	// and routing. The caller owns the returned session. The provider rolls
	// back partial setup on failure, including when ctx is canceled.
	// The session remains usable after the setup context ends.
	// A client closes its current session before opening another one.
	OpenIMSPDN(ctx context.Context, req PDNRequest) (PDNSession, error)
}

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
