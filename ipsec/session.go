// Package ipsec defines the packet-session contracts shared by SWu and LTE access.
package ipsec

import (
	"context"
	"log/slog"
	"net"
	"strings"

	"github.com/damonto/ims-go/ipsec/packet"
)

// Mode is the form of IPsec encapsulation negotiated for an IMS flow.
type Mode string

const (
	ModeTransport    = "trans"
	ModeUDPEncTunnel = "UDP-enc-tun"
)

// ParseMode recognizes explicit IMS encapsulation modes.
func ParseMode(value string) (Mode, bool) {
	value = strings.TrimSpace(value)
	switch {
	case ModeMatches(value, ModeTransport):
		return ModeTransport, true
	case ModeMatches(value, ModeUDPEncTunnel):
		return ModeUDPEncTunnel, true
	default:
		return "", false
	}
}

// ModeMatches compares a SIP token with an IMS encapsulation mode.
func ModeMatches(token string, mode Mode) bool {
	return strings.EqualFold(string(mode), token)
}

// InnerPacketProcessor consumes decrypted packets from an IPsec data plane.
type InnerPacketProcessor interface {
	HandleInnerPacket(pkt packet.InnerPacket) bool
	HandleError(err error)
}

// Attachment controls the lifetime of a data-plane processor registration.
type Attachment interface {
	Close() error
}

// PacketSession is the data-plane contract shared by SWu and LTE access.
type PacketSession interface {
	InnerIPsForRemote(remoteIP net.IP) (net.IP, net.IP, error)
	Attach(processor InnerPacketProcessor) (Attachment, error)
	WriteInnerPacket(ctx context.Context, pkt packet.InnerPacket) error
	Logger() *slog.Logger
	Close() error
}
