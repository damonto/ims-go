package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

type keepAliveTransport interface {
	SupportsSIPKeepAlive() bool
}

// SupportsKeepAlive reports whether the primary transport permits the SIP
// keep-alive mechanisms negotiated through RFC 6223.
func (s *Stack) SupportsKeepAlive() bool {
	return supportsKeepAlive(s.PrimaryTransport())
}

func supportsKeepAlive(transport Transport) bool {
	capability, ok := transport.(keepAliveTransport)
	return !ok || capability.SupportsSIPKeepAlive()
}

var sipCRLFKeepAlive = []byte("\r\n\r\n")

func (s *Stack) SendKeepAlive(ctx context.Context) error {
	if err := s.ensureOpen(); err != nil {
		return fmt.Errorf("sending SIP keepalive: %w", err)
	}
	transport := s.PrimaryTransport()
	if !supportsKeepAlive(transport) {
		return errors.New("sending SIP keepalive: primary transport disables SIP keepalive")
	}
	if err := s.ensureActiveTransport(transport); err != nil {
		return fmt.Errorf("sending SIP keepalive: %w", err)
	}
	switch transport.LocalAddr().(type) {
	case *net.TCPAddr:
		return s.sendCRLFKeepAlive(ctx, transport)
	default:
		return s.sendSTUNBindingRequest(ctx, transport)
	}
}

func isKeepAlivePacket(packet []byte) bool {
	return isCRLFKeepAlivePacket(packet) || isSTUNPacket(packet)
}

func isCRLFKeepAlivePacket(packet []byte) bool {
	return bytes.Equal(packet, []byte("\r\n")) || bytes.Equal(packet, sipCRLFKeepAlive)
}

func isSTUNPacket(packet []byte) bool {
	if len(packet) < stunHeaderBytes {
		return false
	}
	if packet[0]&0xc0 != 0 {
		return false
	}
	if binary.BigEndian.Uint32(packet[4:8]) != stunMagicCookie {
		return false
	}
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	return length%4 == 0 && stunHeaderBytes+length == len(packet)
}
