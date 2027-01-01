// Package transport provides userspace networking over IPsec packet sessions.
package transport

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	ipsecbase "github.com/damonto/ims-go/ipsec"
	"github.com/damonto/ims-go/ipsec/esp"
	"github.com/damonto/ims-go/ipsec/packet"
)

const (
	SecureModeTransport    = ipsecbase.ModeTransport
	SecureModeUDPEncTunnel = ipsecbase.ModeUDPEncTunnel

	standardSIPPort                    = 5060
	standardSecureSIPPort              = 5061
	udpEncapsulatedESPPort             = 4500
	udpEncapsulatedESPKeepalivePayload = 0xff
	udpEncapsulatedESPKeepaliveTimeout = 2 * time.Second
	udpEncapsulatedESPKeepaliveTick    = 20 * time.Second
)

func randomUint32() uint32 {
	buf := make([]byte, 4)
	_, _ = crand.Read(buf)
	return binary.BigEndian.Uint32(buf)
}

func secureEncryption(value string) (esp.EncryptionAlgorithm, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch esp.EncryptionAlgorithm(value) {
	case "", esp.EncryptionNull:
		return esp.EncryptionNull, nil
	case esp.EncryptionAESCBC:
		return esp.EncryptionAESCBC, nil
	case esp.EncryptionAESGCM, esp.EncryptionAESGCMUS:
		return esp.EncryptionAESGCM, nil
	}
	return "", fmt.Errorf("unsupported encryption %q", value)
}

func secureMode(value string) (ipsecbase.Mode, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return SecureModeTransport, nil
	}
	if mode, ok := ipsecbase.ParseMode(value); ok {
		return mode, nil
	}
	return "", fmt.Errorf("unsupported ipsec mode %q", value)
}

func secureInnerLocalIP(configured, outerLocal net.IP, mode string) (net.IP, error) {
	normalizedMode, err := secureMode(mode)
	if err != nil {
		return nil, err
	}
	if normalizedMode == SecureModeTransport {
		return append(net.IP(nil), outerLocal...), nil
	}
	if len(configured) == 0 {
		return append(net.IP(nil), outerLocal...), nil
	}
	innerLocal, _, err := netstackIP(configured)
	if err != nil {
		return nil, fmt.Errorf("resolving UDP-enc-tun inner local IP: %w", err)
	}
	outer, _, err := netstackIP(outerLocal)
	if err != nil {
		return nil, fmt.Errorf("resolving UDP-enc-tun outer local IP: %w", err)
	}
	if innerLocal.Is4() != outer.Is4() {
		return nil, errors.New("UDP-enc-tun inner and outer local address families differ")
	}
	return innerLocal.AsSlice(), nil
}

func espReplayProtected(codec esp.Codec) bool {
	return strings.EqualFold(codec.Encryption, esp.EncryptionAESGCM) || !espIntegrityDisabled(codec.Integrity)
}

func espIntegrityDisabled(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == esp.IntegrityNone || value == esp.IntegrityNull
}

func validateSecureESPConfig(encryption esp.EncryptionAlgorithm, integrity string, encryptionKey, integrityKey []byte) error {
	algorithm := esp.IntegrityAlgorithm(strings.ToLower(strings.TrimSpace(integrity)))
	switch algorithm {
	case esp.IntegrityHMACMD596:
		if len(integrityKey) != 16 {
			return fmt.Errorf("HMAC-MD5 integrity key must be 16 bytes, got %d", len(integrityKey))
		}
	case esp.IntegrityHMACSHA196, esp.IntegrityHMACSHA196RFC:
		if len(integrityKey) != 20 {
			return fmt.Errorf("HMAC-SHA1 integrity key must be 20 bytes, got %d", len(integrityKey))
		}
	case esp.IntegrityHMACSHA256128, esp.IntegrityHMACSHA256RFC:
		if len(integrityKey) != 32 {
			return fmt.Errorf("HMAC-SHA256 integrity key must be 32 bytes, got %d", len(integrityKey))
		}
	case esp.IntegrityAESGMAC, esp.IntegrityAESGMACUS:
		if len(integrityKey) != 16 {
			return fmt.Errorf("AES-GMAC integrity key must be 16 bytes, got %d", len(integrityKey))
		}
	case esp.IntegrityNone, esp.IntegrityNull:
	default:
		return fmt.Errorf("unsupported integrity %q", algorithm)
	}
	if (encryption == esp.EncryptionAESCBC || encryption == esp.EncryptionAESGCM) && len(encryptionKey) != 16 {
		return fmt.Errorf("AES encryption key must be 16 bytes, got %d", len(encryptionKey))
	}
	integrityDisabled := algorithm == esp.IntegrityNone || algorithm == esp.IntegrityNull
	if encryption == esp.EncryptionAESGCM {
		if !integrityDisabled {
			return errors.New("AES-GCM requires null integrity")
		}
		return nil
	}
	if (algorithm == esp.IntegrityAESGMAC || algorithm == esp.IntegrityAESGMACUS) && encryption != esp.EncryptionNull {
		return errors.New("AES-GMAC requires null encryption")
	}
	if integrityDisabled {
		return errors.New("integrity must be enabled")
	}
	return nil
}

func validateSecureSPIs(outbound, inbound uint32) error {
	if !esp.ValidSPI(outbound) || !esp.ValidSPI(inbound) {
		return errors.New("spi is reserved")
	}
	if outbound == inbound {
		return errors.New("spi values must be unique")
	}
	return nil
}

func validateSecureTransportPorts(local, remote int) error {
	ports := []struct {
		name string
		port int
	}{
		{name: "local", port: local},
		{name: "remote", port: remote},
	}
	for _, value := range ports {
		if value.port <= 0 || value.port > 65535 {
			return fmt.Errorf("%s protected port %d is out of range", value.name, value.port)
		}
		if value.port == standardSIPPort || value.port == standardSecureSIPPort {
			return fmt.Errorf("%s protected port %d is a standard SIP port", value.name, value.port)
		}
	}
	return nil
}

func secureAssociations(associations *SecurityAssociations) *SecurityAssociations {
	if associations != nil {
		return associations
	}
	return NewSecurityAssociations()
}

func secureESPCodec(spi uint32, encryption esp.EncryptionAlgorithm, encryptionKey []byte, integrity string, integrityKey []byte, salt [4]byte) esp.Codec {
	return esp.Codec{
		SPI:           spi,
		Encryption:    string(encryption),
		EncryptionKey: append([]byte(nil), encryptionKey...),
		Integrity:     integrity,
		IntegrityKey:  append([]byte(nil), integrityKey...),
		Salt:          salt,
	}
}

func secureInnerPacket(localIP, remoteIP net.IP, mode ipsecbase.Mode, payload []byte) (packet.InnerPacket, error) {
	switch mode {
	case SecureModeUDPEncTunnel:
		outer := packet.UDPSegment{
			Src:              &net.UDPAddr{IP: append(net.IP(nil), localIP...), Port: udpEncapsulatedESPPort},
			Dst:              &net.UDPAddr{IP: append(net.IP(nil), remoteIP...), Port: udpEncapsulatedESPPort},
			Payload:          append([]byte(nil), payload...),
			ZeroIPv4Checksum: true,
		}
		return packet.InnerPacket{UDP: &outer}, nil
	case SecureModeTransport:
		return packet.InnerPacket{
			IP: packet.IPPacket{
				SrcIP:    append(net.IP(nil), localIP...),
				DstIP:    append(net.IP(nil), remoteIP...),
				Protocol: packet.ProtocolESP,
				Payload:  append([]byte(nil), payload...),
			},
		}, nil
	default:
		return packet.InnerPacket{}, fmt.Errorf("building secure inner packet: unsupported ipsec mode %q", mode)
	}
}

func secureESPPayload(pkt packet.InnerPacket, mode ipsecbase.Mode) ([]byte, bool) {
	switch mode {
	case SecureModeUDPEncTunnel:
		udp := pkt.UDP
		if udp == nil {
			inner, err := packet.DecodePayload(packet.ProtocolUDP, pkt.IP.SrcIP, pkt.IP.DstIP, pkt.IP.Payload)
			if err != nil {
				return nil, false
			}
			udp = inner.UDP
		}
		if udp == nil || udp.Src == nil || udp.Dst == nil ||
			udp.Src.Port != udpEncapsulatedESPPort || udp.Dst.Port != udpEncapsulatedESPPort ||
			len(udp.Payload) == 0 {
			return nil, false
		}
		if udpEncapsulatedESPKeepalive(udp.Payload) {
			return nil, false
		}
		return udp.Payload, true
	case SecureModeTransport:
		if pkt.IP.Protocol != packet.ProtocolESP {
			return nil, false
		}
		return pkt.IP.Payload, true
	default:
		return nil, false
	}
}

func secureOuterDestinationMatches(pkt packet.InnerPacket, localIP net.IP, mode ipsecbase.Mode) bool {
	if mode != SecureModeUDPEncTunnel {
		return true
	}
	dstIP := pkt.IP.DstIP
	if pkt.UDP != nil && pkt.UDP.Dst != nil {
		dstIP = pkt.UDP.Dst.IP
	}
	return len(dstIP) > 0 && dstIP.Equal(localIP)
}

func secureTunnelNextHeader(srcIP, dstIP net.IP) (byte, error) {
	return (packet.InnerPacket{IP: packet.IPPacket{SrcIP: srcIP, DstIP: dstIP}}).OuterNextHeader()
}

func udpEncapsulatedESPKeepalive(payload []byte) bool {
	return len(payload) == 1 && payload[0] == udpEncapsulatedESPKeepalivePayload
}

func udpEncapsulatedESPKeepalivePacket(pkt packet.InnerPacket) bool {
	udp := pkt.UDP
	if udp == nil || udp.Src == nil || udp.Dst == nil {
		return false
	}
	return udp.Src.Port == udpEncapsulatedESPPort &&
		udp.Dst.Port == udpEncapsulatedESPPort &&
		udpEncapsulatedESPKeepalive(udp.Payload)
}

func udpEncTunnelKeepalivePacket(localIP, remoteIP net.IP) (packet.InnerPacket, error) {
	return secureInnerPacket(localIP, remoteIP, SecureModeUDPEncTunnel, []byte{udpEncapsulatedESPKeepalivePayload})
}

func writeUDPEncTunnelKeepalive(ctx context.Context, session ipsecbase.PacketSession, localIP, remoteIP net.IP) error {
	if session == nil {
		return errors.New("writing UDP-enc-tun keepalive: session is nil")
	}
	inner, err := udpEncTunnelKeepalivePacket(localIP, remoteIP)
	if err != nil {
		return fmt.Errorf("writing UDP-enc-tun keepalive: %w", err)
	}
	return session.WriteInnerPacket(ctx, inner)
}

func connectedUDPAddrs(s ipsecbase.PacketSession, remoteIP net.IP) (*net.UDPAddr, *net.UDPAddr, error) {
	if s == nil {
		return nil, nil, errors.New("session is nil")
	}
	localIP, resolvedRemoteIP, err := s.InnerIPsForRemote(remoteIP)
	if err != nil {
		return nil, nil, err
	}
	return &net.UDPAddr{IP: localIP}, &net.UDPAddr{IP: resolvedRemoteIP}, nil
}

func udpRemoteAddr(innerRemote *net.UDPAddr, port int, remoteIP net.IP) *net.UDPAddr {
	ip := innerRemote.IP
	if len(remoteIP) != 0 {
		ip = remoteIP
	}
	return &net.UDPAddr{IP: append(net.IP(nil), ip...), Port: port, Zone: innerRemote.Zone}
}

func tcpRemoteAddr(innerRemote *net.UDPAddr, port int, remoteIP net.IP) *net.TCPAddr {
	ip := innerRemote.IP
	if len(remoteIP) != 0 {
		ip = remoteIP
	}
	return &net.TCPAddr{IP: append(net.IP(nil), ip...), Port: port, Zone: innerRemote.Zone}
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
}

func cloneTCPAddr(addr *net.TCPAddr) *net.TCPAddr {
	if addr == nil {
		return nil
	}
	return &net.TCPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
}

func packetSPI(packet []byte) uint32 {
	if len(packet) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(packet[:4])
}

func packetESPSequence(packet []byte) (uint32, bool) {
	if len(packet) < 8 {
		return 0, false
	}
	return binary.BigEndian.Uint32(packet[4:8]), true
}
