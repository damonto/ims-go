package voice

import (
	"encoding/binary"
	"errors"
	"net"
)

const (
	rtcpBYEPacketType = 203
	rtcpPacketTypeMin = 192
	rtcpPacketTypeMax = 223
)

// HasRTCPBye reports whether payload contains an RTCP BYE packet.
func HasRTCPBye(payload []byte) bool {
	return rtcpMetadata(payload).RTCPBye
}

func rtcpMetadata(payload []byte) MediaPacket {
	packet := MediaPacket{RTCP: true}
	for len(payload) >= rtcpWordSize {
		if payload[0]>>rtpVersionShift != rtpVersion {
			break
		}
		n := (int(binary.BigEndian.Uint16(payload[2:4])) + 1) * rtcpWordSize
		if n > len(payload) {
			break
		}
		body := payload[:n]
		if body[0]&0x20 != 0 {
			padding := int(body[n-1])
			if n != len(payload) || padding == 0 || padding%4 != 0 || padding > n-rtcpWordSize {
				break
			}
			body = body[:n-padding]
		}
		switch body[1] {
		case rtcpBYEPacketType:
			packet.RTCPBye = true
		case rtcpSRPacketType:
			// RFC 3550 § 6.4.1: fixed sender information followed by RC blocks.
			if len(body) >= 28+24*int(body[0]&0x1f) {
				packet.RTCPSenderReport = true
				packet.RTCPSenderSSRC = binary.BigEndian.Uint32(body[4:8])
				packet.RTCPSenderNTP = binary.BigEndian.Uint64(body[8:16])
			}
		}
		payload = payload[n:]
	}
	return packet
}

// IsRTCPPacket reports whether payload looks like an RTCP packet.
func IsRTCPPacket(payload []byte) bool {
	if len(payload) < rtcpWordSize || payload[0]>>rtpVersionShift != rtpVersion {
		return false
	}
	if payload[1] < rtcpPacketTypeMin || payload[1] > rtcpPacketTypeMax {
		return false
	}
	packetLen := (int(binary.BigEndian.Uint16(payload[2:4])) + 1) * rtcpWordSize
	return packetLen >= rtcpWordSize && packetLen <= len(payload)
}

// CloneUDPAddr returns an independent copy of addr.
func CloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
}

// RTCPAddr returns the conventional RTCP address for an RTP address.
func RTCPAddr(addr *net.UDPAddr) *net.UDPAddr {
	cloned := CloneUDPAddr(addr)
	if cloned == nil {
		return nil
	}
	cloned.Port++
	return cloned
}

// UDPAddrMatches reports whether two UDP addresses have the same IP and port.
func UDPAddrMatches(got, want *net.UDPAddr) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return got.Port == want.Port && got.IP.Equal(want.IP)
}

// MediaRemote contains the RTP/RTCP peer addresses negotiated for one media stream.
type MediaRemote struct {
	RTP     *net.UDPAddr
	RTCP    *net.UDPAddr
	RTCPMux bool
}

// MediaRemoteFromConfig resolves RTP and RTCP remote addresses from media config.
func MediaRemoteFromConfig(cfg MediaConfig) (MediaRemote, error) {
	if len(cfg.RemoteIP) == 0 || cfg.RemotePort == 0 {
		return MediaRemote{}, errors.New("remote address is required")
	}
	if cfg.RemoteRTCPPort < 0 || cfg.RemoteRTCPPort > 65535 {
		return MediaRemote{}, errors.New("remote rtcp port must be 0 or between 1 and 65535")
	}
	remote := &net.UDPAddr{IP: append(net.IP(nil), cfg.RemoteIP...), Port: cfg.RemotePort}
	if cfg.RTCPMux {
		return MediaRemote{RTP: remote, RTCP: CloneUDPAddr(remote), RTCPMux: true}, nil
	}
	if cfg.RemoteRTCPPort == 0 {
		return MediaRemote{RTP: remote}, nil
	}
	remoteRTCPIP := cfg.RemoteRTCPIP
	if len(remoteRTCPIP) == 0 {
		remoteRTCPIP = cfg.RemoteIP
	}
	remoteRTCP := &net.UDPAddr{IP: append(net.IP(nil), remoteRTCPIP...), Port: cfg.RemoteRTCPPort}
	return MediaRemote{RTP: remote, RTCP: remoteRTCP}, nil
}

// Addr returns the RTP or RTCP address to use on the wire.
func (r MediaRemote) Addr(rtcp bool) *net.UDPAddr {
	if !rtcp {
		return CloneUDPAddr(r.RTP)
	}
	if r.RTCPMux {
		return CloneUDPAddr(r.RTP)
	}
	if r.RTCP != nil {
		return CloneUDPAddr(r.RTCP)
	}
	return RTCPAddr(r.RTP)
}

// MediaLocalUDPAddr returns the local RTP or RTCP address for a media socket.
func MediaLocalUDPAddr(local *net.UDPAddr, rtcp bool, rtcpMux bool) *net.UDPAddr {
	if rtcp && !rtcpMux {
		return RTCPAddr(local)
	}
	return CloneUDPAddr(local)
}

// MediaPacketFromPayload builds packet metadata for media activity tracking.
func MediaPacketFromPayload(rtcp bool, payload []byte) MediaPacket {
	if rtcp {
		return rtcpMetadata(payload)
	}
	var packet MediaPacket
	var rtp RTPPacket
	if err := rtp.UnmarshalBinary(payload); err == nil {
		packet.RTPSequenceNumber = rtp.SequenceNumber
		packet.RTPTimestamp = rtp.Timestamp
		packet.RTPSSRC = rtp.SSRC
		packet.RTPPayloadBytes = len(rtp.Payload)
		packet.RTPPayloadType = rtp.PayloadType
		// UnmarshalBinary already copied the payload away from the wire buffer.
		packet.RTPPayload = rtp.Payload
		packet.RTPMarker = rtp.Marker
	}
	return packet
}
