package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/damonto/ims-go/ipsec/esp"
	"github.com/damonto/ims-go/ipsec/packet"
	"github.com/damonto/ims-go/swu/ike"
)

func TestOuterPacketIKEFraming(t *testing.T) {
	for _, tt := range []struct {
		name string
		natt bool
		spi  uint64
		port int
	}{
		{"plain", false, 0x0102030405060708, 500},
		{"plain leading zeros", false, 7, 500},
		{"plain translated", false, 7, 61123},
		{"NAT-T", true, 0x0102030405060708, 4500},
		{"NAT-T leading zeros", true, 7, 4500},
		{"NAT-T translated", true, 7, 61123},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := &fakePacketConn{}
			s, err := Dial(t.Context(), Config{RemoteAddr: "192.0.2.1:500", PacketConn: conn, Logger: testLogger()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				s.discardSecurityAssociations(nil)
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			})
			s.useNATT = tt.natt
			s.ike = testIKECrypto()
			s.ikeLocalInitiator = true
			s.initiatorSPI = tt.spi
			s.responderSPI = 8
			state := s.currentInformationalState()
			h := ike.Header{InitiatorSPI: tt.spi, ResponderSPI: 8, Version: ikeVersion20, ExchangeType: exchangeTypeInformational}
			request, err := s.ike.SealIKE(h, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			peer := cloneUDPAddr(state.peer)
			peer.Port = tt.port
			foreign := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 99), Port: tt.port}
			s.handleOuterPacket(buildIKEWire(request, tt.natt), foreign)
			s.handleOuterPacket([]byte{0xff}, peer)
			s.handleOuterPacket(buildIKEWire(request, !tt.natt), peer)
			bad := bytes.Clone(request)
			bad[len(bad)-1] ^= 1
			s.handleOuterPacket(buildIKEWire(bad, tt.natt), peer)
			if len(conn.writes) != 0 || !s.lastProtectedRx.IsZero() {
				t.Fatal("unprotected or incorrectly framed packet affected session")
			}
			s.handleOuterPacket(buildIKEWire(request, tt.natt), peer)
			if len(conn.writes) != 1 || s.nextPeerMessageID != 1 {
				t.Fatalf("writes=%d next peer message id=%d", len(conn.writes), s.nextPeerMessageID)
			}
			if dst, _ := conn.lastWriteAddr.(*net.UDPAddr); !sameUDPAddr(dst, peer) {
				t.Fatalf("response sent to %v, want %v", dst, peer)
			}
			if !sameUDPAddr(s.currentInformationalState().peer, state.peer) {
				t.Fatal("incoming packet changed the configured IKE peer")
			}
			var response ike.Packet
			if err := response.UnmarshalBinary(normalizeIKEPacket(conn.writes[0], tt.natt)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ike.OpenIKE(response, true); err != nil {
				t.Fatal(err)
			}
			for _, exchange := range []byte{exchangeTypeInformational, exchangeTypeCreateChildSA} {
				h.ExchangeType = exchange
				h.Flags = flagResponse
				h.MessageID++
				wire, err := s.ike.SealIKE(h, nil, false)
				if err != nil {
					t.Fatal(err)
				}
				key := state.responseMessageKey(h.MessageID, exchange)
				waiter := s.registerInformationalWaiter(key)
				s.handleOuterPacket(buildIKEWire(wire, tt.natt), peer)
				select {
				case got := <-waiter:
					if !bytes.Equal(got.data, wire) {
						t.Fatal("response changed during dispatch")
					}
				default:
					t.Fatalf("exchange %d response was not delivered", exchange)
				}
				s.unregisterInformationalWaiter(key, waiter)
			}
		})
	}
}

func TestNativeAndUDPESPShareChildSA(t *testing.T) {
	for _, tt := range []struct {
		name, remote, local, network string
		nat                          bool
	}{
		{"ipv4", "192.0.2.1:500", "192.0.2.2", "ip4:50", false},
		{"ipv6", "[2001:db8::1]:500", "2001:db8::2", "ip6:50", false},
		{"nat", "192.0.2.1:500", "192.0.2.2", "ip4:50", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			udp := &fakePacketConn{local: &net.UDPAddr{IP: net.ParseIP(tt.local), Port: 40000}}
			raw := &fakePacketConn{}
			s, err := Dial(t.Context(), Config{
				RemoteAddr: tt.remote, PacketConn: udp, Logger: testLogger(),
				ListenESP: func(_ context.Context, network, local string) (net.PacketConn, error) {
					if network != tt.network || local != tt.local {
						t.Fatalf("ListenESP(%q,%q)", network, local)
					}
					return raw, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := s.Close(); err != nil {
					t.Error(err)
				}
				if !raw.closed || udp.closed {
					t.Errorf("raw closed=%t UDP closed=%t", raw.closed, udp.closed)
				}
			})
			s.connected = true
			s.natDetected, s.useNATT = tt.nat, tt.nat
			codec := esp.Codec{SPI: 0x01020304, Encryption: esp.EncryptionNull, Integrity: esp.IntegrityHMACSHA196, IntegrityKey: bytes.Repeat([]byte{0x11}, 20)}
			s.outboundESP, s.inboundESP = codec, codec
			inner := packet.InnerPacket{UDP: &packet.UDPSegment{Src: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 5060}, Dst: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 5060}, Payload: []byte("test")}}
			if err := s.WriteInnerPacket(t.Context(), inner); err != nil {
				t.Fatal(err)
			}
			out, other := raw, udp
			if tt.nat {
				out, other = udp, raw
			}
			if len(out.writes) != 1 || len(other.writes) != 0 {
				t.Fatalf("UDP writes=%d native writes=%d", len(udp.writes), len(raw.writes))
			}
			wire := out.writes[0]
			processor := &recordingInnerPacketProcessor{packetCh: make(chan packet.InnerPacket, 4)}
			if _, err := s.Attach(processor); err != nil {
				t.Fatal(err)
			}
			s.handleNativeESP(wire, &net.IPAddr{IP: net.IPv4(192, 0, 2, 9)})
			s.handleOuterPacket(wire, s.outerRemote)
			if len(processor.packetCh) != 0 {
				t.Fatal("wrong peer or ESP on UDP port 500 accepted")
			}
			raw.readResults = []readResult{{data: wire, addr: &net.IPAddr{IP: s.outerRemote.IP}}}
			s.startBackgroundLoop(func() { s.readLoop(raw, s.handleNativeESP) })
			select {
			case <-processor.packetCh:
			case <-time.After(time.Second):
				t.Fatal("native ESP not delivered")
			}
			s.handleOuterPacket(wire, s.outerNAT)
			if len(processor.packetCh) != 0 {
				t.Fatal("cross-transport replay accepted")
			}
			if err := s.WriteInnerPacket(t.Context(), inner); err != nil {
				t.Fatal(err)
			}
			s.handleOuterPacket(out.writes[1], s.outerNAT)
			if len(processor.packetCh) != 1 || s.childSAInboundBytes != s.childSAOutboundBytes {
				t.Fatalf("delivered=%d inbound bytes=%d outbound bytes=%d", len(processor.packetCh), s.childSAInboundBytes, s.childSAOutboundBytes)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeESPDialRollback(t *testing.T) {
	udp := &fakePacketConn{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)}}
	want := errors.New("native ESP unavailable")
	_, err := Dial(t.Context(), Config{
		RemoteAddr:   "192.0.2.2:500",
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) { return udp, nil },
		ListenESP:    func(context.Context, string, string) (net.PacketConn, error) { return nil, want },
	})
	if !errors.Is(err, want) || !udp.closed {
		t.Fatalf("Dial error=%v UDP closed=%t", err, udp.closed)
	}
}

func TestIKESAInitAddressTimeout(t *testing.T) {
	for _, tt := range []struct {
		name   string
		cancel bool
		want   error
	}{
		{"address times out", false, ErrIKESAInitNoResponse},
		{"caller cancels", true, context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := &fakePacketConn{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 40000}}
			s := mustDialSession(t, conn)
			s.cfg.IKESAInitTimeout = 10 * time.Millisecond
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			err := s.Connect(ctx, ConnectRequest{IMEI: "123456789123456", Card: sessionTestCard{}, AuthenticateAKA: sessionTestCard{}.AKA})
			if !errors.Is(err, tt.want) || (tt.cancel && errors.Is(err, ErrIKESAInitNoResponse)) {
				t.Fatalf("Connect() = %v, want %v", err, tt.want)
			}
			if !tt.cancel && (ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)) {
				t.Fatalf("address timeout confused with caller deadline: ctx.Err()=%v, err=%v", ctx.Err(), err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
