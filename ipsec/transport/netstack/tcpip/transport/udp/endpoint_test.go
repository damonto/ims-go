package udp

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/damonto/ims-go/ipsec/transport/netstack/buffer"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/header"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/network/ipv4"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/network/ipv6"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/stack"
	"github.com/damonto/ims-go/ipsec/transport/netstack/waiter"
)

type readDuringPeek func([]byte) (int, error)

func (f readDuringPeek) Write(p []byte) (int, error) { return f(p) }

func TestReadPreservesDatagramDuringPeek(t *testing.T) {
	payload := buffer.MakeWithData([]byte("first"))
	tail := buffer.MakeWithData([]byte("second"))
	payload.Merge(&tail)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: payload})
	e := endpoint{rcvBufSize: pkt.MemSize()}
	e.rcvList.PushBack(&udpPacket{netProto: header.IPv4ProtocolNumber, pkt: pkt})

	var peeked, read bytes.Buffer
	writer := readDuringPeek(func(p []byte) (int, error) {
		if peeked.Len() == 0 {
			if _, err := e.Read(&read, tcpip.ReadOptions{}); err != nil {
				t.Errorf("consuming read: %s", err)
			}
		}
		return peeked.Write(p)
	})
	if _, err := e.Read(writer, tcpip.ReadOptions{Peek: true}); err != nil {
		t.Fatalf("peek: %s", err)
	}
	const want = "firstsecond"
	if read.String() != want || peeked.String() != want {
		t.Errorf("read = %q, peek = %q, want both %q", read.String(), peeked.String(), want)
	}
}

func TestWildcardBinding(t *testing.T) {
	for _, tt := range []struct {
		name   string
		bind   netip.Addr
		wantV6 bool
	}{
		{"dual stack", netip.Addr{}, true},
		{"mapped IPv4", netip.MustParseAddr("::ffff:0.0.0.0"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
			})
			defer st.Destroy()
			ep := newEndpoint(st, header.IPv6ProtocolNumber, &waiter.Queue{})
			if err := ep.Bind(tcpip.FullAddress{Addr: tt.bind, Port: 5060}); err != nil {
				t.Fatal(err)
			}
			if addr, err := ep.GetLocalAddress(); err != nil || addr.Addr.IsValid() || addr.Port != 5060 {
				t.Fatalf("GetLocalAddress() = (%+v, %v), want wildcard port 5060", addr, err)
			}
			lookup := func(proto tcpip.NetworkProtocolNumber, addr netip.Addr) stack.TransportEndpoint {
				id := stack.TransportEndpointID{
					Local:  netip.AddrPortFrom(addr, 5060),
					Remote: netip.AddrPortFrom(addr, 5061),
				}
				return st.FindTransportEndpoint(proto, ProtocolNumber, id, 0)
			}
			if lookup(header.IPv4ProtocolNumber, header.IPv4Loopback) != ep {
				t.Error("IPv4 lookup missed wildcard endpoint")
			}
			if got := lookup(header.IPv6ProtocolNumber, header.IPv6Loopback) == ep; got != tt.wantV6 {
				t.Errorf("IPv6 lookup matched = %t, want %t", got, tt.wantV6)
			}
			ep.Close()
			next := newEndpoint(st, header.IPv4ProtocolNumber, &waiter.Queue{})
			defer next.Close()
			if err := next.Bind(tcpip.FullAddress{Port: 5060}); err != nil {
				t.Fatalf("IPv4 bind after close: %v", err)
			}
		})
	}
}
