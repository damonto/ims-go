// Copyright 2020 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package header

import (
	"net/netip"
	"testing"

	"github.com/damonto/ims-go/ipsec/transport/netstack/buffer"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
)

func TestIPv6LargeExtensionHeader(t *testing.T) {
	for _, tt := range []struct {
		name   string
		id     IPv6ExtensionHeaderIdentifier
		length byte
		size   int
	}{
		{"destination options", IPv6DestinationOptionsExtHdrIdentifier, 255, 2048},
		{"authentication 254", IPv6AuthenticationExtHdrIdentifier, 254, 1024},
		{"authentication 255", IPv6AuthenticationExtHdrIdentifier, 255, 1028},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ip := IPv6(make([]byte, IPv6MinimumSize+tt.size+TCPMinimumSize))
			ip.SetNextHeader(uint8(tt.id))
			ip[IPv6MinimumSize] = uint8(TCPProtocolNumber)
			ip[IPv6MinimumSize+1] = tt.length

			if got, ok := ip.TryParseTransportProtocol(); !ok || got != TCPProtocolNumber {
				t.Errorf("complete header: TryParseTransportProtocol() = (%d, %t), want TCP and true", got, ok)
			}
			short := ip[:IPv6MinimumSize+tt.size-1]
			if got, ok := short.TryParseTransportProtocol(); ok || got != tcpip.TransportProtocolNumber(tt.id) {
				t.Errorf("truncated header: TryParseTransportProtocol() = (%d, %t), want (%d, false)", got, ok, tt.id)
			}
		})
	}
}

func TestIPv6PayloadIteratorLargeHeaderOffset(t *testing.T) {
	for _, tt := range []struct {
		name   string
		id     IPv6ExtensionHeaderIdentifier
		length byte
		size   int
	}{
		{"destination options", IPv6DestinationOptionsExtHdrIdentifier, 31, 256},
		{"hop by hop", IPv6HopByHopOptionsExtHdrIdentifier, 32, 264},
		{"routing", IPv6RoutingExtHdrIdentifier, 255, 2048},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := make([]byte, tt.size+TCPMinimumSize)
			payload[0] = uint8(TCPProtocolNumber)
			payload[1] = tt.length
			it := MakeIPv6PayloadIterator(tt.id, buffer.MakeWithData(payload))
			defer it.Release()

			for _, kind := range []string{"extension header", "TCP payload"} {
				h, done, err := it.Next()
				if err != nil || done {
					t.Fatalf("Next() = (%T, %t, %v), want %s", h, done, err, kind)
				}
				h.Release()
			}
			if got, want := it.HeaderOffset(), uint32(IPv6FixedHeaderSize+tt.size); got != want {
				t.Errorf("HeaderOffset() = %d, want %d", got, want)
			}
		})
	}
}

func TestIPv6MappedAddresses(t *testing.T) {
	for _, text := range []string{"::ffff:224.0.0.1", "::ffff:169.254.0.1", "::ffff:127.0.0.1"} {
		t.Run(text, func(t *testing.T) {
			addr := netip.MustParseAddr(text)
			ip := IPv6(make([]byte, IPv6MinimumSize))
			ip.SetSourceAddress(addr)
			ip.SetDestinationAddress(addr)
			if src, dst := ip.SourceAddress(), ip.DestinationAddress(); src != addr || dst != addr {
				t.Fatalf("decoded addresses = %s, %s, want %s", src, dst, addr)
			}
			if !IsV4MappedAddress(addr) || IsV4MappedAddress(addr.Unmap()) {
				t.Error("mapped and native IPv4 addresses must remain distinct")
			}
			if IsV4MulticastAddress(addr) || IsV4LinkLocalUnicastAddress(addr) || IsV4LoopbackAddress(addr) {
				t.Error("mapped address classified as native IPv4")
			}
			if IsV6MulticastAddress(addr) || IsV6LinkLocalUnicastAddress(addr) || IsV6LoopbackAddress(addr) {
				t.Error("mapped address inherited IPv4 scope in IPv6")
			}
		})
	}
}
