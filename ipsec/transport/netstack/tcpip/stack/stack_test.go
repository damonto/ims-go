// Copyright 2021 The gVisor Authors.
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

package stack

import (
	"net/netip"
	"testing"

	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/header"
)

func TestIsSpecified(t *testing.T) {
	for _, test := range []struct {
		addr netip.Addr
		want bool
	}{
		{netip.Addr{}, false},
		{netip.IPv4Unspecified(), false},
		{netip.IPv6Unspecified(), false},
		{netip.MustParseAddr("192.0.2.1"), true},
		{netip.IPv6Loopback(), true},
	} {
		if got, want := isSpecified(test.addr), test.want; got != want {
			t.Errorf("isSpecified(%v) = %t, want %t", test.addr, got, want)
		}
	}
}

func TestRouteDestinationMasking(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	for _, tc := range []struct{ name, assigned, network string }{
		{"IPv4", "192.0.2.42/24", "192.0.2.0/24"},
		{"IPv6", "2001:db8::42/64", "2001:db8::/64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := netip.MustParsePrefix(tc.assigned)
			route := tcpip.Route{Destination: prefix, NIC: 1}
			s.SetRouteTable([]tcpip.Route{{Destination: netip.PrefixFrom(prefix.Addr(), 0), NIC: 2}, route})
			table := s.GetRouteTable()
			if len(table) != 2 || table[0].Destination != netip.MustParsePrefix(tc.network) || table[1].Destination.Bits() != 0 {
				t.Fatalf("route table = %v, want %s before the default route", table, tc.network)
			}
			if !table[0].Equal(route) || table[1].Equal(route) {
				t.Errorf("routes should match by network and NIC")
			}
		})
	}
}

func TestMappedEndpointAddress(t *testing.T) {
	ep := TransportEndpointInfo{NetProto: header.IPv6ProtocolNumber}
	remote := tcpip.FullAddress{Addr: netip.MustParseAddr("::ffff:192.0.2.1"), Port: 5060}
	addr, proto, err := ep.AddrNetProtoLocked(remote, false, false)
	if err != nil || proto != header.IPv4ProtocolNumber || addr.Addr != netip.MustParseAddr("192.0.2.1") || addr.Port != remote.Port {
		t.Fatalf("dual-stack destination = (%v, %d, %v), want IPv4 192.0.2.1 port 5060", addr, proto, err)
	}
	if _, _, err := ep.AddrNetProtoLocked(remote, true, false); err == nil {
		t.Error("IPv6-only endpoint accepted a mapped IPv4 destination")
	}
	wildcard := tcpip.FullAddress{Addr: netip.MustParseAddr("::ffff:0.0.0.0"), Port: 5060}
	addr, proto, err = ep.AddrNetProtoLocked(wildcard, false, true)
	if err != nil || proto != header.IPv4ProtocolNumber || addr.Addr.IsValid() || addr.Port != wildcard.Port {
		t.Errorf("wildcard bind = (%v, %d, %v), want an IPv4 wildcard on port 5060", addr, proto, err)
	}
}
