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
)

func TestIPv4SubnetBroadcast(t *testing.T) {
	for _, test := range []struct {
		prefix    string
		last      string
		broadcast bool
	}{
		{"0.0.0.0/0", "255.255.255.255", true},
		{"192.0.2.129/24", "192.0.2.255", true},
		{"192.0.2.129/25", "192.0.2.255", true},
		{"192.0.2.128/30", "192.0.2.131", true},
		{"192.0.2.128/31", "192.0.2.129", false},
		{"192.0.2.128/32", "192.0.2.128", false},
	} {
		t.Run(test.prefix, func(t *testing.T) {
			prefix := netip.MustParsePrefix(test.prefix)
			last := netip.MustParseAddr(test.last)
			if got := IPv4SubnetBroadcast(prefix); got != last {
				t.Errorf("IPv4SubnetBroadcast(%s) = %s, want %s", prefix, got, last)
			}
			if got := IsIPv4SubnetBroadcast(prefix, last); got != test.broadcast {
				t.Errorf("IsIPv4SubnetBroadcast(%s, %s) = %t, want %t", prefix, last, got, test.broadcast)
			}
			for _, addr := range []netip.Addr{prefix.Addr(), last.Next(), netip.AddrFrom16(last.As16()), {}} {
				if addr == last {
					continue
				}
				if IsIPv4SubnetBroadcast(prefix, addr) {
					t.Errorf("IsIPv4SubnetBroadcast(%s, %s) = true, want false", prefix, addr)
				}
			}
		})
	}
}
