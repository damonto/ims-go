// Copyright 2018 The gVisor Authors.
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

package ports

import (
	"bytes"
	"math"
	"net/netip"
	"testing"

	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/header"
)

func TestUDPPortReuseRequiresExplicitPort(t *testing.T) {
	for name, flags := range map[string]Flags{
		"SO_REUSEADDR": {MostRecent: true},
		"SO_REUSEPORT": {LoadBalanced: true},
	} {
		for _, tt := range []struct {
			name       string
			held, pick tcpip.NICID
			available  bool
		}{
			{"any device", 0, 0, false},
			{"held on any device", 0, 1, false},
			{"pick on any device", 1, 0, false},
			{"same device", 1, 1, false},
			{"different devices", 1, 2, true},
		} {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				pm := NewPortManager()
				if err := pm.SetPortRange(firstEphemeral, firstEphemeral); err != nil {
					t.Fatal(err)
				}
				res := Reservation{
					Networks:     []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber},
					Transport:    header.UDPProtocolNumber,
					Local:        netip.AddrPortFrom(netip.Addr{}, firstEphemeral),
					Flags:        flags,
					BindToDevice: tt.held,
				}
				if _, err := pm.ReservePort(nil, res, nil); err != nil {
					t.Fatalf("initial reservation: %v", err)
				}
				res.BindToDevice = tt.pick
				if _, err := pm.ReservePort(nil, res, nil); err != nil {
					t.Fatalf("explicit reuse: %v", err)
				}
				pm.ReleasePort(res)

				res.Local = netip.AddrPort{}
				got, err := pm.ReservePort(bytes.NewReader(make([]byte, 4)), res, nil)
				if tt.available {
					if got != firstEphemeral || err != nil {
						t.Fatalf("ReservePort = (%d, %v), want (%d, nil)", got, err, firstEphemeral)
					}
				} else if _, ok := err.(*tcpip.ErrNoPortAvailable); !ok || got != 0 {
					t.Fatalf("ReservePort = (%d, %v), want (0, ErrNoPortAvailable)", got, err)
				}
			})
		}
	}
}

func TestPickEphemeralPortOffsetWrap(t *testing.T) {
	const count = 50
	const last = firstEphemeral + count - 1
	for _, offset := range []uint32{math.MaxUint16, math.MaxUint32} {
		got, err := pickEphemeralPort(offset, firstEphemeral, count, func(port uint16) (bool, tcpip.Error) {
			return port == last, nil
		})
		if got != last || err != nil {
			t.Errorf("offset %d: pickEphemeralPort = (%d, %v), want (%d, nil)", offset, got, err, last)
		}
	}
}

func TestPickEphemeralPortEmptyRange(t *testing.T) {
	got, err := pickEphemeralPort(math.MaxUint32, firstEphemeral, 0, nil)
	if _, ok := err.(*tcpip.ErrNoPortAvailable); !ok || got != 0 {
		t.Fatalf("pickEphemeralPort = (%d, %v), want (0, ErrNoPortAvailable)", got, err)
	}
}
