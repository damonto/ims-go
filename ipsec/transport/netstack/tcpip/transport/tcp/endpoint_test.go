// Copyright 2026 The gVisor Authors.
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

package tcp

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/header"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/network/ipv4"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/stack"
	"github.com/damonto/ims-go/ipsec/transport/netstack/waiter"
)

func TestTimeWaitReuseRequiresTimestamps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		})
		defer st.Destroy()
		if err := st.SetPortRange(50000, 50000); err != nil {
			t.Fatal(err)
		}
		reuse := tcpip.TCPTimeWaitReuseOption(tcpip.TCPTimeWaitReuseGlobal)
		if err := st.SetTransportProtocolOption(ProtocolNumber, &reuse); err != nil {
			t.Fatal(err)
		}
		remote := tcpip.FullAddress{Addr: header.IPv4Loopback, Port: 5060}
		register := func() (*Endpoint, tcpip.Error) {
			raw, err := st.NewEndpoint(ProtocolNumber, header.IPv4ProtocolNumber, &waiter.Queue{})
			if err != nil {
				t.Fatal(err)
			}
			ep := raw.(*Endpoint)
			ep.mu.Lock()
			ep.ID.Local = netip.AddrPortFrom(header.IPv4Loopback, 0)
			ep.ID.Remote = netip.AddrPortFrom(remote.Addr, remote.Port)
			err = ep.registerEndpoint(remote, header.IPv4ProtocolNumber, 0)
			if err == nil {
				ep.isRegistered = true
				ep.effectiveNetProtos = []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber}
			}
			ep.mu.Unlock()
			return ep, err
		}
		old, err := register()
		if err != nil {
			t.Fatal(err)
		}
		old.mu.Lock()
		old.setEndpointState(StateTimeWait)
		old.mu.Unlock()
		time.Sleep(2 * time.Second)
		blocked, err := register()
		blocked.Close()
		if _, ok := err.(*tcpip.ErrNoPortAvailable); !ok {
			t.Fatalf("reuse without timestamps = %v, want ErrNoPortAvailable", err)
		}
		// A negotiated timestamp with TSVal zero is valid after the delay.
		old.mu.Lock()
		old.SendTSOk = true
		old.mu.Unlock()
		next, err := register()
		next.Close()
		if err != nil {
			t.Fatalf("reuse with timestamps: %v", err)
		}
	})
}
