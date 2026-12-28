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
	"testing"
	"testing/synctest"
	"time"

	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/stack"
)

func TestTimerRescheduleAndCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ep := &Endpoint{stack: stack.New(stack.Options{}), protocol: &protocol{}}
		defer ep.stack.Destroy()
		ep.protocol.dispatcher.init(1)
		defer ep.protocol.dispatcher.wait()
		defer ep.protocol.dispatcher.close()

		var tm timer
		expirations := 0
		checkExpirations := func(want int) {
			t.Helper()
			ep.mu.Lock()
			defer ep.mu.Unlock()
			if expirations != want {
				t.Fatalf("got %d expirations, want %d", expirations, want)
			}
		}
		tm.init(ep, func() tcpip.Error {
			expirations++
			return nil
		})
		wake := tm.callback
		ep.mu.Lock()
		tm.enable(time.Second)
		tm.disable()
		ep.mu.Unlock()
		time.Sleep(time.Second)
		synctest.Wait()
		checkExpirations(0)

		ep.mu.Lock()
		tm.enable(time.Second)
		tm.enable(2 * time.Second)
		ep.mu.Unlock()
		time.Sleep(time.Second)
		synctest.Wait()
		checkExpirations(0)
		time.Sleep(time.Second)
		synctest.Wait()
		wake()
		checkExpirations(1)

		ep.mu.Lock()
		tm.enable(time.Second)
		tm.cleanup()
		tm.disable()
		ep.mu.Unlock()
		wake()
		checkExpirations(1)
		if !tm.isUninitialized() {
			t.Error("stale callback reactivated cleaned up timer")
		}
	})
}
