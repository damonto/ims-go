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
	"bytes"
	"testing"

	"github.com/damonto/ims-go/ipsec/transport/netstack/buffer"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/stack"
	"github.com/damonto/ims-go/ipsec/transport/netstack/waiter"
)

func testSegment(data string) *segment {
	return newOutgoingSegment(stack.TransportEndpointID{}, tcpip.NewStdClock(), buffer.MakeWithData([]byte(data)))
}

func TestSegmentQueueControlHeadroom(t *testing.T) {
	ep := &Endpoint{}
	q := &ep.segmentQueue
	q.ep = ep
	defer func() {
		for s := q.dequeue(); s != nil; s = q.dequeue() {
			s.DecRef()
		}
	}()

	// Unread data may fill the receive buffer without blocking ACKs.
	data := testSegment("unread")
	defer data.DecRef()
	data.setOwner(ep, recvQ)
	enqueueACK := func() bool {
		s := testSegment("")
		defer s.DecRef()
		return q.enqueue(s)
	}
	if !enqueueACK() {
		t.Fatal("first ACK refused with a full receive buffer")
	}
	for range 4096 {
		if !enqueueACK() {
			q.dequeue().DecRef()
			if !enqueueACK() {
				t.Fatal("dequeue did not free space for another ACK")
			}
			return
		}
	}
	t.Fatal("queue did not bound control segments")
}

func TestSegmentQueueTransfer(t *testing.T) {
	var first, second Endpoint
	first.segmentQueue.ep = &first
	second.segmentQueue.ep = &second
	s := testSegment("data")
	if !first.segmentQueue.enqueue(s) {
		t.Fatal("first enqueue refused")
	}
	s.DecRef()
	s = first.segmentQueue.dequeue()
	if !second.segmentQueue.enqueue(s) {
		t.Fatal("second enqueue refused")
	}
	s.DecRef()
	second.segmentQueue.dequeue().DecRef()
	if a, b := first.receiveMemUsed(), second.receiveMemUsed(); a != 0 || b != 0 {
		t.Errorf("memory after transfer and release = (%d, %d), want (0, 0)", a, b)
	}
}

func TestReceiveSmallSegments(t *testing.T) {
	ep := &Endpoint{amss: 1024, waiterQueue: &waiter.Queue{}}
	ep.segmentQueue.ep = ep
	ep.ops.SetReceiveBufferSize(4096, false)
	var want bytes.Buffer
	for i := range 512 {
		b := byte(i)
		want.WriteByte(b)
		s := testSegment(string([]byte{b}))
		if !ep.segmentQueue.enqueue(s) {
			t.Fatalf("refused byte %d before the reader ran", i)
		}
		s.DecRef()
		s = ep.segmentQueue.dequeue()
		ep.readyToRead(s)
		s.DecRef()
	}
	for _, peek := range []bool{true, false} {
		var got bytes.Buffer
		if _, err := ep.Read(&got, tcpip.ReadOptions{Peek: peek}); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatalf("peek=%t: received incorrect data (%d bytes)", peek, got.Len())
		}
	}
	if used := ep.receiveMemUsed(); used != 0 {
		t.Errorf("memory after read = %d, want 0", used)
	}
}
