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
	"math"
	"testing"
	"time"

	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/header"
	"github.com/damonto/ims-go/ipsec/transport/netstack/tcpip/stack"
)

func TestSplitSegmentPush(t *testing.T) {
	for _, flags := range []header.TCPFlags{header.TCPFlagAck, header.TCPFlagAck | header.TCPFlagPsh} {
		var snd sender
		snd.MaxPayloadSize = 2
		snd.writeList.set = make(map[*segment]struct{})
		seg := testSegment("abcd")
		seg.flags = flags
		snd.writeList.PushBack(seg)
		snd.splitSeg(seg, 2)
		tail := seg.Next()
		if seg.flags != header.TCPFlagAck || tail.flags != flags {
			t.Errorf("split flags %v into %v and %v, want ACK and %v", flags, seg.flags, tail.flags, flags)
		}
		snd.writeList.Remove(seg)
		snd.writeList.Remove(tail)
		seg.DecRef()
		tail.DecRef()
	}
}

func TestRACKReorderingWindowSaturation(t *testing.T) {
	var snd sender
	snd.rc.init(&snd, 0)
	snd.rtt.SRTT = time.Second
	snd.rc.minRTT = time.Second
	snd.rc.ReoWndIncr = math.MaxUint8
	snd.rc.DSACKSeen = true
	snd.rc.updateRACKReorderWindow()
	if snd.rc.ReoWnd != time.Second || snd.rc.ReoWndIncr != math.MaxUint8 {
		t.Errorf("reordering window = %v, multiplier = %d, want 1s and 255", snd.rc.ReoWnd, snd.rc.ReoWndIncr)
	}
}

func TestRACKAfterRetransmitTimeout(t *testing.T) {
	ep := &Endpoint{stack: stack.New(stack.Options{}), tcpRecovery: tcpip.TCPRACKLossDetection}
	defer ep.stack.Destroy()
	ep.SACKPermitted = true
	snd := &sender{ep: ep, state: tcpip.RTORecovery}
	snd.rc.init(snd, 0)
	snd.cc = newRenoCC(snd)
	snd.writeList.set = make(map[*segment]struct{})
	snd.Ssthresh = 8
	snd.SndNxt = 2
	snd.SndWnd = 1024

	// The timeout already repaired the head and rewound the send cursor.
	head := testSegment("a")
	head.xmitCount = 2
	next := testSegment("b")
	next.xmitCount = 1
	snd.writeList.PushBack(head)
	snd.writeList.PushBack(next)
	snd.updateWriteNext(next)
	defer func() {
		snd.updateWriteNext(nil)
		snd.writeList.Remove(head)
		snd.writeList.Remove(next)
		head.DecRef()
		next.DecRef()
	}()

	ack := testSegment("")
	defer ack.DecRef()
	ack.flags = header.TCPFlagAck
	ack.window = snd.SndWnd
	ack.hasNewSACKInfo = true
	if snd.detectLoss(ack) || snd.state != tcpip.RTORecovery {
		t.Fatal("duplicate ACK ended timeout recovery")
	}
	snd.rc.recover(false)
	if !snd.FastRecovery.Active || snd.Ssthresh != 8 {
		t.Errorf("RACK recovery active=%t, threshold=%d, want true and 8", snd.FastRecovery.Active, snd.Ssthresh)
	}
	if snd.writeNext != nil || head.xmitCount != 2 {
		t.Error("RACK scheduled an already transmitted segment again")
	}
}
