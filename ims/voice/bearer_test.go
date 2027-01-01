package voice

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
)

func TestMediaBearerFollowsRenegotiation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lost := make(chan struct{})
		s := &Endpoint{bgDone: make(chan struct{}), cfg: Config{WaitMediaBearer: func(context.Context, MediaConfig) (<-chan struct{}, error) {
			return lost, nil
		}}}
		defer closeEndpointAfterTest(t, s)
		c := &Call{endpoint: s, localPort: 40000, media: NegotiatedMedia{RemoteIP: net.IPv4(192, 0, 2, 1), RemotePort: 50000}, mediaFlow: &mediaFlow{transport: &voiceMediaTransport{}}}
		if err := c.WritePacket(t.Context(), nil); !errors.Is(err, errMediaBearerUnavailable) {
			t.Fatalf("RTP before bearer: %v", err)
		}
		if err := c.WriteRTCP(t.Context(), nil); !errors.Is(err, errMediaBearerUnavailable) {
			t.Fatalf("RTCP before bearer: %v", err)
		}
		if err := c.openMedia(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteRTCP(t.Context(), nil); err != nil {
			t.Fatalf("RTCP after bearer confirmation: %v", err)
		}
		old := lost
		lost = make(chan struct{})
		c.mu.Lock()
		c.media.RemotePort += 2
		c.mu.Unlock()
		if err := c.confirmMediaResources(t.Context(), c.media); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteRTCP(t.Context(), nil); !errors.Is(err, errMediaBearerUnavailable) {
			t.Fatalf("RTCP sent to the old peer during renegotiation: %v", err)
		}
		if err := c.openMedia(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteRTCP(t.Context(), nil); err != nil {
			t.Fatalf("RTCP after transport moved to new peer: %v", err)
		}
		close(old)
		synctest.Wait()
		if c.confirmedQoSStatus(c.media) != qosStatusSendRecv || c.closed {
			t.Fatal("previous bearer loss invalidated new resources")
		}
		if err := c.closeMedia(); err != nil {
			t.Fatal(err)
		}
		s.bgWG.Wait()
	})
}

func TestMediaBearerAlreadyLost(t *testing.T) {
	lost := make(chan struct{})
	close(lost)
	c := &Call{endpoint: &Endpoint{cfg: Config{WaitMediaBearer: func(context.Context, MediaConfig) (<-chan struct{}, error) { return lost, nil }}}}
	if err := c.confirmMediaResources(t.Context(), NegotiatedMedia{}); !errors.Is(err, errMediaBearerUnavailable) {
		t.Fatalf("accepted a lost bearer: %v", err)
	}
}

func TestBearerConfirmationStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &Call{endpoint: &Endpoint{cfg: Config{
		WaitMediaReady: func(context.Context, MediaConfig) error {
			cancel()
			return nil
		},
		WaitMediaBearer: func(context.Context, MediaConfig) (<-chan struct{}, error) {
			t.Error("requested a bearer after cancellation")
			return nil, context.Canceled
		},
	}}}
	if err := c.confirmMediaResources(ctx, NegotiatedMedia{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("confirmation = %v, want cancellation", err)
	}
}

func TestBearerWatchRequiresLiveEndpoint(t *testing.T) {
	s := &Endpoint{closed: true, cfg: Config{
		WaitMediaBearer: func(context.Context, MediaConfig) (<-chan struct{}, error) {
			return make(chan struct{}), nil
		},
	}}
	c := &Call{endpoint: s}
	if err := c.confirmMediaResources(t.Context(), c.media); err == nil {
		t.Fatal("confirmed bearer after endpoint closed")
	}
	if c.bearerLost != nil || c.bearerStop != nil || c.confirmedQoSStatus(c.media) != qosStatusNone {
		t.Fatal("retained an unwatched bearer after endpoint closed")
	}
}
