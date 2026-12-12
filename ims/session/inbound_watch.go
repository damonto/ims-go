package session

import (
	"context"
	"errors"
	"strings"

	"github.com/damonto/ims-go/ims/sip"
)

type InboundWatch struct {
	session    *Stack
	transports map[Transport]struct{}
	excluded   string
	done       chan struct{}
}

// WatchTransportsInbound snapshots the supplied transports so a later Wait
// observes messages arriving immediately after this call.
func (s *Stack) WatchTransportsInbound(transports ...Transport) (*InboundWatch, error) {
	return s.watchTransportsInbound("", transports...)
}

// WatchTransportsInboundExcept ignores retransmissions of excluded while
// waiting for a later SIP message.
func (s *Stack) WatchTransportsInboundExcept(excluded sip.Message, transports ...Transport) (*InboundWatch, error) {
	return s.watchTransportsInbound(inboundMessageKey(excluded), transports...)
}

func (s *Stack) watchTransportsInbound(excluded string, transports ...Transport) (*InboundWatch, error) {
	watched, err := transportSet(transports)
	if err != nil {
		return nil, err
	}
	if len(watched) == 0 {
		return nil, errors.New("watching inbound transport message: no transports")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("watching inbound transport message: session is closed")
	}
	watch := &InboundWatch{
		session:    s,
		transports: watched,
		excluded:   excluded,
		done:       make(chan struct{}),
	}
	s.inboundWatches[watch] = struct{}{}
	return watch, nil
}

func (w *InboundWatch) Wait(ctx context.Context) error {
	s := w.session
	select {
	case <-ctx.Done():
		s.removeInboundWatch(w)
		return ctx.Err()
	case <-s.closedCh:
		s.removeInboundWatch(w)
		return errors.New("waiting for inbound transport message: session is closed")
	case <-w.done:
		return nil
	}
}

func (w *InboundWatch) Close() {
	w.session.removeInboundWatch(w)
}

// WaitTransportsInbound waits for the next valid SIP message received after
// this call on one of the supplied transports.
func (s *Stack) WaitTransportsInbound(ctx context.Context, transports ...Transport) error {
	watch, err := s.WatchTransportsInbound(transports...)
	if err != nil {
		return err
	}
	return watch.Wait(ctx)
}

func (s *Stack) markTransportInbound(transport Transport, msg sip.Message) {
	key := inboundMessageKey(msg)
	s.mu.Lock()
	for watch := range s.inboundWatches {
		if _, ok := watch.transports[transport]; !ok || key == watch.excluded {
			continue
		}
		delete(s.inboundWatches, watch)
		close(watch.done)
	}
	s.mu.Unlock()
}

func (s *Stack) removeInboundWatch(watch *InboundWatch) {
	s.mu.Lock()
	delete(s.inboundWatches, watch)
	s.mu.Unlock()
}

func inboundMessageKey(msg sip.Message) string {
	if msg.StartLine == "" || msg.Header("Call-ID") == "" || msg.Header("CSeq") == "" {
		return ""
	}
	return strings.Join([]string{
		msg.Header("Call-ID"),
		msg.Header("CSeq"),
		sip.HeaderParam(msg.Header("Via"), "branch"),
	}, "\x00")
}
