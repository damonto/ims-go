package sms

import (
	"strings"
	"time"

	"github.com/damonto/ims-go/ims/sip"
)

const deliveryRetention = 2 * time.Minute

type recentEntry struct {
	expiresAt time.Time
	// Only rejected SMS-DELIVER segments have a nonzero cause.
	rejectCause byte
}

func (s *Endpoint) markRecentKey(key string, ttl time.Duration) (previous recentEntry, fresh bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for seenKey, entry := range s.recent {
		if !entry.expiresAt.After(now) {
			delete(s.recent, seenKey)
		}
	}
	if entry, exists := s.recent[key]; exists {
		return entry, false
	}
	s.recent[key] = recentEntry{expiresAt: now.Add(ttl)}
	return recentEntry{}, true
}

func (s *Endpoint) markSeen(msg sip.Message) (previous recentEntry, fresh bool) {
	key, ok := seenKey(msg)
	if !ok {
		return recentEntry{}, true
	}
	return s.markRecentKey("sip|"+key, deliveryRetention)
}

func (s *Endpoint) rememberRejection(msg sip.Message, cause byte) {
	key, ok := seenKey(msg)
	if !ok {
		return
	}
	s.mu.Lock()
	s.recent["sip|"+key] = recentEntry{expiresAt: time.Now().Add(deliveryRetention), rejectCause: cause}
	s.mu.Unlock()
}

func (s *Endpoint) markDeliveryReportSent(msg sip.Message) bool {
	key, ok := seenKey(msg)
	if !ok {
		return true
	}
	_, fresh := s.markRecentKey("report|"+key, deliveryRetention)
	return fresh
}

func (s *Endpoint) clearDeliveryReportSent(msg sip.Message) {
	key, ok := seenKey(msg)
	if !ok {
		return
	}
	s.mu.Lock()
	delete(s.recent, "report|"+key)
	s.mu.Unlock()
}

func seenKey(msg sip.Message) (string, bool) {
	callID := strings.TrimSpace(msg.Header("Call-ID"))
	cseq := strings.TrimSpace(msg.Header("CSeq"))
	if callID == "" || cseq == "" {
		return "", false
	}
	return callID + "|" + cseq, true
}
