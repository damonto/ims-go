package ussd

import (
	"errors"
	"fmt"

	"github.com/damonto/ims-go/ims/sip"
)

var errSessionActive = errors.New("ussd session is active")

func (s *Endpoint) storeSession(session *Session) error {
	key := session.sessionKey()
	if s.hasActiveSession() {
		return fmt.Errorf("storing USSD session: %w", errSessionActive)
	}
	attachment, err := s.sess.RegisterDialog(sip.DialogID{
		CallID:    session.callID,
		LocalTag:  session.localTag,
		RemoteTag: session.remoteTag,
	}, key)
	if err != nil {
		return fmt.Errorf("storing USSD session: %w", err)
	}
	s.mu.Lock()
	switch {
	case s.closed:
		err = errors.New("endpoint is closed")
	case len(s.sessions) > 0:
		err = errSessionActive
	}
	if err != nil {
		s.mu.Unlock()
		return errors.Join(fmt.Errorf("storing USSD session: %w", err), attachment.Close())
	}
	defer s.mu.Unlock()
	session.dialogAttachment = attachment
	s.sessions[key] = session
	if inviteKey := session.inviteRequestKey(); inviteKey != "" {
		s.incomingIndex[inviteKey] = key
	}
	return nil
}

func (s *Endpoint) ensureNoActiveSession() error {
	if s.hasActiveSession() {
		return errSessionActive
	}
	return nil
}

func (s *Endpoint) hasActiveSession() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions) > 0
}

func (s *Endpoint) lookupSessionByCallID(callID string) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, session := range s.sessions {
		if session.callID == callID {
			return session
		}
	}
	return nil
}

func (s *Endpoint) lookupIncomingInviteSession(msg sip.Message) *Session {
	inviteKey := incomingInviteKey(msg)
	if inviteKey == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.incomingIndex[inviteKey]
	if !ok {
		return nil
	}
	return s.sessions[key]
}

func (s *Endpoint) lookupSessionForMessage(msg sip.Message) *Session {
	key, ok := s.sess.LookupDialogKey(msg)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[key]
}

func (s *Endpoint) removeSession(session *Session) {
	key := session.sessionKey()
	s.mu.Lock()
	defer s.mu.Unlock()
	// A fork or a failed store must never detach another session.
	if s.sessions[key] != session {
		return
	}
	delete(s.sessions, key)
	if inviteKey := session.inviteRequestKey(); inviteKey != "" {
		delete(s.incomingIndex, inviteKey)
	}
}
