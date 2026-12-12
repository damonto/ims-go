package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/damonto/ims-go/ims/sip"
)

func (s *Stack) handleInboundRequest(ctx context.Context, req Request) error {
	if err := validateInboundRequest(req.Message); err != nil {
		s.logger.Debug("dropping malformed SIP request", "start_line", req.Message.StartLine, "err", err)
		if !canRespondToRequest(req.Message) || strings.EqualFold(req.Message.Method(), "ACK") {
			return nil
		}
		return s.WriteStatus(ctx, req, sipStatusBadRequest, "Bad Request")
	}
	s.markTransportInbound(req.Transport, req.Message)
	handled, err := s.processServerTransaction(ctx, req)
	if handled || err != nil {
		return err
	}
	if unsupported := unsupportedRequireOptions(req.Message); len(unsupported) != 0 {
		resp := sip.NewResponse(sipStatusBadExtension, "Bad Extension")
		resp.Headers = sip.ResponseHeaders(req.Message, sipStatusBadExtension)
		resp.Headers.Add("Unsupported", strings.Join(unsupported, ","))
		return s.WriteResponse(ctx, req, resp)
	}
	return s.handleRequest(ctx, req)
}

func unsupportedRequireOptions(msg sip.Message) []string {
	method := strings.ToUpper(strings.TrimSpace(msg.Method()))
	if method == "ACK" || method == "CANCEL" {
		return nil
	}
	supported := sip.SplitHeaderList(sip.DefaultClientSupported)
	supported = append(supported, "100rel", "precondition", "timer")
	unsupported := make([]string, 0)
	seen := make(map[string]struct{})
	for _, value := range msg.HeadersByName("Require") {
		for _, option := range sip.SplitHeaderList(value) {
			option = strings.TrimSpace(option)
			if option == "" || slices.ContainsFunc(supported, func(candidate string) bool { return strings.EqualFold(candidate, option) }) {
				continue
			}
			key := strings.ToLower(option)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			unsupported = append(unsupported, option)
		}
	}
	return unsupported
}

type Request struct {
	Message   sip.Message
	Transport Transport
	PeerAddr  net.Addr
}

type RequestProcessor interface {
	HandleRequest(ctx context.Context, req Request) (bool, error)
}

type ErrorObserver interface {
	HandleError(err error)
}

type ResponseProcessor interface {
	HandleResponse(ctx context.Context, msg sip.Message) (bool, error)
}

func (s *Stack) dispatchInbound(ctx context.Context, inbound inboundMessage) error {
	if len(inbound.packet) != 0 {
		return s.handleKeepAlivePacket(ctx, inbound)
	}
	if inbound.parseErr != nil {
		s.logger.Debug("dropping malformed SIP datagram", "start_line", inbound.msg.StartLine, "err", inbound.parseErr)
		if inbound.msg.IsRequest() && canRespondToRequest(inbound.msg) && !strings.EqualFold(inbound.msg.Method(), "ACK") {
			return s.WriteStatus(ctx, Request{Message: inbound.msg, Transport: inbound.transport, PeerAddr: inbound.peer}, sipStatusBadRequest, "Bad Request")
		}
		return nil
	}
	text, err := inbound.msg.MarshalBinary()
	if err != nil {
		s.logger.Debug("sip message", "direction", "recv", "start_line", inbound.msg.StartLine, "marshal_error", err)
	} else {
		s.logger.Debug("sip message", "direction", "recv", "start_line", inbound.msg.StartLine, "sip_message", string(text))
	}
	if inbound.msg.IsRequest() {
		return s.handleInboundRequest(ctx, Request{Message: inbound.msg, Transport: inbound.transport, PeerAddr: inbound.peer})
	}
	if err := validateInboundResponse(inbound.msg); err != nil {
		s.logger.Debug("dropping malformed SIP response", "start_line", inbound.msg.StartLine, "err", err)
		return nil
	}
	s.markTransportInbound(inbound.transport, inbound.msg)
	if !s.dispatchResponse(inbound) {
		return s.handleInboundResponse(ctx, inbound.msg)
	}
	return nil
}

func validateInboundRequest(msg sip.Message) error {
	validated := msg
	if strings.TrimSpace(validated.Header("Max-Forwards")) == "" {
		validated.Headers = validated.Headers.Clone()
		validated.Headers.Add("Max-Forwards", strconv.Itoa(sip.DefaultMaxForwards))
	}
	if err := validated.Validate(); err != nil {
		return fmt.Errorf("validating inbound SIP request: %w", err)
	}
	return validateTopViaSentBy(msg)
}

func validateInboundResponse(msg sip.Message) error {
	if err := msg.Validate(); err != nil {
		return fmt.Errorf("validating inbound SIP response: %w", err)
	}
	return validateTopViaSentBy(msg)
}

func validateTopViaSentBy(msg sip.Message) error {
	if strings.TrimSpace(sip.TopViaSentBy(msg.Header("Via"))) == "" {
		return errors.New("validating inbound SIP message: top Via is missing sent-by")
	}
	return nil
}

func canRespondToRequest(msg sip.Message) bool {
	for _, name := range []string{"Via", "From", "To", "Call-ID", "CSeq"} {
		if strings.TrimSpace(msg.Header(name)) == "" {
			return false
		}
	}
	return validateTopViaSentBy(msg) == nil
}

func (s *Stack) handleRequest(ctx context.Context, req Request) error {
	handled, err := s.dispatchRequest(ctx, req)
	if err != nil {
		return err
	}
	if handled {
		return nil
	}
	if strings.EqualFold(req.Message.Method(), "OPTIONS") {
		resp := sip.NewResponse(sipStatusOK, "OK")
		resp.Headers = sip.ResponseHeaders(req.Message, sipStatusOK)
		resp.Headers.Add("Allow", sip.DefaultClientAllow)
		resp.Headers.Add("Supported", sip.DefaultClientSupported)
		return s.WriteResponse(ctx, req, resp)
	}
	if req.Message.Method() == "ACK" {
		return nil
	}
	if strings.EqualFold(req.Message.Method(), "BYE") {
		return s.WriteStatus(ctx, req, sipStatusCallTransactionDoesNotExist, "Call/Transaction Does Not Exist")
	}
	resp := sip.NewResponse(sipStatusMethodNotAllowed, "Method Not Allowed")
	resp.Headers = sip.ResponseHeaders(req.Message, sipStatusMethodNotAllowed)
	resp.Headers.Add("Allow", sip.DefaultClientAllow)
	return s.WriteResponse(ctx, req, resp)
}

func (s *Stack) dispatchRequest(ctx context.Context, req Request) (bool, error) {
	for _, entry := range s.processorSnapshot() {
		processor, ok := entry.processorIfOpen()
		if !ok {
			continue
		}
		handled, err := processor.HandleRequest(ctx, req)
		if err != nil {
			return false, err
		}
		if handled {
			return true, nil
		}
	}
	return false, nil
}

func (s *Stack) handleInboundResponse(ctx context.Context, msg sip.Message) error {
	for _, entry := range s.processorSnapshot() {
		processor, ok := entry.processorIfOpen()
		if !ok {
			continue
		}
		responseProcessor, ok := processor.(ResponseProcessor)
		if !ok {
			continue
		}
		handled, err := responseProcessor.HandleResponse(ctx, msg)
		if err != nil {
			return err
		}
		if handled {
			return nil
		}
	}
	return nil
}

func isProvisionalResponse(msg sip.Message) bool {
	status := msg.StatusCode()
	return status >= 100 && status < 200
}

func (s *Stack) dispatchResponse(inbound inboundMessage) bool {
	key := sip.PendingKey(inbound.msg)
	s.mu.Lock()
	tx, ok := s.transactions[key]
	s.mu.Unlock()
	if !ok {
		return false
	}
	if !tx.acceptsResponse(inbound.msg) {
		return true
	}
	tx.handleResponse(inbound)
	return true
}
