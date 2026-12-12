package sip

import (
	"net"
	"strconv"
	"strings"
)

func TopViaBranch(value string) string {
	return viaParam(topViaValue(value), "branch")
}

func TopViaReceived(value string) string {
	return viaParam(topViaValue(value), "received")
}

func TopViaRPort(value string) string {
	return viaParam(topViaValue(value), "rport")
}

func TopViaHasRPort(value string) bool {
	_, ok := topViaParam(topViaValue(value), "rport")
	return ok
}

func TopViaKeep(value string) string {
	return viaParam(topViaValue(value), "keep")
}

func TopViaHasKeep(value string) bool {
	_, ok := topViaParam(topViaValue(value), "keep")
	return ok
}

func TopViaSentBy(value string) string {
	fields := strings.Fields(topViaValue(value))
	if len(fields) < 2 {
		return ""
	}
	sentBy, _, _ := strings.Cut(fields[1], ";")
	return strings.TrimSpace(sentBy)
}

// SetResponseViaPeer records the packet source in the response's top Via.
// RFC 3261 uses received, and RFC 3581 uses rport, to route responses through
// address and port translation without trusting the request's sent-by value.
func SetResponseViaPeer(resp *Message, peer net.Addr) {
	host, port, udp := sipPeerAddress(peer)
	if host == "" {
		return
	}
	for i := range resp.Headers {
		if !strings.EqualFold(resp.Headers[i].Name, "Via") {
			continue
		}
		top, rest, found := strings.Cut(resp.Headers[i].Value, ",")
		if sentByHost(TopViaSentBy(top)) != host {
			top = upsertViaParam(top, "received", host)
		}
		if udp && TopViaHasRPort(top) {
			top = upsertViaParam(top, "rport", strconv.Itoa(port))
		}
		if found {
			resp.Headers[i].Value = top + "," + rest
		} else {
			resp.Headers[i].Value = top
		}
		return
	}
}

func sipPeerAddress(peer net.Addr) (host string, port int, udp bool) {
	switch addr := peer.(type) {
	case *net.UDPAddr:
		return addr.IP.String(), addr.Port, true
	case *net.TCPAddr:
		return addr.IP.String(), addr.Port, false
	default:
		return "", 0, false
	}
}

func sentByHost(sentBy string) string {
	host, _, err := net.SplitHostPort(sentBy)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(sentBy, "[]")
}

func upsertViaParam(via, name, value string) string {
	fields := splitSemicolonParams(via)
	for i := 1; i < len(fields); i++ {
		key, _, _ := strings.Cut(strings.TrimSpace(fields[i]), "=")
		if strings.EqualFold(key, name) {
			fields[i] = name + "=" + value
			return strings.Join(fields, ";")
		}
	}
	return via + ";" + name + "=" + value
}

func topViaValue(value string) string {
	value, _, _ = strings.Cut(value, ",")
	return strings.TrimSpace(value)
}

func viaParam(value, want string) string {
	param, _ := topViaParam(value, want)
	return param
}

func topViaParam(value, want string) (string, bool) {
	_, after, ok := strings.Cut(value, ";")
	if !ok {
		return "", false
	}
	for _, field := range splitSemicolonParams(after) {
		name, rawValue, ok := strings.Cut(strings.TrimSpace(field), "=")
		if !strings.EqualFold(name, want) {
			continue
		}
		if !ok {
			return "", true
		}
		return unquoteSIPString(strings.TrimSpace(rawValue)), true
	}
	return "", false
}
