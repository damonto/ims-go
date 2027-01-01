// Package lte describes IMS PDN configuration and LTE access information.
package lte

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultAPN is the IMS APN normally requested for VoLTE.
	DefaultAPN = "ims"
	// DefaultPDNType requests dual-stack IMS PDN when the modem and network support it.
	DefaultPDNType = "ipv4v6"
)

type accessNetworkType string

const (
	accessTypeEUTRANFDD accessNetworkType = "3GPP-E-UTRAN-FDD"
	accessTypeEUTRANTDD accessNetworkType = "3GPP-E-UTRAN-TDD"
)

// Config describes the IMS PDN and access information used by VoLTE.
type Config struct {
	// PDN opens the IMS packet data network. VoLTE requires a provider.
	PDN IMSPDNProvider
	// PCSCFIPs replaces the P-CSCF addresses reported by the PDN when set.
	PCSCFIPs          []net.IP
	AccessNetworkInfo string
	// CurrentAccessNetworkInfo optionally supplies a current E-UTRAN PANI
	// snapshot. It must be concurrency-safe and nonblocking. Return an empty
	// string when the serving cell is unknown.
	CurrentAccessNetworkInfo func() string
	APN                      string
	PDNType                  string
	RequireVoPS              bool
	// RequireDedicatedBearer rejects voice calls without dedicated bearer
	// feedback. Otherwise devices without feedback retain transport readiness.
	RequireDedicatedBearer bool
	// VoiceBearerTimeout bounds establishment when the PDN exposes feedback.
	// Zero uses 30 seconds. A shorter call deadline takes precedence.
	VoiceBearerTimeout time.Duration
}

// PDNInfo describes the configured interface and addresses of an IMS PDN.
type PDNInfo struct {
	InterfaceName string
	LocalIPv4     net.IP
	LocalIPv6     net.IP
	PCSCFIPs      []net.IP
	// VoPSSupported is meaningful when VoPSKnown is true.
	VoPSKnown     bool
	VoPSSupported bool
}

// Route describes the local and remote IP pair usable on the IMS PDN.
type Route struct {
	LocalIP  net.IP
	RemoteIP net.IP
}

// Normalized trims text fields, fills LTE IMS defaults, and validates address overrides.
func (c Config) Normalized() (Config, error) {
	if c.VoiceBearerTimeout < 0 {
		return Config{}, errors.New("voice bearer timeout must be non-negative")
	}
	if c.VoiceBearerTimeout == 0 {
		c.VoiceBearerTimeout = 30 * time.Second
	}
	var err error
	c.AccessNetworkInfo, err = NormalizeAccessNetworkInfo(c.AccessNetworkInfo)
	if err != nil {
		return Config{}, fmt.Errorf("normalizing LTE config: %w", err)
	}
	c.APN = strings.TrimSpace(c.APN)
	if c.APN == "" {
		c.APN = DefaultAPN
	}
	c.PDNType = strings.ToLower(strings.TrimSpace(c.PDNType))
	if c.PDNType == "" {
		c.PDNType = DefaultPDNType
	}
	switch PDNType(c.PDNType) {
	case PDNTypeIPv4, PDNTypeIPv6, PDNTypeIPv4v6:
	default:
		return Config{}, fmt.Errorf("normalizing LTE config: unsupported pdn type %q", c.PDNType)
	}
	c.PCSCFIPs, err = normalizeIPList(c.PCSCFIPs)
	if err != nil {
		return Config{}, fmt.Errorf("normalizing LTE config: p-cscf addresses: %w", err)
	}
	return c, nil
}

// NormalizeAccessNetworkInfo validates and canonicalizes an E-UTRAN
// P-Access-Network-PDNInfo value supplied by the UE.
func NormalizeAccessNetworkInfo(value string) (string, error) {
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("access network info: invalid control character")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	parts := strings.Split(value, ";")
	rawType := strings.TrimSpace(parts[0])
	accessType := accessNetworkType(strings.ToUpper(rawType))
	switch accessType {
	case accessTypeEUTRANFDD, accessTypeEUTRANTDD:
	default:
		return "", fmt.Errorf("access network info: unsupported VoLTE access type %q", rawType)
	}

	cellID := ""
	normalized := []string{string(accessType)}
	for _, raw := range parts[1:] {
		param := strings.TrimSpace(raw)
		if param == "" {
			return "", errors.New("access network info: empty parameter")
		}
		name, paramValue, hasValue := strings.Cut(param, "=")
		name = strings.TrimSpace(name)
		if strings.EqualFold(name, "network-provided") {
			return "", errors.New("access network info: network-provided is reserved for the network")
		}
		if !strings.EqualFold(name, "utran-cell-id-3gpp") {
			normalized = append(normalized, param)
			continue
		}
		if !hasValue || cellID != "" {
			return "", errors.New("access network info: utran-cell-id-3gpp must occur once with a value")
		}
		parsedCellID, err := parseAccessInfoValue(paramValue)
		if err != nil {
			return "", fmt.Errorf("access network info: utran-cell-id-3gpp: %w", err)
		}
		cellID = parsedCellID
		if err := validateEUTRANCellID(cellID); err != nil {
			return "", err
		}
		normalized = append(normalized, "utran-cell-id-3gpp="+strings.ToUpper(cellID))
	}
	if cellID == "" {
		return "", errors.New("access network info: utran-cell-id-3gpp is required for E-UTRAN")
	}
	return strings.Join(normalized, ";"), nil
}

func parseAccessInfoValue(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("value is empty")
	}
	if value[0] != '"' {
		if strings.ContainsAny(value, "\"\r\n") {
			return "", errors.New("value is not a valid token")
		}
		return value, nil
	}
	if len(value) < 2 || value[len(value)-1] != '"' {
		return "", errors.New("quoted string is unterminated")
	}

	payload := value[1 : len(value)-1]
	var parsed strings.Builder
	parsed.Grow(len(payload))
	for i := 0; i < len(payload); i++ {
		switch payload[i] {
		case '\\':
			if i+1 == len(payload) {
				return "", errors.New("quoted pair is unterminated")
			}
			i++
			if payload[i] == '\r' || payload[i] == '\n' {
				return "", errors.New("quoted pair contains CR or LF")
			}
			parsed.WriteByte(payload[i])
		case '"':
			return "", errors.New("quoted string contains an unescaped quote")
		case '\r', '\n':
			return "", errors.New("quoted string contains CR or LF")
		default:
			parsed.WriteByte(payload[i])
		}
	}
	return parsed.String(), nil
}

func validateEUTRANCellID(value string) error {
	if len(value) != 16 && len(value) != 17 {
		return errors.New("access network info: utran-cell-id-3gpp must contain 5 or 6 PLMN digits followed by 11 hexadecimal digits")
	}
	plmnLength := len(value) - 11
	for _, c := range value[:plmnLength] {
		if c < '0' || c > '9' {
			return errors.New("access network info: utran-cell-id-3gpp PLMN must be decimal")
		}
	}
	for _, c := range value[plmnLength:] {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return errors.New("access network info: utran-cell-id-3gpp TAC and cell identity must be hexadecimal")
		}
	}
	return nil
}

// Clone returns an independent copy of PDNInfo, including all net.IP byte slices.
func (i PDNInfo) Clone() PDNInfo {
	i.LocalIPv4 = append(net.IP(nil), i.LocalIPv4...)
	i.LocalIPv6 = append(net.IP(nil), i.LocalIPv6...)
	i.PCSCFIPs = cloneIPs(i.PCSCFIPs)
	return i
}

// LocalIPForRemote chooses the local IMS PDN address matching the remote IP family.
func (i PDNInfo) LocalIPForRemote(remote net.IP) net.IP {
	if len(remote) != 0 {
		addr, ok := netip.AddrFromSlice(remote)
		if !ok {
			return nil
		}
		if addr.Unmap().Is4() && ipMatchesFamily(i.LocalIPv4, true) {
			return append(net.IP(nil), i.LocalIPv4...)
		}
		if !addr.Unmap().Is4() && ipMatchesFamily(i.LocalIPv6, false) {
			return append(net.IP(nil), i.LocalIPv6...)
		}
		return nil
	}
	if pcscf := i.DefaultPCSCFIP(); len(pcscf) != 0 {
		return i.LocalIPForRemote(pcscf)
	}
	if ipMatchesFamily(i.LocalIPv6, false) {
		return append(net.IP(nil), i.LocalIPv6...)
	}
	if ipMatchesFamily(i.LocalIPv4, true) {
		return append(net.IP(nil), i.LocalIPv4...)
	}
	return nil
}

// RouteTo chooses a local IMS PDN address matching remote.
func (i PDNInfo) RouteTo(remote net.IP) (Route, bool) {
	if len(remote) != 0 {
		if _, ok := netip.AddrFromSlice(remote); !ok {
			return Route{}, false
		}
	}
	local := i.LocalIPForRemote(remote)
	if len(local) == 0 {
		return Route{}, false
	}
	return Route{
		LocalIP:  local,
		RemoteIP: append(net.IP(nil), remote...),
	}, true
}

// RouteToPCSCF chooses the first P-CSCF with a matching local IMS PDN address.
func (i PDNInfo) RouteToPCSCF() (Route, bool) {
	for _, pcscf := range i.pcscfCandidateIPs() {
		route, ok := i.RouteTo(pcscf)
		if ok {
			return route, true
		}
	}
	return Route{}, false
}

// PCSCFCandidateCount reports how many P-CSCF addresses have a matching local
// IMS PDN address.
func (i PDNInfo) PCSCFCandidateCount() int {
	count := 0
	for _, pcscf := range i.pcscfCandidateIPs() {
		if _, ok := i.RouteTo(pcscf); ok {
			count++
		}
	}
	return count
}

// WithNextPCSCF returns a copy with the current P-CSCF removed, making the next
// usable address the preferred candidate. The receiver is not modified.
func (i PDNInfo) WithNextPCSCF() (PDNInfo, bool) {
	return i.WithNextPCSCFAfter(i.DefaultPCSCFIP())
}

// WithNextPCSCFAfter removes the peer actually attempted. Temporarily
// unavailable addresses may have been skipped when choosing that peer.
func (i PDNInfo) WithNextPCSCFAfter(peer net.IP) (PDNInfo, bool) {
	candidates := i.pcscfCandidateIPs()
	currentIndex := slices.IndexFunc(candidates, peer.Equal)
	if currentIndex < 0 {
		return i, false
	}
	remaining := make([]net.IP, 0, len(candidates)-1)
	for offset := 1; offset < len(candidates); offset++ {
		next := (currentIndex + offset) % len(candidates)
		remaining = append(remaining, candidates[next])
	}
	next := i
	next.PCSCFIPs = cloneIPs(remaining)
	if _, ok := next.RouteToPCSCF(); ok {
		return next, true
	}
	return i, false
}

// PCSCFAddresses returns the configured or modem-provided P-CSCF addresses.
func (i PDNInfo) PCSCFAddresses() []net.IP {
	return cloneIPs(i.PCSCFIPs)
}

// DefaultPCSCFIP returns the first usable P-CSCF address.
func (i PDNInfo) DefaultPCSCFIP() net.IP {
	route, ok := i.RouteToPCSCF()
	if !ok {
		return nil
	}
	return append(net.IP(nil), route.RemoteIP...)
}

func (i PDNInfo) pcscfCandidateIPs() []net.IP {
	candidates := uniqueIPs(i.PCSCFIPs)
	if !ipMatchesFamily(i.LocalIPv4, true) || !ipMatchesFamily(i.LocalIPv6, false) {
		return candidates
	}
	// IR.92 requires IPv6 P-CSCF preference when the IMS PDN assigned both
	// address families. Stable sorting preserves network priority within each
	// address family.
	slices.SortStableFunc(candidates, func(a, b net.IP) int {
		aIPv4 := a.To4() != nil
		bIPv4 := b.To4() != nil
		switch {
		case !aIPv4 && bIPv4:
			return -1
		case aIPv4 && !bIPv4:
			return 1
		default:
			return 0
		}
	})
	return candidates
}

func normalizeConfigIP(ip net.IP) (net.IP, error) {
	if len(ip) == 0 {
		return nil, nil
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil, errors.New("invalid IP address")
	}
	return net.IP(addr.Unmap().AsSlice()), nil
}

func normalizeIPList(ips []net.IP) ([]net.IP, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	out := make([]net.IP, 0, len(ips))
	for i, ip := range ips {
		var err error
		ip, err = normalizeConfigIP(ip)
		if err != nil {
			return nil, fmt.Errorf("address %d: %w", i, err)
		}
		if len(ip) == 0 {
			return nil, fmt.Errorf("address %d is empty", i)
		}
		if slices.ContainsFunc(out, ip.Equal) {
			continue
		}
		out = append(out, ip)
	}
	return out, nil
}

func uniqueIPs(ips []net.IP) []net.IP {
	unique := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		ip = net.IP(addr.Unmap().AsSlice())
		seen := false
		for _, existing := range unique {
			if existing.Equal(ip) {
				seen = true
				break
			}
		}
		if !seen {
			unique = append(unique, append(net.IP(nil), ip...))
		}
	}
	return unique
}

func ipMatchesFamily(ip net.IP, ipv4 bool) bool {
	addr, ok := netip.AddrFromSlice(ip)
	return ok && addr.Unmap().Is4() == ipv4
}

func cloneIPs(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		out = append(out, append(net.IP(nil), ip...))
	}
	return out
}
