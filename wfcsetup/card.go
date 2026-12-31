package wfcsetup

import "strings"

func samePLMNDigits(profileMCC, profileMNC, cardMCC, cardMNC string, cardMNCLength int) bool {
	profileMCC = strings.TrimSpace(profileMCC)
	profileMNC = strings.TrimSpace(profileMNC)
	cardMCC = strings.TrimSpace(cardMCC)
	cardMNC = strings.TrimSpace(cardMNC)
	if profileMCC != cardMCC {
		return false
	}
	if profileMNC == cardMNC {
		return true
	}
	// A known three-digit MNC is a distinct operator. With no EF-AD
	// length accept both representations used by legacy SIM readers.
	return cardMNCLength != 3 && sameZeroPaddedMNC(profileMNC, cardMNC)
}

func sameZeroPaddedMNC(a, b string) bool {
	if len(a)+1 == len(b) && b[0] == '0' {
		return a == b[1:]
	}
	if len(b)+1 == len(a) && a[0] == '0' {
		return a[1:] == b
	}
	return false
}

type simMatch struct {
	MCC  string
	MNC  string
	GID1 string
}

func matchSIM(card Card, match simMatch) bool {
	if !samePLMNDigits(match.MCC, match.MNC, card.MCC(), card.MNC(), card.MNCLength()) {
		return false
	}
	if strings.TrimSpace(match.GID1) == "" {
		return true
	}
	return sameGIDPrefix(match.GID1, card.GID1())
}

func sameGIDPrefix(profileGID, cardGID string) bool {
	profileGID = normalizeGID(profileGID)
	cardGID = normalizeGID(cardGID)
	if profileGID == "" || cardGID == "" {
		return false
	}
	return strings.HasPrefix(cardGID, profileGID)
}

func normalizeGID(gid string) string {
	gid = strings.TrimSpace(gid)
	gid = strings.TrimPrefix(gid, "0x")
	gid = strings.TrimPrefix(gid, "0X")
	return strings.ToUpper(gid)
}

func matchAnySIM(card Card, matches []simMatch) bool {
	for _, match := range matches {
		if matchSIM(card, match) {
			return true
		}
	}
	return false
}
