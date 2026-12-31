package pidf

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
)

func TestBuildProducesValidXML(t *testing.T) {
	tests := []struct {
		name        string
		entity      string
		country     string
		wantEntity  string
		wantCountry string
	}{
		{
			name:        "escapes markup",
			entity:      `sip:a&"b@example.com`,
			country:     "u<s",
			wantEntity:  `sip:a&"b@example.com`,
			wantCountry: "U<S",
		},
		{
			name:        "replaces invalid control characters",
			entity:      "sip:a\x01b@example.com",
			country:     "u\x01s",
			wantEntity:  "sip:a\ufffdb@example.com",
			wantCountry: "U\ufffdS",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := Build(tt.entity, tt.country)
			if bytes.ContainsRune(data, '\x01') {
				t.Fatalf("Build() contains an invalid XML control character: %q", data)
			}
			var got struct {
				Entity  string `xml:"entity,attr"`
				Country string `xml:"tuple>status>geopriv>location-info>civicAddress>country"`
			}
			if err := xml.Unmarshal(data, &got); err != nil {
				t.Fatalf("xml.Unmarshal(Build()) error = %v", err)
			}
			if got.Entity != tt.wantEntity {
				t.Errorf("entity = %q, want %q", got.Entity, tt.wantEntity)
			}
			if got.Country != tt.wantCountry {
				t.Errorf("country = %q, want %q", got.Country, tt.wantCountry)
			}
			if !strings.HasPrefix(string(data), xml.Header) {
				t.Errorf("Build() does not start with the XML header: %q", data)
			}
		})
	}
}

func TestLocationPolicy(t *testing.T) {
	if got := Build("sip:a@example.test", ""); len(got) != 0 {
		t.Fatalf("unexpected location %s", got)
	}
	for _, tc := range []struct {
		kind            int
		cell, emergency bool
	}{{1, false, false}, {2, false, true}, {3, true, false}, {4, true, true}} {
		for typ := 1; typ <= 4; typ++ {
			if Enabled([]int{typ}, tc.cell, tc.emergency) != (tc.kind == typ) {
				t.Errorf("type %d, access %+v", typ, tc)
			}
		}
	}
}
