package voice

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestCodecBandwidthAS(t *testing.T) {
	tests := []struct {
		name  string
		codec AudioCodecConfig
		ip    net.IP
		ptime time.Duration
		want  int
	}{
		{name: "EVS IPv4", codec: AudioCodecConfig{Name: CodecEVS, Bitrate: "5.9-13.2"}, ip: net.IPv4(192, 0, 2, 1), ptime: 20 * time.Millisecond, want: 30},
		{name: "EVS IPv6", codec: AudioCodecConfig{Name: CodecEVS, Bitrate: "5.9-13.2"}, ip: net.ParseIP("2001:db8::1"), ptime: 20 * time.Millisecond, want: 38},
		{name: "AMR bandwidth efficient IPv4", codec: AudioCodecConfig{Name: CodecAMR}, ip: net.IPv4(192, 0, 2, 1), ptime: 20 * time.Millisecond, want: 29},
		{name: "AMR bandwidth efficient IPv6", codec: AudioCodecConfig{Name: CodecAMR}, ip: net.ParseIP("2001:db8::1"), ptime: 20 * time.Millisecond, want: 37},
		{name: "AMR octet aligned IPv4", codec: AudioCodecConfig{Name: CodecAMR, OctetAlign: true}, ip: net.IPv4(192, 0, 2, 1), ptime: 20 * time.Millisecond, want: 30},
		{name: "AMR-WB bandwidth efficient IPv6", codec: AudioCodecConfig{Name: CodecAMRWB}, ip: net.ParseIP("2001:db8::1"), ptime: 20 * time.Millisecond, want: 49},
		{name: "AMR-WB octet aligned IPv4", codec: AudioCodecConfig{Name: CodecAMRWB, OctetAlign: true}, ip: net.IPv4(192, 0, 2, 1), ptime: 20 * time.Millisecond, want: 41},
		// TS 26.114 Tables 6.7, 6.8 and K.9–K.16.
		{name: "AMR highest listed first", codec: AudioCodecConfig{Name: CodecAMR, ModeSet: "4,2,0"}, ip: net.IPv4(192, 0, 2, 1), ptime: 20 * time.Millisecond, want: 24},
		{name: "AMR octet aligned padding", codec: AudioCodecConfig{Name: CodecAMR, ModeSet: "0,2,4", OctetAlign: true}, ip: net.IPv4(192, 0, 2, 1), ptime: 20 * time.Millisecond, want: 25},
		{name: "AMR aggregated", codec: AudioCodecConfig{Name: CodecAMR, ModeSet: "0,2,4"}, ip: net.ParseIP("2001:db8::1"), ptime: 40 * time.Millisecond, want: 20},
		{name: "AMR octet aligned aggregated", codec: AudioCodecConfig{Name: CodecAMR, ModeSet: "0,2,4", OctetAlign: true}, ip: net.ParseIP("2001:db8::1"), ptime: 40 * time.Millisecond, want: 21},
		{name: "AMR-WB restricted IPv6", codec: AudioCodecConfig{Name: CodecAMRWB, ModeSet: "0,1,2"}, ip: net.ParseIP("2001:db8::1"), ptime: 20 * time.Millisecond, want: 38},
		{name: "AMR-WB aggregated", codec: AudioCodecConfig{Name: CodecAMRWB, ModeSet: "0"}, ip: net.IPv4(192, 0, 2, 1), ptime: 40 * time.Millisecond, want: 15},
		{name: "AMR-WB octet aligned aggregated", codec: AudioCodecConfig{Name: CodecAMRWB, ModeSet: "0", OctetAlign: true}, ip: net.IPv4(192, 0, 2, 1), ptime: 40 * time.Millisecond, want: 16},
		{name: "PCMU IPv4", codec: AudioCodecConfig{Name: CodecPCMU}, ip: net.IPv4(192, 0, 2, 1), ptime: 20 * time.Millisecond, want: 80},
		{name: "PCMU IPv6", codec: AudioCodecConfig{Name: CodecPCMU}, ip: net.ParseIP("2001:db8::1"), ptime: 20 * time.Millisecond, want: 88},
		{name: "PCMU IPv6 aggregated", codec: AudioCodecConfig{Name: CodecPCMU}, ip: net.ParseIP("2001:db8::1"), ptime: 40 * time.Millisecond, want: 76},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := codecBandwidthAS(tt.codec, tt.ip, tt.ptime); got != tt.want {
				t.Fatalf("codecBandwidthAS() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAMRBandwidthFollowsSignalledModes(t *testing.T) {
	ip := net.IPv4(192, 0, 2, 1)
	remote, err := unmarshalSDP([]byte("v=0\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" +
		"m=audio 50000 RTP/AVP 104\r\na=rtpmap:104 AMR-WB/16000\r\n" +
		"a=fmtp:104 mode-set=0,1,2\r\na=ptime:20\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name       string
		override   int
		wantOffer  string
		wantAnswer string
	}{
		{name: "negotiated", wantOffer: "b=AS:41", wantAnswer: "b=AS:30"},
		{name: "explicit override", override: 50, wantOffer: "b=AS:50", wantAnswer: "b=AS:50"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := (Config{
				AudioASBandwidthKbps: tt.override,
				Codecs:               []AudioCodecConfig{{Name: CodecAMRWB, PayloadTypes: []int{104}, ModeSet: "0,1,2"}},
			}).Normalized()
			if err != nil {
				t.Fatal(err)
			}
			offer, _, err := buildSDPOffer(cfg, ip, 40000, MediaOffer{})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(offer), tt.wantOffer+"\r\n") || strings.Contains(string(offer), "mode-set=") {
				t.Errorf("want unrestricted offer with %s, got:\n%s", tt.wantOffer, offer)
			}
			answer, media, err := buildSDPAnswer(cfg, ip, 40000, remote, MediaOffer{})
			if err != nil {
				t.Fatal(err)
			}
			update, err := buildSDPPreconditionUpdate(cfg, sdpPreconditionUpdateState{
				localIP: ip, localPort: 40000, answer: remote, media: media,
			})
			if err != nil {
				t.Fatal(err)
			}
			for name, sdp := range map[string][]byte{"answer": answer, "UPDATE": update} {
				if !strings.Contains(string(sdp), tt.wantAnswer+"\r\n") || !strings.Contains(string(sdp), "mode-set=0,1,2") {
					t.Errorf("want restricted %s with %s, got:\n%s", name, tt.wantAnswer, sdp)
				}
			}
		})
	}
}
