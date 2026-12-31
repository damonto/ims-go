package voice

import (
	"net"
	"strings"
	"testing"

	"github.com/damonto/ims-go/ims/sip"
)

func TestCallAnswersRespectOfferedCodecs(t *testing.T) {
	cfg, err := (Config{}).Normalized()
	if err != nil {
		t.Fatal(err)
	}
	ep := &Endpoint{cfg: cfg, bgDone: make(chan struct{})}
	t.Cleanup(func() {
		close(ep.bgDone)
		ep.bgWG.Wait()
	})
	ip := net.IPv4(192, 0, 2, 1)
	local, _, err := buildSDPOffer(cfg, ip, 40000, MediaOffer{Codecs: []AudioCodec{CodecAMRWB}})
	if err != nil {
		t.Fatal(err)
	}
	invite := sip.NewRequest("INVITE", "sip:peer@example.com")
	invite.Headers.Set("Content-Type", "application/sdp")
	invite.Body = local
	call := &Call{endpoint: ep, inviteRequest: invite, localSDP: local, state: CallStateDialing}

	const prefix = "v=0\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 50000 RTP/AVP "
	resp := sip.NewResponse(200, "OK")
	resp.Headers.Set("Content-Type", "application/sdp")
	resp.Body = []byte(prefix + "0\r\n")
	extra, err := unmarshalSDP(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := call.openEarlyMedia(t.Context(), extra); err == nil {
		t.Fatal("accepted unoffered PCMU as early media")
	}
	if _, _, err := call.negotiateFinalResponse(resp); err == nil {
		t.Fatal("accepted unoffered PCMU as final answer")
	}
	resp.Body = []byte(prefix + "0 112\r\na=rtpmap:112 AMR-WB/16000\r\na=fmtp:112 mode-set=0,1,2\r\n")
	remote, err := unmarshalSDP(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := call.openEarlyMedia(t.Context(), remote); err != nil {
		t.Fatal(err)
	}
	early := call.Media()
	if early.Codec != CodecAMRWB || early.PayloadType != 112 || early.ModeSet != "0,1,2" {
		t.Fatalf("unexpected early media %+v", early)
	}
	update, err := buildSDPPreconditionUpdate(cfg, sdpPreconditionUpdateState{
		localIP: ip, localPort: 40000, answer: remote, media: early,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(update), "m=audio 40000 RTP/AVP 112\r\n") {
		t.Fatalf("UPDATE did not keep negotiated codec: %s", update)
	}
	_, final, err := call.negotiateFinalResponse(resp)
	if err != nil || final.Codec != CodecAMRWB || final.PayloadType != 112 {
		t.Fatalf("final answer = %+v, %v", final, err)
	}
	// A later offer has its own set of formats.
	reinvite, _, err := buildSDPOffer(cfg, ip, 40000, MediaOffer{PayloadTypes: []int{0}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body = []byte(prefix + "112 0\r\na=rtpmap:112 AMR-WB/16000\r\n")
	if err := call.applyMediaReINVITEAnswer(t.Context(), reinvite, resp); err != nil {
		t.Fatal(err)
	}
	if got := call.Media(); got.Codec != CodecPCMU {
		t.Fatalf("re-INVITE negotiated %+v, want PCMU", got)
	}
}

func TestNegotiateAMRAnswer(t *testing.T) {
	cfg, err := (Config{}).Normalized()
	if err != nil {
		t.Fatal(err)
	}
	offer, _, err := buildSDPOffer(cfg, net.IPv4(192, 0, 2, 1), 40000, MediaOffer{PayloadTypes: []int{102}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name      string
		fmtp      string
		wantModes string
		wantErr   bool
	}{
		{name: "no restriction"},
		{name: "disjoint preference", fmtp: "mode-set=1,3", wantModes: "1,3"},
		{name: "partial overlap", fmtp: "mode-set=1,2,4", wantModes: "1,2,4"},
		{name: "unsupported mode", fmtp: "mode-set=7,8", wantErr: true},
		{name: "layout changed", fmtp: "octet-align=1", wantErr: true},
		{name: "unsupported extension", fmtp: "interleaving=1", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := "v=0\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 50000 RTP/AVP 102\r\na=rtpmap:102 AMR/8000\r\n"
			if tt.fmtp != "" {
				body += "a=fmtp:102 " + tt.fmtp + "\r\n"
			}
			answer, err := unmarshalSDP([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			media, ok := negotiateSDPAnswer(offer, answer)
			if ok == tt.wantErr || media.ModeSet != tt.wantModes {
				t.Fatalf("negotiated = %v, modes = %q", ok, media.ModeSet)
			}
		})
	}
}

func TestAMRAnswerPreservesOfferedPayloadLayout(t *testing.T) {
	const prefix = "v=0\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 50000 RTP/AVP "
	offer := []byte(prefix + "96 97\r\na=rtpmap:96 AMR/8000\r\na=rtpmap:97 AMR/8000\r\n" +
		"a=fmtp:97 octet-align=1;mode-set=0,2,4,7\r\n")
	for _, tt := range []struct {
		name    string
		payload string
		fmtp    string
		want    bool
	}{
		{name: "changed to bandwidth efficient", payload: "97", fmtp: "mode-set=0,2,4,7"},
		{name: "changed to aligned", payload: "96", fmtp: "octet-align=1;mode-set=0,2,4,7"},
		{name: "changed restricted set", payload: "97", fmtp: "octet-align=1;mode-set=0,2"},
		{name: "same layout and set", payload: "97", fmtp: "octet-align=1;mode-set=0,2,4,7", want: true},
		{name: "new dynamic number", payload: "98", fmtp: "octet-align=1;mode-set=0,2,4,7", want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			answer, err := unmarshalSDP([]byte(prefix + tt.payload + "\r\na=rtpmap:" + tt.payload +
				" AMR/8000\r\na=fmtp:" + tt.payload + " " + tt.fmtp + "\r\n"))
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := negotiateSDPAnswer(offer, answer); ok != tt.want {
				t.Fatalf("accepted answer = %t, want %t", ok, tt.want)
			}
		})
	}
}

func TestValidateRemotePayloadMappings(t *testing.T) {
	previous := map[int]rtpPayloadMapping{
		96: {encoding: "amr", clockRate: 8000, channels: 1},
	}
	tests := []struct {
		name    string
		media   string
		wantErr string
	}{
		{
			name:  "unchanged mapping",
			media: "m=audio 50000 RTP/AVP 96\r\na=rtpmap:96 AMR/8000\r\n",
		},
		{
			name:  "new payload for same codec",
			media: "m=audio 50000 RTP/AVP 96 97\r\na=rtpmap:96 AMR/8000\r\na=rtpmap:97 AMR/8000\r\n",
		},
		{
			name:    "codec remapped",
			media:   "m=audio 50000 RTP/AVP 96\r\na=rtpmap:96 EVS/16000\r\n",
			wantErr: "payload type 96 changed",
		},
		{
			name:    "clock remapped",
			media:   "m=audio 50000 RTP/AVP 96\r\na=rtpmap:96 AMR/16000\r\n",
			wantErr: "payload type 96 changed",
		},
		{
			name:  "static payload is not tracked",
			media: "m=audio 50000 RTP/AVP 0\r\na=rtpmap:0 EVS/16000\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			description, err := unmarshalSDP([]byte("v=0\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" + tt.media))
			if err != nil {
				t.Fatalf("unmarshalSDP() error = %v", err)
			}
			err = validateRemotePayloadMappings(previous, description)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateRemotePayloadMappings() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validateRemotePayloadMappings() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestMergeRemotePayloadMappingsKeepsHistory(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "removed payload remains reserved"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previous := map[int]rtpPayloadMapping{96: {encoding: "amr", clockRate: 8000, channels: 1}}
			description, err := unmarshalSDP([]byte("v=0\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 50000 RTP/AVP 97\r\na=rtpmap:97 AMR/8000\r\n"))
			if err != nil {
				t.Fatalf("unmarshalSDP() error = %v", err)
			}
			got := mergeRemotePayloadMappings(previous, description)
			if len(got) != 2 || got[96].encoding != "amr" || got[97].encoding != "amr" {
				t.Fatalf("mergeRemotePayloadMappings() = %+v, want payloads 96 and 97", got)
			}
		})
	}
}
