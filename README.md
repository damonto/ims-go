# ims-go

A Go library for connecting to a carrier's IP Multimedia Subsystem (IMS) over
Wi-Fi Calling (VoWiFi) or LTE (VoLTE). It handles IMS registration and
reconnection and provides APIs for SMS, USSD, and voice calls.

## Installation

Requires Go 1.26.3 or later. From your Go module, run

```sh
go get github.com/damonto/ims-go
```

## Quick start

The [Linux example](examples/main.go) registers over Wi-Fi Calling and supports
SMS and interactive USSD. To use a PC/SC reader, you need a running PC/SC
service, a SIM with Wi-Fi Calling enabled, and your device's IMEI.

Prepare a directory with your carrier's `ims.json` profile and `wfc.json`
discovery settings. From the repository root, run

```sh
go run ./examples -list-readers
go run ./examples -reader 'YOUR PC/SC READER' -imei 'YOUR_IMEI' \
  -carrier-config-dir /path/to/carrier-config
```

Press Ctrl+C to disconnect. Run `go run ./examples -h` for other SIM readers
and the SMS and USSD options.

## Library usage

Set `Config.Access` using `ims.VoWiFi` or `ims.VoLTE`. Provide carrier settings
through `Config.Carriers` and `Config.WFC`. If you configure IMS without a
matching profile, set `Config.IMS.IPSecIntegrityAlgorithms` explicitly.

For VoLTE, set `lte.Config.PDN` to an implementation of `lte.IMSPDNProvider`.
It opens the modem's IMS PDN and configures the host interface and routes.
The client opens a session on connect and releases it on disconnect.

`ims.New` takes ownership of the SIM reader. Use `Client.Connect` to register
and `Client.Close` to disconnect and release the reader. See the
[Go API reference](https://pkg.go.dev/github.com/damonto/ims-go).

The client remembers REGISTER `Retry-After` deadlines per P-CSCF address
across reconnects for its lifetime. During registration refresh, a 503 with
a positive delay at or below SIP Timer F can be retried on the same flow
when the registration-event subscription is still valid after the wait.

Service availability depends on carrier provisioning and hardware. Voice
applications provide their own audio capture and playback.

The `ims/voice` package provides EVS SDP negotiation and RTP payload handling.
Applications using EVS supply their own encoder and decoder.

## Contributing

Report bugs or request features through [GitHub Issues](https://github.com/damonto/ims-go/issues).

See the [repository guidelines](AGENTS.md) and run the checks below before
submitting changes. Tests use simulated peers and local transports.

```sh
go test ./...
go vet ./...
```

## License

Project code is licensed under the [GNU GPL v3.0](LICENSE). The bundled
[gVisor netstack](ipsec/transport/netstack/LICENSE) and
[AMR codec ports](ims/voice/codec/amr/NOTICE.md) retain their own terms.
