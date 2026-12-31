# ims-go

A Go library for connecting to a carrier's IP Multimedia Subsystem (IMS) over
Wi-Fi Calling (VoWiFi) or LTE (VoLTE). It handles registration and reconnection
and provides APIs for SMS, USSD, and voice calls. Service availability depends
on your carrier and hardware. Voice applications supply audio capture and playback.

## Installation

With Go 1.26.3 or later, run this from your Go module.

```sh
go get github.com/damonto/ims-go
```

See the [Go API reference](https://pkg.go.dev/github.com/damonto/ims-go) for
client configuration and service APIs.

## Try Wi-Fi Calling on Linux

The [example](examples/main.go) registers a SIM over Wi-Fi and supports SMS and
interactive USSD. To try it with a PC/SC reader, start the PC/SC service and
insert a SIM with Wi-Fi Calling enabled.

From the repository root, list your readers.

```sh
go run ./examples -list-readers
```

Use the reader name from the list, your device's IMEI, and the directory where
you keep your carrier's `ims.json` and `wfc.json` files.

```sh
go run ./examples -reader 'YOUR PC/SC READER' -imei 'YOUR_IMEI' \
  -carrier-config-dir /path/to/carrier-config
```

Press Ctrl+C to disconnect. Run `go run ./examples -h` for SMS, USSD, and
other reader options. Keep activation output private and redact debug logs
before sharing them.

## Contributing

See the [repository guidelines](AGENTS.md) or [open an issue](https://github.com/damonto/ims-go/issues).

## License

Project code is licensed under the [GNU GPL v3.0](LICENSE). The bundled
[gVisor netstack](ipsec/transport/netstack/LICENSE) and
[AMR codec ports](ims/voice/codec/amr/NOTICE.md) retain their own terms.
