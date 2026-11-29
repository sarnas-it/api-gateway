module code.sarnas.ru/xgate-modules/dns-cloudflare

go 1.26.9

require (
	code.sarnas.ru/api-gateway v0.0.0
	github.com/libdns/cloudflare v0.2.2
	github.com/libdns/libdns v1.1.1
)

require (
	github.com/quic-go/quic-go v0.64.1 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace code.sarnas.ru/api-gateway => ../../..
