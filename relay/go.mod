module github.com/Aladex/burrow/relay

go 1.26.1

require (
	golang.org/x/sys v0.31.0
	golang.zx2c4.com/wireguard v0.0.0-00010101000000-000000000000
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/klauspost/compress v1.17.4 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	golang.org/x/crypto v0.36.0 // indirect
)

replace golang.zx2c4.com/wireguard => github.com/ProtonVPN/wireguard-go v0.0.0-20260323142622-8338bafb983e
