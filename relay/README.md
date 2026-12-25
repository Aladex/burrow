# burrow-relay

Carries the packets of a WireGuard interface over TCP or TLS, for networks that
block WireGuard's UDP. Kernel WireGuard sends to a loopback port; the relay
takes each datagram to the server over one connection and brings the replies
back.

```
burrow-relay -mode proton-tls|proton-tcp|udp2tcp -listen 127.0.0.1:PORT -remote IPV4:PORT -device DEV
```

| mode | on the wire |
|---|---|
| `proton-tls` | Proton's transport inside TLS |
| `proton-tcp` | Proton's transport over plain TCP |
| `udp2tcp` | TCP; each datagram preceded by its length, 2 bytes big endian |

All four parameters are required. A bad parameter or a busy port ends the
program with code 2 and one line on stderr; SIGTERM and SIGINT end it with
code 0.

## Behaviour

- The connection is bound to `-device` before it is made. If that fails, for
  example because the device does not exist, nothing is sent.
- A connection is given up within about 2 s when the device is removed or
  created anew, as PPPoE devices are on every reconnect.
- A connection is made when there is a datagram to send, and again after a
  failure once a pause has passed (1 s, doubling up to 30 s, back to 1 s after a
  connection that carried data both ways). Datagrams that arrive in the meantime
  are dropped. Set a persistent keepalive on the WireGuard peer, so that an idle
  tunnel is reconnected too.
- A connection is replaced when a handshake message or data packet has gone
  unanswered for 15 s. An idle tunnel, with or without keepalives, is left
  alone.
- Datagrams are accepted from loopback only, and replies go to the port the
  latest one came from.
- In the Proton modes a datagram can be at most 16383 bytes.
- In `proton-tls` the server certificate is not checked. TLS is there to look
  like HTTPS; WireGuard inside it authenticates the server and encrypts.

## Building

```sh
./build.sh                      # ./burrow-relay, stripped and reproducible
GOARCH=arm64 ./build.sh         # cross build; also GOARM, GOMIPS, OUT
./build.sh test ./...           # tests
./build.sh test -race ./...
```

Use the script rather than `go` directly. The Proton library does not compile
for plain Linux: two methods exist only in its Android build. The script copies
this directory to a temporary one, vendors the dependencies there and adds the
missing file from `_overlay/` with `go build -overlay`. The library is used
unmodified and none of its code is kept here. Paths given to `go` through the
script are relative to that temporary copy, so make output paths absolute.

The tests need Linux, but no network and no root.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). The relay links Proton's transport
code from [ProtonVPN/wireguard-go](https://github.com/ProtonVPN/wireguard-go),
which is published under the GPL version 3 or later, so the program as a whole
has to be too. The rest of burrow is MIT licensed; it only starts this program
and shares no code with it.

This is an unofficial client and is not affiliated with Proton or Mullvad.
