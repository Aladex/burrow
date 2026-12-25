// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

const (
	modeProtonTLS = "proton-tls"
	modeProtonTCP = "proton-tcp"
	modeUDP2TCP   = "udp2tcp"
)

const usage = "usage: burrow-relay -mode proton-tls|proton-tcp|udp2tcp -listen 127.0.0.1:PORT -remote IPV4:PORT -device DEV"

// maxDeviceName is IFNAMSIZ without the terminating zero.
const maxDeviceName = 15

type config struct {
	mode   string
	listen netip.AddrPort
	remote netip.AddrPort
	device string
}

// parseArgs checks the command line. All four parameters are required.
func parseArgs(args []string) (config, error) {
	fs := flag.NewFlagSet("burrow-relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	mode := fs.String("mode", "", "")
	listen := fs.String("listen", "", "")
	remote := fs.String("remote", "", "")
	device := fs.String("device", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return config{}, errors.New(usage)
		}
		return config{}, errors.New(strings.ReplaceAll(err.Error(), "\n", " "))
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	cfg := config{mode: *mode, device: *device}
	switch cfg.mode {
	case modeProtonTLS, modeProtonTCP, modeUDP2TCP:
	default:
		return config{}, fmt.Errorf("-mode must be proton-tls, proton-tcp or udp2tcp, not %q", cfg.mode)
	}
	var err error
	cfg.listen, err = netip.ParseAddrPort(*listen)
	if err != nil || !cfg.listen.Addr().Is4() || !cfg.listen.Addr().IsLoopback() || cfg.listen.Port() == 0 {
		return config{}, fmt.Errorf("-listen must be a loopback IPv4 address and port, not %q", *listen)
	}
	cfg.remote, err = netip.ParseAddrPort(*remote)
	if err != nil || !cfg.remote.Addr().Is4() || cfg.remote.Addr().IsUnspecified() || cfg.remote.Port() == 0 {
		return config{}, fmt.Errorf("-remote must be an IPv4 address and port, not %q", *remote)
	}
	if cfg.device == "" || len(cfg.device) > maxDeviceName || strings.ContainsAny(cfg.device, "/ \t\n\x00") {
		return config{}, fmt.Errorf("-device must be a network interface name, not %q", cfg.device)
	}
	return cfg, nil
}
