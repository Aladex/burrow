// SPDX-License-Identifier: GPL-3.0-or-later

// Command burrow-relay carries the UDP datagrams of a local WireGuard
// interface to a VPN server over one TCP or TLS connection.
package main

import (
	"context"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
)

// cli runs the program and returns its exit code.
func cli(args []string, stderr io.Writer) int {
	logger := log.New(stderr, "burrow-relay: ", 0)
	cfg, err := parseArgs(args)
	if err != nil {
		logger.Print(err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(cfg.listen))
	if err != nil {
		logger.Print(err)
		return 2
	}
	defer udp.Close()
	// Room for a burst from the kernel; capped by net.core.rmem_max.
	udp.SetReadBuffer(1 << 20)

	newRelay(cfg, udp, defaultTimings(), logger.Printf).run(ctx)
	return 0
}

func main() { os.Exit(cli(os.Args[1:], os.Stderr)) }
