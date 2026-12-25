// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux && !android

// This file is added to the upstream conn package at build time (see build.sh).
// The UDP bind there calls these two methods, but upstream ships them only for
// Android, so the package does not compile for plain Linux without them.

package conn

import (
	"net"
	"syscall"
)

// PeekLookAtSocketFd4 returns the descriptor of the IPv4 UDP socket.
func (bind *StdNetBind) PeekLookAtSocketFd4() (int, error) {
	return socketFd(bind.ipv4)
}

// PeekLookAtSocketFd6 returns the descriptor of the IPv6 UDP socket.
func (bind *StdNetBind) PeekLookAtSocketFd6() (int, error) {
	return socketFd(bind.ipv6)
}

func socketFd(c *net.UDPConn) (int, error) {
	if c == nil {
		return -1, syscall.EBADF
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	fd := -1
	if err := raw.Control(func(f uintptr) { fd = int(f) }); err != nil {
		return -1, err
	}
	return fd, nil
}
