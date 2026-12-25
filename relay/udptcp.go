// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"
)

const connectTimeout = 5 * time.Second

// udpTCPLink is a plain TCP connection carrying length prefixed datagrams.
type udpTCPLink struct {
	remote netip.AddrPort
	sock   *socket
	ctx    context.Context
	cancel context.CancelFunc

	// Set by the first Send, before Receive may be called.
	conn   net.Conn
	reader *bufio.Reader

	frame []byte // reused by Send
}

func newUDPTCPLink(remote netip.AddrPort, sock *socket) *udpTCPLink {
	ctx, cancel := context.WithCancel(context.Background())
	return &udpTCPLink{remote: remote, sock: sock, ctx: ctx, cancel: cancel}
}

func (l *udpTCPLink) connect() error {
	dialer := net.Dialer{
		Timeout:         connectTimeout,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3},
		Control: func(_, _ string, raw syscall.RawConn) error {
			var refused error
			if err := raw.Control(func(fd uintptr) { refused = l.sock.prepare(int(fd)) }); err != nil {
				return err
			}
			return refused // non-nil cancels the dial before connect
		},
	}
	conn, err := dialer.DialContext(l.ctx, "tcp4", l.remote.String())
	if err != nil {
		return err
	}
	if l.sock.isAborted() {
		conn.Close()
		return errAborted
	}
	// Closing must discard what is still unsent: delivering it later, from a
	// connection that has been given up, only confuses the other end.
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetLinger(0)
	}
	l.conn, l.reader = conn, bufio.NewReaderSize(conn, 32<<10)
	return nil
}

func (l *udpTCPLink) Send(p []byte) error {
	if l.conn == nil {
		if err := l.connect(); err != nil {
			return err
		}
	}
	// One write per frame, so header and datagram share a segment.
	l.frame = appendFrame(l.frame[:0], p)
	_, err := l.conn.Write(l.frame)
	return err
}

func (l *udpTCPLink) Receive(buf []byte) (int, error) { return readFrame(l.reader, buf) }

func (l *udpTCPLink) Check() error { return l.sock.check() }

func (l *udpTCPLink) Abort() {
	l.cancel()
	l.sock.abort()
}

func (l *udpTCPLink) Close() {
	l.cancel()
	if l.conn != nil {
		l.conn.Close()
	}
	l.sock.release()
}
