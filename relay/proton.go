// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	servername "golang.zx2c4.com/wireguard/conn/server_name_utils"
)

// maxProtonDatagram is what the 14 bit length field of Proton's framing holds.
// The library does not check it: a longer datagram would spill into the frame
// type bits and corrupt the stream.
const maxProtonDatagram = 1<<14 - 1

// deadEnd is a descriptor that connect() cannot be called on.
var deadEnd = sync.OnceValues(func() (int, error) {
	return unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
})

// protonLink drives the TCP or TLS transport of Proton's wireguard-go.
//
// What the library does, and how this type uses it:
//
//   - A bind stays closed after any connection error, and reopening it keeps
//     stale state. Each link therefore makes its own bind and uses it once.
//   - It dials inside the first Send or receive, under the bind's lock, so the
//     receive side starts only after a Send has succeeded.
//   - Send and receive may run concurrently while the connection is healthy;
//     each keeps its own compression counters. Close resets both without
//     synchronisation, so the socket is shut down first and the bind is closed
//     only after both sides have returned.
//   - The error paths of the two sides share an unsynchronised log timestamp.
//     See gate.
type protonLink struct {
	bind     conn.Bind
	endpoint conn.Endpoint
	receive  conn.ReceiveFunc
	sock     *socket
	deadEnd  int

	errs chan error    // where the library offers its errors
	turn chan struct{} // held while one side may be in its error path
	quit chan struct{}
}

func newProtonLink(socketType string, remote netip.AddrPort, sock *socket) (*protonLink, error) {
	null, err := deadEnd()
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	l := &protonLink{sock: sock, deadEnd: null, turn: make(chan struct{}, 1), quit: make(chan struct{})}
	discard := func(string, ...any) {}
	l.errs = make(chan error)
	l.bind = conn.CreateStdNetBind(socketType, servername.ServerNameRandom,
		&conn.Logger{Verbosef: discard, Errorf: discard}, l.errs, l.protect)
	if l.endpoint, err = l.bind.ParseEndpoint(remote.String()); err != nil {
		return nil, err
	}
	receivers, _, err := l.bind.Open(0)
	if err != nil {
		return nil, err
	}
	l.receive = receivers[0]
	go l.gate()
	return l, nil
}

// ownPanic carries a panic of the relay's own code through the library.
type ownPanic struct{ value any }

// survive, deferred around a call into the library, turns a panic of the library
// into that call's error. Input from the network can provoke one: a transport
// data frame shorter than its header is sliced as if it were complete. Every
// lock on these paths is released by defer, so the link can still be closed.
func survive(err *error) {
	switch p := recover().(type) {
	case nil:
	case ownPanic:
		panic(p.value)
	default:
		*err = fmt.Errorf("transport library failed: %v", p)
	}
}

// protect is called by the library with each new socket, before connect.
func (l *protonLink) protect(fd int) int {
	defer func() {
		if p := recover(); p != nil {
			panic(ownPanic{p})
		}
	}()
	if l.sock.prepare(fd) == nil {
		return 0
	}
	// The library looks at this status only after it has called connect(), so
	// returning -1 alone would still send a SYN, along whatever route the
	// socket has. Put a descriptor in its place that cannot connect.
	if err := unix.Dup3(l.deadEnd, fd, unix.O_CLOEXEC); err != nil {
		panic(fmt.Sprintf("cannot stop an unbound connection: %v", err))
	}
	return -1
}

// gate serialises the library's error paths. Each of them offers its error on
// the unbuffered errs channel before it touches the shared state, so accepting
// one offer at a time, and the next only after that call has returned here,
// keeps the two sides apart.
func (l *protonLink) gate() {
	for {
		select {
		case l.turn <- struct{}{}:
		case <-l.quit:
			return
		}
		select {
		case <-l.errs:
		case <-l.quit:
			return
		}
	}
}

// outcome ends a failed library call: it hands the gate to the other side and
// prefers the reason the socket was refused over the library's summary of it.
func (l *protonLink) outcome(err error) error {
	if err == nil {
		return nil
	}
	select {
	case <-l.turn:
	default:
	}
	if refused := l.sock.failure(); refused != nil {
		return refused
	}
	return err
}

func (l *protonLink) Send(p []byte) (err error) {
	defer func() { err = l.outcome(err) }()
	defer survive(&err)
	return l.bind.Send(p, l.endpoint)
}

func (l *protonLink) Receive(buf []byte) (n int, err error) {
	defer func() { err = l.outcome(err) }()
	defer survive(&err)
	n, _, err = l.receive(buf)
	return n, err
}

func (l *protonLink) Check() error { return l.sock.check() }

func (l *protonLink) Abort() { l.sock.abort() }

func (l *protonLink) Close() {
	l.closeBind()
	close(l.quit)
	l.sock.release()
}

// closeBind has nothing to report: the link is being thrown away.
func (l *protonLink) closeBind() {
	var ignored error
	defer survive(&ignored)
	ignored = l.bind.Close()
}
