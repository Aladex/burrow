// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// queueLength bounds the datagrams waiting for a busy connection. Beyond it
// they are dropped, as on any congested path.
const queueLength = 128

type timings struct {
	backoffMin   time.Duration // pause after a failure
	backoffMax   time.Duration // the pause doubles up to this
	replyTimeout time.Duration // see the dead path rule at serve
	userTimeout  time.Duration // TCP_USER_TIMEOUT
	deviceCheck  time.Duration // how often the bound device is looked up
	abortGrace   time.Duration // how long a shutdown waits for a connect attempt
}

func defaultTimings() timings {
	return timings{
		backoffMin:   time.Second,
		backoffMax:   30 * time.Second,
		replyTimeout: 15 * time.Second,
		userTimeout:  15 * time.Second,
		deviceCheck:  2 * time.Second,
		abortGrace:   2 * time.Second,
	}
}

type relay struct {
	udp         *net.UDPConn
	t           timings
	logf        func(string, ...any)
	dial        func() link
	after       func(time.Duration) <-chan time.Time
	maxDatagram int
	received    []byte // used by one connection at a time
	lookup      func(string) (int, error)

	// peer is where the latest local datagram came from: the kernel changes
	// its source port when the interface is brought up again.
	peer atomic.Pointer[netip.AddrPort]
	// queue takes local datagrams; while it is nil they are dropped.
	queue atomic.Pointer[chan []byte]
}

func newRelay(cfg config, udp *net.UDPConn, t timings, logf func(string, ...any)) *relay {
	r := &relay{
		udp:         udp,
		t:           t,
		logf:        logf,
		after:       time.After,
		lookup:      interfaceIndex,
		maxDatagram: maxUDPPayload,
		received:    make([]byte, maxUDPPayload),
	}
	newSock := func() *socket {
		s := newSocket(cfg.device, t.userTimeout)
		s.lookup = r.lookup
		return s
	}
	if cfg.mode == modeUDP2TCP {
		r.dial = func() link { return newUDPTCPLink(cfg.remote, newSock()) }
		return r
	}
	socketType := "tls"
	if cfg.mode == modeProtonTCP {
		socketType = "tcp"
	}
	r.maxDatagram = maxProtonDatagram
	r.dial = func() link {
		l, err := newProtonLink(socketType, cfg.remote, newSock())
		if err != nil {
			return failedLink{err}
		}
		return l
	}
	return r
}

// failedLink stands for a connection that could not even be set up.
type failedLink struct{ err error }

func (l failedLink) Send([]byte) error           { return l.err }
func (l failedLink) Receive([]byte) (int, error) { return 0, l.err }
func (failedLink) Check() error                  { return nil }
func (failedLink) Abort()                        {}
func (failedLink) Close()                        {}

// run relays until ctx is done, and closes the UDP socket before returning.
//
// A connection is made when there is a datagram to send, never ahead of one:
// that datagram establishes it, and everything else that arrives before it is
// established, or while pausing after a failure, is dropped.
func (r *relay) run(ctx context.Context) {
	trigger := r.expectTrigger()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.readDatagrams()
	}()
	defer func() {
		r.udp.Close()
		<-done
	}()

	pause := r.t.backoffMin
	for {
		var first []byte
		select {
		case <-ctx.Done():
			return
		case first = <-trigger:
		}
		r.queue.Store(nil)

		answered, err := r.serve(ctx, first)
		if ctx.Err() != nil {
			return
		}
		if answered {
			pause = r.t.backoffMin
		}
		r.logf("%v; next attempt in %v", err, pause)
		select {
		case <-ctx.Done():
			return
		case <-r.after(pause):
		}
		pause = min(2*pause, r.t.backoffMax)
		trigger = r.expectTrigger()
	}
}

func (r *relay) expectTrigger() chan []byte {
	q := make(chan []byte, 1)
	r.queue.Store(&q)
	return q
}

func (r *relay) readDatagrams() {
	buf := make([]byte, 65536)
	for {
		n, from, err := r.udp.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			r.logf("read local datagram: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		r.handleDatagram(from, buf[:n])
	}
}

func (r *relay) handleDatagram(from netip.AddrPort, p []byte) {
	if !from.Addr().Unmap().IsLoopback() {
		return
	}
	if old := r.peer.Load(); old == nil || *old != from {
		latest := from // keeps from itself off the heap
		r.peer.Store(&latest)
	}
	q := r.queue.Load()
	// A full queue drops the datagram before paying for a copy of it. This is
	// the only producer, so room seen here is still there below.
	if q == nil || len(p) == 0 || len(p) > r.maxDatagram || len(*q) == cap(*q) {
		return
	}
	select {
	case *q <- bytes.Clone(p): // the link keeps the slice; p is reused
	default:
	}
}

// expectsReply reports whether a WireGuard server normally answers p.
// Message types: 1 and 2 handshake, 3 cookie reply, 4 transport data. A
// transport message of 32 bytes is an empty keepalive: header and tag.
func expectsReply(p []byte) bool {
	if len(p) < 4 {
		return true
	}
	switch p[0] {
	case 3:
		return false
	case 4:
		return len(p) > 32
	}
	return true
}

// serve runs one connection, from the datagram that caused it until it fails.
// answered reports whether anything came back over it.
//
// Dead path rule. A path can stop delivering without TCP noticing, for example
// behind a middlebox that keeps acknowledging. The connection is given up when
// a datagram that the server normally answers has been outstanding for
// replyTimeout with nothing at all received since. WireGuard has the receiver
// of data send something back within 10 s, a keepalive if it has nothing else,
// and a handshake message is normally answered at once; 15 s of silence after
// one most likely means nothing is getting through. It is not certain: a server
// drops what it cannot authenticate, and a congested stream can deliver the
// answer very late. That costs a reconnect, not the safety of any data, which
// WireGuard protects whichever connection carries it. A healthy idle tunnel is
// never affected: silence starts no clock, and neither do keepalives, which the
// other end does not answer. The clock runs from the oldest unanswered
// datagram, so steady traffic cannot keep pushing it back.
func (r *relay) serve(ctx context.Context, first []byte) (answered bool, err error) {
	l := r.dial()
	connected := make(chan error, 1)
	go func() { connected <- l.Send(first) }()
	select {
	case err := <-connected:
		if err != nil {
			l.Close()
			return false, fmt.Errorf("connect failed: %w", err)
		}
	case <-ctx.Done():
		l.Abort()
		// The attempt normally gives up at once. Do not hold up the exit if it
		// does not; the link is still closed as soon as it does.
		closed := make(chan struct{})
		go func() {
			<-connected
			l.Close()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(r.t.abortGrace):
		}
		return false, ctx.Err()
	}
	r.logf("connected")

	start := time.Now()
	now := func() int64 { return int64(time.Since(start)) + 1 }
	var unanswered atomic.Int64 // when the oldest unanswered send was, 0 if none
	var heard atomic.Bool
	sending := func(p []byte) {
		if expectsReply(p) {
			unanswered.CompareAndSwap(0, now())
		}
	}
	sending(first)

	queue := make(chan []byte, queueLength)
	r.queue.Store(&queue)
	stop := make(chan struct{})
	failed := make(chan error, 2)
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			select {
			case <-stop:
				return
			case p := <-queue:
				sending(p) // before the write: the reply may beat its return
				if err := l.Send(p); err != nil {
					failed <- fmt.Errorf("connection lost while sending: %w", err)
					return
				}
			}
		}
	})
	workers.Go(func() {
		for {
			n, err := l.Receive(r.received)
			if err != nil {
				failed <- fmt.Errorf("connection lost: %w", err)
				return
			}
			heard.Store(true)
			unanswered.Store(0)
			if peer := r.peer.Load(); peer != nil {
				// A local send that fails is a lost datagram, nothing more.
				r.udp.WriteToUDPAddrPort(r.received[:n], *peer)
			}
		}
	})

	check := time.NewTicker(r.t.replyTimeout / 8)
	defer check.Stop()
	device := time.NewTicker(r.t.deviceCheck)
	defer device.Stop()
	for err == nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case err = <-failed:
		case <-device.C:
			// Devices such as PPPoE ones are created anew on each reconnect,
			// which leaves the connection without a way out.
			if gone := l.Check(); gone != nil {
				err = fmt.Errorf("connection lost: %w", gone)
			}
		case <-check.C:
			if since := unanswered.Load(); since != 0 && time.Duration(now()-since) >= r.t.replyTimeout {
				err = fmt.Errorf("connection dead: nothing received for %v", r.t.replyTimeout)
			}
		}
	}

	r.queue.Store(nil) // what is still queued is discarded with it
	close(stop)
	l.Abort()
	workers.Wait()
	l.Close()
	return heard.Load(), err
}
