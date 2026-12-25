// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func forEachMode(t *testing.T, f func(t *testing.T, mode string)) {
	for _, mode := range allModes {
		t.Run(mode, func(t *testing.T) { f(t, mode) })
	}
}

func TestEndToEnd(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings())
		c := dialRelay(t, tr)

		sc := establish(t, c, s, []byte("handshake stands in here"))
		// Consecutive counters, a new receiver index with the next counter,
		// a keepalive and a large message: each must arrive byte for byte.
		for _, p := range [][]byte{
			wgData(1, 0, 48), wgData(1, 1, 64), wgData(1, 2, 16), wgData(2, 3, 48),
			wgData(2, 4, 1408), wgData(2, 9, 32), wgData(2, 10, 9000), {1, 0, 0, 0, 5},
		} {
			c.send(p)
			if got := sc.recv(t); !bytes.Equal(got, p) {
				t.Fatalf("server got %d bytes %x..., want %d bytes %x...", len(got), got[:min(len(got), 24)], len(p), p[:min(len(p), 24)])
			}
		}

		// Two frames in one write, then one frame delivered in pieces.
		one, two, three := wgData(7, 0, 100), []byte("second"), wgData(7, 1, 2000)
		sc.send(t, one, two)
		for _, want := range [][]byte{one, two} {
			if got := c.recv(t); !bytes.Equal(got, want) {
				t.Fatalf("client got %x, want %x", got, want)
			}
		}
		frame := encodeFrames(three)
		for _, piece := range [][]byte{frame[:1], frame[1:3], frame[3:700], frame[700:]} {
			if _, err := sc.Write(piece); err != nil {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := c.recv(t); !bytes.Equal(got, three) {
			t.Fatalf("client got %d bytes, want %d", len(got), len(three))
		}
		if n := s.accepted.Load(); n != 1 {
			t.Fatalf("server saw %d connections, want 1", n)
		}
	})
}

func TestReconnectsAfterServerDrop(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings())
		c := dialRelay(t, tr)

		sc := establish(t, c, s, []byte("first"))
		sc.drop(t)
		sc = reestablish(t, c, s, []byte("second"))
		sc.send(t, []byte("answer"))
		if got := c.recv(t); string(got) != "answer" {
			t.Fatalf("client got %q", got)
		}
		sc.reset()
		sc = reestablish(t, c, s, []byte("third"))
		sc.send(t, []byte("again"))
		if got := c.recv(t); string(got) != "again" {
			t.Fatalf("client got %q", got)
		}
	})
}

func TestDatagramsSentWhileDisconnectedAreNotDelivered(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tm := testTimings()
		tm.backoffMin, tm.backoffMax = 300*time.Millisecond, 300*time.Millisecond
		tr := startRelay(t, config{mode: mode, remote: s.addr}, tm)
		c := dialRelay(t, tr)

		sc := establish(t, c, s, []byte("first"))
		sc.drop(t) // the relay is now backing off
		for i := range 5 {
			c.send(fmt.Appendf(nil, "lost-%d", i))
		}
		time.Sleep(500 * time.Millisecond)
		c.send([]byte("after"))
		sc = s.next(t)
		if got := sc.recv(t); string(got) != "after" {
			t.Fatalf("first datagram on the new connection is %q, want %q", got, "after")
		}
		c.ready(t)
		c.send([]byte("then"))
		if got := sc.recv(t); string(got) != "then" {
			t.Fatalf("got %q, want %q", got, "then")
		}
	})
}

func TestRepliesFollowPeerPort(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings())
		old := dialRelay(t, tr)

		sc := establish(t, old, s, []byte("from the old port"))
		sc.send(t, []byte("to old"))
		if got := old.recv(t); string(got) != "to old" {
			t.Fatalf("old port got %q", got)
		}
		fresh := dialRelay(t, tr)
		fresh.send([]byte("from the new port"))
		sc.recv(t)
		sc.send(t, []byte("to new"))
		if got := fresh.recv(t); string(got) != "to new" {
			t.Fatalf("new port got %q", got)
		}
		if n := s.accepted.Load(); n != 1 {
			t.Fatalf("a port change opened %d connections", n)
		}
	})
}

func TestMissingDeviceNeverConnects(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tr := startRelay(t, config{mode: mode, remote: s.addr, device: "burrow-none0"}, testTimings())
		c := dialRelay(t, tr)

		for range 30 {
			c.send([]byte("anyone there"))
			time.Sleep(10 * time.Millisecond)
		}
		if n := s.accepted.Load(); n != 0 {
			t.Fatalf("server saw %d connections although the device does not exist", n)
		}
		if !tr.log.contains("burrow-none0") {
			t.Fatal("no log line names the device, so no attempt was made and nothing was tested")
		}
	})
}

// An idle tunnel sends keepalives that the server never answers. That, and
// plain silence, must not cost the connection.
func TestIdleTunnelKeepsItsConnection(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tm := testTimings()
		tm.replyTimeout = 250 * time.Millisecond
		tr := startRelay(t, config{mode: mode, remote: s.addr}, tm)
		c := dialRelay(t, tr)

		sc := establish(t, c, s, wgData(1, 0, 48))
		sc.send(t, wgKeepalive(0))
		c.recv(t)
		for i := range 10 {
			time.Sleep(80 * time.Millisecond)
			c.send(wgKeepalive(uint64(i + 1)))
			sc.recv(t)
		}
		time.Sleep(600 * time.Millisecond)
		if n := s.accepted.Load(); n != 1 {
			t.Fatalf("server saw %d connections, want 1", n)
		}
		// Answered data keeps it too.
		for i := range 8 {
			c.send(wgData(1, uint64(100+i), 48))
			sc.recv(t)
			sc.send(t, wgKeepalive(uint64(i+1)))
			c.recv(t)
			time.Sleep(80 * time.Millisecond)
		}
		if n := s.accepted.Load(); n != 1 {
			t.Fatalf("server saw %d connections with answered traffic, want 1", n)
		}
	})
}

func TestUnansweredConnectionIsReplaced(t *testing.T) {
	handshake := append([]byte{1, 0, 0, 0}, make([]byte, 144)...)
	forEachMode(t, func(t *testing.T, mode string) {
		for _, tc := range []struct {
			name string
			p    []byte
		}{{"data", wgData(1, 0, 48)}, {"handshake", handshake}} {
			t.Run(tc.name, func(t *testing.T) {
				s := startServer(t, mode)
				tm := testTimings()
				tm.replyTimeout = 250 * time.Millisecond
				tr := startRelay(t, config{mode: mode, remote: s.addr}, tm)
				c := dialRelay(t, tr)

				start := time.Now()
				sc := establish(t, c, s, tc.p)
				sc.waitEnd(t, 2*time.Second)
				if d := time.Since(start); d < 250*time.Millisecond {
					t.Fatalf("connection replaced after %v, before the reply timeout", d)
				}
				reestablish(t, c, s, tc.p)
			})
		}
	})
}

// Fresh traffic must not push the deadline forward for ever.
func TestSteadySendingWithoutRepliesIsReplaced(t *testing.T) {
	s := startServer(t, "udp2tcp")
	tm := testTimings()
	tm.replyTimeout = 250 * time.Millisecond
	tr := startRelay(t, config{mode: "udp2tcp", remote: s.addr}, tm)
	c := dialRelay(t, tr)

	establish(t, c, s, wgData(1, 0, 48))
	for i := range 100 {
		c.send(wgData(1, uint64(i+1), 48))
		if s.accepted.Load() > 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the dead connection was never replaced while traffic kept flowing")
}

// blockWriter fills a connection to a server that has stopped reading, until
// the relay's write blocks and its queue stays full.
func blockWriter(t *testing.T, tr *testRelay, c client) {
	t.Helper()
	big := wgData(1, 0, 16000)
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); {
		for range 64 {
			c.send(big)
			time.Sleep(100 * time.Microsecond)
		}
		q := tr.r.queue.Load()
		if q == nil {
			return // already given up
		}
		if len(*q) == cap(*q) {
			time.Sleep(20 * time.Millisecond)
			if len(*q) == cap(*q) {
				return
			}
		}
	}
	t.Fatal("could not block the relay's write")
}

func TestStalledConnectionIsReplaced(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		s.stall.Store(true)
		tm := testTimings()
		tm.replyTimeout = 400 * time.Millisecond
		tr := startRelay(t, config{mode: mode, remote: s.addr}, tm)
		c := dialRelay(t, tr)

		establish(t, c, s, wgData(1, 0, 48))
		blockWriter(t, tr, c)
		reestablish(t, c, s, wgData(1, 1, 48))
	})
}

// A reset makes the blocked write and the pending read fail at the same moment.
func TestResetWithBlockedWriter(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		s.stall.Store(true)
		tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings())
		c := dialRelay(t, tr)

		sc := establish(t, c, s, []byte("first"))
		blockWriter(t, tr, c)
		sc.reset()
		reestablish(t, c, s, []byte("second"))
	})
}

func TestReconnectsLeakNothing(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings())
		c := dialRelay(t, tr)

		// Keep datagrams flowing so that connections die with Send busy.
		flood := dialRelay(t, tr)
		stop, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			for i := uint64(0); ; i++ {
				select {
				case <-stop:
					return
				case <-time.After(200 * time.Microsecond):
					flood.send(wgData(3, i, 512))
				}
			}
		}()
		defer func() { close(stop); <-stopped }()

		sc := reestablish(t, c, s, []byte("up"))
		settled := func() int {
			time.Sleep(200 * time.Millisecond)
			return runtime.NumGoroutine()
		}
		before := settled()
		fdsBefore := openDescriptors(t)
		for i := range 50 {
			sc.send(t, []byte("reply")) // resets the backoff
			time.Sleep(2 * time.Millisecond)
			if i%2 == 0 {
				sc.reset()
			} else {
				sc.drop(t)
			}
			sc = reestablish(t, c, s, []byte("up"))
		}
		after := settled()
		for deadline := time.Now().Add(patience); after > before+2 && time.Now().Before(deadline); {
			after = settled()
		}
		if after > before+2 {
			t.Fatalf("goroutines grew from %d to %d over 50 reconnects", before, after)
		}
		// reset() and drop() close the server's end, so what grows is the relay's.
		if fds := openDescriptors(t); fds > fdsBefore+3 {
			t.Fatalf("descriptors grew from %d to %d over 50 reconnects", fdsBefore, fds)
		}
	})
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestOversizedFrameDropsConnection(t *testing.T) {
	s := startServer(t, "udp2tcp")
	tr := startRelay(t, config{mode: "udp2tcp", remote: s.addr}, testTimings())
	c := dialRelay(t, tr)

	sc := establish(t, c, s, []byte("first"))
	sc.Write([]byte{0xff, 0xff}) // 65535 is more than a UDP datagram can carry
	sc.waitEnd(t, patience)
	if !tr.log.waitFor("65535") {
		t.Fatal("no log line reports the rejected length")
	}
}

// The Proton framing has 14 bits for the length: 16383 bytes fit, one more
// would turn into a different frame type on the wire.
func TestProtonDatagramSizeLimit(t *testing.T) {
	for _, mode := range []string{"proton-tcp", "proton-tls"} {
		t.Run(mode, func(t *testing.T) {
			s := startServer(t, mode)
			tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings())
			c := dialRelay(t, tr)

			sc := establish(t, c, s, []byte("first"))
			largest := wgData(1, 0, 16383-16)
			c.send(largest)
			if got := sc.recv(t); !bytes.Equal(got, largest) {
				t.Fatalf("server got %d bytes, want %d intact", len(got), len(largest))
			}
			c.send(wgData(1, 7, 16384-16))
			c.send([]byte("next"))
			if got := sc.recv(t); string(got) != "next" {
				t.Fatalf("server got %d bytes, want the datagram after the oversized one", len(got))
			}
		})
	}
}

func TestStopWhileConnecting(t *testing.T) {
	// The server accepts and then never speaks, so the TLS handshake hangs.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	tr := startRelay(t, config{mode: "proton-tls", remote: netip.MustParseAddrPort(ln.Addr().String())}, testTimings())
	c := dialRelay(t, tr)
	c.send([]byte("first"))
	select {
	case sc := <-accepted:
		defer sc.Close()
	case <-time.After(patience):
		t.Fatal("the relay did not connect")
	}
	start := time.Now()
	tr.stop()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("stopping took %v", d)
	}
}

// scriptedLink fails as told, to watch the pauses between connections.
type scriptedLink struct {
	connects bool
	replies  bool
	read     bool
}

func (l *scriptedLink) Send([]byte) error {
	if !l.connects {
		return fmt.Errorf("refused")
	}
	return nil
}

func (l *scriptedLink) Receive(b []byte) (int, error) {
	if l.replies && !l.read {
		l.read = true
		return copy(b, "hi"), nil
	}
	return 0, fmt.Errorf("gone")
}
func (l *scriptedLink) Check() error { return nil }
func (l *scriptedLink) Abort()       {}
func (l *scriptedLink) Close()       {}

func TestBackoff(t *testing.T) {
	failed := scriptedLink{}
	oneWay := scriptedLink{connects: true}
	bothWays := scriptedLink{connects: true, replies: true}
	script := []scriptedLink{
		failed, failed, oneWay, failed, failed, failed, failed, // 1 2 4 8 16 30 30
		bothWays, failed, failed, // reset: 1 2 4
	}
	want := []int{1, 2, 4, 8, 16, 30, 30, 1, 2, 4}

	pauses := make(chan time.Duration, len(script)+1)
	next := 0
	tm := testTimings()
	tm.backoffMin, tm.backoffMax, tm.replyTimeout = time.Second, 30*time.Second, time.Minute
	tr := startRelay(t, config{mode: "udp2tcp", remote: netip.MustParseAddrPort("127.0.0.1:9")}, tm, func(r *relay) {
		r.dial = func() link {
			var l scriptedLink
			if next < len(script) {
				l = script[next]
			}
			next++
			return &l
		}
		r.after = func(d time.Duration) <-chan time.Time {
			select {
			case pauses <- d:
			default:
			}
			done := make(chan time.Time, 1)
			done <- time.Now()
			return done
		}
	})
	c := dialRelay(t, tr)
	var got []int
	deadline := time.After(patience)
	for len(got) < len(want) {
		c.send([]byte("x"))
		select {
		case d := <-pauses:
			got = append(got, int(d/time.Second))
		case <-time.After(time.Millisecond):
		case <-deadline:
			t.Fatalf("only saw pauses %v", got)
		}
	}
	tr.stop()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("pauses in seconds %v, want %v", got, want)
	}
}

func TestOnlyLoopbackSendersAreAccepted(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	r := newRelay(config{mode: "udp2tcp", device: "lo", remote: netip.MustParseAddrPort("127.0.0.1:9")}, udp, testTimings(), t.Logf)
	q := make(chan []byte, 4)
	r.queue.Store(&q)
	r.handleDatagram(netip.MustParseAddrPort("192.0.2.1:1000"), []byte("outsider"))
	if r.peer.Load() != nil {
		t.Fatal("a sender outside loopback became the peer")
	}
	r.handleDatagram(netip.MustParseAddrPort("127.0.0.1:1000"), []byte("local"))
	var queued []string
	for len(q) > 0 {
		queued = append(queued, string(<-q))
	}
	if strings.Join(queued, ",") != "local" {
		t.Fatalf("queued %q, want only the local datagram", queued)
	}
}
