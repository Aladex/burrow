// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/binary"
	"math/rand/v2"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

var protonModes = []string{"proton-tcp", "proton-tls"}

// frame builds a Proton frame: two bits of type, fourteen of length.
func frame(kind int, length int, body []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(kind<<14|length)), body...)
}

func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

// badStreams are what a hostile or broken server, or anybody in between, can
// send: every frame type, truncated and random.
func badStreams(rng *rand.Rand, random int) [][]byte {
	data := []byte{4, 0, 0, 0}
	var out [][]byte
	for n := range 17 { // a transport data message cut short at every length
		body := append(append([]byte(nil), data...), make([]byte, 16)...)[:n]
		out = append(out, frame(0, n, body))
	}
	for _, n := range []int{0, 1, 100} {
		out = append(out, frame(2, n, make([]byte, n)))
	}
	out = append(out,
		frame(1, 20, make([]byte, 20)),
		frame(3, 20, make([]byte, 20)),
		frame(0, 100, make([]byte, 10)),     // body cut off
		frame(0, 0x3fff, make([]byte, 100)), // largest length, little data
		[]byte{0},                           // half a header
	)
	for range random {
		var stream []byte
		for range 1 + rng.IntN(4) {
			kind, n := rng.IntN(4), rng.IntN(64)
			if rng.IntN(8) == 0 {
				n = rng.IntN(0x4000)
			}
			body := randomBytes(rng, n)
			if n >= 4 && rng.IntN(2) == 0 {
				copy(body, data)
			}
			stream = append(stream, frame(kind, n, body)...)
		}
		switch rng.IntN(4) {
		case 0:
			stream = stream[:rng.IntN(len(stream))+1]
		case 1:
			stream = randomBytes(rng, 1+rng.IntN(600))
		}
		out = append(out, stream)
	}
	return out
}

func TestBadInputDoesNotEndTheProcess(t *testing.T) {
	for _, mode := range protonModes {
		t.Run(mode, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(1, 2))
			random := 150
			if mode == "proton-tls" {
				random = 20 // each TLS connection takes over 100 ms
			}
			s := startServer(t, mode)
			tm := testTimings()
			tm.backoffMin, tm.backoffMax = time.Millisecond, time.Millisecond
			tr := startRelay(t, config{mode: mode, remote: s.addr}, tm)
			c := dialRelay(t, tr)

			sc := reestablish(t, c, s, []byte("up"))
			settled := func() (int, int) {
				time.Sleep(200 * time.Millisecond)
				return runtime.NumGoroutine(), openDescriptors(t)
			}
			goroutines, descriptors := settled()

			for i, stream := range badStreams(rng, random) {
				sc.Write(stream)
				if mode == "proton-tls" && i%3 == 0 {
					sc.raw.Write(randomBytes(rng, 1+rng.IntN(200))) // beneath TLS
				}
				sc.Conn.(interface{ CloseWrite() error }).CloseWrite()
				sc.waitEnd(t, patience)
				sc.Close()
				sc = reestablish(t, c, s, []byte("up"))
			}

			// A good connection still carries data both ways. Some random frames
			// were valid and went to the client, which has not read them.
			c.drain()
			question, reply := wgData(9, 0, 200), wgData(9, 1, 300)
			c.send(question)
			for got := sc.recv(t); string(got) != string(question); got = sc.recv(t) {
			}
			sc.send(t, reply)
			for got := c.recv(t); string(got) != string(reply); got = c.recv(t) {
			}
			g, d := settled()
			if g > goroutines+2 || d > descriptors+3 {
				t.Fatalf("goroutines %d to %d, descriptors %d to %d", goroutines, g, descriptors, d)
			}
			if !tr.log.contains("transport library failed") {
				t.Fatal("no input made the library fail, so that path was not tested")
			}
		})
	}
}

// Before the handshake is over, the other end can send anything at all.
func TestBadInputDuringTLSHandshake(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	s := startServer(t, "proton-tcp") // reads the client hello, speaks no TLS
	tm := testTimings()
	tm.backoffMin, tm.backoffMax = time.Millisecond, time.Millisecond
	tr := startRelay(t, config{mode: "proton-tls", remote: s.addr}, tm)
	c := dialRelay(t, tr)

	sc := reestablish0(t, c, s)
	for range 30 {
		n := rng.IntN(300)
		out := randomBytes(rng, n)
		if rng.IntN(2) == 0 { // a plausible record header gets further
			header := []byte{byte(20 + rng.IntN(5)), 3, byte(1 + rng.IntN(3)), byte(n >> 8), byte(n)}
			if n >= 4 && rng.IntN(2) == 0 {
				copy(out, []byte{byte(rng.IntN(25)), 0, byte((n - 4) >> 8), byte(n - 4)})
				header[0] = 22
			}
			out = append(header, out...)
		}
		sc.raw.Write(out)
		sc.raw.CloseWrite()
		sc.waitEnd(t, patience)
		sc.Close()
		sc = reestablish0(t, c, s)
	}
}

// reestablish0 waits for a new connection without expecting a datagram on it.
func reestablish0(t *testing.T, c client, s *fakeServer) *serverConn {
	t.Helper()
	deadline := time.After(patience)
	for {
		c.send([]byte("up"))
		select {
		case sc := <-s.conns:
			return sc
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("server: the relay did not reconnect")
		}
	}
}

// brokenBind stands for the library failing in ways input cannot easily provoke.
type brokenBind struct{ conn.Bind }

func (brokenBind) Send([]byte, conn.Endpoint) error { panic("send blew up") }
func (brokenBind) Close() error                     { panic("close blew up") }

func TestLibraryPanicBecomesAFailedCall(t *testing.T) {
	s := startServer(t, "proton-tcp")
	l, err := newProtonLink("tcp", s.addr, newSocket("lo", time.Second))
	if err != nil {
		t.Fatal(err)
	}
	l.bind = brokenBind{l.bind}
	l.receive = func([]byte) (int, conn.Endpoint, error) { panic("receive blew up") }

	caught := func(name string, f func() error) {
		t.Helper()
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("%s: the panic got out: %v", name, p)
			}
		}()
		err := f()
		if name != "close" && (err == nil || !strings.Contains(err.Error(), name+" blew up")) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	caught("send", func() error { return l.Send([]byte("x")) })
	caught("receive", func() error { _, err := l.Receive(make([]byte, 100)); return err })
	caught("close", func() error { l.Close(); return nil })
}

// The library calls back into the relay to prepare its socket. A fault there is
// the relay's own and must not be hidden.
func TestOwnPanicIsNotSwallowed(t *testing.T) {
	s := startServer(t, "proton-tcp")
	sock := newSocket("lo", time.Second)
	sock.onPrepared = func() { panic("our own fault") }
	l, err := newProtonLink("tcp", s.addr, sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	defer func() {
		if p := recover(); p != "our own fault" {
			t.Fatalf("recovered %v, want our own panic to pass through", p)
		}
	}()
	err = l.Send([]byte("x"))
	t.Fatalf("Send returned %v", err)
}

// spyLink reports when the link has been closed.
type spyLink struct {
	link
	closed chan struct{}
}

func (l spyLink) Close() {
	l.link.Close()
	close(l.closed)
}

func socketOf(l link) *socket {
	switch l := l.(type) {
	case *protonLink:
		return l.sock
	case *udpTCPLink:
		return l.sock
	}
	return nil
}

func (s *socket) descriptor() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fd
}

// The attempt is held between preparing the socket and connect(), for longer
// than a shutdown waits. The connection may still be made once it is released,
// but nothing may arrive on it.
func TestStopBeforeConnect(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		tm := testTimings()
		tm.abortGrace = 50 * time.Millisecond
		reached, release, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var sock *socket
		tr := startRelay(t, config{mode: mode, remote: s.addr}, tm, func(r *relay) {
			dial := r.dial
			r.dial = func() link {
				l := dial()
				sock = socketOf(l)
				sock.onPrepared = func() {
					close(reached)
					<-release
				}
				return spyLink{l, closed}
			}
		})
		c := dialRelay(t, tr)
		c.send([]byte("first"))
		select {
		case <-reached:
		case <-time.After(patience):
			t.Fatal("the relay did not try to connect")
		}
		start := time.Now()
		tr.stop() // returns although the attempt is still held
		if took := time.Since(start); took > tm.abortGrace+time.Second {
			t.Errorf("stop took %v with a grace of %v", took, tm.abortGrace)
		}
		close(release)

		select {
		case <-closed:
			if fd := sock.descriptor(); fd != -1 {
				t.Errorf("descriptor %d was left open", fd)
			}
		case <-time.After(patience):
			t.Fatal("nobody closed the link once the attempt returned")
		}
		for {
			select {
			case sc := <-s.conns:
				select {
				case p, ok := <-sc.got:
					if ok {
						t.Errorf("a datagram of %d bytes reached the server after the stop", len(p))
					}
				case <-time.After(patience):
					t.Fatal("the connection made after the stop was not closed")
				}
			case <-time.After(200 * time.Millisecond):
				return
			}
		}
	})
}

func TestAbortedLinkNeverConnects(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		l := newRelay(config{mode: mode, device: "lo", remote: s.addr}, udp, testTimings(), t.Logf).dial()
		defer l.Close()
		l.Abort()
		if err := l.Send([]byte("x")); err == nil {
			t.Error("Send succeeded on an aborted link")
		}
		time.Sleep(50 * time.Millisecond)
		if n := s.accepted.Load(); n != 0 {
			t.Errorf("an aborted link made %d connections", n)
		}
	})
}
