// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const patience = 4 * time.Second

var allModes = []string{"udp2tcp", "proton-tcp", "proton-tls"}

func testTimings() timings {
	return timings{
		backoffMin:   20 * time.Millisecond,
		backoffMax:   100 * time.Millisecond,
		replyTimeout: 10 * time.Second,
		userTimeout:  10 * time.Second,
		deviceCheck:  50 * time.Millisecond,
		abortGrace:   2 * time.Second,
	}
}

// wgData builds a WireGuard transport data message with n bytes after the header.
func wgData(index uint32, counter uint64, n int) []byte {
	p := []byte{4, 0, 0, 0}
	p = binary.LittleEndian.AppendUint32(p, index)
	p = binary.LittleEndian.AppendUint64(p, counter)
	for i := range n {
		p = append(p, byte(i*7)+byte(counter))
	}
	return p
}

// wgKeepalive is an empty transport message: header and authentication tag only.
func wgKeepalive(counter uint64) []byte { return wgData(1, counter, 16) }

// fakeServer speaks the server side of one mode.
type fakeServer struct {
	mode     string
	addr     netip.AddrPort
	accepted atomic.Int32
	conns    chan *serverConn
	stall    atomic.Bool // stop reading after the first datagram
	halt     chan struct{}
}

type serverConn struct {
	mode string
	net.Conn
	raw *net.TCPConn
	got chan []byte // closed when the connection ends

	server *fakeServer
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startServer(t *testing.T, mode string) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{mode: mode, addr: netip.MustParseAddrPort(ln.Addr().String()), conns: make(chan *serverConn, 256), halt: make(chan struct{})}
	var tlsConf *tls.Config
	if mode == "proton-tls" {
		tlsConf = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	}
	var mu sync.Mutex
	var open []net.Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			sc := &serverConn{server: s, mode: mode, Conn: c, raw: c.(*net.TCPConn), got: make(chan []byte, 4096)}
			if tlsConf != nil {
				sc.Conn = tls.Server(c, tlsConf)
			}
			mu.Lock()
			open = append(open, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				sc.readLoop()
			}()
			s.conns <- sc
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		close(s.halt)
		mu.Lock()
		for _, c := range open {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return s
}

// readLoop decodes frames. For the Proton modes it also undoes the short data
// frames, which carry no header of their own.
func (c *serverConn) readLoop() {
	defer close(c.got)
	r := bufio.NewReader(c.Conn)
	var prefix [8]byte
	var counter uint64
	for {
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return
		}
		n, short := int(binary.BigEndian.Uint16(h[:])), false
		if c.mode != "udp2tcp" {
			short, n = h[0]>>6 == 2, n&0x3fff
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			return
		}
		if c.mode != "udp2tcp" {
			switch {
			case short:
				counter++
				full := binary.LittleEndian.AppendUint64(append([]byte(nil), prefix[:]...), counter)
				p = append(full, p...)
			case len(p) >= 16 && bytes.HasPrefix(p, []byte{4, 0, 0, 0}):
				copy(prefix[:], p)
				counter = binary.LittleEndian.Uint64(p[8:])
			}
		}
		select {
		case c.got <- p:
		default:
		}
		if c.server.stall.Load() {
			<-c.server.halt
			return
		}
	}
}

func encodeFrames(datagrams ...[]byte) []byte {
	var out []byte
	for _, p := range datagrams {
		out = binary.BigEndian.AppendUint16(out, uint16(len(p)))
		out = append(out, p...)
	}
	return out
}

func (c *serverConn) send(t *testing.T, datagrams ...[]byte) {
	t.Helper()
	if _, err := c.Write(encodeFrames(datagrams...)); err != nil {
		t.Fatalf("server write: %v", err)
	}
}

func (c *serverConn) recv(t *testing.T) []byte {
	t.Helper()
	select {
	case p, ok := <-c.got:
		if !ok {
			t.Fatal("server: connection ended while a datagram was expected")
		}
		return p
	case <-time.After(patience):
		t.Fatal("server: no datagram arrived")
	}
	return nil
}

// waitEnd waits until the relay gives up the connection.
func (c *serverConn) waitEnd(t *testing.T, limit time.Duration) {
	t.Helper()
	deadline := time.After(limit)
	for {
		select {
		case _, ok := <-c.got:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatalf("relay kept the connection for %v", limit)
		}
	}
}

// drop ends the server's half of the stream and waits for the relay to notice.
func (c *serverConn) drop(t *testing.T) {
	t.Helper()
	c.Conn.(interface{ CloseWrite() error }).CloseWrite()
	c.waitEnd(t, patience)
	c.Close()
}

// reset kills the connection with RST, so the relay's reads and writes fail together.
func (c *serverConn) reset() {
	c.raw.SetLinger(0)
	c.raw.Close()
}

func (s *fakeServer) next(t *testing.T) *serverConn {
	t.Helper()
	select {
	case c := <-s.conns:
		return c
	case <-time.After(patience):
		t.Fatal("server: the relay did not connect")
	}
	return nil
}

type logRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (l *logRecorder) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

// waitFor allows for the relay logging after it has closed the connection.
func (l *logRecorder) waitFor(s string) bool {
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if l.contains(s) {
			return true
		}
	}
	return false
}

func (l *logRecorder) contains(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, s) {
			return true
		}
	}
	return false
}

type testRelay struct {
	r    *relay
	addr *net.UDPAddr
	log  *logRecorder
	stop func()
}

func startRelay(t *testing.T, cfg config, tm timings, adjust ...func(*relay)) *testRelay {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cfg.listen = netip.MustParseAddrPort(udp.LocalAddr().String())
	if cfg.device == "" {
		cfg.device = "lo"
	}
	log := &logRecorder{}
	r := newRelay(cfg, udp, tm, log.logf)
	for _, f := range adjust {
		f(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.run(ctx)
	}()
	var once sync.Once
	tr := &testRelay{r: r, addr: udp.LocalAddr().(*net.UDPAddr), log: log}
	tr.stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(patience):
				t.Error("relay did not stop")
			}
			udp.Close()
		})
	}
	t.Cleanup(tr.stop)
	return tr
}

type client struct {
	*net.UDPConn
	tr *testRelay // nil when the relay runs as a separate process
}

// ready waits until the relay queues datagrams for its connection. The server
// can see the first datagram a moment before that, and anything sent in between
// is dropped like the rest of what arrives while connecting.
func (c client) ready(t *testing.T) {
	t.Helper()
	if c.tr == nil {
		return
	}
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if q := c.tr.r.queue.Load(); q != nil && cap(*q) == queueLength {
			return
		}
	}
	t.Fatal("the relay did not finish connecting")
}

func dialRelay(t *testing.T, tr *testRelay) client {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, tr.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return client{c, tr}
}

func (c client) send(p []byte) { c.Write(p) }

// drain discards what is waiting to be read.
func (c client) drain() {
	b := make([]byte, 65536)
	for {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c.Read(b); err != nil {
			return
		}
	}
}

func (c client) recv(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 65536)
	c.SetReadDeadline(time.Now().Add(patience))
	n, err := c.Read(b)
	if err != nil {
		t.Fatalf("client: no datagram from the relay: %v", err)
	}
	return b[:n]
}

// establish sends the datagram that makes the relay connect and returns the
// server's end once it has arrived there.
func establish(t *testing.T, c client, s *fakeServer, p []byte) *serverConn {
	t.Helper()
	c.send(p)
	sc := s.next(t)
	if got := sc.recv(t); !bytes.Equal(got, p) {
		t.Fatalf("server got %x, want %x", got, p)
	}
	c.ready(t)
	return sc
}

// reestablish keeps sending p until the relay has connected again.
func reestablish(t *testing.T, c client, s *fakeServer, p []byte) *serverConn {
	t.Helper()
	deadline := time.After(patience)
	for {
		c.send(p)
		select {
		case sc := <-s.conns:
			sc.recv(t)
			c.ready(t)
			return sc
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("server: the relay did not reconnect")
		}
	}
}
