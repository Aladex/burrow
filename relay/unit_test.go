// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"io"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/sys/unix"
)

func TestFramesAreLengthThenDatagram(t *testing.T) {
	long := bytes.Repeat([]byte{9}, 300)
	stream := appendFrame(appendFrame(nil, []byte("ab")), long)
	want := append([]byte{0, 2, 'a', 'b', 1, 44}, long...)
	if !bytes.Equal(stream, want) {
		t.Fatalf("encoded %x, want %x", stream, want)
	}
	for name, r := range map[string]io.Reader{
		"merged":          bytes.NewReader(stream),
		"one byte a time": iotest.OneByteReader(bytes.NewReader(stream)),
		"half reads":      iotest.HalfReader(bytes.NewReader(stream)),
	} {
		buf := make([]byte, maxUDPPayload)
		for _, datagram := range [][]byte{[]byte("ab"), long} {
			n, err := readFrame(r, buf)
			if err != nil || !bytes.Equal(buf[:n], datagram) {
				t.Fatalf("%s: got %d bytes, err %v; want %d bytes", name, n, err, len(datagram))
			}
		}
		if _, err := readFrame(r, buf); err != io.EOF {
			t.Fatalf("%s: at the end got %v, want EOF", name, err)
		}
	}
}

func TestBadFrameLengthsAreRejected(t *testing.T) {
	buf := make([]byte, maxUDPPayload)
	largest := appendFrame(nil, make([]byte, maxUDPPayload))
	if n, err := readFrame(bytes.NewReader(largest), buf); err != nil || n != maxUDPPayload {
		t.Fatalf("largest datagram: n=%d err=%v", n, err)
	}
	for _, header := range [][]byte{{0xff, 0xe4}, {0xff, 0xff}, {0, 0}} {
		r := bytes.NewReader(append(header, make([]byte, 70000)...))
		if _, err := readFrame(r, buf); err == nil || !strings.Contains(err.Error(), "length") {
			t.Fatalf("header %x: err=%v, want a rejected length", header, err)
		}
		if r.Len() != 70000 {
			t.Fatalf("header %x: read past the header of a rejected frame", header)
		}
	}
	if _, err := readFrame(bytes.NewReader([]byte{0, 5, 'a'}), buf); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated frame: %v", err)
	}
}

func TestWhichDatagramsExpectAReply(t *testing.T) {
	message := func(kind byte, size int) []byte { return append([]byte{kind, 0, 0, 0}, make([]byte, size-4)...) }
	for _, tc := range []struct {
		name string
		p    []byte
		want bool
	}{
		{"handshake initiation", message(1, 148), true},
		{"handshake response", message(2, 92), true},
		{"cookie reply", message(3, 64), false},
		{"keepalive", message(4, 32), false},
		{"data", message(4, 48), true},
		{"large data", message(4, 1452), true},
	} {
		if got := expectsReply(tc.p); got != tc.want {
			t.Errorf("%s: expectsReply = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDefaultTimings(t *testing.T) {
	d := defaultTimings()
	if d.backoffMin != time.Second || d.backoffMax != 30*time.Second || d.replyTimeout != 15*time.Second || d.userTimeout != 15*time.Second ||
		d.deviceCheck != 2*time.Second || d.abortGrace != 2*time.Second {
		t.Fatalf("defaults are %+v", d)
	}
}

func TestSocketOptions(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	s := newSocket("lo", 7*time.Second)
	if err := s.prepare(fd); err != nil {
		t.Fatal(err)
	}
	defer s.release()
	device, err := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	if err != nil || device != "lo" {
		t.Errorf("bound to %q, err %v; want lo", device, err)
	}
	ms, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT)
	if err != nil || ms != 7000 {
		t.Errorf("TCP_USER_TIMEOUT %d ms, err %v; want 7000", ms, err)
	}
}

// The library offers each error on a channel before it touches the state its
// two error paths share. The second offer must wait for the first path to end.
func TestProtonErrorPathsRunOneAtATime(t *testing.T) {
	l, err := newProtonLink("tcp", netip.MustParseAddrPort("127.0.0.1:9"), newSocket("lo", time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	offer := func() <-chan struct{} {
		taken := make(chan struct{})
		go func() {
			select {
			case l.errs <- io.EOF:
				close(taken)
			case <-l.quit:
			}
		}()
		return taken
	}
	within := func(c <-chan struct{}, d time.Duration) bool {
		select {
		case <-c:
			return true
		case <-time.After(d):
			return false
		}
	}

	if !within(offer(), patience) {
		t.Fatal("the first error was not accepted")
	}
	second := offer()
	if within(second, 100*time.Millisecond) {
		t.Fatal("a second error path was let in while the first was still running")
	}
	l.outcome(io.EOF) // the first library call returns
	if !within(second, patience) {
		t.Fatal("the second error path stayed blocked")
	}
}
