// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInterfaceIndex(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := interfaceIndex("lo"); err != nil || got != lo.Index {
		t.Fatalf("lo: index %d, err %v; want %d", got, err, lo.Index)
	}
	if got, err := interfaceIndex("burrow-none0"); err == nil {
		t.Fatalf("a missing device has index %d", got)
	}
}

// PPPoE and similar devices are deleted and created anew: the name stays, the
// index the socket is bound to does not.
func TestReplacedDeviceEndsTheConnection(t *testing.T) {
	for name, change := range map[string]func(int) (int, error){
		"new index": func(i int) (int, error) { return i + 1000, nil },
		"gone":      func(int) (int, error) { return 0, unix.ENODEV },
	} {
		t.Run(name, func(t *testing.T) { testReplacedDevice(t, change) })
	}
}

func testReplacedDevice(t *testing.T, change func(int) (int, error)) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		var replaced atomic.Bool
		tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings(), func(r *relay) {
			r.lookup = func(device string) (int, error) {
				i, err := interfaceIndex(device)
				if err == nil && replaced.Load() {
					return change(i)
				}
				return i, err
			}
		})
		c := dialRelay(t, tr)
		sc := establish(t, c, s, []byte("first"))

		replaced.Store(true)
		sc.waitEnd(t, 2*time.Second) // no traffic: only the periodic check can see it
		for range 20 {
			c.send([]byte("not through the other device"))
			time.Sleep(10 * time.Millisecond)
		}
		if n := s.accepted.Load(); n != 1 {
			t.Fatalf("%d connections; the check must also come before connecting", n)
		}
		replaced.Store(false)
		reestablish(t, c, s, []byte("back"))
	})
}

// What a socket must look like so that a dead or discarded connection does not
// linger.
func TestSocketOptionsOfEstablishedConnections(t *testing.T) {
	forEachMode(t, func(t *testing.T, mode string) {
		s := startServer(t, mode)
		var sock *socket
		tr := startRelay(t, config{mode: mode, remote: s.addr}, testTimings(), func(r *relay) {
			dial := r.dial
			r.dial = func() link {
				l := dial()
				sock = socketOf(l)
				return l
			}
		})
		c := dialRelay(t, tr)
		establish(t, c, s, []byte("first"))
		fd := sock.descriptor()

		linger, err := unix.GetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER)
		if err != nil || linger.Onoff == 0 || linger.Linger != 0 {
			t.Errorf("linger %+v, err %v; want discard on close", linger, err)
		}
		want := map[string][3]int{
			"SO_KEEPALIVE":     {unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1},
			"TCP_USER_TIMEOUT": {unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 10000},
		}
		if mode == "udp2tcp" { // the Proton library chooses its own timings
			want["TCP_KEEPIDLE"] = [3]int{unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 15}
			want["TCP_KEEPINTVL"] = [3]int{unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 5}
			want["TCP_KEEPCNT"] = [3]int{unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 3}
		}
		for name, o := range want {
			if got, err := unix.GetsockoptInt(fd, o[0], o[1]); err != nil || got != o[2] {
				t.Errorf("%s = %d, err %v; want %d", name, got, err, o[2])
			}
		}
	})
}

func TestDroppedDatagramsCostNoCopy(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	r := newRelay(config{mode: "udp2tcp", device: "lo"}, udp, testTimings(), t.Logf)
	full := make(chan []byte, 1)
	full <- nil
	r.queue.Store(&full)
	from := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	p := wgData(1, 0, 1392)
	r.handleDatagram(from, p)
	if n := testing.AllocsPerRun(100, func() { r.handleDatagram(from, p) }); n != 0 {
		t.Fatalf("%v allocations per dropped datagram", n)
	}
}

func TestPrepareRefusesAfterAbort(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	s := newSocket("lo", time.Second)
	defer s.release()
	s.abort()
	if err := s.prepare(fd); err != errAborted {
		t.Fatalf("prepare after abort: %v", err)
	}
}
