// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var errAborted = errors.New("connection aborted")

// socket prepares a connection's TCP socket before connect and keeps a second
// descriptor for it, so that the connection can be shut down from any goroutine
// while another one is blocked in connect, read or write.
type socket struct {
	device      string
	userTimeout time.Duration
	lookup      func(name string) (int, error) // interface index of a device

	mu      sync.Mutex
	fd      int // duplicate of the prepared socket, -1 if there is none
	aborted bool
	err     error // why prepare refused
	index   int   // interface the prepared socket is bound to

	onPrepared func() // nil outside tests
}

func newSocket(device string, userTimeout time.Duration) *socket {
	return &socket{device: device, userTimeout: userTimeout, lookup: interfaceIndex, fd: -1}
}

// prepare must run before connect. If it fails, the socket must not be used.
func (s *socket) prepare(fd int) error {
	err := s.record(fd)
	if err == nil && s.onPrepared != nil {
		s.onPrepared()
	}
	return err
}

func (s *socket) record(fd int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = s.setup(fd)
	return s.err
}

func (s *socket) setup(fd int) error {
	if s.aborted {
		return errAborted
	}
	if err := unix.BindToDevice(fd, s.device); err != nil {
		return fmt.Errorf("bind to device %s: %w", s.device, err)
	}
	// The kernel binds to an interface index, not to a name. Remember which
	// one, and refuse the socket if the name already stands for another.
	bound, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX)
	if err != nil {
		return fmt.Errorf("read the bound interface: %w", err)
	}
	if err := s.stillNamed(bound); err != nil {
		return err
	}
	s.index = bound
	// Fail a connection whose data stays unacknowledged, or whose peer stops
	// answering keepalives, instead of retransmitting for many minutes.
	ms := int(s.userTimeout / time.Millisecond)
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, ms); err != nil {
		return fmt.Errorf("set TCP_USER_TIMEOUT: %w", err)
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("duplicate socket: %w", err)
	}
	s.closeLocked()
	s.fd = dup
	return nil
}

func (s *socket) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *socket) isAborted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aborted
}

func (s *socket) stillNamed(index int) error {
	current, err := s.lookup(s.device)
	if err != nil {
		return fmt.Errorf("device %s: %w", s.device, err)
	}
	if current != index {
		return fmt.Errorf("device %s was replaced: it is interface %d now, the socket is bound to %d", s.device, current, index)
	}
	return nil
}

// check reports whether the socket is still bound to the device of that name.
// A deleted index that another device takes over between two checks is used
// until the next one notices; that window is accepted.
func (s *socket) check() error {
	s.mu.Lock()
	index := s.index
	s.mu.Unlock()
	return s.stillNamed(index)
}

// abort wakes everything blocked on the connection and refuses later sockets.
// On a socket still short of connect(), which only a stop can catch, shutdown()
// reports ENOTCONN and connect() can still succeed, but the first write fails.
func (s *socket) abort() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aborted = true
	if s.fd >= 0 {
		unix.Shutdown(s.fd, unix.SHUT_RDWR)
	}
}

// interfaceIndex asks the kernel which interface a name stands for right now.
func interfaceIndex(name string) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	request, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, request); err != nil {
		return 0, err
	}
	return int(request.Uint32()), nil
}

func (s *socket) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *socket) closeLocked() {
	if s.fd >= 0 {
		unix.Close(s.fd)
		s.fd = -1
	}
}
