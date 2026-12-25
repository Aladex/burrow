// SPDX-License-Identifier: GPL-3.0-or-later

package main

// link is one connection to the server. It is used once: after an error or
// Abort it is closed and thrown away.
type link interface {
	// Send writes one datagram. The first call establishes the connection.
	// The link may keep a reference to the slice, so it must not be reused.
	Send(datagram []byte) error
	// Receive blocks for the next datagram. It may be called, from a single
	// goroutine, only after the first Send has succeeded.
	Receive(buf []byte) (int, error)
	// Check reports why an established link should be given up although
	// neither Send nor Receive has failed.
	Check() error
	// Abort makes blocked and later Send and Receive calls fail. A connection
	// that is still being set up may complete, but carries no datagram. It is
	// safe to call from any goroutine.
	Abort()
	// Close releases the link, after Send and Receive have returned.
	Close()
}
