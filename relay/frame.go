// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/binary"
	"fmt"
	"io"
)

// The udp2tcp framing: a two byte big endian length, then the datagram.

// maxUDPPayload is the largest datagram UDP over IPv4 can carry.
const maxUDPPayload = 65507

// appendFrame appends the frame for p, which must not exceed maxUDPPayload.
func appendFrame(dst, p []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(p)))
	return append(dst, p...)
}

// readFrame reads one datagram into buf. A length that no datagram can have
// means the stream is unusable, and nothing more is read.
func readFrame(r io.Reader, buf []byte) (int, error) {
	if _, err := io.ReadFull(r, buf[:2]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(buf))
	if n == 0 || n > maxUDPPayload || n > len(buf) {
		return 0, fmt.Errorf("frame length %d is not a datagram size", n)
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	return n, nil
}
