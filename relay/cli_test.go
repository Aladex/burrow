// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary doubles as the program, to observe exit codes and signals.
const runAsProgram = "BURROW_RELAY_RUN_AS_PROGRAM"

func TestMain(m *testing.M) {
	if os.Getenv(runAsProgram) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func program(args ...string) (*exec.Cmd, *bytes.Buffer) {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), runAsProgram+"=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	return cmd, &stderr
}

func goodArgs() map[string]string {
	return map[string]string{"mode": "udp2tcp", "listen": "127.0.0.1:51999", "remote": "192.0.2.7:443", "device": "wan"}
}

func flags(m map[string]string) []string {
	var args []string
	for _, name := range []string{"mode", "listen", "remote", "device"} {
		if v, ok := m[name]; ok {
			args = append(args, "-"+name, v)
		}
	}
	return args
}

func TestLongestDeviceNameAccepted(t *testing.T) {
	m := goodArgs()
	m["device"] = "fifteen-letters"
	if len(m["device"]) != 15 {
		t.Fatal("the name must be as long as Linux allows")
	}
	if got, err := parseArgs(flags(m)); err != nil || got.device != m["device"] {
		t.Fatalf("got %q, err %v", got.device, err)
	}
}

func TestArgumentsAccepted(t *testing.T) {
	for _, mode := range allModes {
		m := goodArgs()
		m["mode"] = mode
		got, err := parseArgs(flags(m))
		want := config{mode: mode, listen: netip.MustParseAddrPort("127.0.0.1:51999"), remote: netip.MustParseAddrPort("192.0.2.7:443"), device: "wan"}
		if err != nil || got != want {
			t.Errorf("%s: got %+v, err %v", mode, got, err)
		}
	}
}

func TestArgumentsRejected(t *testing.T) {
	cases := map[string][]string{
		"nothing":        nil,
		"help":           {"-h"},
		"unknown flag":   append(flags(goodArgs()), "-verbose"),
		"extra argument": append(flags(goodArgs()), "extra"),
	}
	for _, name := range []string{"mode", "listen", "remote", "device"} {
		m := goodArgs()
		delete(m, name)
		cases["no "+name] = flags(m)
	}
	for name, v := range map[string][]string{
		"mode":   {"udp", "tls", ""},
		"listen": {"0.0.0.0:51999", "192.0.2.1:51999", "[::1]:51999", "localhost:51999", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", ":51999"},
		"remote": {"vpn.example.net:443", "[2001:db8::1]:443", "[::ffff:192.0.2.7]:443", "192.0.2.7", "192.0.2.7:0", "0.0.0.0:443"},
		"device": {"", "sixteen-letters!", "a/b", "a b"},
	} {
		for _, value := range v {
			m := goodArgs()
			m[name] = value
			cases["-"+name+" "+value] = flags(m)
		}
	}
	for name, args := range cases {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func expectUsageError(t *testing.T, args []string, mention string) {
	t.Helper()
	cmd, stderr := program(args...)
	err := cmd.Start()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(patience):
		cmd.Process.Kill()
		<-done
		t.Fatalf("%q: did not exit", args)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("%q: exit %v, want code 2", args, err)
	}
	line := stderr.String()
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") || !strings.Contains(line, mention) {
		t.Fatalf("%q: stderr %q, want one line mentioning %q", args, line, mention)
	}
}

func TestExitCodeTwo(t *testing.T) {
	expectUsageError(t, nil, "-mode")
	expectUsageError(t, []string{"-h"}, "usage")
	expectUsageError(t, []string{"-bogus"}, "bogus")

	busy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	m := goodArgs()
	m["listen"] = busy.LocalAddr().String()
	expectUsageError(t, flags(m), "address already in use")
}

func TestSignalExitsZero(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			s := startServer(t, "udp2tcp")
			free, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			listen := free.LocalAddr().(*net.UDPAddr)
			free.Close()

			cmd, stderr := program("-mode", "udp2tcp", "-listen", listen.String(), "-remote", s.addr.String(), "-device", "lo")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Process.Kill()
			conn, err := net.DialUDP("udp4", nil, listen)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			sc := reestablish(t, client{UDPConn: conn}, s, []byte("payload-that-must-not-be-logged"))

			cmd.Process.Signal(sig)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("exit %v, stderr %q", err, stderr)
				}
			case <-time.After(patience):
				t.Fatal("did not exit")
			}
			sc.waitEnd(t, patience)
			if strings.Contains(stderr.String(), "payload-that") {
				t.Fatalf("packet contents in the log: %q", stderr)
			}
		})
	}
}
