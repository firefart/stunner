package cmd

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/firefart/stunner/internal"
	"github.com/sirupsen/logrus"
)

func TestEncodeDNSName(t *testing.T) {
	t.Parallel()
	want := []byte("\x07example\x03com\x00")
	for _, name := range []string{"example.com", "example.com."} {
		got, err := encodeDNSName(name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
	for _, name := range []string{"", ".", "a..b", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 150)} {
		if _, err := encodeDNSName(name); err == nil {
			t.Errorf("expected an error for %q", name)
		}
	}
}

func TestBERLength(t *testing.T) {
	t.Parallel()
	for n, want := range map[int][]byte{127: {0x7f}, 128: {0x81, 0x80}, 256: {0x82, 0x01, 0x00}} {
		if got := berLength(n); !bytes.Equal(got, want) {
			t.Errorf("%d: got %02x", n, got)
		}
	}
}

// an error response without an ERROR-CODE attribute must not panic
func TestTransportErrorWithoutCode(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
			s := internal.BindingRequest()
			s.Header.MessageType = internal.MessageType{Class: internal.MsgTypeClassError, Method: internal.MsgTypeMethodAllocate}
			b, err := s.Serialize()
			if err != nil {
				return
			}
			if _, err := conn.Write(b); err != nil {
				return
			}
		}
	}()
	log := logrus.New()
	log.SetOutput(io.Discard)
	opts := BruteTransportOpts{TurnServer: listener.Addr().String(), Protocol: "tcp", Username: "u", Password: "p", Timeout: 5 * time.Second, Log: log}
	if err := testTransport(t.Context(), opts, internal.RequestedTransportUDP); err != nil {
		t.Fatal(err)
	}
}
