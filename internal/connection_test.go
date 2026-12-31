package internal

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type nopLogger struct{}

func (nopLogger) Debug(...any)          {}
func (nopLogger) Debugf(string, ...any) {}

// serve answers a single request with the given chunks and closes the connection
func serve(conn net.Conn, chunks ...[]byte) {
	defer conn.Close()
	if _, err := io.ReadFull(conn, make([]byte, headerSize)); err != nil {
		return
	}
	for _, c := range chunks {
		if _, err := conn.Write(c); err != nil {
			return
		}
	}
}

func testResponse(t *testing.T, value []byte) []byte {
	t.Helper()
	s := newStun()
	s.Header.MessageType = MessageType{Class: MsgTypeClassSuccess, Method: MsgTypeMethodBinding}
	s.Attributes = []Attribute{{Type: AttrSoftware, Value: value}}
	b, err := s.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSendAndReceiveSplitAndTrailingData(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	value := bytes.Repeat([]byte("a"), 1500)
	raw := testResponse(t, value)
	// split inside of the header and the body, with relayed data following
	go serve(server, raw[:10], raw[10:700], append(bytes.Clone(raw[700:]), "SSH-2.0"...))

	resp, err := BindingRequest().SendAndReceive(t.Context(), nopLogger{}, client, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resp.GetAttribute(AttrSoftware).Value, value) {
		t.Error("attribute was not read completely")
	}
	rest, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "SSH-2.0" {
		t.Errorf("data after the message was lost, got %q", rest)
	}
}

func TestSendAndReceiveShortHeader(t *testing.T) {
	t.Parallel()
	for _, chunk := range [][]byte{nil, {0x01, 0x01, 0x00}} {
		client, server := net.Pipe()
		go serve(server, chunk)
		// must not panic
		if _, err := BindingRequest().SendAndReceive(t.Context(), nopLogger{}, client, 5*time.Second); err == nil {
			t.Error("expected an error")
		}
		client.Close()
	}
}

func TestReadChannelDataStream(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = server.Write([]byte{0x40, 0x01, 0x00})
		_, _ = server.Write([]byte{0x03, 'a', 'b', 'c', 0x00, 0x40})
	}()
	raw, err := ReadChannelData(t.Context(), client, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := ExtractChannelData(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "abc" {
		t.Errorf("got %q", data)
	}
}

func TestMessageTypeRoundtrip(t *testing.T) {
	t.Parallel()
	for method := range MessageTypeMethod(0x1000) {
		for class := range MessageTypeClass(4) {
			want := MessageType{Class: class, Method: method}
			if got := parseSTUNMessageType(want.Serialize()); got != want {
				t.Fatalf("expected %+v, got %+v", want, got)
			}
		}
	}
}

func TestSendAndReceiveSkipsServerRequests(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	request, err := BindingRequest().Serialize()
	if err != nil {
		t.Fatal(err)
	}
	go serve(server, request, testResponse(t, []byte("test")))
	resp, err := BindingRequest().SendAndReceive(t.Context(), nopLogger{}, client, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.MessageType.Class != MsgTypeClassSuccess {
		t.Errorf("expected the response, got class %d", resp.Header.MessageType.Class)
	}
}

func TestAllocateAuthRequired(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	s := newStun()
	s.Header.MessageType = MessageType{Class: MsgTypeClassError, Method: MsgTypeMethodAllocate}
	s.Attributes = []Attribute{{Type: AttrRealm, Value: []byte("r")}, {Type: AttrNonce, Value: []byte("n")}}
	raw, err := s.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer server.Close()
		// allocate request with REQUESTED-TRANSPORT
		if _, err := io.ReadFull(server, make([]byte, headerSize+8)); err == nil {
			_, _ = server.Write(raw)
		}
	}()
	_, _, err = Allocate(t.Context(), nopLogger{}, client, 5*time.Second, RequestedTransportUDP, AllocateProtocolIgnore, "", "")
	if !errors.Is(err, ErrAuthRequired) {
		t.Errorf("expected ErrAuthRequired, got %v", err)
	}
}
