package socksimplementations

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	socks "github.com/firefart/gosocks"
	"github.com/firefart/stunner/internal"
	"github.com/sirupsen/logrus"
)

// fakeTurn is a minimal TURN TCP server. Data connections send a banner in the
// same segment as the ConnectionBind response and then echo all data.
type fakeTurn struct {
	listener net.Listener
	controls atomic.Int32 // open control connections
	open     bool         // no authentication required
}

func (f *fakeTurn) run() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeTurn) handle(conn net.Conn) {
	defer conn.Close()
	isControl := false
	defer func() {
		if isControl {
			f.controls.Add(-1)
		}
	}()
	for {
		header := make([]byte, 20)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(header[2:4]))
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		resp := &internal.Stun{Header: internal.Header{TransactionID: string(header[8:20])}}
		method := internal.MessageTypeMethod(header[1])
		resp.Header.MessageType = internal.MessageType{Class: internal.MsgTypeClassSuccess, Method: method}
		if method == internal.MsgTypeMethodAllocate && !isControl {
			isControl = true
			f.controls.Add(1)
			if !f.open {
				resp.Header.MessageType.Class = internal.MsgTypeClassError
				resp.Attributes = []internal.Attribute{{Type: internal.AttrRealm, Value: []byte("r")}, {Type: internal.AttrNonce, Value: []byte("n")}}
			}
		} else if hasUsername := bytes.Contains(body, []byte("testuser")); hasUsername == f.open {
			// credentials must be sent if and only if the server asked for them
			return
		}
		if method == internal.MsgTypeMethodConnect {
			resp.Attributes = []internal.Attribute{{Type: internal.AttrConnectionID, Value: []byte{0, 0, 0, 1}}}
		}
		raw, err := resp.Serialize()
		if err != nil {
			return
		}
		if method == internal.MsgTypeMethodConnectionBind {
			if _, err := conn.Write(append(raw, "banner"...)); err != nil {
				return
			}
			_, _ = io.Copy(conn, conn)
			return
		}
		if _, err := conn.Write(raw); err != nil {
			return
		}
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func readString(t *testing.T, conn net.Conn, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func waitControls(t *testing.T, f *fakeTurn, want int32) {
	t.Helper()
	for range 300 {
		if f.controls.Load() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %d open control connections, got %d", want, f.controls.Load())
}

func TestSocksConcurrentConnections(t *testing.T) {
	t.Parallel()
	for name, open := range map[string]bool{"authenticated": false, "open": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testSocks(t, open)
		})
	}
}

func testSocks(t *testing.T, open bool) {
	t.Helper()
	turn := &fakeTurn{listener: listen(t), open: open}
	defer turn.listener.Close()
	go turn.run()

	log := logrus.New()
	log.SetOutput(io.Discard)
	// get a free port for the proxy
	l := listen(t)
	addr := l.Addr().String()
	l.Close()
	p := socks.Proxy{
		ServerAddr: addr,
		Timeout:    20 * time.Second,
		Log:        log,
		Proxyhandler: &SocksTurnTCPHandler{
			Server: turn.listener.Addr().String(), TURNUsername: "testuser", TURNPassword: "p",
			Timeout: 20 * time.Second, DropNonPrivateRequests: true, Log: log,
		},
	}
	if err := p.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	dial := func(ip [4]byte) (net.Conn, byte) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			t.Fatal(err)
		}
		readString(t, conn, 2)
		if _, err := conn.Write([]byte{5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], 0, 80}); err != nil {
			t.Fatal(err)
		}
		return conn, readString(t, conn, 10)[1]
	}

	public, reply := dial([4]byte{8, 8, 8, 8})
	public.Close()
	if reply == 0 {
		t.Error("public IP was not dropped")
	}

	a, _ := dial([4]byte{10, 0, 0, 1})
	defer a.Close()
	b, _ := dial([4]byte{10, 0, 0, 2})
	defer b.Close()
	for _, conn := range []net.Conn{a, b} {
		if got := readString(t, conn, 6); got != "banner" {
			t.Errorf("expected banner, got %q", got)
		}
	}
	waitControls(t, turn, 2)

	// closing one connection must only close its own control connection
	a.Close()
	waitControls(t, turn, 1)
	if _, err := b.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := readString(t, b, 4); got != "ping" {
		t.Errorf("expected ping, got %q", got)
	}
	b.Close()
	waitControls(t, turn, 0)
}
