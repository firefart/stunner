package helper

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestConnectionReadAllMultipleSegments(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		_, _ = server.Write([]byte("header"))
		_, _ = server.Write([]byte("body"))
	}()
	data, err := ConnectionReadAll(t.Context(), client, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "headerbody" {
		t.Errorf("got %q", data)
	}
}

func TestConnectionReadAllTimeoutKeepsData(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() { _, _ = server.Write([]byte("partial")) }()
	data, err := ConnectionReadAll(t.Context(), client, 200*time.Millisecond)
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("expected ErrTimeout, got %v", err)
	}
	if string(data) != "partial" {
		t.Errorf("got %q", data)
	}
}

func TestConnectionWriteClosed(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	server.Close()
	defer client.Close()
	start := time.Now()
	err := ConnectionWrite(t.Context(), client, []byte("data"), 5*time.Second)
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("expected ErrClosedPipe, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("write errors must be returned immediately")
	}
}
