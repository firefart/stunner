package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

var ErrTimeout = errors.New("timeout occurred. you can try to increase the timeout if the server responds too slowly")

const (
	// maxDatagramSize is the maximum size of a single UDP datagram
	maxDatagramSize = 65535
	// maxReadAllSize limits the data ConnectionReadAll keeps in memory
	maxReadAllSize = 1024 * 1024
)

// IsDatagram returns true if the connection preserves message boundaries (UDP and DTLS)
func IsDatagram(conn net.Conn) bool {
	addr := conn.LocalAddr()
	return addr != nil && strings.HasPrefix(addr.Network(), "udp")
}

// ConnectionReadAll reads from a stream connection until the remote closes it,
// the timeout is reached or 1 MiB was read. Data received before an error is
// returned together with the error so the caller can still use it.
func ConnectionReadAll(ctx context.Context, conn net.Conn, timeout time.Duration) ([]byte, error) {
	if err := prepareRead(ctx, conn, timeout); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxReadAllSize))
	return data, convertTimeout(err)
}

// ConnectionReadFull reads exactly size bytes from a stream connection. It never
// consumes more than that so following data can be read by later calls.
func ConnectionReadFull(ctx context.Context, conn net.Conn, size int, timeout time.Duration) ([]byte, error) {
	if err := prepareRead(ctx, conn, timeout); err != nil {
		return nil, err
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, convertTimeout(err)
	}
	return buf, nil
}

// ConnectionReadDatagram reads a single datagram from a UDP or DTLS connection
func ConnectionReadDatagram(ctx context.Context, conn net.Conn, timeout time.Duration) ([]byte, error) {
	if err := prepareRead(ctx, conn, timeout); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDatagramSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, convertTimeout(err)
	}
	return buf[:n], nil
}

// ConnectionWrite makes sure to write all data to a connection
func ConnectionWrite(ctx context.Context, conn net.Conn, data []byte, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// need this otherwise the write call is blocking forever
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("could not set write deadline: %w", err)
	}
	// net.Conn.Write always returns an error on short writes
	_, err := conn.Write(data)
	return convertTimeout(err)
}

func prepareRead(ctx context.Context, conn net.Conn, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// need this otherwise the read call is blocking forever
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("could not set read deadline: %w", err)
	}
	return nil
}

func convertTimeout(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrTimeout
	}
	return err
}
