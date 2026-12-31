package internal

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/firefart/stunner/internal/helper"
	"github.com/pion/dtls/v2"
)

func Connect(ctx context.Context, protocol string, turnServer string, useTLS bool, timeout time.Duration) (net.Conn, error) {
	if !useTLS {
		// non TLS connection
		dialer := &net.Dialer{
			Timeout: timeout,
		}
		conn, err := dialer.DialContext(ctx, protocol, turnServer)
		if err != nil {
			return nil, fmt.Errorf("error on establishing a connection to the server: %w", err)
		}
		return conn, nil
	}

	// if we reach here we have a TLS connection
	switch protocol {
	case "tcp":
		tlsDialer := &tls.Dialer{
			NetDialer: &net.Dialer{
				Timeout: timeout,
			},
			Config: &tls.Config{
				InsecureSkipVerify: true, // nolint:gosec
			},
		}
		conn, err := tlsDialer.DialContext(ctx, protocol, turnServer)
		if err != nil {
			return nil, fmt.Errorf("error on establishing a TLS connection to the server: %w", err)
		}
		return conn, nil
	case "udp":
		dialer := &net.Dialer{
			Timeout: timeout,
		}
		conn, err := dialer.DialContext(ctx, protocol, turnServer)
		if err != nil {
			return nil, fmt.Errorf("error on establishing a connection to the server: %w", err)
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		dtlsConn, err := dtls.ClientWithContext(ctx, conn, &dtls.Config{
			InsecureSkipVerify: true,
		})
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("error on establishing a DTLS connection to the server: %w", err)
		}
		return dtlsConn, nil
	default:
		return nil, fmt.Errorf("invalid protocol %s", protocol)
	}
}

// send serializes a STUN object and sends it on the provided connection
func (s *Stun) send(ctx context.Context, conn net.Conn, timeout time.Duration) error {
	data, err := s.Serialize()
	if err != nil {
		return fmt.Errorf("Serialize: %w", err)
	}
	if err := helper.ConnectionWrite(ctx, conn, data, timeout); err != nil {
		return fmt.Errorf("ConnectionWrite: %w", err)
	}

	return nil
}

// SendAndReceive sends a TURN request on a connection and gets a response
func (s *Stun) SendAndReceive(ctx context.Context, logger DebugLogger, conn net.Conn, timeout time.Duration) (*Stun, error) {
	logger.Debugf("Sending\n%s", s.String())
	err := s.send(ctx, conn, timeout)
	if err != nil {
		return nil, fmt.Errorf("SendAndReceive: %w", err)
	}

	deadline := time.Now().Add(timeout)
	for {
		data, err := readMessage(ctx, conn, time.Until(deadline))
		if err != nil {
			return nil, fmt.Errorf("SendAndReceive: %w", err)
		}
		resp, err := fromBytes(data)
		if err != nil {
			return nil, fmt.Errorf("fromBytes: %w", err)
		}
		logger.Debugf("Received\n%s", resp.String())
		// The server can also send messages on its own, for example ICE agents
		// start their own connectivity checks. These are never our response.
		if resp.Header.MessageType.Class == MsgTypeClassSuccess || resp.Header.MessageType.Class == MsgTypeClassError {
			return resp, nil
		}
	}
}

// readMessage reads the raw bytes of a single STUN message
func readMessage(ctx context.Context, conn net.Conn, timeout time.Duration) ([]byte, error) {
	if helper.IsDatagram(conn) {
		data, err := helper.ConnectionReadDatagram(ctx, conn, timeout)
		if err != nil {
			return nil, fmt.Errorf("ConnectionReadDatagram: %w", err)
		}
		if err := validateHeader(data); err != nil {
			return nil, err
		}
		// ignore trailing data after the message
		size := headerSize + int(parseHeader(data).MessageLength)
		return data[:min(size, len(data))], nil
	}

	// Only read the message itself and leave additional data on the connection
	// for later read operations. For example the relayed data can directly
	// follow a ConnectionBind response.
	header, err := helper.ConnectionReadFull(ctx, conn, headerSize, timeout)
	if err != nil {
		return nil, fmt.Errorf("ConnectionRead Header: %w", err)
	}
	// check before trusting the length, the server might not speak STUN at all
	if err := validateHeader(header); err != nil {
		return nil, err
	}
	body, err := helper.ConnectionReadFull(ctx, conn, int(parseHeader(header).MessageLength), timeout)
	if err != nil {
		return nil, fmt.Errorf("ConnectionRead: %w", err)
	}
	return slices.Concat(header, body), nil
}

// ReadChannelData reads a single raw ChannelData message including its padding
func ReadChannelData(ctx context.Context, conn net.Conn, timeout time.Duration) ([]byte, error) {
	if helper.IsDatagram(conn) {
		return helper.ConnectionReadDatagram(ctx, conn, timeout)
	}

	header, err := helper.ConnectionReadFull(ctx, conn, channelDataHeaderSize, timeout)
	if err != nil {
		return nil, err
	}
	// RFC 5766 §11.5: ChannelData is always padded to 4 bytes on stream transports
	size := (int(binary.BigEndian.Uint16(header[2:4])) + 3) &^ 3
	body, err := helper.ConnectionReadFull(ctx, conn, size, timeout)
	if err != nil {
		return nil, err
	}
	return slices.Concat(header, body), nil
}
