package internal

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

type keepAlive interface {
	SetKeepAlive(keepalive bool) error
}

// SetupTurnTCPConnection executes the following:
//
//	Allocate Unauth (to get realm and nonce)
//	Allocate Auth (only if the server requires authentication)
//	Connect
//	Opens Data Connection
//	ConnectionBind
//
// it returns the controlConnection, the dataConnection and an error
func SetupTurnTCPConnection(ctx context.Context, logger DebugLogger, turnServer string, useTLS bool, timeout time.Duration, targetHost netip.Addr, targetPort uint16, username, password string) (string, string, net.Conn, net.Conn, error) {
	// protocol needs to be tcp
	controlConnection, err := Connect(ctx, "tcp", turnServer, useTLS, timeout)
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("error on establishing control connection: %w", err)
	}

	if x, ok := controlConnection.(keepAlive); ok {
		logger.Debug("controlconnection: set keepalive to true")
		if err := x.SetKeepAlive(true); err != nil {
			logger.Debugf("could not enable keepalive: %v", err)
		}
	}

	logger.Debugf("opened turn tcp control connection from %s to %s", controlConnection.LocalAddr().String(), controlConnection.RemoteAddr().String())

	addressFamily := AllocateProtocolIgnore
	if targetHost.Is6() {
		addressFamily = AllocateProtocolIPv6
	}

	realm, nonce, err := Allocate(ctx, logger, controlConnection, timeout, RequestedTransportTCP, addressFamily, username, password)
	if err != nil {
		controlConnection.Close()
		return "", "", nil, nil, err
	}

	connectRequest, err := ConnectRequestAuth(username, password, nonce, realm, targetHost, targetPort)
	if err != nil {
		controlConnection.Close()
		return "", "", nil, nil, fmt.Errorf("error on generating Connect request: %w", err)
	}
	connectResponse, err := connectRequest.SendAndReceive(ctx, logger, controlConnection, timeout)
	if err != nil {
		controlConnection.Close()
		return "", "", nil, nil, fmt.Errorf("error on sending Connect request: %w", err)
	}
	if connectResponse.Header.MessageType.Class == MsgTypeClassError {
		controlConnection.Close()
		return "", "", nil, nil, fmt.Errorf("error on Connect response: %s", connectResponse.GetErrorString())
	}

	// RFC 6062 §6.2.1: CONNECTION-ID is a 32-bit unsigned integer (exactly 4 bytes).
	connectionID := connectResponse.GetAttribute(AttrConnectionID).Value
	if len(connectionID) != 4 {
		controlConnection.Close()
		return "", "", nil, nil, fmt.Errorf("Connect response missing or invalid CONNECTION-ID: got %d bytes", len(connectionID))
	}

	dataConnection, err := Connect(ctx, "tcp", turnServer, useTLS, timeout)
	if err != nil {
		controlConnection.Close()
		return "", "", nil, nil, fmt.Errorf("error on establishing data connection: %w", err)
	}

	if x, ok := dataConnection.(keepAlive); ok {
		logger.Debug("dataconnection: set keepalive to true")
		if err := x.SetKeepAlive(true); err != nil {
			logger.Debugf("could not enable keepalive: %v", err)
		}
	}

	logger.Debugf("opened turn tcp data connection from %s to %s", dataConnection.LocalAddr().String(), dataConnection.RemoteAddr().String())

	connectionBindRequest := ConnectionBindRequest(connectionID, username, password, nonce, realm)
	connectionBindResponse, err := connectionBindRequest.SendAndReceive(ctx, logger, dataConnection, timeout)
	if err != nil {
		controlConnection.Close()
		dataConnection.Close()
		return "", "", nil, nil, fmt.Errorf("error on sending ConnectionBind request: %w", err)
	}
	if connectionBindResponse.Header.MessageType.Class == MsgTypeClassError {
		controlConnection.Close()
		dataConnection.Close()
		return "", "", nil, nil, fmt.Errorf("error on ConnectionBind response: %s", connectionBindResponse.GetErrorString())
	}

	return realm, nonce, controlConnection, dataConnection, nil
}
