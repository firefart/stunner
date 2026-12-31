package internal

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// ErrAuthRequired is returned if the server requests authentication but no credentials were supplied
var ErrAuthRequired = errors.New("server requires authentication, please supply a username and password")

// ResponseError is returned if the server answered with an error response
type ResponseError struct {
	Method  MessageTypeMethod
	Message string
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("error on %s response: %s", MessageTypeMethodString(e.Method), e.Message)
}

// Allocate requests an allocation on the connection. The first request is always
// sent without authentication. If the server accepts it, realm and nonce are
// empty and all following requests on this allocation are also sent without
// authentication. Otherwise the request is repeated with the credentials.
func Allocate(ctx context.Context, logger DebugLogger, conn net.Conn, timeout time.Duration, transport RequestedTransport, addressFamily AllocateProtocol, username, password string) (string, string, error) {
	response, err := AllocateRequest(transport, addressFamily).SendAndReceive(ctx, logger, conn, timeout)
	if err != nil {
		return "", "", fmt.Errorf("error on sending AllocateRequest: %w", err)
	}
	if response.Header.MessageType.Class == MsgTypeClassSuccess {
		logger.Debug("server does not require authentication")
		return "", "", nil
	}

	realm := string(response.GetAttribute(AttrRealm).Value)
	nonce := string(response.GetAttribute(AttrNonce).Value)
	if realm == "" && nonce == "" {
		// no authentication challenge, so the request itself was rejected
		return "", "", &ResponseError{Method: MsgTypeMethodAllocate, Message: response.GetErrorString()}
	}
	if username == "" {
		return "", "", ErrAuthRequired
	}

	response, err = AllocateRequestAuth(username, password, nonce, realm, transport, addressFamily).SendAndReceive(ctx, logger, conn, timeout)
	if err != nil {
		return "", "", fmt.Errorf("error on sending AllocateRequest Auth: %w", err)
	}
	if response.Header.MessageType.Class != MsgTypeClassSuccess {
		return "", "", &ResponseError{Method: MsgTypeMethodAllocate, Message: response.GetErrorString()}
	}
	return realm, nonce, nil
}
