package socksimplementations

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	socks "github.com/firefart/gosocks"
	"github.com/firefart/stunner/internal"
	"github.com/firefart/stunner/internal/helper"

	"github.com/sirupsen/logrus"
)

// SocksTurnTCPHandler is the implementation of a TCP TURN server
type SocksTurnTCPHandler struct {
	TURNUsername           string
	TURNPassword           string
	Server                 string
	Timeout                time.Duration
	UseTLS                 bool
	DropNonPrivateRequests bool
	Log                    *logrus.Logger
}

// session holds the state of a single proxied connection
type session struct {
	controlConnection net.Conn
	realm             string
	nonce             string
}

type sessionKey struct{}

// Init connects to the STUN server, sets the connection up and returns the data connections
func (s *SocksTurnTCPHandler) Init(ctx context.Context, request socks.Request) (context.Context, io.ReadWriteCloser, *socks.Error) {
	var target netip.Addr
	var err error
	switch request.AddressType {
	case socks.RequestAddressTypeIPv4, socks.RequestAddressTypeIPv6:
		tmp, ok := netip.AddrFromSlice(request.DestinationAddress)
		if !ok {
			return ctx, nil, socks.NewError(socks.RequestReplyAddressTypeNotSupported, fmt.Errorf("%02x is no ip address", request.DestinationAddress))
		}
		target = tmp
	case socks.RequestAddressTypeDomainname:
		// check if the input is an ip adress
		if ip, err := netip.ParseAddr(string(request.DestinationAddress)); err == nil {
			target = ip
		} else {
			// input is a hostname
			names, err := helper.ResolveName(ctx, string(request.DestinationAddress))
			if err != nil {
				return ctx, nil, socks.NewError(socks.RequestReplyHostUnreachable, err)
			}
			if len(names) == 0 {
				return ctx, nil, socks.NewError(socks.RequestReplyHostUnreachable, fmt.Errorf("%s could not be resolved", string(request.DestinationAddress)))
			}
			target = names[0]
		}
	default:
		return ctx, nil, socks.NewError(socks.RequestReplyAddressTypeNotSupported, fmt.Errorf("AddressType %#x not implemented", request.AddressType))
	}

	// use the IPv4 address for IPv4-mapped IPv6 addresses
	target = target.Unmap()

	if s.DropNonPrivateRequests && !helper.IsPrivateIP(target) {
		s.Log.Debugf("dropping non private connection to %s:%d", target.String(), request.DestinationPort)
		return ctx, nil, socks.NewError(socks.RequestReplyHostUnreachable, fmt.Errorf("dropping non private connection to %s:%d", target.String(), request.DestinationPort))
	}

	realm, nonce, controlConnection, dataConnection, err := internal.SetupTurnTCPConnection(ctx, s.Log, s.Server, s.UseTLS, s.Timeout, target, request.DestinationPort, s.TURNUsername, s.TURNPassword)
	if err != nil {
		return ctx, nil, socks.NewError(socks.RequestReplyHostUnreachable, err)
	}

	// The handler is shared between all proxied connections, so the state of a
	// single connection is passed via the context.
	return context.WithValue(ctx, sessionKey{}, &session{
		// we need to keep this connection open
		controlConnection: controlConnection,
		realm:             realm,
		nonce:             nonce,
	}), dataConnection, nil
}

// Refresh is used to refresh an active connection every 5 minutes
func (s *SocksTurnTCPHandler) Refresh(ctx context.Context) {
	sess, ok := ctx.Value(sessionKey{}).(*session)
	if !ok {
		return
	}
	tick := time.NewTicker(5 * time.Minute) // default timeout on coturn is 600 seconds (10 minutes)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.Log.Debug("[socks] refreshing connection")
			if err := s.refresh(ctx, sess); err != nil {
				// the control connection is closed when the proxied connection ends
				if ctx.Err() == nil {
					s.Log.Errorf("[socks] could not refresh connection: %v", err)
				}
				return
			}
		}
	}
}

func (s *SocksTurnTCPHandler) refresh(ctx context.Context, sess *session) error {
	request := internal.RefreshRequest(s.TURNUsername, s.TURNPassword, sess.nonce, sess.realm)
	response, err := request.SendAndReceive(ctx, s.Log, sess.controlConnection, s.Timeout)
	if err != nil {
		return err
	}
	if response.Header.MessageType.Class != internal.MsgTypeClassError {
		return nil
	}

	// should happen on a stale nonce, so retry with the new one
	nonce := response.GetAttribute(internal.AttrNonce).Value
	if len(nonce) == 0 {
		return errors.New(response.GetErrorString())
	}
	sess.nonce = string(nonce)
	if realm := response.GetAttribute(internal.AttrRealm).Value; len(realm) > 0 {
		sess.realm = string(realm)
	}
	request = internal.RefreshRequest(s.TURNUsername, s.TURNPassword, sess.nonce, sess.realm)
	response, err = request.SendAndReceive(ctx, s.Log, sess.controlConnection, s.Timeout)
	if err != nil {
		return err
	}
	if response.Header.MessageType.Class == internal.MsgTypeClassError {
		return errors.New(response.GetErrorString())
	}
	return nil
}

// copyHandler returns the default handler which copies data until EOF or until
// there was no traffic for the duration of the timeout
func (s *SocksTurnTCPHandler) copyHandler() socks.DefaultHandler {
	return socks.DefaultHandler{Timeout: s.Timeout, Log: s.Log}
}

// ReadFromClient is used to copy data
func (s *SocksTurnTCPHandler) ReadFromClient(ctx context.Context, client io.ReadCloser, remote io.WriteCloser) error {
	return s.copyHandler().ReadFromClient(ctx, client, remote)
}

// ReadFromRemote is used to copy data
func (s *SocksTurnTCPHandler) ReadFromRemote(ctx context.Context, remote io.ReadCloser, client io.WriteCloser) error {
	return s.copyHandler().ReadFromRemote(ctx, remote, client)
}

// Close closes the control connection that belongs to the context
func (s *SocksTurnTCPHandler) Close(ctx context.Context) error {
	if sess, ok := ctx.Value(sessionKey{}).(*session); ok {
		return sess.controlConnection.Close()
	}
	return nil
}
