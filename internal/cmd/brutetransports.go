package cmd

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/firefart/stunner/internal"
	"github.com/sirupsen/logrus"
)

type BruteTransportOpts struct {
	TurnServer string
	Protocol   string
	Username   string
	Password   string // nolint:gosec
	UseTLS     bool
	Timeout    time.Duration
	Log        *logrus.Logger
}

func (opts BruteTransportOpts) Validate() error {
	if opts.TurnServer == "" {
		return errors.New("need a valid turnserver")
	}
	if !strings.Contains(opts.TurnServer, ":") {
		return errors.New("turnserver needs a port")
	}
	if opts.Protocol != "tcp" && opts.Protocol != "udp" {
		return errors.New("protocol needs to be either tcp or udp")
	}
	if err := validateCredentials(opts.Username, opts.Password); err != nil {
		return err
	}
	if opts.Log == nil {
		return errors.New("please supply a valid logger")
	}

	return nil
}

func BruteTransports(ctx context.Context, opts BruteTransportOpts) error {
	if err := opts.Validate(); err != nil {
		return err
	}

	for i := range 256 {
		if err := testTransport(ctx, opts, internal.RequestedTransport(uint32(i))); err != nil { // nolint:gosec
			return err
		}
	}
	return nil
}

func testTransport(ctx context.Context, opts BruteTransportOpts, x internal.RequestedTransport) error {
	conn, err := internal.Connect(ctx, opts.Protocol, opts.TurnServer, opts.UseTLS, opts.Timeout)
	if err != nil {
		return err
	}
	defer conn.Close()

	_, _, err = internal.Allocate(ctx, opts.Log, conn, opts.Timeout, x, internal.AllocateProtocolIgnore, opts.Username, opts.Password)
	var respErr *internal.ResponseError
	if errors.As(err, &respErr) {
		// transport is not supported
		opts.Log.Errorf("%d %s", x, respErr.Message)
		return nil
	}
	if err != nil {
		return err
	}

	// valid transport found
	switch x {
	case internal.RequestedTransportTCP:
		opts.Log.Infof("Found supported protocol %d which is TCP and a default protocol", x)
	case internal.RequestedTransportUDP:
		opts.Log.Infof("Found supported protocol %d which is UDP and a default protocol", x)
	default:
		opts.Log.Infof("Found non standard protocol %d", x)
	}
	return nil
}
