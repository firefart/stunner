package internal

import (
	"fmt"

	"github.com/firefart/stunner/internal/helper"
)

// BindingRequest returns a request for the BINDING method
func BindingRequest() *Stun {
	s := newStun()
	s.Header.MessageType = MessageType{
		Class:  MsgTypeClassRequest,
		Method: MsgTypeMethodBinding,
	}

	return s
}

// ICEBindingRequest returns a BINDING request that is a valid ICE connectivity
// check (RFC 8445 §7.2.2). The username is in the format remoteUfrag:localUfrag
// and the password is the one of the remote side.
func ICEBindingRequest(username, password string) (*Stun, error) {
	tieBreaker, err := helper.RandomBytes(8)
	if err != nil {
		return nil, fmt.Errorf("could not generate ICE tie breaker: %w", err)
	}

	s := BindingRequest()
	s.Username = username
	s.Password = password
	s.ShortTermAuth = true
	s.Fingerprint = true
	s.Attributes = []Attribute{
		{
			Type:  AttrUsername,
			Value: []byte(username),
		}, {
			Type: AttrPriority,
			// peer reflexive candidate (type preference 110), component 1
			Value: helper.PutUint32(110<<24 | 65535<<8 | 255),
		}, {
			Type:  AttrICEControlling,
			Value: tieBreaker,
		},
	}
	return s, nil
}
