package ldap

import (
	"errors"
	"net"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// A SASLBinder is a Binder that also answers SASL binds (RFC 4511 4.2).
//
// It is a separate, optional interface so that a Binder written before this
// existed keeps compiling and keeps refusing SASL, which is what it did.
//
// A SASL bind is not a simple bind with a different spelling. Three things
// differ, and all three are why Bind's signature cannot carry it:
//
//   - The credentials are an OCTET STRING, not a password. GSSAPI's are a
//     Kerberos token and OAUTHBEARER's are a length-prefixed key/value blob;
//     neither survives a round trip through a Go string unharmed.
//
//   - Most mechanisms take more than one round trip. The server answers
//     LDAPResultSaslBindInProgress with a challenge in serverSaslCreds, and
//     the client sends another bind request on the same connection.
//
//   - The name field is not the person. RFC 4513 5.2.1: in a SASL bind the
//     name field is ignored, and the identity is whatever the mechanism
//     establishes -- so the mechanism is the only thing that knows which DN
//     the connection is now bound as.
type SASLBinder interface {
	Binder
	// BindSASL answers one step of a SASL exchange.
	//
	// mechanism is what the client asked for ("GSSAPI", "OAUTHBEARER", ...);
	// a server that does not implement it returns
	// LDAPResultAuthMethodNotSupported. credentials is the SaslCredentials
	// credentials field, absent as a nil slice -- which is different from an
	// empty one, because several mechanisms use a zero-length response as a
	// message in its own right.
	BindSASL(bindDN, mechanism string, credentials []byte, conn net.Conn) (SASLBindResult, error)
}

// SASLBindResult is what one step of a SASL bind decided.
type SASLBindResult struct {
	// Code is the result for this step: LDAPResultSuccess when the exchange
	// finished and proved somebody, LDAPResultSaslBindInProgress when the
	// server has a challenge and expects the client to answer it, or a
	// failure.
	Code LDAPResultCode

	// ServerCreds is the serverSaslCreds field of the response, sent whenever
	// it is non-nil INCLUDING when it is empty: RFC 4511 4.2.2 gives a
	// zero-length OCTET STRING and an absent field different meanings, and
	// mechanisms rely on the distinction.
	ServerCreds []byte

	// BoundDN is who the exchange proved, and is read only when Code is
	// LDAPResultSuccess. It is required there: the name field of a SASL bind
	// request is ignored (RFC 4513 5.2.1), so leaving this empty binds the
	// connection as anonymous -- which is a legitimate thing for a mechanism
	// to decide, and never an accident the server can spot.
	BoundDN string
}

// saslCredentials is the SaslCredentials SEQUENCE of a bind request.
func saslCredentials(auth *ber.Packet) (mechanism string, credentials []byte, err error) {
	if len(auth.Children) < 1 {
		return "", nil, errors.New("ldap: SASL credentials with no mechanism")
	}
	mechanism, ok := auth.Children[0].Value.(string)
	if !ok {
		return "", nil, errors.New("ldap: SASL mechanism is not a string")
	}
	// credentials is OPTIONAL. Absent is nil; present and empty is an empty
	// non-nil slice, and the two are not the same answer.
	if len(auth.Children) > 1 {
		credentials = append([]byte{}, auth.Children[1].ByteValue...)
	}
	return mechanism, credentials, nil
}

// SASLBind sends one step of a SASL bind and returns what the server said.
//
// It is one step on purpose. A mechanism that needs several round trips calls
// it again with the answer to the challenge, and only the mechanism knows how
// many that is -- a client helper that looped here would have to understand
// every mechanism to know when to stop.
//
// The result code is returned even when it is a failure, because
// LDAPResultSaslBindInProgress is not an error and a caller that only looked
// at err would treat the challenge as one.
func (l *Conn) SASLBind(bindDN, mechanism string, credentials []byte) (LDAPResultCode, []byte, error) {
	messageID := l.nextMessageID()

	packet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Request")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "MessageID"))
	bindRequest := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	bindRequest.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	bindRequest.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, bindDN, "User Name"))
	auth := ber.Encode(ber.ClassContext, ber.TypeConstructed, LDAPBindAuthSASL, nil, "SASL Credentials")
	auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, mechanism, "Mechanism"))
	if credentials != nil {
		auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(credentials), "Credentials"))
	}
	bindRequest.AppendChild(auth)
	packet.AppendChild(bindRequest)

	if l.Debug {
		ber.PrintPacket(packet)
	}

	channel, err := l.sendMessage(packet)
	if err != nil {
		return LDAPResultOther, nil, err
	}
	if channel == nil {
		return LDAPResultOther, nil, NewError(ErrorNetwork, errors.New("ldap: could not send message"))
	}
	defer l.finishMessage(messageID)

	packet = <-channel
	if packet == nil {
		return LDAPResultOther, nil, NewError(ErrorNetwork, errors.New("ldap: could not retrieve response"))
	}
	if l.Debug {
		if err := addLDAPDescriptions(packet); err != nil {
			return LDAPResultOther, nil, err
		}
		ber.PrintPacket(packet)
	}

	code, description := getLDAPResultCode(packet)
	serverCreds := serverSASLCreds(packet)
	switch LDAPResultCode(code) {
	case LDAPResultSuccess, LDAPResultSaslBindInProgress:
		return LDAPResultCode(code), serverCreds, nil
	}
	return LDAPResultCode(code), serverCreds, NewError(code, errors.New(description))
}

// serverSASLCreds reads the optional [7] field off a bind response.
func serverSASLCreds(packet *ber.Packet) []byte {
	if len(packet.Children) < 2 {
		return nil
	}
	response := packet.Children[1]
	if response.ClassType != ber.ClassApplication || response.Tag != ApplicationBindResponse {
		return nil
	}
	for _, child := range response.Children {
		if child.ClassType == ber.ClassContext && child.Tag == 7 {
			// A context-tagged primitive carries no universal type, so ber
			// leaves the octets in Data rather than decoding them into
			// ByteValue. Reading ByteValue here returns an empty slice for
			// every challenge a server ever sends.
			return append([]byte{}, child.Data.Bytes()...)
		}
	}
	return nil
}
