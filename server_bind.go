package ldap

import (
	"log"
	"net"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// HandleBindRequest answers a bind and returns only its result code.
//
// It is kept because it is exported and because a caller that has no SASL
// mechanism needs nothing else. A caller that does needs HandleBind: a SASL
// exchange has a challenge to send back and a DN of its own, and neither fits
// in a result code.
func HandleBindRequest(req *ber.Packet, fns map[string]Binder, conn net.Conn) LDAPResultCode {
	return HandleBind(req, fns, conn).Code
}

// HandleBind answers a bind request, simple or SASL.
//
// For a simple bind the result carries nothing but the code, and the caller
// takes the bound DN from the request's name field as it always did. For a
// SASL bind the name field is ignored (RFC 4513 5.2.1) and BoundDN is the
// identity the mechanism established.
func HandleBind(req *ber.Packet, fns map[string]Binder, conn net.Conn) (result SASLBindResult) {
	defer func() {
		if r := recover(); r != nil {
			result = SASLBindResult{Code: LDAPResultOperationsError}
		}
	}()

	// we only support ldapv3
	ldapVersion, ok := req.Children[0].Value.(int64)
	if !ok {
		return SASLBindResult{Code: LDAPResultProtocolError}
	}
	if ldapVersion != 3 {
		log.Printf("Unsupported LDAP version: %d", ldapVersion)
		return SASLBindResult{Code: LDAPResultInappropriateAuthentication}
	}

	// auth types
	bindDN, ok := req.Children[1].Value.(string)
	if !ok {
		return SASLBindResult{Code: LDAPResultProtocolError}
	}
	bindAuth := req.Children[2]
	switch bindAuth.Tag {
	default:
		log.Print("Unknown LDAP authentication method")
		return SASLBindResult{Code: LDAPResultInappropriateAuthentication}

	case LDAPBindAuthSimple:
		if len(req.Children) != 3 {
			log.Print("Simple bind request has wrong # children.  len(req.Children) != 3")
			return SASLBindResult{Code: LDAPResultInappropriateAuthentication}
		}
		fn := fns[routeBind(bindDN, fns)]
		code, err := fn.Bind(bindDN, bindAuth.Data.String(), conn)
		if err != nil {
			log.Printf("BindFn Error %s", err.Error())
			return SASLBindResult{Code: LDAPResultOperationsError}
		}
		return SASLBindResult{Code: code}

	case LDAPBindAuthSASL:
		mechanism, credentials, err := saslCredentials(bindAuth)
		if err != nil {
			log.Printf("SASL credentials error: %s", err.Error())
			return SASLBindResult{Code: LDAPResultProtocolError}
		}
		// The name field of a SASL bind is ignored, so it cannot route. The
		// handler registered for the empty base DN is the one that owns the
		// mechanisms; a Binder that is not a SASLBinder refuses, which is
		// what this library did before it could do anything else.
		fn, ok := fns[routeBind(bindDN, fns)].(SASLBinder)
		if !ok {
			log.Printf("SASL mechanism %q requested, and no handler here speaks SASL", mechanism)
			return SASLBindResult{Code: LDAPResultAuthMethodNotSupported}
		}
		result, err := fn.BindSASL(bindDN, mechanism, credentials, conn)
		if err != nil {
			log.Printf("BindSASL Error %s", err.Error())
			return SASLBindResult{Code: LDAPResultOperationsError}
		}
		return result
	}
}

// routeBind picks the handler for a bind DN.
func routeBind(bindDN string, fns map[string]Binder) string {
	names := make([]string, 0, len(fns))
	for k := range fns {
		names = append(names, k)
	}
	return routeFunc(bindDN, names)
}

// encodeBindResponse builds a BindResponse. serverCreds is the optional
// serverSaslCreds field, included whenever it is non-nil -- an empty one is a
// message, not an absence.
func encodeBindResponse(messageID uint64, ldapResultCode LDAPResultCode, serverCreds []byte) *ber.Packet {
	responsePacket := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	responsePacket.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "Message ID"))

	bindReponse := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindResponse, nil, "Bind Response")
	bindReponse.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, uint64(ldapResultCode), "resultCode: "))
	bindReponse.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN: "))
	bindReponse.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "errorMessage: "))
	if serverCreds != nil {
		bindReponse.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 7, string(serverCreds), "serverSaslCreds: "))
	}

	responsePacket.AppendChild(bindReponse)

	// ber.PrintPacket(responsePacket)
	return responsePacket
}
