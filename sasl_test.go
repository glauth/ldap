package ldap

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// twoStep is a mechanism that needs a round trip, which is the case a simple
// bind's signature cannot express: the first request gets a challenge back in
// serverSaslCreds, and the answer to THAT challenge proves somebody.
//
// It also binds the connection as a DN the client never sent, which is the
// other half: in a SASL bind the name field is ignored (RFC 4513 5.2.1) and
// the mechanism is the only thing that knows who this is.
type twoStep struct{}

func (twoStep) Bind(_, _ string, _ net.Conn) (LDAPResultCode, error) {
	return LDAPResultInvalidCredentials, nil
}

func (twoStep) BindSASL(_, mechanism string, credentials []byte, _ net.Conn) (SASLBindResult, error) {
	if mechanism != "TWOSTEP" {
		return SASLBindResult{Code: LDAPResultAuthMethodNotSupported}, nil
	}
	switch {
	case credentials == nil:
		// No credentials at all: ask for some.
		return SASLBindResult{Code: LDAPResultSaslBindInProgress, ServerCreds: []byte("who are you")}, nil
	case bytes.Equal(credentials, []byte("i am gwen")):
		return SASLBindResult{
			Code:        LDAPResultSuccess,
			BoundDN:     "uid=gwen,o=testers,c=test",
			ServerCreds: []byte{},
		}, nil
	}
	return SASLBindResult{Code: LDAPResultInvalidCredentials}, nil
}

func saslServer(t *testing.T, binder Binder) (*Server, chan string, string) {
	t.Helper()
	seen := make(chan string, 8)
	s := NewServer()
	s.BindFunc("", binder)
	s.SearchFunc("", recordingSearcher{seen: seen})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(s.Close)
	return s, seen, ln.Addr().String()
}

func TestASASLBindCarriesAChallengeAndItsOwnDN(t *testing.T) {
	_, seen, addr := saslServer(t, twoStep{})

	c, err := DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Step one: no credentials, expect a challenge rather than a refusal.
	code, creds, err := c.SASLBind("", "TWOSTEP", nil)
	if err != nil {
		t.Fatalf("a challenge is not an error: %v", err)
	}
	if code != LDAPResultSaslBindInProgress {
		t.Fatalf("step one answered %d, want saslBindInProgress (%d)", code, LDAPResultSaslBindInProgress)
	}
	if string(creds) != "who are you" {
		t.Fatalf("serverSaslCreds came back as %q; the challenge did not survive the response", creds)
	}

	// Step two: the answer. The client sends no name, and the server must
	// still bind the connection as the DN the mechanism decided.
	code, creds, err = c.SASLBind("", "TWOSTEP", []byte("i am gwen"))
	if err != nil {
		t.Fatal(err)
	}
	if code != LDAPResultSuccess {
		t.Fatalf("step two answered %d, want success", code)
	}
	if creds == nil {
		t.Error("an EMPTY serverSaslCreds is a message; it came back as absent")
	}

	search := NewSearchRequest("o=testers,c=test", ScopeWholeSubtree, NeverDerefAliases,
		0, 0, false, "(objectClass=*)", nil, nil)
	if _, err := c.Search(search); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got != "uid=gwen,o=testers,c=test" {
		t.Errorf("the connection is bound as %q; the mechanism said uid=gwen,o=testers,c=test", got)
	}
}

// A Binder written before SASL existed must keep refusing it, and say so with
// the code that means "not this way" rather than "wrong password" -- the two
// send a client to different places.
func TestAPlainBinderRefusesSASLWithoutBreaking(t *testing.T) {
	_, _, addr := saslServer(t, recordingBinder{pw: "right"})

	c, err := DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	code, _, err := c.SASLBind("", "GSSAPI", []byte("whatever"))
	if err == nil {
		t.Fatal("an unsupported mechanism bound")
	}
	if code != LDAPResultAuthMethodNotSupported {
		t.Errorf("answered %d, want authMethodNotSupported (%d)", code, LDAPResultAuthMethodNotSupported)
	}
	// The connection still works, and a simple bind on it still does.
	if err := c.Bind("cn=first,o=testers,c=test", "right"); err != nil {
		t.Errorf("the connection did not survive a refused SASL bind: %v", err)
	}
}

// A mechanism this server does not know is refused by the mechanism's own
// handler, not by the library: the library cannot know what a deployment
// speaks.
func TestAnUnknownMechanismIsRefusedByTheHandler(t *testing.T) {
	_, _, addr := saslServer(t, twoStep{})

	c, err := DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	code, _, err := c.SASLBind("", "OAUTHBEARER", []byte("x"))
	if err == nil {
		t.Fatal("an unknown mechanism bound")
	}
	if code != LDAPResultAuthMethodNotSupported {
		t.Errorf("answered %d, want authMethodNotSupported", code)
	}
}

// A refused SASL bind leaves the connection anonymous, exactly as a refused
// simple bind does -- and so does a bind still IN PROGRESS, which is the one
// that would otherwise be missed: a challenge is not a success.
func TestAnIncompleteSASLBindIsNotAuthorisation(t *testing.T) {
	_, seen, addr := saslServer(t, twoStep{})

	c, err := DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Prove somebody first, so that "anonymous" afterwards is a change and
	// not the state this connection started in.
	if _, _, err := c.SASLBind("", "TWOSTEP", []byte("i am gwen")); err != nil {
		t.Fatal(err)
	}
	search := NewSearchRequest("o=testers,c=test", ScopeWholeSubtree, NeverDerefAliases,
		0, 0, false, "(objectClass=*)", nil, nil)
	if _, err := c.Search(search); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got != "uid=gwen,o=testers,c=test" {
		t.Fatalf("the control failed: bound as %q", got)
	}

	// Now start an exchange and stop half way.
	if code, _, err := c.SASLBind("", "TWOSTEP", nil); err != nil || code != LDAPResultSaslBindInProgress {
		t.Fatalf("expected a challenge, got %d (%v)", code, err)
	}
	if _, err := c.Search(search); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got != "" {
		t.Errorf("a bind still in progress left the connection bound as %q", got)
	}
}
