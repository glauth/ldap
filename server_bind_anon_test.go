package ldap

import (
	"net"
	"testing"
	"time"
)

// RFC 4511 4.2.1: a failed bind leaves the association in an anonymous state.
//
// The handler below records the DN it is asked about, which is how this test
// sees what the server believes after each bind. A pooled connection -- one
// socket, re-bound per request, which is how every LDAP client library is
// used -- turns "the last success is still in force" into "this person's
// search is answered as that one".
type recordingBinder struct {
	pw string
}

func (b recordingBinder) Bind(bindDN, pw string, _ net.Conn) (LDAPResultCode, error) {
	if pw == b.pw {
		return LDAPResultSuccess, nil
	}
	return LDAPResultInvalidCredentials, nil
}

type recordingSearcher struct {
	seen chan string
}

func (s recordingSearcher) Search(boundDN string, _ SearchRequest, _ net.Conn) (ServerSearchResult, error) {
	select {
	case s.seen <- boundDN:
	default:
	}
	return ServerSearchResult{ResultCode: LDAPResultSuccess}, nil
}

func TestARefusedBindLeavesTheConnectionAnonymous(t *testing.T) {
	seen := make(chan string, 8)
	s := NewServer()
	s.BindFunc("", recordingBinder{pw: "right"})
	s.SearchFunc("", recordingSearcher{seen: seen})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	defer s.Close()

	c, err := DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	search := NewSearchRequest("o=testers,c=test", ScopeWholeSubtree, NeverDerefAliases,
		0, 0, false, "(objectClass=*)", nil, nil)

	if err := c.Bind("cn=first,o=testers,c=test", "right"); err != nil {
		t.Fatalf("the first bind should have succeeded: %v", err)
	}
	if _, err := c.Search(search); err != nil {
		t.Fatal(err)
	}
	// Control: without this the test would pass on a server that never bound
	// anyone at all.
	if got := <-seen; got != "cn=first,o=testers,c=test" {
		t.Fatalf("after a SUCCESSFUL bind the server searched as %q, so this test proves nothing", got)
	}

	if err := c.Bind("cn=second,o=testers,c=test", "wrong"); err == nil {
		t.Fatal("a wrong password bound")
	}
	if _, err := c.Search(search); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got != "" {
		t.Errorf("after a REFUSED bind the server searched as %q; it must be anonymous", got)
	}
}
