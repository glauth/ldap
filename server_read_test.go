package ldap

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

func bindRequest(name string) []byte {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
	bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "")
	bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, ""))
	bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
	bind.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "pw", ""))
	p.AppendChild(bind)
	return p.Bytes()
}

func TestReadRequest(t *testing.T) {
	small, large := bindRequest("cn=a"), bindRequest(strings.Repeat("a", 9000))
	body := small[2:]
	for name, tc := range map[string]struct {
		in    []byte
		limit int64
		ok    bool
	}{
		"small":                   {small, 1000, true},
		"exactly the limit":       {small, int64(len(body)), true},
		"one over the limit":      {small, int64(len(body)) - 1, false},
		"large":                   {large, 10000, true},
		"large, no limit":         {large, 0, true},
		"large, over the limit":   {large, 8000, false},
		"padded length":           {append([]byte{0x30, 0x84, 0, 0, 0, byte(len(body))}, body...), 1000, true},
		"8-byte length":           {append([]byte{0x30, 0x88, 0, 0, 0, 0, 0, 0, 0, byte(len(body))}, body...), 1000, true},
		"9-byte length":           {append([]byte{0x30, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, byte(len(body))}, body...), 1000, false},
		"huge length, no limit":   {[]byte{0x30, 0x88, 255, 255, 255, 255, 255, 255, 255, 255, 1}, 0, false},
		"claims more than sent":   {[]byte{0x30, 0x84, 0x7f, 0, 0, 0, 1}, 0, false},
		"indefinite length":       {append(append([]byte{0x30, 0x80}, body...), 0, 0), 1000, false},
		"not a sequence":          {[]byte{0x04, 1, 65}, 1000, false},
		"content shorter than it": {small[:len(small)-1], 1000, false},
	} {
		p, err := readRequest(bytes.NewReader(tc.in), tc.limit, "MaxRequestSize")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, tc.ok)
		}
		if err == nil && len(p.Children) != 2 {
			t.Errorf("%s: %d children, want 2", name, len(p.Children))
		}
	}
	if len(decodeSlots) != 0 {
		t.Errorf("%d decode slots still taken", len(decodeSlots))
	}
}

type bindIfPw struct{}

func (bindIfPw) Bind(name, _ string, _ net.Conn) (LDAPResultCode, error) {
	if strings.HasPrefix(name, "good") {
		return LDAPResultSuccess, nil
	}
	return LDAPResultInvalidCredentials, nil
}

// Only a successful bind with a name raises the limit.
func TestRequestLimitFollowsAuthentication(t *testing.T) {
	big := bindRequest("good" + strings.Repeat("a", 500))
	for first, wantReply := range map[string]bool{"good": true, "bad": false, "": false} {
		s := NewServer()
		s.BindFunc("", bindIfPw{})
		s.MaxRequestSize, s.MaxRequestSizeAuthenticated = 100, 1000
		client, conn := net.Pipe()
		go s.handleConnection(conn)
		client.SetDeadline(time.Now().Add(5 * time.Second))

		client.Write(bindRequest(first))
		if _, err := ber.ReadPacket(client); err != nil {
			t.Fatalf("first bind as %q: %v", first, err)
		}
		go client.Write(big)
		_, err := ber.ReadPacket(client)
		if (err == nil) != wantReply {
			t.Errorf("large request after binding as %q: err = %v, want a reply: %v", first, err, wantReply)
		}
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			t.Errorf("large request after binding as %q: %v, want the connection closed", first, err)
		}
		client.Close()
	}
}

func TestLargeDecodesWaitForASlot(t *testing.T) {
	for i := 0; i < cap(decodeSlots); i++ {
		decodeSlots <- struct{}{}
	}
	control := redecode(pagingControl(searchValueSeq(integer(1), octet(strings.Repeat("c", 9000)))))
	done := make(chan error, 2)
	go func() {
		_, err := DecodeControl(control)
		done <- err
	}()
	go func() {
		_, err := readRequest(bytes.NewReader(bindRequest(strings.Repeat("a", 9000))), 0, "")
		done <- err
	}()
	if _, err := readRequest(bytes.NewReader(bindRequest("cn=a")), 0, ""); err != nil {
		t.Errorf("small request while all slots are taken: %v", err)
	}
	select {
	case <-done:
		t.Error("a large decode did not wait for a slot")
	case <-time.After(50 * time.Millisecond):
	}
	for i := 0; i < cap(decodeSlots); i++ {
		<-decodeSlots
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
