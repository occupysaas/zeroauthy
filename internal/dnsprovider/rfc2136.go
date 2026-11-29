package dnsprovider

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// RFC2136 implements one-zone, exact-value TXT updates with HMAC-SHA256 TSIG.
// The configured authoritative server is deployment-owned and may be private.
type RFC2136 struct {
	zone, server, key, network string
	secret                     []byte
	timeout                    time.Duration
}

func NewRFC2136(zone, server, key, secret, network string) (*RFC2136, error) {
	z, _, err := validRecord(zone, zone, "validation")
	if err != nil {
		return nil, err
	}
	if _, _, err = validRecord("validation.test", strings.TrimSuffix(key, ".")+".validation.test", "validation"); err != nil {
		return nil, errors.New("dns provider: invalid TSIG key name")
	}
	if _, _, err = net.SplitHostPort(server); err != nil {
		return nil, errors.New("dns provider: RFC 2136 server must be host:port")
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || len(raw) < 16 || len(raw) > 512 {
		return nil, errors.New("dns provider: invalid TSIG secret")
	}
	if network == "" {
		network = "udp"
	}
	if network != "udp" && network != "tcp" {
		return nil, errors.New("dns provider: RFC 2136 transport must be udp or tcp")
	}
	return &RFC2136{zone: z, server: server, key: key, secret: raw, network: network, timeout: 10 * time.Second}, nil
}
func (p *RFC2136) Present(ctx context.Context, name, value string) error {
	_, err := p.PresentOwned(ctx, p.zone, name, value)
	return err
}
func (p *RFC2136) CleanUp(ctx context.Context, name, value string) error {
	return cleanupValue(ctx, p, p.zone, name, value)
}
func (p *RFC2136) exchange(ctx context.Context, b []byte) ([]wireRR, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	if _, err := rand.Read(b[:2]); err != nil {
		return nil, errors.New("dns provider: DNS request entropy unavailable")
	}
	request, mac := signDNS(b, p.key, p.secret, nil, time.Now())
	for _, network := range []string{p.network, "tcp"} {
		reply, err := p.roundtrip(ctx, network, request)
		if err != nil {
			return nil, err
		}
		if network == "udp" && len(reply) >= 12 && reply[0] == request[0] && reply[1] == request[1] && reply[2]&0x80 != 0 && reply[2]&2 != 0 {
			continue
		}
		return verifyDNS(reply, request, mac, p.key, p.secret, time.Now())
	}
	return nil, errDNSMessage
}
func (p *RFC2136) roundtrip(ctx context.Context, network string, b []byte) ([]byte, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, p.server)
	if err != nil {
		return nil, errors.New("dns provider: RFC 2136 connection failed")
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	}
	if network == "tcp" {
		framed := append16(nil, uint16(len(b)))
		framed = append(framed, b...)
		if _, err = io.Copy(c, strings.NewReader(string(framed))); err != nil {
			return nil, errors.New("dns provider: RFC 2136 send failed")
		}
		var size [2]byte
		if _, err = io.ReadFull(c, size[:]); err != nil {
			return nil, errors.New("dns provider: RFC 2136 receive failed")
		}
		reply := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if len(reply) < 12 {
			return nil, errDNSMessage
		}
		if _, err = io.ReadFull(c, reply); err != nil {
			return nil, errors.New("dns provider: RFC 2136 receive failed")
		}
		return reply, nil
	}
	if _, err = c.Write(b); err != nil {
		return nil, errors.New("dns provider: RFC 2136 send failed")
	}
	reply := make([]byte, 65535)
	n, err := c.Read(reply)
	if err != nil {
		return nil, errors.New("dns provider: RFC 2136 receive failed")
	}
	return reply[:n], nil
}
func dnsQuestion(name string, typ uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[4:6], 1)
	b = append(b, wireName(name)...)
	b = append16(b, typ)
	return append16(b, 1)
}
func recordID(name, value string) string {
	sum := sha256.Sum256([]byte(strings.TrimSuffix(strings.ToLower(name), ".") + "\x00" + value))
	return hex.EncodeToString(sum[:16])
}
func (p *RFC2136) record(zone, name, value string) (Record, error) {
	z, _, err := validRecord(zone, name, value)
	if err != nil {
		return Record{}, err
	}
	if z != p.zone {
		return Record{}, errors.New("dns provider: wrong zone")
	}
	return Record{ID: recordID(name, value), Zone: z, Name: strings.TrimSuffix(strings.ToLower(name), "."), Value: value}, nil
}
func (p *RFC2136) Find(ctx context.Context, zone, name, value string) (Record, int, error) {
	rec, err := p.record(zone, name, value)
	if err != nil {
		return rec, 0, err
	}
	records, err := p.exchange(ctx, dnsQuestion(name, 16))
	if errors.Is(err, errDNSNameNotFound) {
		return rec, 0, nil
	}
	if err != nil {
		return Record{}, 0, err
	}
	n := 0
	for _, rr := range records {
		if rr.section != 0 || rr.typ != 16 || rr.class != 1 || rr.name != rec.Name+"." {
			continue
		}
		var text strings.Builder
		for off := 0; off < len(rr.data); {
			size := int(rr.data[off])
			off++
			if off+size > len(rr.data) {
				return Record{}, 0, errDNSMessage
			}
			text.Write(rr.data[off : off+size])
			off += size
		}
		if text.String() == value {
			n++
		}
	}
	return rec, n, nil
}
func (p *RFC2136) update(ctx context.Context, rec Record, remove bool) error {
	b := dnsQuestion(p.zone, 6)
	b[2] = 0x28
	binary.BigEndian.PutUint16(b[8:10], 1)
	class, ttl := uint16(1), uint32(30)
	if remove {
		class, ttl = 254, 0
	}
	b = appendRR(b, rec.Name, 16, class, ttl, append([]byte{byte(len(rec.Value))}, []byte(rec.Value)...))
	_, err := p.exchange(ctx, b)
	return err
}
func (p *RFC2136) PresentOwned(ctx context.Context, zone, name, value string) (Record, error) {
	rec, n, err := p.Find(ctx, zone, name, value)
	if err != nil || n > 0 {
		return rec, err
	}
	if err = p.update(ctx, rec, false); err != nil {
		return Record{}, err
	}
	rec.Created = true
	return rec, nil
}
func (p *RFC2136) CleanUpOwned(ctx context.Context, rec Record) error {
	want, err := p.record(rec.Zone, rec.Name, rec.Value)
	if err != nil {
		return err
	}
	if !rec.Created || rec.ID != want.ID {
		return errors.New("dns provider: refusing unowned record cleanup")
	}
	return p.update(ctx, rec, true)
}
