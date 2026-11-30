package dnsprovider

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// The fake checks the request digest independently with crypto/hmac and
// authenticates its replies with the request MAC (RFC 8945 sections 4–5).
func TestRFC2136(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		for _, mode := range []string{"success", "auth", "timeout", "bad-mac", "unsigned", "old-time", "wrong-id", "truncated", "nonexistent"} {
			t.Run(network+"/"+mode, func(t *testing.T) {
				secret := make([]byte, 32)
				_, _ = rand.Read(secret)
				tcp, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer tcp.Close()
				udp, err := net.ListenPacket("udp", tcp.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				var mu sync.Mutex
				values := []string{"unrelated"}
				if mode == "nonexistent" {
					values = nil
				}
				handle := func(req []byte, isUDP bool) []byte {
					unsigned, ts, err := stripTSIG(req)
					if err != nil {
						t.Error(err)
						return nil
					}
					mac := hmac.New(sha256.New, secret)
					mac.Write(unsigned)
					mac.Write(ts.variables())
					if !hmac.Equal(mac.Sum(nil), ts.mac) || ts.name != "test-key.example.test." {
						t.Error("request TSIG invalid")
						return nil
					}
					if mode == "timeout" {
						return nil
					}
					resp := slices.Clone(unsigned[:12])
					resp[2] |= 0x80
					binary.BigEndian.PutUint16(resp[4:6], 0)
					binary.BigEndian.PutUint16(resp[6:8], 0)
					binary.BigEndian.PutUint16(resp[8:10], 0)
					if mode == "auth" {
						resp[3] = 9
						return resp
					}
					if mode == "unsigned" {
						return resp
					}
					if mode == "truncated" && isUDP {
						resp[2] |= 2
						resp, _ = signDNS(resp, "test-key.example.test.", secret, ts.mac, time.Now())
						return resp
					}
					mu.Lock()
					defer mu.Unlock()
					_, off, err := readName(unsigned, 12)
					if err != nil {
						t.Error(err)
						return nil
					}
					off += 4
					if unsigned[2]&0x78 == 0x28 {
						n, end, e := readName(unsigned, off)
						if e != nil {
							t.Error(e)
							return nil
						}
						off = end
						typ := binary.BigEndian.Uint16(unsigned[off:])
						class := binary.BigEndian.Uint16(unsigned[off+2:])
						ttl := binary.BigEndian.Uint32(unsigned[off+4:])
						size := int(binary.BigEndian.Uint16(unsigned[off+8:]))
						off += 10
						if n != "_acme-challenge.example.test." || typ != 16 || size != 6 || unsigned[off] != 5 || string(unsigned[off+1:off+size]) != "value" {
							t.Error("bad update")
						}
						if class == 1 && ttl == 30 {
							values = append(values, "value")
						} else if class == 254 && ttl == 0 {
							values = slices.DeleteFunc(values, func(v string) bool { return v == "value" })
						} else {
							t.Error("bad update class/TTL")
						}
					} else {
						binary.BigEndian.PutUint16(resp[6:8], uint16(len(values)))
						if len(values) == 0 {
							resp[3] = 3
						}
						for _, value := range values {
							resp = appendRR(resp, "_acme-challenge.example.test.", 16, 1, 30, append([]byte{byte(len(value))}, value...))
						}
					}
					now := time.Now()
					if mode == "old-time" {
						now = now.Add(-time.Hour)
					}
					if mode == "wrong-id" {
						resp[1] ^= 1
					}
					resp, _ = signDNS(resp, "test-key.example.test.", secret, ts.mac, now)
					if mode == "bad-mac" {
						resp[len(resp)-8] ^= 1
					}
					return resp
				}
				go func() {
					for {
						b := make([]byte, 65535)
						n, addr, e := udp.ReadFrom(b)
						if e != nil {
							return
						}
						if resp := handle(b[:n], true); resp != nil {
							_, _ = udp.WriteTo(resp, addr)
						}
					}
				}()
				go func() {
					for {
						c, e := tcp.Accept()
						if e != nil {
							return
						}
						go func() {
							defer c.Close()
							_ = c.SetDeadline(time.Now().Add(time.Second))
							var size [2]byte
							if _, e := io.ReadFull(c, size[:]); e != nil {
								return
							}
							b := make([]byte, int(binary.BigEndian.Uint16(size[:])))
							if _, e = io.ReadFull(c, b); e != nil {
								return
							}
							if resp := handle(b, false); resp != nil {
								binary.BigEndian.PutUint16(size[:], uint16(len(resp)))
								_, _ = c.Write(append(size[:], resp...))
							} else {
								time.Sleep(100 * time.Millisecond)
							}
						}()
					}
				}()
				p, err := NewRFC2136("example.test", tcp.Addr().String(), "test-key.example.test", base64.StdEncoding.EncodeToString(secret), network)
				if err != nil {
					t.Fatal(err)
				}
				p.timeout = 50 * time.Millisecond
				err = p.Present(context.Background(), "_acme-challenge.example.test", "value")
				if mode != "success" && mode != "truncated" && mode != "nonexistent" {
					if err == nil {
						t.Fatal("accepted invalid response")
					}
					rec := Record{ID: recordID("_acme-challenge.example.test", "value"), Zone: "example.test", Name: "_acme-challenge.example.test", Value: "value", Created: true}
					if cleanupErr := p.CleanUpOwned(context.Background(), rec); cleanupErr == nil {
						t.Fatal("cleanup accepted invalid response")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if err = p.CleanUp(context.Background(), "_acme-challenge.example.test", "value"); err != nil {
					t.Fatal(err)
				}
				mu.Lock()
				defer mu.Unlock()
				want := []string{"unrelated"}
				if mode == "nonexistent" {
					want = nil
				}
				if !slices.Equal(values, want) {
					t.Fatalf("cleanup: %v", values)
				}
			})
		}
	}
}

// Reference digests computed independently with Python struct/hashlib/hmac
// from RFC 8945's byte ordering, with a throwaway bytes(range(32)) key.
func TestTSIGReferenceVectors(t *testing.T) {
	decode := func(value string) []byte {
		b, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	query := decode("123428000001000000010000076578616d706c65047465737400000600010f5f61636d652d6368616c6c656e6765076578616d706c65047465737400001000010000001e00060576616c7565")
	_, mac := signDNS(query, "test-key.example.test", secret, nil, time.Unix(1700000000, 0))
	if hex.EncodeToString(mac) != "1643302d82afea465d792380a6c3c9065b45594b0cfc80bec8471e4881f39fa1" {
		t.Fatalf("request digest %x", mac)
	}
	reply, replyMAC := signDNS(decode("1234a8000000000000000000"), "test-key.example.test", secret, mac, time.Unix(1700000000, 0))
	if hex.EncodeToString(replyMAC) != "32617eb2e68f80124b219cc8e497b560adc696d4da8a1d49829ce866f5528555" {
		t.Fatalf("response digest %x", replyMAC)
	}
	if _, err := verifyDNS(reply, query, mac, "test-key.example.test", secret, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
}
