package dnsprovider

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

var errDNSNameNotFound = errors.New("dns provider: authenticated NXDOMAIN")

var errDNSMessage = errors.New("dns provider: invalid or unauthenticated DNS response")

func wireName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}
func append16(b []byte, n uint16) []byte { return binary.BigEndian.AppendUint16(b, n) }
func appendRR(b []byte, name string, typ, class uint16, ttl uint32, data []byte) []byte {
	b = append(b, wireName(name)...)
	b = append16(b, typ)
	b = append16(b, class)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = append16(b, uint16(len(data)))
	return append(b, data...)
}

// readName bounds label bytes, expansion length and pointer hops. Pointers
// cannot escape the packet; even a compression cycle terminates in error.
func readName(b []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	length := 0
	for hops := 0; hops < 128; hops++ {
		if off < 0 || off >= len(b) {
			return "", 0, errDNSMessage
		}
		size := int(b[off])
		off++
		if size == 0 {
			if end < 0 {
				end = off
			}
			return strings.ToLower(strings.Join(labels, ".")) + ".", end, nil
		}
		if size&0xc0 == 0xc0 {
			if off >= len(b) {
				return "", 0, errDNSMessage
			}
			if end < 0 {
				end = off + 1
			}
			off = (size&0x3f)<<8 | int(b[off])
			continue
		}
		if size > 63 || off+size > len(b) {
			return "", 0, errDNSMessage
		}
		length += size + 1
		if length > 254 {
			return "", 0, errDNSMessage
		}
		label := string(b[off : off+size])
		if strings.ContainsAny(label, ".\x00") {
			return "", 0, errDNSMessage
		}
		labels = append(labels, label)
		off += size
	}
	return "", 0, errDNSMessage
}

type wireRR struct {
	name                  string
	typ, class            uint16
	ttl                   uint32
	data                  []byte
	start, dataStart, end int
	section               int
}

func parseRecords(b []byte) ([]wireRR, error) {
	if len(b) < 12 || len(b) > 65535 {
		return nil, errDNSMessage
	}
	off := 12
	questions := int(binary.BigEndian.Uint16(b[4:6]))
	if questions > 1 {
		return nil, errDNSMessage
	}
	for range questions {
		_, end, err := readName(b, off)
		if err != nil || end+4 > len(b) {
			return nil, errDNSMessage
		}
		off = end + 4
	}
	var records []wireRR
	for section := 0; section < 3; section++ {
		n := int(binary.BigEndian.Uint16(b[6+2*section : 8+2*section]))
		if n > len(b)/11 {
			return nil, errDNSMessage
		}
		for range n {
			start := off
			name, end, err := readName(b, off)
			if err != nil || end+10 > len(b) {
				return nil, errDNSMessage
			}
			off = end
			rr := wireRR{name: name, typ: binary.BigEndian.Uint16(b[off:]), class: binary.BigEndian.Uint16(b[off+2:]), ttl: binary.BigEndian.Uint32(b[off+4:]), start: start, section: section}
			size := int(binary.BigEndian.Uint16(b[off+8:]))
			off += 10
			if off+size > len(b) {
				return nil, errDNSMessage
			}
			rr.dataStart = off
			rr.data = b[off : off+size]
			off += size
			rr.end = off
			records = append(records, rr)
		}
	}
	if off != len(b) {
		return nil, errDNSMessage
	}
	return records, nil
}

type tsigData struct {
	name, algorithm    string
	timers, mac, other []byte
	originalID, code   uint16
	start              int
}

func (t tsigData) variables() []byte {
	out := wireName(t.name)
	out = append16(out, 255)
	out = binary.BigEndian.AppendUint32(out, 0)
	out = append(out, wireName(t.algorithm)...)
	out = append(out, t.timers...)
	out = append16(out, t.code)
	out = append16(out, uint16(len(t.other)))
	return append(out, t.other...)
}
func digestDNS(b, prior, variables, secret []byte) []byte {
	h := hmac.New(sha256.New, secret)
	if prior != nil {
		h.Write(append16(nil, uint16(len(prior))))
		h.Write(prior)
	}
	h.Write(b)
	h.Write(variables)
	return h.Sum(nil)
}
func signDNS(b []byte, key string, secret, prior []byte, now time.Time) ([]byte, []byte) {
	ts := tsigData{name: strings.TrimSuffix(strings.ToLower(key), ".") + ".", algorithm: "hmac-sha256.", originalID: binary.BigEndian.Uint16(b[:2])}
	seconds := uint64(now.Unix())
	ts.timers = []byte{byte(seconds >> 40), byte(seconds >> 32), byte(seconds >> 24), byte(seconds >> 16), byte(seconds >> 8), byte(seconds), 1, 44} // 300s fudge
	ts.mac = digestDNS(b, prior, ts.variables(), secret)
	data := wireName(ts.algorithm)
	data = append(data, ts.timers...)
	data = append16(data, uint16(len(ts.mac)))
	data = append(data, ts.mac...)
	data = append16(data, ts.originalID)
	data = append16(data, 0)
	data = append16(data, 0)
	out := appendRR(append([]byte(nil), b...), ts.name, 250, 255, 0, data)
	binary.BigEndian.PutUint16(out[10:12], binary.BigEndian.Uint16(b[10:12])+1)
	return out, ts.mac
}
func stripTSIG(b []byte) ([]byte, tsigData, error) {
	records, err := parseRecords(b)
	if err != nil {
		return nil, tsigData{}, err
	}
	var ts tsigData
	found := false
	for i, rr := range records {
		if rr.typ != 250 {
			continue
		}
		if found || i != len(records)-1 || rr.section != 2 || rr.class != 255 || rr.ttl != 0 {
			return nil, ts, errDNSMessage
		}
		found = true
		ts.name, ts.start = rr.name, rr.start
		algorithm, end, e := readName(b, rr.dataStart)
		if e != nil || end+10 > rr.end {
			return nil, ts, errDNSMessage
		}
		// RFC 8945 disallows compression of the algorithm field.
		if end-rr.dataStart != len(wireName(algorithm)) {
			return nil, ts, errDNSMessage
		}
		ts.algorithm = algorithm
		ts.timers = b[end : end+8]
		size := int(binary.BigEndian.Uint16(b[end+8:]))
		end += 10
		if size != sha256.Size || end+size+6 > rr.end {
			return nil, ts, errDNSMessage
		}
		ts.mac = b[end : end+size]
		end += size
		ts.originalID = binary.BigEndian.Uint16(b[end:])
		ts.code = binary.BigEndian.Uint16(b[end+2:])
		other := int(binary.BigEndian.Uint16(b[end+4:]))
		end += 6
		if end+other != rr.end {
			return nil, ts, errDNSMessage
		}
		ts.other = b[end:rr.end]
	}
	if !found {
		return nil, ts, errDNSMessage
	}
	unsigned := append([]byte(nil), b[:ts.start]...)
	count := binary.BigEndian.Uint16(unsigned[10:12])
	if count == 0 {
		return nil, ts, errDNSMessage
	}
	binary.BigEndian.PutUint16(unsigned[10:12], count-1)
	binary.BigEndian.PutUint16(unsigned[:2], ts.originalID)
	return unsigned, ts, nil
}
func verifyDNS(b, request, prior []byte, key string, secret []byte, now time.Time) ([]wireRR, error) {
	if len(b) < 12 || len(request) < 12 || b[0] != request[0] || b[1] != request[1] || b[2]&0x80 == 0 || b[2]&0x78 != request[2]&0x78 || b[2]&2 != 0 {
		return nil, errDNSMessage
	}
	unsigned, ts, err := stripTSIG(b)
	if err != nil {
		return nil, err
	}
	if ts.name != strings.TrimSuffix(strings.ToLower(key), ".")+"." || ts.algorithm != "hmac-sha256." || ts.originalID != binary.BigEndian.Uint16(request[:2]) || ts.code != 0 || len(ts.other) != 0 {
		return nil, errDNSMessage
	}
	if !hmac.Equal(ts.mac, digestDNS(unsigned, prior, ts.variables(), secret)) {
		return nil, errDNSMessage
	}
	var seconds uint64
	for _, v := range ts.timers[:6] {
		seconds = seconds<<8 | uint64(v)
	}
	delta := now.Unix() - int64(seconds)
	if delta < 0 {
		delta = -delta
	}
	fudge := int64(binary.BigEndian.Uint16(ts.timers[6:]))
	if fudge > 300 || delta > fudge {
		return nil, errDNSMessage
	}
	if b[3]&15 == 3 {
		return nil, errDNSNameNotFound
	}
	if b[3]&15 != 0 {
		return nil, errDNSMessage
	}
	return parseRecords(unsigned)
}
