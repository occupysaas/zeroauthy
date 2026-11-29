package dnsprovider

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/awssig"
)

type Route53 struct {
	zone, zoneID, keyID, secret string
	httpConfig
}

func NewRoute53(zone, zoneID, keyID, secret string, opts ...Option) *Route53 {
	return &Route53{zone: zone, zoneID: zoneID, keyID: keyID, secret: secret, httpConfig: newHTTP("https://route53.amazonaws.com", opts)}
}
func (p *Route53) Present(ctx context.Context, name, value string) error {
	_, err := p.PresentOwned(ctx, p.zone, name, value)
	return err
}
func (p *Route53) CleanUp(ctx context.Context, name, value string) error {
	return cleanupValue(ctx, p, p.zone, name, value)
}

type r53Value struct {
	Value string `xml:"Value"`
}

type r53Set struct {
	Name       string     `xml:"Name"`
	Type       string     `xml:"Type"`
	TTL        int        `xml:"TTL"`
	Values     []r53Value `xml:"ResourceRecords>ResourceRecord"`
	Identifier string     `xml:"SetIdentifier,omitempty"`
	Alias      *struct{}  `xml:"AliasTarget,omitempty"`
}

func (p *Route53) request(ctx context.Context, method string, q url.Values, body []byte, out any) error {
	if !validID(p.zoneID) {
		return errors.New("dns provider: invalid Route 53 zone ID")
	}
	ctx, cancel := context.WithTimeout(ctx, p.deadline)
	defer cancel()
	u := p.endpoint + "/2013-04-01/hostedzone/" + p.zoneID + "/rrset"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return errors.New("dns provider: invalid request")
	}
	req.Header.Set("Content-Type", "application/xml")
	awssig.Sign(req, body, "us-east-1", "route53", p.keyID, p.secret, time.Now())
	resp, err := p.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("dns provider: Route 53 request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("dns provider: Route 53 rejected request")
	}
	if out != nil {
		if err = xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return errors.New("dns provider: malformed Route 53 response")
		}
	}
	return nil
}
func (p *Route53) read(ctx context.Context, zone, name, value string) (r53Set, error) {
	z, _, err := validRecord(zone, name, value)
	if err != nil {
		return r53Set{}, err
	}
	if z != strings.TrimSuffix(strings.ToLower(p.zone), ".") {
		return r53Set{}, errors.New("dns provider: wrong zone")
	}
	fqdn := strings.TrimSuffix(strings.ToLower(name), ".") + "."
	var out struct {
		Sets []r53Set `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	if err = p.request(ctx, "GET", url.Values{"name": {fqdn}, "type": {"TXT"}, "maxitems": {"1"}}, nil, &out); err != nil {
		return r53Set{}, err
	}
	for _, rr := range out.Sets {
		if strings.EqualFold(rr.Name, fqdn) && rr.Type == "TXT" {
			if rr.Identifier != "" || rr.Alias != nil || rr.TTL <= 0 {
				return r53Set{}, errors.New("dns provider: unsupported Route 53 record policy")
			}
			return rr, nil
		}
	}
	return r53Set{Name: fqdn, Type: "TXT", TTL: 30}, nil
}
func (p *Route53) Find(ctx context.Context, zone, name, value string) (Record, int, error) {
	rr, err := p.read(ctx, zone, name, value)
	if err != nil {
		return Record{}, 0, err
	}
	n := 0
	for _, v := range rr.Values {
		if v.Value == strconv.Quote(value) {
			n++
		}
	}
	return Record{ID: rr.Name, Zone: zone, Name: strings.TrimSuffix(rr.Name, "."), Value: value}, n, nil
}

// replace uses an atomic DELETE(old)+CREATE(new) change batch. A concurrent
// external writer makes DELETE fail instead of being overwritten by UPSERT.
func (p *Route53) replace(ctx context.Context, old, next r53Set) error {
	type change struct {
		Action string `xml:"Action"`
		Set    r53Set `xml:"ResourceRecordSet"`
	}
	in := struct {
		XMLName xml.Name `xml:"ChangeResourceRecordSetsRequest"`
		NS      string   `xml:"xmlns,attr"`
		Changes []change `xml:"ChangeBatch>Changes>Change"`
	}{NS: "https://route53.amazonaws.com/doc/2013-04-01/"}
	if len(old.Values) > 0 {
		in.Changes = append(in.Changes, change{Action: "DELETE", Set: old})
	}
	if len(next.Values) > 0 {
		in.Changes = append(in.Changes, change{Action: "CREATE", Set: next})
	}
	if len(in.Changes) == 0 {
		return nil
	}
	body, err := xml.Marshal(in)
	if err != nil {
		return err
	}
	var out struct {
		ID string `xml:"ChangeInfo>Id"`
	}
	if err = p.request(ctx, "POST", nil, body, &out); err != nil {
		return err
	}
	if out.ID == "" {
		return errors.New("dns provider: Route 53 returned no change ID")
	}
	return nil
}
func (p *Route53) PresentOwned(ctx context.Context, zone, name, value string) (Record, error) {
	rr, err := p.read(ctx, zone, name, value)
	if err != nil {
		return Record{}, err
	}
	rec := Record{ID: rr.Name, Zone: zone, Name: strings.TrimSuffix(rr.Name, "."), Value: value}
	if slices.Contains(rr.Values, r53Value{Value: strconv.Quote(value)}) {
		return rec, nil
	}
	before := rr
	rr.Values = append(slices.Clone(rr.Values), r53Value{Value: strconv.Quote(value)})
	if err = p.replace(ctx, before, rr); err != nil {
		return Record{}, err
	}
	rec.Created = true
	return rec, nil
}
func (p *Route53) CleanUpOwned(ctx context.Context, rec Record) error {
	if !rec.Created || rec.ID != strings.TrimSuffix(rec.Name, ".")+"." {
		return errors.New("dns provider: refusing unowned record cleanup")
	}
	rr, err := p.read(ctx, rec.Zone, rec.Name, rec.Value)
	if err != nil {
		return err
	}
	value := r53Value{Value: strconv.Quote(rec.Value)}
	if !slices.Contains(rr.Values, value) {
		return nil
	}
	before := rr
	rr.Values = slices.DeleteFunc(slices.Clone(rr.Values), func(v r53Value) bool { return v == value })
	return p.replace(ctx, before, rr)
}
