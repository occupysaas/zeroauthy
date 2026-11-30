package dnsprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type Cloudflare struct {
	zone, zoneID, token string
	httpConfig
}

func NewCloudflare(zone, zoneID, token string, opts ...Option) *Cloudflare {
	return &Cloudflare{zone: zone, zoneID: zoneID, token: token, httpConfig: newHTTP("https://api.cloudflare.com/client/v4", opts)}
}
func (p *Cloudflare) Present(ctx context.Context, name, value string) error {
	_, err := p.PresentOwned(ctx, p.zone, name, value)
	return err
}
func (p *Cloudflare) CleanUp(ctx context.Context, name, value string) error {
	return cleanupValue(ctx, p, p.zone, name, value)
}
func cleanupValue(ctx context.Context, p OwnedProvider, zone, name, value string) error {
	rec, n, err := p.Find(ctx, zone, name, value)
	if err != nil || n == 0 {
		return err
	}
	if n != 1 {
		return errors.New("dns provider: ambiguous TXT ownership")
	}
	rec.Created = true
	return p.CleanUpOwned(ctx, rec)
}

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl,omitempty"`
}

func (p *Cloudflare) request(ctx context.Context, method, path string, body any, out any) error {
	if !validID(p.zoneID) {
		return errors.New("dns provider: invalid Cloudflare zone ID")
	}
	ctx, cancel := context.WithTimeout(ctx, p.deadline)
	defer cancel()
	var b []byte
	if body != nil {
		var err error
		b, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint+"/zones/"+p.zoneID+"/dns_records"+path, bytes.NewReader(b))
	if err != nil {
		return errors.New("dns provider: invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("dns provider: Cloudflare request failed")
	}
	defer resp.Body.Close()
	if method == "DELETE" && resp.StatusCode == 404 {
		return json.Unmarshal([]byte(`{"success":true}`), out)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("dns provider: Cloudflare rejected request")
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return errors.New("dns provider: malformed Cloudflare response")
	}
	return nil
}
func (p *Cloudflare) Find(ctx context.Context, zone, name, value string) (Record, int, error) {
	z, _, err := validRecord(zone, name, value)
	if err != nil {
		return Record{}, 0, err
	}
	if p.zone != "" && z != strings.TrimSuffix(strings.ToLower(p.zone), ".") {
		return Record{}, 0, errors.New("dns provider: wrong zone")
	}
	fqdn := strings.TrimSuffix(strings.ToLower(name), ".")
	var first Record
	n := 0
	for page := 1; page <= 10; page++ {
		q := url.Values{"type": {"TXT"}, "name.exact": {fqdn}, "content.exact": {value}, "per_page": {"100"}, "page": {strconv.Itoa(page)}}
		var out struct {
			Success bool       `json:"success"`
			Result  []cfRecord `json:"result"`
			Info    struct {
				Total int `json:"total_pages"`
			} `json:"result_info"`
		}
		if err = p.request(ctx, "GET", "?"+q.Encode(), nil, &out); err != nil {
			return Record{}, 0, err
		}
		if !out.Success {
			return Record{}, 0, errors.New("dns provider: Cloudflare rejected lookup")
		}
		for _, r := range out.Result {
			if r.Type == "TXT" && strings.EqualFold(strings.TrimSuffix(r.Name, "."), fqdn) && r.Content == value {
				if !validID(r.ID) {
					return Record{}, 0, errors.New("dns provider: invalid record ID")
				}
				if n == 0 {
					first = Record{ID: r.ID, Zone: z, Name: fqdn, Value: value}
				}
				n++
			}
		}
		if page >= out.Info.Total {
			return first, n, nil
		}
	}
	return Record{}, 0, errors.New("dns provider: too many Cloudflare records")
}
func (p *Cloudflare) PresentOwned(ctx context.Context, zone, name, value string) (Record, error) {
	rec, n, err := p.Find(ctx, zone, name, value)
	if err != nil || n > 0 {
		return rec, err
	}
	var out struct {
		Success bool     `json:"success"`
		Result  cfRecord `json:"result"`
	}
	if err = p.request(ctx, "POST", "", cfRecord{Type: "TXT", Name: strings.TrimSuffix(name, "."), Content: value, TTL: 60}, &out); err != nil {
		return Record{}, err
	}
	if !out.Success || !validID(out.Result.ID) {
		return Record{}, errors.New("dns provider: Cloudflare create returned no record")
	}
	return Record{ID: out.Result.ID, Zone: zone, Name: strings.TrimSuffix(name, "."), Value: value, Created: true}, nil
}
func (p *Cloudflare) CleanUpOwned(ctx context.Context, rec Record) error {
	if !rec.Created || !validID(rec.ID) {
		return errors.New("dns provider: refusing unowned record cleanup")
	}
	if _, _, err := validRecord(rec.Zone, rec.Name, rec.Value); err != nil {
		return err
	}
	var out struct {
		Success bool `json:"success"`
	}
	if err := p.request(ctx, "DELETE", "/"+rec.ID, nil, &out); err != nil {
		return err
	}
	// A 404 is idempotent; a successful API response explicitly reports success.
	if !out.Success { // distinguish 404 without exposing provider response bodies
		// request sets success for an already absent record.
		return errors.New("dns provider: Cloudflare cleanup rejected")
	}
	return nil
}
