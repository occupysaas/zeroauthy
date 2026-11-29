package dnsprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/hostname"
)

const digitalOceanAPI = "https://api.digitalocean.com"

type ProviderRateLimit struct{ RetryAfter time.Duration }

func (e *ProviderRateLimit) Error() string { return "dns provider rate limited the request" }

// DigitalOcean manages TXT records in one deployment-owned zone.
type DigitalOcean struct {
	token, zone string
	httpConfig
}

func NewDigitalOcean(zone, token string, opts ...Option) *DigitalOcean {
	return &DigitalOcean{token: token, zone: zone, httpConfig: newHTTP(digitalOceanAPI, opts)}
}
func (d *DigitalOcean) Present(ctx context.Context, name, value string) error {
	_, err := d.PresentOwned(ctx, d.zone, name, value)
	return err
}
func (d *DigitalOcean) CleanUp(ctx context.Context, name, value string) error {
	rec, n, err := d.Find(ctx, d.zone, name, value)
	if err != nil || n == 0 {
		return err
	}
	if n != 1 {
		return errors.New("dns provider: ambiguous TXT ownership")
	}
	rec.Created = true
	return d.CleanUpOwned(ctx, rec)
}

type doRecord struct {
	ID   int64  `json:"id,omitempty"`
	Type string `json:"type"`
	Name string `json:"name"`
	Data string `json:"data"`
	TTL  int    `json:"ttl,omitempty"`
}

// relative maps a fully qualified name to the zone-relative record name.
func relative(zone, name string) (string, string, error) {
	z, err := hostname.NormalizeDNSName(zone)
	if err != nil {
		return "", "", fmt.Errorf("dns provider: invalid zone")
	}
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	if n == z {
		return z, "@", nil
	}
	rel, ok := strings.CutSuffix(n, "."+z)
	if !ok || rel == "" {
		return "", "", fmt.Errorf("dns provider: %q is not inside zone %q", n, z)
	}
	return z, rel, nil
}

func (d *DigitalOcean) do(ctx context.Context, method, path string, query url.Values, body any, out any) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, d.deadline)
	defer cancel()
	u := d.endpoint + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, errors.New("dns provider: request could not be built")
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, fmt.Errorf("dns provider: %s %s: %w", method, path, ctx.Err())
		}
		return 0, fmt.Errorf("dns provider: %s %s failed", method, path)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return resp.StatusCode, &ProviderRateLimit{RetryAfter: time.Duration(secs) * time.Second}
	}
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("dns provider: %s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("dns provider: malformed %s %s response", method, path)
		}
	}
	return resp.StatusCode, nil
}

// Find returns the first TXT record at name with exactly value, and how many
// such records exist.
func (d *DigitalOcean) Find(ctx context.Context, zone, name, value string) (Record, int, error) {
	z, _, err := validRecord(zone, name, value)
	if err != nil {
		return Record{}, 0, err
	}
	fqdn := strings.TrimSuffix(strings.ToLower(name), ".")
	var out struct {
		Records []doRecord `json:"domain_records"`
	}
	if _, err := d.do(ctx, http.MethodGet, "/v2/domains/"+url.PathEscape(z)+"/records", url.Values{"type": {"TXT"}, "name": {fqdn}, "per_page": {"200"}}, nil, &out); err != nil {
		return Record{}, 0, err
	}
	var first Record
	n := 0
	for _, r := range out.Records {
		if r.Type == "TXT" && r.Data == value {
			if n == 0 {
				first = Record{ID: strconv.FormatInt(r.ID, 10), Zone: z, Name: fqdn, Value: value}
			}
			n++
		}
	}
	return first, n, nil
}

// Present creates the TXT value unless an identical one exists; then it
// reports Created false, so CleanUp will never remove it.
func (d *DigitalOcean) PresentOwned(ctx context.Context, zone, name, value string) (Record, error) {
	z, rel, err := validRecord(zone, name, value)
	if err != nil {
		return Record{}, err
	}
	if existing, n, err := d.Find(ctx, zone, name, value); err != nil {
		return Record{}, err
	} else if n > 0 {
		return existing, nil
	}
	var out struct {
		Record doRecord `json:"domain_record"`
	}
	if _, err := d.do(ctx, http.MethodPost, "/v2/domains/"+url.PathEscape(z)+"/records", nil, doRecord{Type: "TXT", Name: rel, Data: value, TTL: 30}, &out); err != nil {
		return Record{}, err
	}
	if out.Record.ID == 0 {
		return Record{}, errors.New("dns provider: create returned no record ID")
	}
	return Record{ID: strconv.FormatInt(out.Record.ID, 10), Zone: z, Name: strings.TrimSuffix(strings.ToLower(name), "."), Value: value, Created: true}, nil
}

// CleanUp deletes exactly the record this deployment created, by ID.
func (d *DigitalOcean) CleanUpOwned(ctx context.Context, rec Record) error {
	if !rec.Created || rec.ID == "" {
		return errors.New("dns provider: refusing to delete a record this deployment did not create")
	}
	if _, err := strconv.ParseInt(rec.ID, 10, 64); err != nil {
		return errors.New("dns provider: invalid record ID")
	}
	code, err := d.do(ctx, http.MethodDelete, "/v2/domains/"+url.PathEscape(rec.Zone)+"/records/"+rec.ID, nil, nil, nil)
	if code == http.StatusNotFound {
		return nil // already gone
	}
	return err
}
