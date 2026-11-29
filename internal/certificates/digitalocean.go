package certificates

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/dnsprovider"
	"net/http"
	"time"
)

// Compatibility adapters preserve the ownership API used by the worker.
type ProviderRateLimit = dnsprovider.ProviderRateLimit
type DigitalOceanOption = dnsprovider.Option
type DigitalOcean struct{ *ProviderAdapter }

func WithEndpoint(endpoint string, client *http.Client, deadline time.Duration) DigitalOceanOption {
	return dnsprovider.WithHTTP(endpoint, client, deadline)
}
func NewDigitalOcean(token string, opts ...DigitalOceanOption) *DigitalOcean {
	return &DigitalOcean{&ProviderAdapter{dnsprovider.NewDigitalOcean("", token, opts...)}}
}

type ProviderAdapter struct{ Provider dnsprovider.OwnedProvider }

func (p *ProviderAdapter) Present(ctx context.Context, zone, name, value string) (DNSRecord, error) {
	return p.Provider.PresentOwned(ctx, zone, name, value)
}
func (p *ProviderAdapter) CleanUp(ctx context.Context, rec DNSRecord) error {
	return p.Provider.CleanUpOwned(ctx, rec)
}
func (p *ProviderAdapter) Find(ctx context.Context, zone, name, value string) (DNSRecord, int, error) {
	return p.Provider.Find(ctx, zone, name, value)
}
