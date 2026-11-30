package app

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/config"
	"github.com/zeroauthy/zeroauthy/internal/dnsprovider"
)

func TestDeploymentDNSProviders(t *testing.T) {
	file := func(value string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "credential")
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	for _, provider := range []string{"digitalocean", "cloudflare", "route53", "rfc2136"} {
		t.Run(provider, func(t *testing.T) {
			cfg := config.HostedWildcard{Provider: provider, Zone: "example.test", ZoneID: "test-zone", TokenFile: file("throwaway-token"), AccessKeyIDFile: file("throwaway-id"), SecretAccessKeyFile: file("throwaway-secret"), DNSUpdateServer: "127.0.0.1:53", TSIGKeyName: "test-key.example.test", TSIGSecretFile: file(base64.StdEncoding.EncodeToString(secret))}
			p, err := deploymentDNSProvider(cfg)
			if err != nil {
				t.Fatal(err)
			}
			switch provider {
			case "digitalocean":
				if _, ok := p.(*dnsprovider.DigitalOcean); !ok {
					t.Fatal("wrong provider")
				}
			case "cloudflare":
				if _, ok := p.(*dnsprovider.Cloudflare); !ok {
					t.Fatal("wrong provider")
				}
			case "route53":
				if _, ok := p.(*dnsprovider.Route53); !ok {
					t.Fatal("wrong provider")
				}
			case "rfc2136":
				if _, ok := p.(*dnsprovider.RFC2136); !ok {
					t.Fatal("wrong provider")
				}
			}
		})
	}
	for _, value := range []string{"", strings.Repeat("x", 4097), "token\nother", "a\x00b"} {
		if _, err := dnsCredential(file(value)); err == nil {
			t.Fatal("accepted malformed credential")
		}
	}
	if _, err := dnsCredential("/does/not/exist"); err == nil {
		t.Fatal("accepted absent credential")
	}
	if _, err := deploymentDNSProvider(config.HostedWildcard{Provider: "unknown"}); err == nil {
		t.Fatal("accepted unknown provider")
	}
}
