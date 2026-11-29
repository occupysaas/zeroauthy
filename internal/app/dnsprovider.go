package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/config"
	"github.com/zeroauthy/zeroauthy/internal/dnsprovider"
)

func dnsCredential(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("app: DNS credential file is unreadable")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return "", errors.New("app: DNS credential file exceeds limit or is unreadable")
	}
	value := strings.TrimSpace(string(b))
	if value == "" || strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("app: DNS credential file is empty or malformed")
	}
	return value, nil
}
func deploymentDNSProvider(w config.HostedWildcard) (dnsprovider.OwnedProvider, error) {
	read := func(key, path string) (string, error) {
		value, err := dnsCredential(path)
		if err != nil {
			return "", fmt.Errorf("app: server.acme.hosted_wildcard.%s: %w", key, err)
		}
		return value, nil
	}
	switch w.Provider {
	case "", "digitalocean", "cloudflare":
		token, err := read("token_file", w.TokenFile)
		if err != nil {
			return nil, err
		}
		if w.Provider == "cloudflare" {
			return dnsprovider.NewCloudflare(w.Zone, w.ZoneID, token), nil
		}
		return dnsprovider.NewDigitalOcean(w.Zone, token), nil
	case "route53":
		id, err := read("access_key_id_file", w.AccessKeyIDFile)
		if err != nil {
			return nil, err
		}
		secret, err := read("secret_access_key_file", w.SecretAccessKeyFile)
		if err != nil {
			return nil, err
		}
		return dnsprovider.NewRoute53(w.Zone, w.ZoneID, id, secret), nil
	case "rfc2136":
		secret, err := read("tsig_secret_file", w.TSIGSecretFile)
		if err != nil {
			return nil, err
		}
		return dnsprovider.NewRFC2136(w.Zone, w.DNSUpdateServer, w.TSIGKeyName, secret, w.DNSUpdateTransport)
	}
	return nil, errors.New("app: unsupported DNS provider")
}
