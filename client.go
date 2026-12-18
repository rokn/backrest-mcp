package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/garethgeorge/backrest/gen/go/v1/v1connect"
)

// basicAuthTransport adds backrest credentials to every request. The
// credentials live only in this struct; they are never logged and never
// returned through a tool.
type basicAuthTransport struct {
	base     http.RoundTripper
	username string
	password string
}

func (t *basicAuthTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.SetBasicAuth(t.username, t.password)
	return t.base.RoundTrip(r)
}

func newBackrestClient(cfg *Config) (v1connect.BackrestClient, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // opt-in via env
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("reading BACKREST_CA_CERT_FILE: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("BACKREST_CA_CERT_FILE contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg

	var rt http.RoundTripper = tr
	if cfg.Username != "" {
		rt = &basicAuthTransport{base: tr, username: cfg.Username, password: cfg.Password}
	}

	hc := &http.Client{
		Transport: rt,
		// Never follow redirects: the auth transport would otherwise attach
		// credentials to whatever host the redirect points at.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return v1connect.NewBackrestClient(hc, cfg.BackrestURL), nil
}
