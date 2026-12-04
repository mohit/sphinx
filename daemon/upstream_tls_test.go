package daemon

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io/ioutil"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/Clever/sphinx/config"
)

// placeholderAuthorization is not a credential. Tests compare it to prove the
// proxy forwarded the client header on the upstream TLS connection.
const placeholderAuthorization = "Bearer placeholder"

const forwardedBody = "customer-record"

func TestMain(m *testing.M) {
	dir, err := ioutil.TempDir("", "sphinx-upstream-tls")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	pemBytes, err := writeTestCA(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := ioutil.WriteFile(filepath.Join(dir, "ca.pem"), pemBytes, 0600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// RootCAs is left unset, so the client uses the process trust store.
	// Point that store at the test CA before any handshake.
	if err := os.Setenv("SSL_CERT_FILE", filepath.Join(dir, "ca.pem")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.Setenv("SSL_CERT_DIR", filepath.Join(dir, "empty")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Go 1.22 and newer omit RSA key transport unless this is set. The release
	// image is Go 1.15, whose default client still offers those suites. Setting
	// it here keeps an unset cipher policy failing on newer toolchains too.
	godebug := os.Getenv("GODEBUG")
	if godebug == "" {
		godebug = "tlsrsakex=1"
	} else if !strings.Contains(godebug, "tlsrsakex=") {
		godebug = godebug + ",tlsrsakex=1"
	}
	if err := os.Setenv("GODEBUG", godebug); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

var testServerCert tls.Certificate

func writeTestCA(dir string) ([]byte, error) {
	if err := os.Mkdir(filepath.Join(dir, "empty"), 0700); err != nil {
		return nil, err
	}
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sphinx test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caTpl, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	testServerCert = tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), nil
}

type upstreamObservation struct {
	mu      sync.Mutex
	hit     bool
	version uint16
	cipher  uint16
	auth    string
	body    string
	path    string
}

func (o *upstreamObservation) record(r *http.Request) {
	body, _ := ioutil.ReadAll(r.Body)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.hit = true
	o.auth = r.Header.Get("Authorization")
	o.body = string(body)
	o.path = r.URL.Path
	if r.TLS != nil {
		o.version = r.TLS.Version
		o.cipher = r.TLS.CipherSuite
	}
}

func (o *upstreamObservation) snapshot() (bool, uint16, uint16, string, string, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hit, o.version, o.cipher, o.auth, o.body, o.path
}

func rsaKeyTransport(id uint16) bool {
	switch id {
	case tls.TLS_RSA_WITH_RC4_128_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384:
		return true
	default:
		return false
	}
}

func versionName(v uint16) string {
	switch v {
	case 0:
		return "unset"
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// proxyTransport returns the http.Transport the daemon's reverse proxy uses.
func proxyTransport(handler http.Handler) *http.Transport {
	var found *http.Transport
	seen := map[uintptr]struct{}{}
	var walk func(reflect.Value, int)
	walk = func(v reflect.Value, depth int) {
		if found != nil || depth > 12 || !v.IsValid() {
			return
		}
		switch v.Kind() {
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem(), depth+1)
			}
		case reflect.Ptr:
			if v.IsNil() {
				return
			}
			if _, ok := seen[v.Pointer()]; ok {
				return
			}
			seen[v.Pointer()] = struct{}{}
			if v.Type() == reflect.TypeOf(&httputil.ReverseProxy{}) {
				// The proxy sits in an unexported field, so reflect will not
				// Interface it. The pointer itself is still the live value.
				proxy := (*httputil.ReverseProxy)(unsafe.Pointer(v.Pointer()))
				found, _ = proxy.Transport.(*http.Transport)
				return
			}
			walk(v.Elem(), depth+1)
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i), depth+1)
			}
		}
	}
	walk(reflect.ValueOf(handler), 0)
	return found
}

func tlsPolicyProblem(tr *http.Transport) string {
	if tr == nil {
		return "daemon reverse proxy has no http.Transport"
	}
	cfg := tr.TLSClientConfig
	if cfg == nil || cfg.MinVersion < tls.VersionTLS12 {
		min := uint16(0)
		if cfg != nil {
			min = cfg.MinVersion
		}
		return fmt.Sprintf("outbound TLS minimum is %s; release builds use Go 1.15, whose zero minimum is TLS 1.0", versionName(min))
	}
	if cfg.MinVersion < tls.VersionTLS13 && (len(cfg.CipherSuites) == 0 || cipherListHasRSAKeyTransport(cfg.CipherSuites)) {
		return "outbound cipher list is unset or still contains an RSA key-transport suite"
	}
	return ""
}

func cipherListHasRSAKeyTransport(ids []uint16) bool {
	for _, id := range ids {
		if rsaKeyTransport(id) {
			return true
		}
	}
	return false
}

func freeAddr() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func startUpstream(tlsConf *tls.Config, obs *upstreamObservation) (string, func()) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsConf)
	if err != nil {
		panic(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			obs.record(r)
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("upstream-ok"))
		}),
	}
	go srv.Serve(ln)
	return ln.Addr().String(), func() {
		srv.Close()
	}
}

func startProxy(t *testing.T, handler, upstreamAddr string) *daemon {
	t.Helper()
	listen := freeAddr()
	conf := config.Config{
		Proxy: config.Proxy{
			Handler:      handler,
			Host:         "https://" + upstreamAddr,
			Listen:       listen,
			AllowOnError: true,
		},
		Storage: map[string]string{"type": "memory"},
		Limits: map[string]config.Limit{
			"open": {
				Interval: 60,
				Max:      10000,
				Keys:     map[string]interface{}{"ip": ""},
			},
		},
	}
	d, err := New(conf)
	if err != nil {
		t.Fatalf("New daemon: %v", err)
	}
	go d.Start()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", listen, 50*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy did not listen on %s: %v", listen, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return d.(*daemon)
}

func forwardThroughProxy(t *testing.T, listen string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+listen+"/customer/records", strings.NewReader(forwardedBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", placeholderAuthorization)
	req.Header.Set("Content-Type", "text/plain")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	ioutil.ReadAll(resp.Body)
	resp.Body.Close()
	return resp
}

func negotiatedDescription(version, cipher uint16, auth, body, path string) string {
	return fmt.Sprintf("version %s cipher %s path %s authorization forwarded %t body forwarded %t",
		versionName(version), tls.CipherSuiteName(cipher), path,
		auth == placeholderAuthorization, body == forwardedBody)
}

type upstreamCase struct {
	name   string
	server *tls.Config
	// refuse is true when a fixed proxy must not complete this handshake.
	refuse bool
}

func TestProxyUpstreamTLS(t *testing.T) {
	rsaOnly := []uint16{
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	}
	cases := []upstreamCase{
		{
			name: "tls10",
			server: &tls.Config{
				Certificates: []tls.Certificate{testServerCert},
				MinVersion:   tls.VersionTLS10,
				MaxVersion:   tls.VersionTLS10,
			},
			refuse: true,
		},
		{
			name: "tls11",
			server: &tls.Config{
				Certificates: []tls.Certificate{testServerCert},
				MinVersion:   tls.VersionTLS11,
				MaxVersion:   tls.VersionTLS11,
			},
			refuse: true,
		},
		{
			name: "rsa-key-transport",
			server: &tls.Config{
				Certificates: []tls.Certificate{testServerCert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: rsaOnly,
			},
			refuse: true,
		},
		{
			name: "tls12-ecdhe",
			server: &tls.Config{
				Certificates: []tls.Certificate{testServerCert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
			},
			refuse: false,
		},
	}

	for _, handler := range []string{"http", "httplogger"} {
		for _, tc := range cases {
			tc := tc
			handler := handler
			t.Run(handler+"/"+tc.name, func(t *testing.T) {
				obs := &upstreamObservation{}
				addr, stop := startUpstream(tc.server, obs)
				defer stop()

				d := startProxy(t, handler, addr)
				resp := forwardThroughProxy(t, d.proxy.Listen)
				hit, version, cipher, auth, body, path := obs.snapshot()

				if tc.refuse {
					if hit {
						t.Fatalf("proxy forwarded a client request, including authorization material, over %s",
							negotiatedDescription(version, cipher, auth, body, path))
					}
					if resp.StatusCode != http.StatusBadGateway {
						t.Fatalf("status %d, want 502 when the upstream handshake is refused", resp.StatusCode)
					}
				} else {
					if !hit || resp.StatusCode != http.StatusOK {
						t.Fatalf("proxy did not forward over an acceptable handshake: status %d hit %t %s",
							resp.StatusCode, hit, negotiatedDescription(version, cipher, auth, body, path))
					}
					if version < tls.VersionTLS12 || rsaKeyTransport(cipher) {
						t.Fatalf("acceptable upstream negotiated %s", negotiatedDescription(version, cipher, auth, body, path))
					}
					if auth != placeholderAuthorization || body != forwardedBody || path != "/customer/records" {
						t.Fatalf("forwarded request mismatch: %s", negotiatedDescription(version, cipher, auth, body, path))
					}
				}

				if problem := tlsPolicyProblem(proxyTransport(d.handler)); problem != "" {
					t.Fatal(problem)
				}
			})
		}
	}
}
