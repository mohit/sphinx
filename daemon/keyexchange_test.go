package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/session"
)

// defaultCurveIDs is the Go 1.25 key-exchange list used when CurvePreferences
// is empty and GODEBUG does not set tlsmlkem=0.
func defaultCurveIDs() []tls.CurveID {
	return []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}
}

func ephemeralCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestProxyAndDynamoDBUseDefaultHybridKeyExchange checks the two outbound TLS
// clients. The reverse proxy leaves TLSClientConfig unset. The DynamoDB
// session is built the same way as ratelimiter.resolveBucketStore and also
// leaves CurvePreferences unset.
func TestProxyAndDynamoDBUseDefaultHybridKeyExchange(t *testing.T) {
	for _, key := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
		"http_proxy", "https_proxy", "all_proxy",
	} {
		t.Setenv(key, "")
	}

	var mu sync.Mutex
	var hellos [][]tls.CurveID
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{ephemeralCert(t)},
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			hellos = append(hellos, slices.Clone(info.SupportedCurves))
			mu.Unlock()
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	conf, err := config.New("../example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	conf.Proxy.Host = "https://" + ln.Addr().String()
	d, err := New(conf)
	if err != nil {
		t.Fatal(err)
	}
	handler, ok := d.(http.Handler)
	if !ok {
		t.Fatal("daemon is not an http handler")
	}
	req := httptest.NewRequest(http.MethodGet, "http://sphinx.example/pq-check", nil)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	sess := session.New(&aws.Config{
		Region:     aws.String("us-west-1"),
		MaxRetries: aws.Int(0),
	})
	if sess.Config.HTTPClient == nil {
		t.Fatal("dynamodb session has no http client")
	}
	// A nil Transport uses http.DefaultTransport, whose TLSClientConfig is nil.
	if tr, ok := sess.Config.HTTPClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil && len(tr.TLSClientConfig.CurvePreferences) != 0 {
		t.Fatalf("dynamodb CurvePreferences = %v", tr.TLSClientConfig.CurvePreferences)
	}
	dynReq, err := http.NewRequest(http.MethodGet, "https://"+ln.Addr().String()+"/pq-check", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *sess.Config.HTTPClient
	client.Timeout = 5 * time.Second
	_, _ = client.Do(dynReq)

	deadline := time.Now().Add(5 * time.Second)
	var got [][]tls.CurveID
	for {
		mu.Lock()
		got = append([][]tls.CurveID(nil), hellos...)
		mu.Unlock()
		if len(got) >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(got) < 2 {
		t.Fatalf("got %d client hellos, want the reverse proxy and the dynamodb client", len(got))
	}
	want := defaultCurveIDs()
	for i, curves := range got {
		if !slices.Equal(curves, want) {
			t.Fatalf("client hello %d curves = %v, want %v", i, curves, want)
		}
	}
}
