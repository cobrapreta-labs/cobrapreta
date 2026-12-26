package tlsguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync/atomic"
	"time"
)

type ctxKey struct{}

// ClientHelloProfile captures lightweight, non-blocking TLS handshake metadata used by Pheromone
// to detect raw automation tools spoofing desktop browser User-Agent headers.
type ClientHelloProfile struct {
	Present    bool
	CipherCnt  int
	CurveCnt   int
	PointCnt   int
	HasH2ALPN  bool
	HasSNI     bool
	HasGREASE  bool
	ServerName string
}

// WithProfile attaches a captured ClientHelloProfile directly to a request context.
func WithProfile(ctx context.Context, p ClientHelloProfile) context.Context {
	holder := &atomic.Pointer[ClientHelloProfile]{}
	cp := p
	holder.Store(&cp)
	return context.WithValue(ctx, ctxKey{}, holder)
}

// FromContext extracts a captured ClientHelloProfile from a request context in a race-free atomic load.
func FromContext(ctx context.Context) (ClientHelloProfile, bool) {
	if ctx == nil {
		return ClientHelloProfile{}, false
	}
	holder, ok := ctx.Value(ctxKey{}).(*atomic.Pointer[ClientHelloProfile])
	if !ok || holder == nil {
		return ClientHelloProfile{}, false
	}
	ptr := holder.Load()
	if ptr == nil || !ptr.Present {
		return ClientHelloProfile{}, false
	}
	return *ptr, true
}

// trackedConn holds an atomic pointer populated during the TLS GetConfigForClient handshake callback
// after http.Server.ConnContext has already attached the holder to the connection context.
type trackedConn struct {
	net.Conn
	holder *atomic.Pointer[ClientHelloProfile]
}

type trackedListener struct {
	net.Listener
}

func (l *trackedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &trackedConn{
		Conn:   c,
		holder: &atomic.Pointer[ClientHelloProfile]{},
	}, nil
}

// InspectClientHello extracts browser handshake invariants (ALPN h2, cipher/curve counts, SNI, GREASE) from tls.ClientHelloInfo.
func InspectClientHello(hello *tls.ClientHelloInfo) ClientHelloProfile {
	if hello == nil {
		return ClientHelloProfile{}
	}
	p := ClientHelloProfile{
		Present:    true,
		CipherCnt:  len(hello.CipherSuites),
		CurveCnt:   len(hello.SupportedCurves),
		PointCnt:   len(hello.SupportedPoints),
		HasSNI:     hello.ServerName != "",
		ServerName: hello.ServerName,
	}
	for _, proto := range hello.SupportedProtos {
		if proto == "h2" {
			p.HasH2ALPN = true
			break
		}
	}
	for _, cs := range hello.CipherSuites {
		if isGREASEUint16(cs) {
			p.HasGREASE = true
			break
		}
	}
	if !p.HasGREASE {
		for _, cv := range hello.SupportedCurves {
			if isGREASEUint16(uint16(cv)) {
				p.HasGREASE = true
				break
			}
		}
	}
	return p
}

func isGREASEUint16(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// NewTLSListener wraps baseListener so every TLS handshake atomically records its ClientHelloProfile before HTTP request dispatch.
func NewTLSListener(baseListener net.Listener, baseCert tls.Certificate) net.Listener {
	tl := &trackedListener{Listener: baseListener}
	baseCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{baseCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	baseCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		prof := InspectClientHello(hello)
		if hello != nil && hello.Conn != nil {
			if tc, ok := hello.Conn.(*trackedConn); ok && tc.holder != nil {
				tc.holder.Store(&prof)
			}
		}
		return nil, nil
	}
	return tls.NewListener(tl, baseCfg)
}

// ConnContext attaches the connection's atomic ClientHelloProfile holder before tls.Conn.Handshake runs.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if tlsConn, ok := c.(*tls.Conn); ok {
		if inner, ok := tlsConn.NetConn().(*trackedConn); ok && inner.holder != nil {
			return context.WithValue(ctx, ctxKey{}, inner.holder)
		}
	}
	if tc, ok := c.(*trackedConn); ok && tc.holder != nil {
		return context.WithValue(ctx, ctxKey{}, tc.holder)
	}
	return ctx
}

// GenerateEphemeralSelfSignedCert generates an in-memory ECDSA P-256 TLS certificate for local testing and Arena verification.
func GenerateEphemeralSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"Edge Gateway"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}
