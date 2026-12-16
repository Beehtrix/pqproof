package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// connectOut runs connect and returns its exit code and stdout.
func connectOut(t *testing.T, args ...string) (int, string) {
	t.Helper()
	r, w, _ := os.Pipe()
	stdout := os.Stdout
	os.Stdout = w
	code := connect(args)
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)
	return code, string(out)
}

func listen(t *testing.T, dir, alg, groups string) (string, string) {
	t.Helper()
	certDir := filepath.Join(dir, alg)
	if err := cert([]string{"-alg=" + alg, certDir}); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	ids, err := parseGroups(groups)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serveConfig(pair, ids))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { c.(*tls.Conn).Handshake(); c.Close() }(c)
		}
	}()
	return ln.Addr().String(), filepath.Join(certDir, "ca.pem")
}

func line(out, key string) string {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, key+": "); ok {
			return v
		}
	}
	return "(none)"
}

// The -groups order is the server's preference: offered hybrid and classical together, a classical-first server
// picks the classical group, a hybrid-first server the hybrid one, and either still takes a hybrid-only offer.
func TestServeGroupOrderIsServerPreference(t *testing.T) {
	dir := t.TempDir()
	both := "-groups=X25519MLKEM768,X25519,P-256,P-384"
	for _, c := range []struct{ groups, offer, want string }{
		{"X25519,X25519MLKEM768", both, "X25519"},
		{"P-384,X25519MLKEM768", both, "P-384"},
		{"P-384,SecP384r1MLKEM1024", "-groups=SecP384r1MLKEM1024,X25519,P-256,P-384", "P-384"},
		{"X25519MLKEM768,X25519", both, "X25519MLKEM768"},
		{"X25519,X25519MLKEM768", "-groups=X25519MLKEM768", "X25519MLKEM768"},
	} {
		addr, ca := listen(t, filepath.Join(dir, strings.ReplaceAll(c.groups, ",", "_")), "ecdsa", c.groups)
		code, out := connectOut(t, c.offer, "-ca="+ca, "-servername=localhost", "-wait=2s", addr)
		if code != 0 || line(out, "group") != c.want {
			t.Fatalf("serve %s, connect %s: exit %d, group %q, want %q\n%s", c.groups, c.offer, code, line(out, "group"), c.want, out)
		}
	}
}

// chain_sig and chain_key list the chain the server sent, verified_key the chain that verified it (trust anchor included).
func TestChainLines(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ alg, sig, key, verified string }{
		{"mldsa65", "ML-DSA-65", "ML-DSA-65", "ML-DSA-65,ML-DSA-65"},
		{"mldsa65-leaf", "ECDSA-SHA256", "ML-DSA-65", "ML-DSA-65,ECDSA-P-256"},
		{"ecdsa", "ECDSA-SHA256", "ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256"},
	} {
		addr, ca := listen(t, dir, c.alg, "X25519MLKEM768")
		code, out := connectOut(t, "-groups=X25519MLKEM768", "-ca="+ca, "-servername=localhost", "-wait=2s", addr)
		got := [4]string{line(out, "cert_sig"), line(out, "chain_sig"), line(out, "chain_key"), line(out, "verified_key")}
		want := [4]string{c.sig, c.sig, c.key, c.verified}
		if code != 0 || got != want {
			t.Fatalf("-alg=%s: exit %d, (cert_sig, chain_sig, chain_key, verified_key) = %q, want %q\n%s", c.alg, code, got, want, out)
		}
	}
}

// A name taken from a peer's certificate must not add a line or a list item.
func TestCertListKeepsOneLine(t *testing.T) {
	odd := func(*x509.Certificate) string { return "a,b\nc d" }
	if got := certList([]*x509.Certificate{{}, {}}, odd); got != "a?b?c?d,a?b?c?d" {
		t.Fatalf("certList = %q", got)
	}
}

// A server picks the DNS names that go into a verification error, so the error line must stay one line.
func TestOneLine(t *testing.T) {
	if got := oneLine("x509: name a\rfake: v\x1b[31m\nb\u2028c"); got != "x509: name a fake: v [31m b c" {
		t.Fatalf("oneLine = %q", got)
	}
}
