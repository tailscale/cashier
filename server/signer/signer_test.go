package signer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stripe/krl"
	"golang.org/x/crypto/ssh"

	"github.com/cashier-go/cashier/lib"
	"github.com/cashier-go/cashier/server/config"
	"github.com/cashier-go/cashier/server/store"
	"github.com/cashier-go/cashier/testdata"
)

var (
	key, _ = ssh.ParsePrivateKey(testdata.Priv)
	signer = &KeySigner{
		ca:          key,
		validity:    12 * time.Hour,
		principals:  []string{"ec2-user"},
		permissions: []string{"permit-pty", "force-command=/bin/ls"},
	}
)

func TestCert(t *testing.T) {
	r := &lib.SignRequest{
		Key:        string(testdata.Pub),
		ValidUntil: time.Now().Add(1 * time.Hour),
		Message:    "hello world",
	}
	cert, err := signer.SignUserKey(r, "gopher1")
	if err != nil {
		t.Error(err)
	}
	if !bytes.Equal(cert.SignatureKey.Marshal(), signer.ca.PublicKey().Marshal()) {
		t.Error("Cert signer and server signer don't match")
	}
	var principals []string
	principals = append(principals, "gopher1")
	principals = append(principals, signer.principals...)
	if !reflect.DeepEqual(cert.ValidPrincipals, principals) {
		t.Errorf("Expected %s, got %s", cert.ValidPrincipals, principals)
	}
	k1, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Key))
	if err != nil {
		t.Errorf("Unable to parse key: %v", err)
	}
	k2 := cert.Key
	if !bytes.Equal(k1.Marshal(), k2.Marshal()) {
		t.Error("Cert key doesn't match public key")
	}
	if cert.ValidBefore != uint64(r.ValidUntil.Unix()) {
		t.Errorf("Invalid validity, expected %d, got %d", r.ValidUntil.Unix(), cert.ValidBefore)
	}
}

func TestRevocationList(t *testing.T) {
	r := &lib.SignRequest{
		Key:        string(testdata.Pub),
		ValidUntil: time.Now().Add(1 * time.Hour),
	}
	cert1, _ := signer.SignUserKey(r, "revoked")
	cert2, _ := signer.SignUserKey(r, "ok")
	var rec []*store.CertRecord
	rec = append(rec, &store.CertRecord{
		KeyID: cert1.KeyId,
	})
	rl, err := signer.GenerateRevocationList(rec)
	if err != nil {
		t.Error(err)
	}
	k, err := krl.ParseKRL(rl)
	if err != nil {
		t.Error(err)
	}
	if !k.IsRevoked(cert1) {
		t.Errorf("expected cert %s to be revoked", cert1.KeyId)
	}
	if k.IsRevoked(cert2) {
		t.Errorf("cert %s should not be revoked", cert2.KeyId)
	}
}

func TestPermissions(t *testing.T) {
	r := &lib.SignRequest{
		Key:        string(testdata.Pub),
		ValidUntil: time.Now().Add(1 * time.Hour),
	}
	cert, err := signer.SignUserKey(r, "gopher1")
	if err != nil {
		t.Error(err)
	}
	want := struct {
		extensions map[string]string
		options    map[string]string
	}{
		extensions: map[string]string{"permit-pty": ""},
		options:    map[string]string{"force-command": "/bin/ls"},
	}
	if !reflect.DeepEqual(cert.Extensions, want.extensions) {
		t.Errorf("Wrong permissions: wanted: %v got :%v", cert.Extensions, want.extensions)
	}
	if !reflect.DeepEqual(cert.CriticalOptions, want.options) {
		t.Errorf("Wrong options: wanted: %v got :%v", cert.CriticalOptions, want.options)
	}
}

func TestCertValidity(t *testing.T) {
	tests := []struct {
		name       string
		validUntil time.Time
	}{
		{
			"unset",
			time.Time{},
		},
		{
			"in the past",
			time.Now().Add(-1 * time.Hour),
		},
		{
			"beyond max validity",
			time.Now().Add(24 * time.Hour),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := &lib.SignRequest{
				Key:        string(testdata.Pub),
				ValidUntil: test.validUntil,
			}
			cert, err := signer.SignUserKey(r, "gopher1")
			if err != nil {
				t.Fatal(err)
			}
			max := uint64(time.Now().UTC().Add(signer.validity).Unix())
			if cert.ValidBefore > max {
				t.Errorf("cert valid until %d, which is beyond the maximum of %d", cert.ValidBefore, max)
			}
			if cert.ValidBefore < max-60 {
				t.Errorf("expected cert to be clamped to the maximum validity, got %d want ~%d", cert.ValidBefore, max)
			}
		})
	}
}

func writeKey(t *testing.T, key []byte) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "signing_key")
	if err := os.WriteFile(f, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSignHybridUserKey(t *testing.T) {
	r := &lib.SignRequest{Key: string(testdata.HybridPub), ValidUntil: time.Now().Add(1 * time.Hour)}
	cert, err := signer.SignUserKey(r, "gopher1")
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.Key.Type(); got != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Errorf("cert key type = %q, want %q", got, ssh.KeyAlgoMLDSA44Ed25519)
	}
}

func TestHybridSigningKey(t *testing.T) {
	s, err := New(&config.SSH{SigningKey: writeKey(t, testdata.HybridCA), MaxAge: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	r := &lib.SignRequest{Key: string(testdata.HybridPub), ValidUntil: time.Now().Add(1 * time.Hour)}
	cert, err := s.SignUserKey(r, "gopher1")
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.Signature.Format; got != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Errorf("cert signature format = %q, want %q", got, ssh.KeyAlgoMLDSA44Ed25519)
	}
	checker := ssh.CertChecker{}
	if err := checker.CheckCert("gopher1", cert); err != nil {
		t.Errorf("issued cert does not verify: %v", err)
	}
}

func ecdsaPub(t *testing.T, curve elliptic.Curve) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(pub)
}

func TestRequirePQCKeys(t *testing.T) {
	tests := []struct {
		name    string
		require bool
		key     []byte
		wantErr bool
	}{
		{"rsa key allowed when not required", false, testdata.Pub, false},
		{"hybrid key allowed when not required", false, testdata.HybridPub, false},
		{"rsa key rejected when required", true, testdata.Pub, true},
		{"ecdsa p256 key rejected when required", true, ecdsaPub(t, elliptic.P256()), true},
		{"ecdsa p521 key rejected when required", true, ecdsaPub(t, elliptic.P521()), true},
		{"ecdsa p384 key allowed when required", true, ecdsaPub(t, elliptic.P384()), false},
		{"hybrid key allowed when required", true, testdata.HybridPub, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s, err := New(&config.SSH{SigningKey: writeKey(t, testdata.HybridCA), MaxAge: "1h", RequirePQCKeys: test.require})
			if err != nil {
				t.Fatal(err)
			}
			r := &lib.SignRequest{Key: string(test.key), ValidUntil: time.Now().Add(1 * time.Hour)}
			cert, err := s.SignUserKey(r, "gopher1")
			if test.wantErr {
				if !errors.Is(err, ErrKeyTypeNotAllowed) {
					t.Errorf("got error %v, want %v", err, ErrKeyTypeNotAllowed)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := cert.Signature.Format; got != ssh.KeyAlgoMLDSA44Ed25519 {
				t.Errorf("cert signature format = %q, want %q", got, ssh.KeyAlgoMLDSA44Ed25519)
			}
		})
	}
}

func TestRequirePQCKeysRejectsClassicalCA(t *testing.T) {
	_, err := New(&config.SSH{SigningKey: writeKey(t, testdata.Priv), MaxAge: "1h", RequirePQCKeys: true})
	if err == nil {
		t.Fatal("expected an error loading a classical CA key with require_pqc_keys set")
	}
	if !strings.Contains(err.Error(), ssh.KeyAlgoMLDSA44Ed25519) {
		t.Errorf("error %q should name the required CA key type", err)
	}
}
