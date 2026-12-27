package sshnative

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ErrEncryptedKey is returned for passphrase-protected keys: their KDF
// (bcrypt-pbkdf) is not in the standard library.
var ErrEncryptedKey = errors.New("sshnative: encrypted private keys are not supported (use the openssh engine, or a key without a passphrase)")

// Signer is a user private key.
type Signer interface {
	// PublicBlob is the SSH wire encoding of the public key.
	PublicBlob() []byte
	// Algo is the public key algorithm name sent in userauth.
	Algo() string
	// Sign returns an SSH signature blob (string algo, string sig).
	Sign(data []byte) ([]byte, error)
}

type ed25519Signer struct{ k ed25519.PrivateKey }

func (s ed25519Signer) PublicBlob() []byte {
	var w writer
	w.strs("ssh-ed25519")
	w.str(s.k.Public().(ed25519.PublicKey))
	return w.b
}
func (s ed25519Signer) Algo() string { return "ssh-ed25519" }
func (s ed25519Signer) Sign(data []byte) ([]byte, error) {
	var w writer
	w.strs("ssh-ed25519")
	w.str(ed25519.Sign(s.k, data))
	return w.b, nil
}

type ecdsaSigner struct{ k *ecdsa.PrivateKey }

func (s ecdsaSigner) PublicBlob() []byte {
	var w writer
	w.strs("ecdsa-sha2-nistp256")
	w.strs("nistp256")
	w.str(elliptic.Marshal(elliptic.P256(), s.k.X, s.k.Y)) //nolint:staticcheck // stdlib-only encoding
	return w.b
}
func (s ecdsaSigner) Algo() string { return "ecdsa-sha2-nistp256" }
func (s ecdsaSigner) Sign(data []byte) ([]byte, error) {
	d := sha256.Sum256(data)
	r, sv, err := ecdsa.Sign(rand.Reader, s.k, d[:])
	if err != nil {
		return nil, err
	}
	var inner writer
	inner.mpint(r.Bytes())
	inner.mpint(sv.Bytes())
	var w writer
	w.strs("ecdsa-sha2-nistp256")
	w.str(inner.b)
	return w.b, nil
}

type rsaSigner struct {
	k    *rsa.PrivateKey
	algo string // rsa-sha2-256 or rsa-sha2-512
}

func (s *rsaSigner) PublicBlob() []byte {
	var w writer
	w.strs("ssh-rsa")
	w.mpint(big.NewInt(int64(s.k.E)).Bytes())
	w.mpint(s.k.N.Bytes())
	return w.b
}
func (s *rsaSigner) Algo() string { return s.algo }
func (s *rsaSigner) Sign(data []byte) ([]byte, error) {
	var sig []byte
	var err error
	if s.algo == "rsa-sha2-512" {
		d := sha512.Sum512(data)
		sig, err = rsa.SignPKCS1v15(rand.Reader, s.k, crypto.SHA512, d[:])
	} else {
		d := sha256.Sum256(data)
		sig, err = rsa.SignPKCS1v15(rand.Reader, s.k, crypto.SHA256, d[:])
	}
	if err != nil {
		return nil, err
	}
	var w writer
	w.strs(s.algo)
	w.str(sig)
	return w.b, nil
}

// useSigAlgs picks the RSA signature algorithm from the server's
// server-sig-algs extension (rsa-sha2-512 when offered).
func (s *rsaSigner) useSigAlgs(algs []string) {
	if contains(algs, "rsa-sha2-512") {
		s.algo = "rsa-sha2-512"
	}
}

// ParsePrivateKey parses an unencrypted private key: OpenSSH format
// (ed25519, ecdsa-sha2-nistp256, ssh-rsa) or PEM (PKCS#1, SEC 1, PKCS#8).
func ParsePrivateKey(data []byte) (Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("sshnative: no PEM block in private key")
	}
	if strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
		return nil, ErrEncryptedKey
	}
	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		return parseOpenSSHKey(block.Bytes)
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return &rsaSigner{k: k, algo: "rsa-sha2-256"}, nil
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return ecSigner(k)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return signerFor(k)
	case "ENCRYPTED PRIVATE KEY":
		return nil, ErrEncryptedKey
	}
	return nil, fmt.Errorf("sshnative: unsupported key type %q", block.Type)
}

func signerFor(k any) (Signer, error) {
	switch k := k.(type) {
	case ed25519.PrivateKey:
		return ed25519Signer{k}, nil
	case *ecdsa.PrivateKey:
		return ecSigner(k)
	case *rsa.PrivateKey:
		return &rsaSigner{k: k, algo: "rsa-sha2-256"}, nil
	}
	return nil, fmt.Errorf("sshnative: unsupported key %T", k)
}

func ecSigner(k *ecdsa.PrivateKey) (Signer, error) {
	if k.Curve != elliptic.P256() {
		return nil, errors.New("sshnative: only nistp256 ECDSA keys are supported")
	}
	return ecdsaSigner{k}, nil
}

const opensshMagic = "openssh-key-v1\x00"

func parseOpenSSHKey(b []byte) (Signer, error) {
	if !bytes.HasPrefix(b, []byte(opensshMagic)) {
		return nil, errors.New("sshnative: bad openssh key magic")
	}
	r := reader{b: b[len(opensshMagic):]}
	cipherName := string(r.str())
	kdfName := string(r.str())
	r.str() // kdf options
	n := r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if cipherName != "none" || kdfName != "none" {
		return nil, ErrEncryptedKey
	}
	if n != 1 {
		return nil, fmt.Errorf("sshnative: %d keys in file, want 1", n)
	}
	r.str() // public key
	priv := reader{b: r.str()}
	if r.err != nil {
		return nil, r.err
	}
	if c1, c2 := priv.u32(), priv.u32(); c1 != c2 {
		return nil, errors.New("sshnative: private key check bytes differ")
	}
	switch kt := string(priv.str()); kt {
	case "ssh-ed25519":
		pub := priv.str()
		sk := priv.str()
		if priv.err != nil || len(pub) != ed25519.PublicKeySize || len(sk) != ed25519.PrivateKeySize {
			return nil, errors.New("sshnative: malformed ed25519 key")
		}
		k := ed25519.PrivateKey(append([]byte(nil), sk...))
		if !bytes.Equal(k.Public().(ed25519.PublicKey), pub) {
			return nil, errors.New("sshnative: ed25519 key halves do not match")
		}
		return ed25519Signer{k}, nil
	case "ecdsa-sha2-nistp256":
		priv.str() // curve name
		q := priv.str()
		d := priv.mpint()
		if priv.err != nil {
			return nil, priv.err
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), q) //nolint:staticcheck // stdlib-only decoding
		if x == nil {
			return nil, errors.New("sshnative: bad ecdsa public point")
		}
		k := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: new(big.Int).SetBytes(d)}
		return ecdsaSigner{k}, nil
	case "ssh-rsa":
		nn, e, d := priv.mpint(), priv.mpint(), priv.mpint()
		priv.mpint() // iqmp (recomputed by Precompute)
		p, q := priv.mpint(), priv.mpint()
		if priv.err != nil {
			return nil, priv.err
		}
		k := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: new(big.Int).SetBytes(nn), E: int(new(big.Int).SetBytes(e).Int64())},
			D:         new(big.Int).SetBytes(d),
			Primes:    []*big.Int{new(big.Int).SetBytes(p), new(big.Int).SetBytes(q)},
		}
		if err := k.Validate(); err != nil {
			return nil, fmt.Errorf("sshnative: rsa key: %w", err)
		}
		k.Precompute()
		return &rsaSigner{k: k, algo: "rsa-sha2-256"}, nil
	default:
		return nil, fmt.Errorf("sshnative: unsupported key type %q", kt)
	}
}

// hostKeyType maps a negotiated host key algorithm to the key type in
// the key blob and known_hosts.
func hostKeyType(algo string) string {
	if strings.HasPrefix(algo, "rsa-sha2-") {
		return "ssh-rsa"
	}
	return algo
}

// verifyHostSignature checks the server's signature over the exchange
// hash h with host key blob, for the negotiated algorithm.
func verifyHostSignature(algo string, blob, sigBlob, h []byte) error {
	kr := reader{b: blob}
	keyType := string(kr.str())
	if keyType != hostKeyType(algo) {
		return fmt.Errorf("sshnative: host key type %q does not match negotiated %q", keyType, algo)
	}
	sr := reader{b: sigBlob}
	sigAlgo := string(sr.str())
	sig := sr.str()
	if sr.err != nil {
		return sr.err
	}
	if sigAlgo != algo {
		return fmt.Errorf("sshnative: signature algorithm %q, negotiated %q", sigAlgo, algo)
	}
	switch algo {
	case "ssh-ed25519":
		pub := kr.str()
		if kr.err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("sshnative: malformed ed25519 host key")
		}
		if !ed25519.Verify(ed25519.PublicKey(pub), h, sig) {
			return errors.New("sshnative: host key signature invalid")
		}
		return nil
	case "ecdsa-sha2-nistp256":
		if string(kr.str()) != "nistp256" {
			return errors.New("sshnative: ecdsa host key curve is not nistp256")
		}
		q := kr.str()
		if kr.err != nil {
			return kr.err
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), q) //nolint:staticcheck // stdlib-only decoding
		if x == nil {
			return errors.New("sshnative: bad ecdsa host key point")
		}
		rs := reader{b: sig}
		rr, ss := rs.mpint(), rs.mpint()
		if rs.err != nil {
			return rs.err
		}
		d := sha256.Sum256(h)
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		if !ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(rr), new(big.Int).SetBytes(ss)) {
			return errors.New("sshnative: host key signature invalid")
		}
		return nil
	case "rsa-sha2-256", "rsa-sha2-512":
		e := kr.mpint()
		n := kr.mpint()
		if kr.err != nil || len(e) == 0 || len(e) > 4 {
			return errors.New("sshnative: malformed rsa host key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return fmt.Errorf("sshnative: rsa host key too small (%d bits)", pub.N.BitLen())
		}
		if algo == "rsa-sha2-512" {
			d := sha512.Sum512(h)
			return rsa.VerifyPKCS1v15(pub, crypto.SHA512, d[:], sig)
		}
		d := sha256.Sum256(h)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig)
	}
	return fmt.Errorf("sshnative: unsupported host key algorithm %q", algo)
}
