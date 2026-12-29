package saml

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
)

// MinRSABits is the smallest RSA key of a certificate that Tugra trusts or
// uses, the same as for the keys of an OpenID Connect provider.
const MinRSABits = 2048

// ErrWeakKey means that a certificate has an RSA key below MinRSABits.
var ErrWeakKey = errors.New("saml: the certificate has an RSA key under 2048 bits")

// WeakKey says whether the certificate has an RSA key below MinRSABits.
func WeakKey(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*rsa.PublicKey)
	return ok && k.N.BitLen() < MinRSABits
}

// StrongCertificates returns the certificates without the weak ones.
func StrongCertificates(certs []*x509.Certificate) []*x509.Certificate {
	out := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		if !WeakKey(c) {
			out = append(out, c)
		}
	}
	return out
}
