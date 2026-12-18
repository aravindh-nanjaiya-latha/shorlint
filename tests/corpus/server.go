package main

import (
	"crypto/ecdsa" // expect: ECDSA/reference
	"crypto/elliptic" // expect: EC/reference
	"crypto/rand"
	"crypto/rsa" // expect: RSA/reference
	"crypto/tls"
)

/*
  The old approach called rsa.GenerateKey(rand.Reader, 1024) directly.
*/
func keys() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048) // expect: RSA-2048/use
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // expect: ECDSA-P-384/use
	sig, _ := rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest, nil) // expect: RSA-SIG/use
	_ = tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}} // expect: ECDH/config
	_ = tls.Config{MinVersion: tls.VersionTLS13}
	dk, _ := mlkem.GenerateKey768() // expect: ML-KEM/config
	_, _, _ = e, sig, dk
}
