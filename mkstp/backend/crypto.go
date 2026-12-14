package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// MK-STP/v1 wire rules (the browser lab in frontend/src/proto.js mirrors these byte for byte):
//   lp(a,b,..)   = for each part: uint32-BE length || bytes
//   token        = HMAC-SHA256(T, lp("MK-STP/v1 transfer-init", IDd, IDi, r, ts-decimal))
//   (Kenc,Kauth) = HKDF-SHA256(ikm=ss||xss, salt=r, info=lp("MK-STP/v1/kdf",kem,IDd,IDi,ct,xClient,xServer), 64)
//   AAD          = lp(ct, r, IDd, IDi, xServer)
//   confirm      = HMAC-SHA256(Kauth, lp("MK-STP-confirm", ct, C, tag))
const proto = "MK-STP/v1"

func lp(parts ...[]byte) []byte {
	var o []byte
	for _, p := range parts {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(p)))
		o = append(o, l[:]...)
		o = append(o, p...)
	}
	return o
}

func rnd(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func kemEncaps(kem string, ek []byte) (ss, ct []byte, err error) {
	switch kem {
	case "ML-KEM-768":
		k, e := mlkem.NewEncapsulationKey768(ek)
		if e != nil {
			return nil, nil, e
		}
		ss, ct = k.Encapsulate()
		return ss, ct, nil
	case "ML-KEM-1024":
		k, e := mlkem.NewEncapsulationKey1024(ek)
		if e != nil {
			return nil, nil, e
		}
		ss, ct = k.Encapsulate()
		return ss, ct, nil
	}
	return nil, nil, errors.New("unknown KEM")
}

// x25519Server performs the server half of the optional hybrid exchange.
func x25519Server(peer []byte) (xss, pub []byte, err error) {
	c := ecdh.X25519()
	priv, err := c.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pk, err := c.NewPublicKey(peer)
	if err != nil {
		return nil, nil, err
	}
	xss, err = priv.ECDH(pk)
	return xss, priv.PublicKey().Bytes(), err
}

func deriveKeys(kem string, ss, xss, ct, xc, xs, idD, idI, r []byte) (kenc, kauth []byte, err error) {
	ikm := append(append([]byte{}, ss...), xss...)
	info := string(lp([]byte(proto+"/kdf"), []byte(kem), idD, idI, ct, xc, xs))
	out, err := hkdf.Key(sha256.New, ikm, r, info, 64)
	if err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}

func mac(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func tokenMAC(seed, idD, idI, r []byte, ts string) []byte {
	return mac(seed, lp([]byte(proto+" transfer-init"), idD, idI, r, []byte(ts)))
}

func confirmMAC(kauth, ct, c, tag []byte) []byte {
	return mac(kauth, lp([]byte("MK-STP-confirm"), ct, c, tag))
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// sealBlob / openBlob: AES-256-GCM at-rest encryption, layout nonce||ciphertext.
func sealBlob(key, pt []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	n := rnd(g.NonceSize())
	return g.Seal(n, n, pt, nil), nil
}

func openBlob(key, blob []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < g.NonceSize() {
		return nil, errors.New("short blob")
	}
	return g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], nil)
}
