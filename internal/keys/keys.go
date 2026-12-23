// Package keys manages RSA signing and verification keys, JWKS generation,
// and RS256 JWT signing/verification with key rotation support.
package keys

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/go-jose/go-jose/v4"
)

// KeySet holds one active RSA signing key and any additional verification keys
// (used during key rotation so old tokens remain verifiable until they expire).
type KeySet struct {
	active    jose.JSONWebKey
	atSigner  jose.Signer
	idSigner  jose.Signer
	pubByKID  map[string]jose.JSONWebKey
	jwks      jose.JSONWebKeySet
}

// Load reads the active RSA private key from signingPath (generating and
// persisting an RSA-2048 key if the file does not exist) and loads any extra
// verification keys from trailing PEM blocks or verificationPaths.
func Load(signingPath string, verificationPaths []string) (*KeySet, error) {
	activePriv, extraPubs, err := loadOrGenerateSigningKey(signingPath)
	if err != nil {
		return nil, fmt.Errorf("signingKey %q: %w", signingPath, err)
	}

	activePubJWK, err := makePublicJWK(&activePriv.PublicKey)
	if err != nil {
		return nil, err
	}
	activeJWK := jose.JSONWebKey{
		Key:       activePriv,
		KeyID:     activePubJWK.KeyID,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}

	atSigner, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: activeJWK},
		(&jose.SignerOptions{}).WithType("at+jwt"),
	)
	if err != nil {
		return nil, fmt.Errorf("create access token signer: %w", err)
	}
	idSigner, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: activeJWK},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("create id token signer: %w", err)
	}

	ks := &KeySet{
		active:   activeJWK,
		atSigner: atSigner,
		idSigner: idSigner,
		pubByKID: map[string]jose.JSONWebKey{},
	}
	ks.addPublicJWK(activePubJWK)

	for _, pub := range extraPubs {
		jwk, err := makePublicJWK(pub)
		if err != nil {
			return nil, err
		}
		ks.addPublicJWK(jwk)
	}

	for _, vp := range verificationPaths {
		raw, err := os.ReadFile(vp)
		if err != nil {
			return nil, fmt.Errorf("verificationKey %q: %w", vp, err)
		}
		_, pubs, err := parsePEMKeys(raw)
		if err != nil {
			return nil, fmt.Errorf("verificationKey %q: %w", vp, err)
		}
		for _, pub := range pubs {
			jwk, err := makePublicJWK(pub)
			if err != nil {
				return nil, err
			}
			ks.addPublicJWK(jwk)
		}
	}

	return ks, nil
}

func (ks *KeySet) addPublicJWK(jwk jose.JSONWebKey) {
	if _, exists := ks.pubByKID[jwk.KeyID]; exists {
		return
	}
	ks.pubByKID[jwk.KeyID] = jwk
	ks.jwks.Keys = append(ks.jwks.Keys, jwk)
}

func (ks *KeySet) ActiveKID() string { return ks.active.KeyID }

func (ks *KeySet) JWKS() jose.JSONWebKeySet { return ks.jwks }

// SignAccessToken signs claims as an RS256 JWT with typ="at+jwt" (RFC 9068).
func (ks *KeySet) SignAccessToken(claims any) (string, error) {
	return signWith(ks.atSigner, claims)
}

// SignIDToken signs claims as an RS256 JWT with typ="JWT".
func (ks *KeySet) SignIDToken(claims any) (string, error) {
	return signWith(ks.idSigner, claims)
}

func signWith(s jose.Signer, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	obj, err := s.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// VerifyJWT checks the RS256 signature against all keys in the KeySet and
// decodes the JSON payload into out. Callers must still validate exp/iss/aud.
func (ks *KeySet) VerifyJWT(raw string, out any) error {
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return err
	}
	if len(jws.Signatures) == 0 {
		return errors.New("jwt has no signatures")
	}

	kid := jws.Signatures[0].Header.KeyID
	if kid != "" {
		jwk, ok := ks.pubByKID[kid]
		if !ok {
			return fmt.Errorf("unknown kid %q", kid)
		}
		payload, err := jws.Verify(jwk.Key)
		if err != nil {
			return err
		}
		return json.Unmarshal(payload, out)
	}

	for _, jwk := range ks.jwks.Keys {
		if payload, err := jws.Verify(jwk.Key); err == nil {
			return json.Unmarshal(payload, out)
		}
	}
	return errors.New("jwt signature verification failed")
}

// makePublicJWK creates a public RSA JWK with a deterministic RFC 7638 SHA-256 thumbprint kid.
func makePublicJWK(pub *rsa.PublicKey) (jose.JSONWebKey, error) {
	jwk := jose.JSONWebKey{
		Key:       pub,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	jwk.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	return jwk, nil
}

func loadOrGenerateSigningKey(path string) (*rsa.PrivateKey, []*rsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		priv, genErr := rsa.GenerateKey(rand.Reader, 2048)
		if genErr != nil {
			return nil, nil, genErr
		}
		der, marshalErr := x509.MarshalPKCS8PrivateKey(priv)
		if marshalErr != nil {
			return nil, nil, marshalErr
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
				return nil, nil, mkErr
			}
		}
		if writeErr := os.WriteFile(path, pemBytes, 0o600); writeErr != nil {
			return nil, nil, writeErr
		}
		return priv, nil, nil
	}

	priv, pubs, err := parsePEMKeys(raw)
	if err != nil {
		return nil, nil, err
	}
	if priv == nil {
		return nil, nil, errors.New("no RSA private key found in PEM file")
	}
	return priv, pubs, nil
}

func parsePEMKeys(raw []byte) (firstPriv *rsa.PrivateKey, allPubs []*rsa.PublicKey, err error) {
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			rsaKey, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, nil, fmt.Errorf("expected RSA private key, got %T", k)
			}
			if firstPriv == nil {
				firstPriv = rsaKey
			}
			allPubs = append(allPubs, &rsaKey.PublicKey)
		case "RSA PRIVATE KEY":
			rsaKey, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			if firstPriv == nil {
				firstPriv = rsaKey
			}
			allPubs = append(allPubs, &rsaKey.PublicKey)
		case "PUBLIC KEY":
			k, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			rsaPub, ok := k.(*rsa.PublicKey)
			if !ok {
				return nil, nil, fmt.Errorf("expected RSA public key, got %T", k)
			}
			allPubs = append(allPubs, rsaPub)
		case "RSA PUBLIC KEY":
			rsaPub, err := x509.ParsePKCS1PublicKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			allPubs = append(allPubs, rsaPub)
		}
	}
	if len(allPubs) == 0 {
		return nil, nil, errors.New("no RSA keys found in PEM data")
	}
	return firstPriv, allPubs, nil
}
