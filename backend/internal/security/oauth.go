package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidOAuthState = errors.New("estado OAuth inválido o alterado")
	ErrExpiredOAuthState = errors.New("estado OAuth expirado")
)

// PKCEChallengeS256 calcula BASE64URL-NO-PAD(SHA256(verifier)) según RFC 7636 §4.2.
func PKCEChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ValidPKCEVerifier valida el formato y longitud (43..128) de un code_verifier RFC 7636 §4.1.
func ValidPKCEVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isAllowedSym := c == '-' || c == '.' || c == '_' || c == '~'
		if !isAlphaNum && !isAllowedSym {
			return false
		}
	}
	return true
}

// VerifyPKCES256 comprueba en tiempo constante que el code_verifier coincida con el code_challenge S256.
func VerifyPKCES256(verifier, expectedChallenge string) bool {
	if !ValidPKCEVerifier(verifier) || len(expectedChallenge) < 43 || len(expectedChallenge) > 128 {
		return false
	}
	computed := PKCEChallengeS256(verifier)
	if len(computed) != len(expectedChallenge) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(expectedChallenge)) == 1
}

// SignedOAuthState representa el estado temporal firmado con HMAC-SHA256 para logins OAuth externos.
type SignedOAuthState struct {
	Provider string `json:"p"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"nx,omitempty"`
	Exp      int64  `json:"exp"`
}

// SealOAuthState serializa y firma una estructura SignedOAuthState con HMAC-SHA256.
func SealOAuthState(secret []byte, st SignedOAuthState) (string, error) {
	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("misiva.oauth.state.v1:"))
	_, _ = mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

// UnsealOAuthState verifica la firma HMAC-SHA256 y la expiración de un estado OAuth.
func UnsealOAuthState(secret []byte, sealed string) (SignedOAuthState, error) {
	parts := strings.Split(sealed, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return SignedOAuthState{}, ErrInvalidOAuthState
	}
	expectedMAC := hmac.New(sha256.New, secret)
	_, _ = expectedMAC.Write([]byte("misiva.oauth.state.v1:"))
	_, _ = expectedMAC.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(expectedMAC.Sum(nil))

	if !ConstantTimeEqual(parts[1], expectedSig) {
		return SignedOAuthState{}, ErrInvalidOAuthState
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return SignedOAuthState{}, ErrInvalidOAuthState
	}
	var st SignedOAuthState
	if err := json.Unmarshal(raw, &st); err != nil {
		return SignedOAuthState{}, ErrInvalidOAuthState
	}
	if time.Now().UTC().Unix() > st.Exp {
		return SignedOAuthState{}, ErrExpiredOAuthState
	}
	return st, nil
}
