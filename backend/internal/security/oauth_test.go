package security

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPKCES256RFC7636Vector(t *testing.T) {
	// Vector oficial de RFC 7636 Appendix B
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	expectedChallenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	if got := PKCEChallengeS256(verifier); got != expectedChallenge {
		t.Fatalf("PKCEChallengeS256 = %s, esperado %s", got, expectedChallenge)
	}
	if !VerifyPKCES256(verifier, expectedChallenge) {
		t.Fatal("VerifyPKCES256 debió validar el vector oficial RFC 7636")
	}
	if VerifyPKCES256(verifier+"x", expectedChallenge) {
		t.Fatal("VerifyPKCES256 no debe aceptar un code_verifier alterado")
	}
	if VerifyPKCES256("corto", expectedChallenge) {
		t.Fatal("VerifyPKCES256 debe rechazar verifiers menores a 43 caracteres")
	}
}

func TestSealAndUnsealOAuthState(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	orig := SignedOAuthState{
		Provider: "google",
		Nonce:    "nonce-123",
		Verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
		Next:     "/oauth/authorize?client_id=mcp_test",
		Exp:      time.Now().UTC().Add(5 * time.Minute).Unix(),
	}

	sealed, err := SealOAuthState(secret, orig)
	if err != nil {
		t.Fatalf("SealOAuthState falló: %v", err)
	}

	got, err := UnsealOAuthState(secret, sealed)
	if err != nil {
		t.Fatalf("UnsealOAuthState falló: %v", err)
	}
	if got.Provider != orig.Provider || got.Nonce != orig.Nonce || got.Next != orig.Next {
		t.Fatalf("estado desencriptado no coincide: %+v vs %+v", got, orig)
	}

	// Alterar firma debe fallar
	tampered := sealed[:len(sealed)-2] + "AA"
	if _, err := UnsealOAuthState(secret, tampered); !errors.Is(err, ErrInvalidOAuthState) {
		t.Fatalf("se esperaba ErrInvalidOAuthState al alterar firma, recibido: %v", err)
	}

	// Estado expirado debe fallar
	expired, _ := SealOAuthState(secret, SignedOAuthState{
		Provider: "github",
		Nonce:    "n",
		Verifier: strings.Repeat("a", 44),
		Exp:      time.Now().UTC().Add(-10 * time.Second).Unix(),
	})
	if _, err := UnsealOAuthState(secret, expired); !errors.Is(err, ErrExpiredOAuthState) {
		t.Fatalf("se esperaba ErrExpiredOAuthState, recibido: %v", err)
	}
}
