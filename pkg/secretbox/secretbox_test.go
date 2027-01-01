package secretbox_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/firstaxel/monitoring/pkg/secretbox"
)

func TestParseKey(t *testing.T) {
	rawKey := bytes.Repeat([]byte{0x42}, secretbox.KeySize)
	mixedKey := make([]byte, secretbox.KeySize)
	for i := range mixedKey {
		mixedKey[i] = byte(i*7 + 3)
	}

	t.Run("valid encodings", func(t *testing.T) {
		rawStr := strings.Repeat("a", secretbox.KeySize)
		tests := []struct {
			name  string
			input string
			want  []byte
		}{
			{
				name:  "32 byte raw",
				input: rawStr,
				want:  []byte(rawStr),
			},
			{
				name:  "32 byte raw with surrounding whitespace",
				input: "  " + rawStr + "\n",
				want:  []byte(rawStr),
			},
			{
				name:  "64 char hex",
				input: hex.EncodeToString(mixedKey),
				want:  mixedKey,
			},
			{
				name:  "64 char uppercase hex",
				input: strings.ToUpper(hex.EncodeToString(mixedKey)),
				want:  mixedKey,
			},
			{
				name:  "std base64 padded",
				input: base64.StdEncoding.EncodeToString(mixedKey),
				want:  mixedKey,
			},
			{
				name:  "raw std base64 unpadded",
				input: base64.RawStdEncoding.EncodeToString(mixedKey),
				want:  mixedKey,
			},
			{
				name:  "url base64 padded",
				input: base64.URLEncoding.EncodeToString(rawKey),
				want:  rawKey,
			},
			{
				name:  "raw url base64 unpadded",
				input: base64.RawURLEncoding.EncodeToString(mixedKey),
				want:  mixedKey,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := secretbox.ParseKey(tc.input)
				if err != nil {
					t.Fatalf("ParseKey(%s) unexpected error: %v", tc.name, err)
				}
				if !bytes.Equal(got, tc.want) {
					t.Fatalf("ParseKey(%s) mismatch: got %x, want %x", tc.name, got, tc.want)
				}
			})
		}
	})

	t.Run("invalid keys rejected without echoing material", func(t *testing.T) {
		shortSecret := "super-secret-short-key"
		longSecret := "super-secret-key-that-is-definitely-too-long-to-be-32-bytes"
		badHex := strings.Repeat("z", secretbox.KeySize*2)
		badB64 := base64.StdEncoding.EncodeToString([]byte("secret-16-bytes!"))

		tests := []struct {
			name  string
			input string
			leak  string
		}{
			{name: "empty", input: "", leak: ""},
			{name: "whitespace only", input: "   \t\n", leak: ""},
			{name: "too short raw", input: shortSecret, leak: shortSecret},
			{name: "too long raw", input: longSecret, leak: longSecret},
			{name: "64 non-hex non-base64", input: badHex, leak: badHex},
			{name: "base64 wrong length", input: badB64, leak: badB64},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				_, err := secretbox.ParseKey(tc.input)
				if err == nil {
					t.Fatalf("ParseKey(%s) expected error, got nil", tc.name)
				}
				if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
					t.Fatalf("ParseKey(%s) leaked key material in error: %v", tc.name, err)
				}
			})
		}
	})
}

func TestEncryptDecrypt(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x11}, secretbox.KeySize)
	key2 := bytes.Repeat([]byte{0x22}, secretbox.KeySize)
	plaintext := []byte("connector-token: top-secret-value")

	ct1, err := secretbox.Encrypt(key1, plaintext)
	if err != nil {
		t.Fatalf("Encrypt ct1: %v", err)
	}
	ct2, err := secretbox.Encrypt(key1, plaintext)
	if err != nil {
		t.Fatalf("Encrypt ct2: %v", err)
	}

	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected unique random nonces producing distinct ciphertexts")
	}
	if bytes.Contains(ct1, plaintext) {
		t.Fatal("ciphertext must not contain plaintext")
	}

	got, err := secretbox.Decrypt(key1, ct1)
	if err != nil {
		t.Fatalf("Decrypt ct1: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt mismatch: got %q, want %q", got, plaintext)
	}

	// Empty plaintext round-trip.
	emptyCT, err := secretbox.Encrypt(key1, nil)
	if err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}
	emptyPT, err := secretbox.Decrypt(key1, emptyCT)
	if err != nil {
		t.Fatalf("Decrypt empty: %v", err)
	}
	if len(emptyPT) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(emptyPT))
	}

	// Tampered ciphertext must fail authentication.
	tampered := bytes.Clone(ct1)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := secretbox.Decrypt(key1, tampered); err == nil {
		t.Fatal("expected tampered ciphertext to fail decryption")
	}

	// Tampered nonce must fail authentication.
	tamperedNonce := bytes.Clone(ct1)
	tamperedNonce[0] ^= 0x01
	if _, err := secretbox.Decrypt(key1, tamperedNonce); err == nil {
		t.Fatal("expected tampered nonce to fail decryption")
	}

	// Wrong key must fail.
	if _, err := secretbox.Decrypt(key2, ct1); err == nil {
		t.Fatal("expected wrong key to fail decryption")
	}

	// Truncated ciphertext must fail.
	if _, err := secretbox.Decrypt(key1, ct1[:5]); err == nil {
		t.Fatal("expected short ciphertext to fail decryption")
	}

	// Wrong key lengths must fail on Encrypt and Decrypt.
	if _, err := secretbox.Encrypt([]byte("short"), plaintext); err == nil {
		t.Fatal("expected short key to fail Encrypt")
	}
	if _, err := secretbox.Decrypt([]byte("short"), ct1); err == nil {
		t.Fatal("expected short key to fail Decrypt")
	}
}
