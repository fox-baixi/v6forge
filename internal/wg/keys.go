package wg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// GenerateKeyPair generates a WireGuard-compatible Curve25519 (X25519) key pair
// using only the Go standard library (crypto/ecdh).
func GenerateKeyPair() (privateKeyB64, publicKeyB64 string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	// Standard WireGuard / RFC 7748 clamping
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64

	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", "", fmt.Errorf("create x25519 private key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// PublicKeyFromPrivate derives the base64-encoded WireGuard public key from a private key.
func PublicKeyFromPrivate(privateKeyB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKeyB64))
	if err != nil || len(raw) != 32 {
		return "", errors.New("无效的 WireGuard 私钥")
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("解析 WireGuard 私钥失败: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// GeneratePresharedKey generates a 32-byte random WireGuard preshared key (base64).
func GeneratePresharedKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate preshared key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ValidatePublicKey verifies that pubB64 is a valid 32-byte base64 WireGuard public key.
func ValidatePublicKey(pubB64 string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(raw) != 32 {
		return errors.New("无效的 WireGuard 公钥格式")
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return errors.New("无效的 X25519 公钥")
	}
	return nil
}
