package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// Authenticator defines the interface for SOCKS5 authentication verification.
type Authenticator interface {
	// Authenticate checks credentials and returns true if they are valid.
	Authenticate(ctx context.Context, username, password string) bool
}

// StaticAuthenticator validates credentials against a static map.
type StaticAuthenticator struct {
	credentials map[string]string
}

// NewStaticAuthenticator creates a new StaticAuthenticator.
func NewStaticAuthenticator(creds map[string]string) *StaticAuthenticator {
	return &StaticAuthenticator{credentials: creds}
}

// Authenticate verifies the username and password.
func (a *StaticAuthenticator) Authenticate(ctx context.Context, username, password string) bool {
	expectedPassword, ok := a.credentials[username]
	return ok && expectedPassword == password
}

const (
	// MethodNoAuth represents no authentication required.
	MethodNoAuth byte = 0x00
	// MethodUserPass represents username/password authentication (RFC 1929).
	MethodUserPass byte = 0x02
	// MethodNoAcceptable represents no acceptable authentication methods.
	MethodNoAcceptable byte = 0xFF
)

const (
	userPassSubnegotiationVersion byte = 0x01
	authSuccess                  byte = 0x00
	authFailure                  byte = 0x01
)

// handleUserPassAuth handles RFC 1929 subnegotiation protocol.
func handleUserPassAuth(ctx context.Context, r io.Reader, w io.Writer, authenticator Authenticator) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil {
		return fmt.Errorf("read authentication header: %w", err)
	}

	version := header[0]
	if version != userPassSubnegotiationVersion {
		return fmt.Errorf("unsupported subnegotiation version: 0x%02x", version)
	}

	userLen := int(header[1])
	userBuf := make([]byte, userLen)
	if _, err := io.ReadFull(r, userBuf); err != nil {
		return fmt.Errorf("read username: %w", err)
	}
	username := string(userBuf)

	var passLenBuf [1]byte
	if _, err := io.ReadFull(r, passLenBuf[:]); err != nil {
		return fmt.Errorf("read password length: %w", err)
	}
	passLen := int(passLenBuf[0])

	passBuf := make([]byte, passLen)
	if _, err := io.ReadFull(r, passBuf); err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	password := string(passBuf)

	valid := authenticator.Authenticate(ctx, username, password)

	resp := []byte{userPassSubnegotiationVersion, authFailure}
	if valid {
		resp[1] = authSuccess
	}

	if _, err := w.Write(resp); err != nil {
		return fmt.Errorf("write auth response: %w", err)
	}

	if !valid {
		return errors.New("authentication failed")
	}

	return nil
}
