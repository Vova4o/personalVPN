package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/vladimirgavrilenko/personalVPN/socks5"
)

// handleHTTPProxy handles HTTP CONNECT proxy tunneling over the given connection.
func handleHTTPProxy(ctx context.Context, clientConn net.Conn, authenticator socks5.Authenticator, dialer *net.Dialer, logFunc func(format string, args ...interface{})) {
	defer clientConn.Close()

	reader := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}

	if req.Method != http.MethodConnect {
		resp := &http.Response{
			StatusCode: http.StatusMethodNotAllowed,
			ProtoMajor: 1,
			ProtoMinor: 1,
		}
		_ = resp.Write(clientConn)
		return
	}

	// Validate Proxy-Authorization if authenticator is configured
	if authenticator != nil {
		authHeader := req.Header.Get("Proxy-Authorization")
		if !validateProxyAuth(ctx, authHeader, authenticator) {
			resp := &http.Response{
				StatusCode: http.StatusProxyAuthRequired,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
			}
			resp.Header.Set("Proxy-Authenticate", `Basic realm="Proxy"`)
			_ = resp.Write(clientConn)
			return
		}
	}

	logFunc("accepted HTTPS proxy tunnel request to %s from %s", req.Host, clientConn.RemoteAddr().String())

	// Establish connection to destination host
	destConn, err := dialer.DialContext(ctx, "tcp", req.Host)
	if err != nil {
		resp := &http.Response{
			StatusCode: http.StatusBadGateway,
			ProtoMajor: 1,
			ProtoMinor: 1,
		}
		_ = resp.Write(clientConn)
		return
	}
	defer destConn.Close()

	// Return 200 Connection Established to client
	resp := &http.Response{
		StatusCode: http.StatusOK,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Status:     "200 Connection Established",
	}
	if err := resp.Write(clientConn); err != nil {
		return
	}

	// Relay bytes bidirectionally
	errChan := make(chan error, 2)
	go func() {
		// Read from the bufio reader to not miss any buffered bytes!
		_, err := io.Copy(destConn, reader)
		errChan <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, destConn)
		errChan <- err
	}()

	select {
	case <-ctx.Done():
	case <-errChan:
	}
}

func validateProxyAuth(ctx context.Context, authHeader string, authenticator socks5.Authenticator) bool {
	if !strings.HasPrefix(authHeader, "Basic ") {
		return false
	}
	payload, err := base64.StdEncoding.DecodeString(authHeader[6:])
	if err != nil {
		return false
	}
	pair := strings.SplitN(string(payload), ":", 2)
	if len(pair) != 2 {
		return false
	}
	return authenticator.Authenticate(ctx, pair[0], pair[1])
}
