package socks5

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Logger is a function type for logging.
type Logger func(format string, args ...interface{})

// Config holds configuration parameters for the SOCKS5 server.
type Config struct {
	// Authenticator is used to authenticate client credentials.
	// If nil, no authentication is required/supported.
	Authenticator Authenticator

	// Dialer is used to establish connections to destination servers.
	Dialer *net.Dialer

	// Logger is used to output logs. If nil, no logs are generated.
	Logger Logger
}

// Server implements the SOCKS5 proxy server.
type Server struct {
	cfg          *Config
	dialer       *net.Dialer
	mu           sync.Mutex
	listeners    map[net.Listener]struct{}
	closed       bool
	shutdownChan chan struct{}
	wg           sync.WaitGroup
}

// NewServer creates a new SOCKS5 Server with the given configuration.
func NewServer(cfg *Config) (*Server, error) {
	if cfg == nil {
		cfg = &Config{}
	}
	dialer := cfg.Dialer
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout: 30 * time.Second,
		}
	}
	return &Server{
		cfg:          cfg,
		dialer:       dialer,
		listeners:    make(map[net.Listener]struct{}),
		shutdownChan: make(chan struct{}),
	}, nil
}

// ListenAndServe starts the SOCKS5 server on the given TCP address.
func (s *Server) ListenAndServe(addr string) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	return s.Serve(l)
}

// ListenAndServeTLS starts the SOCKS5 server on the given TCP address using TLS encryption.
func (s *Server) ListenAndServeTLS(addr string, tlsConfig *tls.Config) error {
	if tlsConfig == nil {
		return errors.New("tlsConfig is required for ListenAndServeTLS")
	}
	l, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		return fmt.Errorf("tls listen on %s: %w", addr, err)
	}
	return s.Serve(l)
}

// Serve accepts incoming connections on the listener l.
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		l.Close()
		return errors.New("server is closed")
	}
	s.listeners[l] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.listeners, l)
		s.mu.Unlock()
		l.Close()
	}()

	s.log("socks5 server listening on %s", l.Addr().String())

	for {
		conn, err := l.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			return fmt.Errorf("accept connection: %w", err)
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

// Close gracefully closes all listeners and active connections.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.shutdownChan)
	var errs []error
	for l := range s.listeners {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	s.mu.Unlock()

	s.wg.Wait()

	if len(errs) > 0 {
		return fmt.Errorf("close errors: %v", errs)
	}
	return nil
}

func (s *Server) log(format string, args ...interface{}) {
	if s.cfg.Logger != nil {
		s.cfg.Logger(format, args...)
	}
}

// handleConn handles the lifecycle of a single client connection.
func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	s.log("accepted connection from %s", conn.RemoteAddr().String())

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	method, err := s.handshake(conn)
	if err != nil {
		s.log("handshake failed with %s: %v", conn.RemoteAddr().String(), err)
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		select {
		case <-s.shutdownChan:
			cancel()
		case <-ctx.Done():
		}
	}()

	if method == MethodUserPass {
		if s.cfg.Authenticator == nil {
			s.log("unconfigured authenticator for method user/pass")
			return
		}
		if err := handleUserPassAuth(ctx, conn, conn, s.cfg.Authenticator); err != nil {
			s.log("authentication failed for %s: %v", conn.RemoteAddr().String(), err)
			return
		}
		s.log("authentication succeeded for %s", conn.RemoteAddr().String())
	}

	// Reset deadline immediately after handshake and authentication.
	// Many SOCKS5 clients (like Telegram) pre-warm and pool connections,
	// so keeping the handshake timeout active during connection idle will close them.
	_ = conn.SetDeadline(time.Time{})

	req, err := readRequest(conn)
	if err != nil {
		s.log("read request failed from %s: %v", conn.RemoteAddr().String(), err)
		return
	}

	s.log("processing request: %s %s:%d from %s", cmdName(req.Command), req.Address, req.Port, conn.RemoteAddr().String())

	if err := handleRequest(ctx, req, conn, s.dialer); err != nil {
		s.log("request handling failed for %s:%d: %v", req.Address, req.Port, err)
		return
	}

	s.log("connection closed for request %s:%d from %s", req.Address, req.Port, conn.RemoteAddr().String())
}

// handshake negotiates the authentication method with the client.
func (s *Server) handshake(conn net.Conn) (byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0x00, fmt.Errorf("read greeting header: %w", err)
	}

	ver := header[0]
	if ver != socksVersion5 {
		return 0x00, fmt.Errorf("unsupported socks version: 0x%02x", ver)
	}

	numMethods := int(header[1])
	methods := make([]byte, numMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return 0x00, fmt.Errorf("read methods list: %w", err)
	}

	selectedMethod := MethodNoAcceptable
	if s.cfg.Authenticator != nil {
		for _, m := range methods {
			if m == MethodUserPass {
				selectedMethod = MethodUserPass
				break
			}
		}
	} else {
		for _, m := range methods {
			if m == MethodNoAuth {
				selectedMethod = MethodNoAuth
				break
			}
		}
	}

	reply := []byte{socksVersion5, selectedMethod}
	if _, err := conn.Write(reply); err != nil {
		return 0x00, fmt.Errorf("write handshake reply: %w", err)
	}

	if selectedMethod == MethodNoAcceptable {
		return 0x00, errors.New("no acceptable authentication methods")
	}

	return selectedMethod, nil
}

func cmdName(cmd byte) string {
	switch cmd {
	case cmdConnect:
		return "CONNECT"
	case cmdBind:
		return "BIND"
	case cmdUDPAssociate:
		return "UDP_ASSOCIATE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", cmd)
	}
}
