package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vladimirgavrilenko/personalVPN/socks5"
)

func main() {
	addrFlag := flag.String("addr", ":1080", "TCP address to listen on for unencrypted connections")
	tlsAddrFlag := flag.String("tls-addr", "", "TCP address to listen on for TLS connections (e.g. :10443)")
	tlsCertFlag := flag.String("tls-cert", "", "Path to TLS certificate file")
	tlsKeyFlag := flag.String("tls-key", "", "Path to TLS private key file")
	userFlag := flag.String("user", "", "Username for SOCKS5 authentication (optional)")
	passFlag := flag.String("pass", "", "Password for SOCKS5 authentication (optional)")
	flag.Parse()

	addr := getEnv("SOCKS_ADDR", *addrFlag)
	tlsAddr := getEnv("SOCKS_TLS_ADDR", *tlsAddrFlag)
	tlsCert := getEnv("SOCKS_TLS_CERT", *tlsCertFlag)
	tlsKey := getEnv("SOCKS_TLS_KEY", *tlsKeyFlag)
	user := getEnv("SOCKS_USER", *userFlag)
	pass := getEnv("SOCKS_PASS", *passFlag)

	cfg := &socks5.Config{
		Logger: func(format string, args ...interface{}) {
			log.Printf("[SOCKS5] "+format, args...)
		},
	}

	creds := make(map[string]string)
	if user != "" && pass != "" {
		creds[user] = pass
	}

	usersList := getEnv("SOCKS_USERS", "")
	if usersList != "" {
		pairs := strings.Split(usersList, ",")
		for _, pair := range pairs {
			parts := strings.SplitN(pair, ":", 2)
			if len(parts) == 2 {
				creds[parts[0]] = parts[1]
			}
		}
	}

	if len(creds) > 0 {
		cfg.Authenticator = socks5.NewStaticAuthenticator(creds)
		var userNames []string
		for u := range creds {
			userNames = append(userNames, u)
		}
		log.Printf("Starting SOCKS5 server with Username/Password authentication (Users: %v)", userNames)
	} else {
		log.Println("WARNING: Starting SOCKS5 server WITHOUT authentication. This acts as an open proxy.")
	}

	server, err := socks5.NewServer(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize server: %v", err)
	}

	var tlsConfig *tls.Config
	if tlsCert != "" && tlsKey != "" {
		cert, err := tls.LoadX509KeyPair(tlsCert, tlsKey)
		if err != nil {
			log.Fatalf("Failed to load TLS cert: %v", err)
		}
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
		}
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	errChan := make(chan error, 2)

	// Start unencrypted server
	go func() {
		log.Printf("Raw TCP server listening on %s", addr)
		if err := server.ListenAndServe(addr); err != nil {
			errChan <- fmt.Errorf("raw TCP server error: %w", err)
		}
	}()

	// Start TLS server if configured
	if tlsConfig != nil && tlsAddr != "" {
		go func() {
			log.Printf("TLS SOCKS5 server listening on %s", tlsAddr)
			if err := server.ListenAndServeTLS(tlsAddr, tlsConfig); err != nil {
				errChan <- fmt.Errorf("TLS SOCKS5 server error: %w", err)
			}
		}()
	}

	select {
	case sig := <-sigChan:
		log.Printf("Received signal %v, shutting down SOCKS5 server...", sig)
		_, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := server.Close(); err != nil {
			log.Fatalf("Graceful shutdown failed: %v", err)
		}
		log.Println("SOCKS5 server stopped gracefully")

	case err := <-errChan:
		log.Fatalf("SOCKS5 server error: %v", err)
	}
}

func getEnv(key, defaultVal string) string {
	if val, ok := os.LookupEnv(key); ok {
		return val
	}
	return defaultVal
}
