package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vladimirgavrilenko/personalVPN/socks5"
)

func main() {
	addrFlag := flag.String("addr", ":1080", "TCP address to listen on for SOCKS5 connections")
	tlsAddrFlag := flag.String("tls-addr", "", "TCP address to listen on for TLS SOCKS5 connections")
	tlsCertFlag := flag.String("tls-cert", "", "Path to TLS certificate file")
	tlsKeyFlag := flag.String("tls-key", "", "Path to TLS key file")
	userFlag := flag.String("user", "", "Username for SOCKS5 authentication (optional)")
	passFlag := flag.String("pass", "", "Password for SOCKS5 authentication (optional)")
	flag.Parse()

	addr := getEnv("SOCKS_ADDR", *addrFlag)
	tlsAddr := getEnv("SOCKS_TLS_ADDR", *tlsAddrFlag)
	tlsCertFile := getEnv("SOCKS_TLS_CERT", *tlsCertFlag)
	tlsKeyFile := getEnv("SOCKS_TLS_KEY", *tlsKeyFlag)

	user := getEnv("SOCKS_USER", *userFlag)
	pass := getEnv("SOCKS_PASS", *passFlag)

	cfg := &socks5.Config{
		Logger: func(format string, args ...interface{}) {
			log.Printf("[SOCKS5] "+format, args...)
		},
		Dialer: &net.Dialer{
			Timeout: 30 * time.Second,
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

	var servers []*socks5.Server
	errChan := make(chan error, 2)

	// Start plain SOCKS5 server if address is set
	if addr != "" {
		server, err := socks5.NewServer(cfg)
		if err != nil {
			log.Fatalf("Failed to initialize plain SOCKS5 server: %v", err)
		}
		servers = append(servers, server)
		go func() {
			log.Printf("Plain SOCKS5 server listening on %s", addr)
			if err := server.ListenAndServe(addr); err != nil {
				errChan <- fmt.Errorf("socks5 plain listener: %w", err)
			}
		}()
	}

	// Start SOCKS5 over TLS server if address and certificate files are set
	if tlsAddr != "" && tlsCertFile != "" && tlsKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(tlsCertFile, tlsKeyFile)
		if err != nil {
			log.Fatalf("Failed to load TLS key pair from (%s, %s): %v", tlsCertFile, tlsKeyFile, err)
		}
		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{cert},
		}

		tlsServer, err := socks5.NewServer(cfg)
		if err != nil {
			log.Fatalf("Failed to initialize TLS SOCKS5 server: %v", err)
		}
		servers = append(servers, tlsServer)
		go func() {
			log.Printf("SOCKS5 over TLS server listening on %s", tlsAddr)
			if err := tlsServer.ListenAndServeTLS(tlsAddr, tlsConfig); err != nil {
				errChan <- fmt.Errorf("socks5 tls listener: %w", err)
			}
		}()
	}

	if len(servers) == 0 {
		log.Fatal("No servers configured to run. Please specify SOCKS_ADDR or SOCKS_TLS_ADDR.")
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigChan:
		log.Printf("Received signal %v, shutting down SOCKS5 servers...", sig)
		_, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		for _, server := range servers {
			if err := server.Close(); err != nil {
				log.Printf("Graceful shutdown failed for a server: %v", err)
			}
		}
		log.Println("All SOCKS5 servers stopped gracefully")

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
