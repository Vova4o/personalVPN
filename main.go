package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vladimirgavrilenko/personalVPN/socks5"
)

func main() {
	addrFlag := flag.String("addr", ":1080", "TCP address to listen on")
	userFlag := flag.String("user", "", "Username for SOCKS5 authentication (optional)")
	passFlag := flag.String("pass", "", "Password for SOCKS5 authentication (optional)")
	flag.Parse()

	addr := getEnv("SOCKS_ADDR", *addrFlag)
	user := getEnv("SOCKS_USER", *userFlag)
	pass := getEnv("SOCKS_PASS", *passFlag)

	cfg := &socks5.Config{
		Logger: func(format string, args ...interface{}) {
			log.Printf("[SOCKS5] "+format, args...)
		},
	}

	if user != "" && pass != "" {
		cfg.Authenticator = socks5.NewStaticAuthenticator(map[string]string{
			user: pass,
		})
		log.Printf("Starting SOCKS5 server with Username/Password authentication (User: %s)", user)
	} else {
		log.Println("WARNING: Starting SOCKS5 server WITHOUT authentication. This acts as an open proxy.")
	}

	server, err := socks5.NewServer(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize server: %v", err)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	errChan := make(chan error, 1)

	go func() {
		if err := server.ListenAndServe(addr); err != nil {
			errChan <- err
		}
	}()

	log.Printf("Server listening on %s", addr)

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
