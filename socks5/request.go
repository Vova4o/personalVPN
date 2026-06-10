package socks5

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
)


const (
	socksVersion5 byte = 0x05

	cmdConnect      byte = 0x01
	cmdBind         byte = 0x02
	cmdUDPAssociate byte = 0x03

	atypIPv4   byte = 0x01
	atypDomain byte = 0x03
	atypIPv6   byte = 0x04

	repSuccess             byte = 0x00
	repServerFailure       byte = 0x01
	repRuleFailure         byte = 0x02
	repNetworkUnreachable  byte = 0x03
	repHostUnreachable     byte = 0x04
	repConnectionRefused   byte = 0x05
	repTTLExpired          byte = 0x06
	repCommandNotSupported byte = 0x07
	repAddrNotSupported    byte = 0x08
)

// Request represents a parsed SOCKS5 command request.
type Request struct {
	Version  byte
	Command  byte
	AddrType byte
	Address  string
	Port     uint16
}

// readRequest parses a SOCKS5 request from the reader.
func readRequest(r io.Reader) (*Request, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, fmt.Errorf("read request header: %w", err)
	}

	ver := header[0]
	cmd := header[1]
	atyp := header[3]

	if ver != socksVersion5 {
		return nil, fmt.Errorf("unsupported socks version: 0x%02x", ver)
	}

	req := &Request{
		Version:  ver,
		Command:  cmd,
		AddrType: atyp,
	}

	var addr string
	switch atyp {
	case atypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("read ipv4 address: %w", err)
		}
		addr = net.IP(buf).String()

	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("read domain length: %w", err)
		}
		domainLen := int(lenBuf[0])
		buf := make([]byte, domainLen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("read domain: %w", err)
		}
		addr = string(buf)

	case atypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("read ipv6 address: %w", err)
		}
		addr = net.IP(buf).String()

	default:
		return nil, fmt.Errorf("unsupported address type: 0x%02x", atyp)
	}

	req.Address = addr

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return nil, fmt.Errorf("read port: %w", err)
	}
	req.Port = (uint16(portBuf[0]) << 8) | uint16(portBuf[1])

	return req, nil
}

// sendReply writes a SOCKS5 reply to the writer.
func sendReply(w io.Writer, replyCode byte, addrType byte, boundAddr string, boundPort uint16) error {
	resp := []byte{socksVersion5, replyCode, 0x00, addrType}

	var addrBytes []byte
	switch addrType {
	case atypIPv4:
		ip := net.ParseIP(boundAddr)
		if ip == nil {
			ip = net.IPv4zero
		}
		addrBytes = ip.To4()
		if addrBytes == nil {
			addrBytes = make([]byte, 4)
		}

	case atypDomain:
		addrBytes = append([]byte{byte(len(boundAddr))}, []byte(boundAddr)...)

	case atypIPv6:
		ip := net.ParseIP(boundAddr)
		if ip == nil {
			ip = net.IPv6zero
		}
		addrBytes = ip.To16()
		if addrBytes == nil {
			addrBytes = make([]byte, 16)
		}

	default:
		return fmt.Errorf("unsupported reply address type: 0x%02x", addrType)
	}

	resp = append(resp, addrBytes...)
	resp = append(resp, byte(boundPort>>8), byte(boundPort&0xff))

	if _, err := w.Write(resp); err != nil {
		return fmt.Errorf("write reply: %w", err)
	}

	return nil
}

// handleRequest handles the connection request and relays traffic if successful.
func handleRequest(ctx context.Context, req *Request, clientConn net.Conn, dialer *net.Dialer) error {
	if req.Command != cmdConnect {
		if err := sendReply(clientConn, repCommandNotSupported, atypIPv4, "0.0.0.0", 0); err != nil {
			return fmt.Errorf("send cmd unsupported reply: %w", err)
		}
		return fmt.Errorf("unsupported command: 0x%02x", req.Command)
	}

	destAddr := net.JoinHostPort(req.Address, strconv.Itoa(int(req.Port)))

	destConn, err := dialer.DialContext(ctx, "tcp", destAddr)
	if err != nil {
		replyCode := repServerFailure
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			replyCode = repHostUnreachable
		} else if opErr, ok := err.(*net.OpError); ok {
			if opErr.Op == "dial" {
				replyCode = repHostUnreachable
			}
		}
		_ = sendReply(clientConn, replyCode, atypIPv4, "0.0.0.0", 0)
		return fmt.Errorf("dial remote host %s: %w", destAddr, err)
	}
	defer destConn.Close()

	localAddr := destConn.LocalAddr().(*net.TCPAddr)
	localIP := localAddr.IP.String()
	localPort := uint16(localAddr.Port)
	addrType := atypIPv4
	if localAddr.IP.To4() == nil {
		addrType = atypIPv6
	}

	if err := sendReply(clientConn, repSuccess, addrType, localIP, localPort); err != nil {
		return fmt.Errorf("send success reply: %w", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(destConn, clientConn)
		if tcpConn, ok := destConn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, destConn)
		if tcpConn, ok := clientConn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}
