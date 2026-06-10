package socks5

import (
	"fmt"
	"io"
	"net"
	"testing"
)

func startMockTarget(t *testing.T) (net.Listener, string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start mock target: %v", err)
	}

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				_, _ = c.Write(buf[:n])
			}(conn)
		}
	}()

	return l, l.Addr().String()
}

func TestSocks5NoAuth(t *testing.T) {
	targetL, targetAddr := startMockTarget(t)
	defer targetL.Close()

	cfg := &Config{
		Logger: func(format string, args ...interface{}) {
			t.Logf(format, args...)
		},
	}
	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	socksL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks listen failed: %v", err)
	}
	defer socksL.Close()

	go func() {
		_ = server.Serve(socksL)
	}()
	defer func() {
		_ = server.Close()
	}()

	conn, err := net.Dial("tcp", socksL.Addr().String())
	if err != nil {
		t.Fatalf("dial socks server failed: %v", err)
	}
	defer conn.Close()

	_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	if err != nil {
		t.Fatalf("write greeting failed: %v", err)
	}

	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	if err != nil {
		t.Fatalf("read handshake reply failed: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("unexpected handshake reply: %v", reply)
	}

	targetIP, targetPortStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		t.Fatalf("invalid target addr: %v", err)
	}
	targetPortInt, _ := net.LookupPort("tcp", targetPortStr)
	targetPort := uint16(targetPortInt)

	ipBytes := net.ParseIP(targetIP).To4()
	if ipBytes == nil {
		t.Fatalf("expected ipv4 target")
	}

	req := append([]byte{0x05, 0x01, 0x00, 0x01}, ipBytes...)
	req = append(req, byte(targetPort>>8), byte(targetPort&0xff))

	_, err = conn.Write(req)
	if err != nil {
		t.Fatalf("write request failed: %v", err)
	}

	repBuf := make([]byte, 10)
	_, err = io.ReadFull(conn, repBuf)
	if err != nil {
		t.Fatalf("read request reply failed: %v", err)
	}
	if repBuf[0] != 0x05 || repBuf[1] != 0x00 {
		t.Fatalf("unexpected request reply status: %d", repBuf[1])
	}

	testMsg := []byte("hello, SOCKS5!")
	_, err = conn.Write(testMsg)
	if err != nil {
		t.Fatalf("write data failed: %v", err)
	}

	respBuf := make([]byte, len(testMsg))
	_, err = io.ReadFull(conn, respBuf)
	if err != nil {
		t.Fatalf("read data failed: %v", err)
	}

	if string(respBuf) != string(testMsg) {
		t.Fatalf("unexpected data returned: %s", string(respBuf))
	}
}

func TestSocks5Auth(t *testing.T) {
	targetL, targetAddr := startMockTarget(t)
	defer targetL.Close()

	auth := NewStaticAuthenticator(map[string]string{
		"admin": "secret",
	})

	cfg := &Config{
		Authenticator: auth,
		Logger: func(format string, args ...interface{}) {
			t.Logf(format, args...)
		},
	}
	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	socksL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks listen failed: %v", err)
	}
	defer socksL.Close()

	go func() {
		_ = server.Serve(socksL)
	}()
	defer func() {
		_ = server.Close()
	}()

	testConnect := func(username, password string) (net.Conn, error) {
		conn, err := net.Dial("tcp", socksL.Addr().String())
		if err != nil {
			return nil, err
		}

		_, err = conn.Write([]byte{0x05, 0x01, 0x02})
		if err != nil {
			conn.Close()
			return nil, err
		}

		reply := make([]byte, 2)
		_, err = io.ReadFull(conn, reply)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if reply[0] != 0x05 || reply[1] != 0x02 {
			conn.Close()
			return nil, fmt.Errorf("unexpected handshake selected method: 0x%02x", reply[1])
		}

		authReq := append([]byte{0x01, byte(len(username))}, []byte(username)...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, []byte(password)...)

		_, err = conn.Write(authReq)
		if err != nil {
			conn.Close()
			return nil, err
		}

		authRep := make([]byte, 2)
		_, err = io.ReadFull(conn, authRep)
		if err != nil {
			conn.Close()
			return nil, err
		}

		if authRep[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("authentication failed with status: 0x%02x", authRep[1])
		}

		return conn, nil
	}

	badConn, err := testConnect("admin", "wrongpassword")
	if err == nil {
		badConn.Close()
		t.Fatalf("expected connection to fail with invalid password")
	}

	goodConn, err := testConnect("admin", "secret")
	if err != nil {
		t.Fatalf("valid connection failed: %v", err)
	}
	defer goodConn.Close()

	targetIP, targetPortStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		t.Fatalf("invalid target addr: %v", err)
	}
	targetPortInt, _ := net.LookupPort("tcp", targetPortStr)
	targetPort := uint16(targetPortInt)
	ipBytes := net.ParseIP(targetIP).To4()

	req := append([]byte{0x05, 0x01, 0x00, 0x01}, ipBytes...)
	req = append(req, byte(targetPort>>8), byte(targetPort&0xff))

	_, err = goodConn.Write(req)
	if err != nil {
		t.Fatalf("write request failed: %v", err)
	}

	repBuf := make([]byte, 10)
	_, err = io.ReadFull(goodConn, repBuf)
	if err != nil {
		t.Fatalf("read request reply failed: %v", err)
	}
	if repBuf[0] != 0x05 || repBuf[1] != 0x00 {
		t.Fatalf("unexpected request reply status: %d", repBuf[1])
	}
}
