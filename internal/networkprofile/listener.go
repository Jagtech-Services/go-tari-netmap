package networkprofile

import (
	"fmt"
	"io"
	"net"
	"sync"
)

// Listener checks the network byte on the first read of each accepted
// connection. go-tari-lib/v3 v3.1.0 ResponderHandshake consumes this byte but
// has no expected-network option. Doing the check in Read keeps Accept free
// to serve other peers and uses the library's per-connection deadline.
func (p Profile) Listener(l net.Listener) net.Listener {
	return networkListener{Listener: l, expected: p.P2PByte}
}

type networkListener struct {
	net.Listener
	expected byte
}

func (l networkListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &networkConn{Conn: conn, expected: l.expected}, nil
}

type networkConn struct {
	net.Conn
	expected byte
	first    sync.Once
	err      error
}

func (c *networkConn) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	var n int
	c.first.Do(func() {
		// Forward the original byte unchanged to ResponderHandshake.
		n, c.err = io.ReadFull(c.Conn, buf[:1])
		if c.err == nil && buf[0] != c.expected {
			c.err = fmt.Errorf("unexpected Tari P2P network byte %d (expected %d)", buf[0], c.expected)
		}
	})
	if c.err != nil {
		return 0, c.err
	}
	if n != 0 {
		return n, nil
	}
	return c.Conn.Read(buf)
}
