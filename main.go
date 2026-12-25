package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var (
	keyBytes [16]byte
	wsPath   string
)

func main() {
	rawKey := strings.ReplaceAll(strings.TrimSpace(os.Getenv("APP_KEY")), "-", "")
	b, err := hex.DecodeString(rawKey)
	if err != nil || len(b) != 16 {
		os.Exit(1)
	}
	copy(keyBytes[:], b)

	wsPath = os.Getenv("APP_PATH")
	if wsPath == "" {
		wsPath = "/do"
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           http.HandlerFunc(handleHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	_ = srv.ListenAndServe()
}

type wsConn struct {
	c  net.Conn
	br *bufio.Reader
	mu sync.Mutex
}

func (w *wsConn) writeFrame(op byte, payload []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var hdr [10]byte
	hdr[0] = 0x80 | op
	n := len(payload)
	hl := 2
	if n < 126 {
		hdr[1] = byte(n)
	} else if n <= 65535 {
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hl = 4
	} else {
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hl = 10
	}
	if _, err := w.c.Write(hdr[:hl]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.c.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (w *wsConn) readMsg() ([]byte, error) {
	var full []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return nil, err
		}
		fin := (h[0] & 0x80) != 0
		op := h[0] & 0x0f
		masked := (h[1] & 0x80) != 0
		ln := uint64(h[1] & 0x7f)
		if ln == 126 {
			var b2 [2]byte
			if _, err := io.ReadFull(w.br, b2[:]); err != nil {
				return nil, err
			}
			ln = uint64(binary.BigEndian.Uint16(b2[:]))
		} else if ln == 127 {
			var b8 [8]byte
			if _, err := io.ReadFull(w.br, b8[:]); err != nil {
				return nil, err
			}
			ln = binary.BigEndian.Uint64(b8[:])
		}
		if ln > 16*1024*1024 {
			return nil, io.ErrUnexpectedEOF
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return nil, err
			}
		}
		buf := make([]byte, ln)
		if ln > 0 {
			if _, err := io.ReadFull(w.br, buf); err != nil {
				return nil, err
			}
			if masked {
				for i := range buf {
					buf[i] ^= mask[i&3]
				}
			}
		}
		switch op {
		case 8:
			return nil, io.EOF
		case 9:
			_ = w.writeFrame(10, buf)
			continue
		case 10:
			continue
		}
		if full == nil {
			full = buf
		} else {
			full = append(full, buf...)
		}
		if fin {
			return full, nil
		}
	}
}

func decodeEarly(s string) []byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "-", "+"), "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	d, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return d
}

func handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != wsPath || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.NotFound(w, r)
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "bad ws", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	ed := decodeEarly(r.Header.Get("Sec-WebSocket-Protocol"))

	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	sum := sha1.Sum([]byte(key + wsGUID))
	acc := base64.StdEncoding.EncodeToString(sum[:])
	_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n")
	if err != nil {
		return
	}
	if err = rw.Flush(); err != nil {
		return
	}

	ws := &wsConn{c: conn, br: rw.Reader}
	first := ed
	if len(first) == 0 {
		first, err = ws.readMsg()
		if err != nil {
			return
		}
	}
	handleSession(ws, first)
}

func handleSession(ws *wsConn, first []byte) {
	if len(first) < 24 {
		return
	}
	ver := first[0]
	for i := 0; i < 16; i++ {
		if first[1+i] != keyBytes[i] {
			return
		}
	}
	optLen := int(first[17])
	idx := 18 + optLen
	if idx+4 > len(first) {
		return
	}
	cmd := first[idx]
	port := int(binary.BigEndian.Uint16(first[idx+1 : idx+3]))
	atyp := first[idx+3]
	pos := idx + 4

	var host string
	switch atyp {
	case 1:
		if pos+4 > len(first) {
			return
		}
		host = net.IP(first[pos : pos+4]).String()
		pos += 4
	case 2:
		if pos+1 > len(first) {
			return
		}
		al := int(first[pos])
		pos++
		if pos+al > len(first) {
			return
		}
		host = string(first[pos : pos+al])
		pos += al
	case 3:
		if pos+16 > len(first) {
			return
		}
		host = net.IP(first[pos : pos+16]).String()
		pos += 16
	default:
		return
	}
	rd := first[pos:]

	if cmd == 2 {
		if port != 53 {
			return
		}
		handleDNS(ws, ver, rd)
		return
	}
	if cmd != 1 {
		return
	}

	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 10*time.Second)
	if err != nil {
		return
	}
	defer target.Close()

	if len(rd) > 0 {
		if _, err = target.Write(rd); err != nil {
			return
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32768)
		sentHdr := false
		for {
			n, rerr := target.Read(buf)
			if n > 0 {
				var out []byte
				if !sentHdr {
					out = make([]byte, 2+n)
					out[0] = ver
					out[1] = 0
					copy(out[2:], buf[:n])
					sentHdr = true
				} else {
					out = buf[:n]
				}
				if werr := ws.writeFrame(2, out); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	for {
		msg, rerr := ws.readMsg()
		if rerr != nil {
			return
		}
		if len(msg) > 0 {
			if _, werr := target.Write(msg); werr != nil {
				return
			}
		}
	}
}

func handleDNS(ws *wsConn, ver byte, initData []byte) {
	uconn, err := net.DialTimeout("udp", "1.1.1.1:53", 5*time.Second)
	if err != nil {
		return
	}
	defer uconn.Close()

	sentHdr := false
	process := func(b []byte) bool {
		for i := 0; i+2 <= len(b); {
			l := int(binary.BigEndian.Uint16(b[i : i+2]))
			if i+2+l > len(b) {
				break
			}
			q := b[i+2 : i+2+l]
			i += 2 + l
			_ = uconn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := uconn.Write(q); err != nil {
				return false
			}
			rb := make([]byte, 4096)
			n, err := uconn.Read(rb)
			if err != nil || n <= 0 {
				return false
			}
			var out []byte
			if !sentHdr {
				out = make([]byte, 4+n)
				out[0] = ver
				out[1] = 0
				binary.BigEndian.PutUint16(out[2:4], uint16(n))
				copy(out[4:], rb[:n])
				sentHdr = true
			} else {
				out = make([]byte, 2+n)
				binary.BigEndian.PutUint16(out[0:2], uint16(n))
				copy(out[2:], rb[:n])
			}
			if err := ws.writeFrame(2, out); err != nil {
				return false
			}
		}
		return true
	}

	if len(initData) > 0 && !process(initData) {
		return
	}
	for {
		msg, err := ws.readMsg()
		if err != nil {
			return
		}
		if !process(msg) {
			return
		}
	}
}