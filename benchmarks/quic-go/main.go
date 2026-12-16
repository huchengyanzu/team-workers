// One authenticated QUIC stream between two ephemeral IPv4 loopback endpoints.
// Invoked by benchmarks/quic_comparison.py, never by a device or Hub.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func config() *quic.Config {
	return &quic.Config{
		InitialStreamReceiveWindow: 4 << 20, InitialConnectionReceiveWindow: 4 << 20,
	}
}

func send(ctx context.Context, client *quic.Conn, src *os.File, chunk int) {
	stream, err := client.OpenStreamSync(ctx)
	check(err)
	buf := make([]byte, chunk)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			written, e := stream.Write(buf[:n])
			check(e)
			if written != n {
				panic(io.ErrShortWrite)
			}
		}
		if err == io.EOF {
			break
		}
		check(err)
	}
	check(stream.Close())
}

func main() {
	src, err := os.Open(os.Args[1])
	check(err)
	defer src.Close()
	dst, err := os.OpenFile("received", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	check(err)
	defer dst.Close()
	dir := filepath.Dir(os.Args[1])
	chunk, err := strconv.Atoi(os.Args[2])
	check(err)
	certDER, err := os.ReadFile(filepath.Join(dir, "cert.der"))
	check(err)
	cert, err := x509.ParseCertificate(certDER)
	check(err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	keyDER, err := os.ReadFile(filepath.Join(dir, "key.der"))
	check(err)
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	check(err)
	alpn := []string{"tw-loopback"}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}}, NextProtos: alpn,
	}, config())
	check(err)
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	server := make(chan *quic.Conn, 1)
	go func() { c, e := listener.Accept(ctx); check(e); server <- c }()
	tlsCfg := &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: alpn}
	start := time.Now()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), tlsCfg, config())
	check(err)
	ready := time.Now()
	defer client.CloseWithError(0, "")
	go send(ctx, client, src, chunk)
	var conn *quic.Conn
	select {
	case conn = <-server:
	case <-ctx.Done():
		panic(ctx.Err())
	}
	stream, err := conn.AcceptStream(ctx)
	check(err)
	out := bufio.NewWriterSize(dst, chunk)
	n, err := io.CopyBuffer(struct{ io.Writer }{out}, struct{ io.Reader }{stream}, make([]byte, chunk))
	check(err)
	check(out.Flush())
	check(dst.Sync())
	end := time.Now()
	_, err = dst.Seek(0, io.SeekStart)
	check(err)
	hash := sha256.New()
	_, err = io.CopyBuffer(hash, struct{ io.Reader }{dst}, make([]byte, chunk))
	check(err)
	digest := hash.Sum(nil)
	hashed := time.Now()
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{
		"bytes": n, "sha256": fmt.Sprintf("%x", digest),
		"handshake_ms": ready.Sub(start).Seconds() * 1000,
		"transfer_ms":  end.Sub(ready).Seconds() * 1000,
		"sha256_ms":    hashed.Sub(end).Seconds() * 1000,
	}))
}
