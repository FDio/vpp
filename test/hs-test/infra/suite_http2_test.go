package hst

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/summerwind/h2spec/config"
	"github.com/summerwind/h2spec/spec"
	"golang.org/x/net/http2"
)

type h2specTestListener struct {
	net.Listener
	socket net.Conn
}

func (l h2specTestListener) Accept() (net.Conn, error) { return l.socket, nil }

func TestH2SpecClientCaseResult(t *testing.T) {
	conf := &config.Config{
		Timeout:     5 * time.Second,
		TLS:         true,
		CertFile:    "../resources/cert/localhost.crt",
		CertKeyFile: "../resources/cert/localhost.key",
	}
	tlsConfig, err := conf.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "pass"},
		{name: "failure", err: errors.New("wrong frame")},
		{name: "skip", err: spec.ErrSkipped},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, client := net.Pipe()
			ctx, cancel := context.WithTimeout(t.Context(), conf.Timeout)
			result := make(chan error, 1)
			done := make(chan struct{})
			tc := &spec.ClientTestCase{
				Desc: test.name,
				Run: func(_ *config.Config, conn *spec.Conn) error {
					var marker [1]byte
					if _, err := io.ReadFull(conn, marker[:]); err != nil {
						return err
					}
					return test.err
				},
			}
			go func() {
				defer close(done)
				serveH2SpecClientCase(ctx, h2specTestListener{socket: server}, tlsConfig, conf, tc, result)
			}()
			defer func() {
				cancel()
				client.Close()
				<-done
			}()

			peer := tls.Client(client, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
			deadline, _ := ctx.Deadline()
			peer.SetDeadline(deadline)
			if _, err := peer.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			frame, err := http2.NewFramer(peer, peer).ReadFrame()
			if goAway, ok := frame.(*http2.GoAwayFrame); err != nil || !ok || goAway.ErrCode != http2.ErrCodeNo {
				t.Fatalf("expected GOAWAY with NO_ERROR, got %v (%v)", frame, err)
			}

			select {
			case err := <-result:
				if !errors.Is(err, test.err) {
					t.Fatalf("h2spec case returned %v, want %v", err, test.err)
				}
			case <-ctx.Done():
				t.Fatal("h2spec case did not publish a result")
			}
		})
	}
}
