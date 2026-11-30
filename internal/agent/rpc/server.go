package rpc

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const ServerURI = "spiffe://kubecap/server"

func NewServer(service *Service, caPath, serverCertPath, serverKeyPath string) (*grpc.Server, error) {
	serverCertificate, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load Agent server certificate: %w", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse client CA %q", caPath)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCertificate},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		VerifyPeerCertificate: func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return fmt.Errorf("client certificate has no verified chain")
			}
			for _, uri := range verifiedChains[0][0].URIs {
				if uri.String() == ServerURI {
					return nil
				}
			}
			return fmt.Errorf("client certificate must contain URI SAN %q", ServerURI)
		},
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	agentv1.RegisterAgentServer(server, service)
	return server, nil
}
