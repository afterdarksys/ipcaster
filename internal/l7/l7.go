package l7

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"ipcaster/internal/network"
	"ipcaster/internal/output"
)

func Test(target string) *output.L7Result {
	res := &output.L7Result{}

	targetURL := target
	if !strings.HasPrefix(target, "http") {
		targetURL = "https://" + target
	}

	host := target
	if strings.HasPrefix(host, "http://") {
		host = strings.TrimPrefix(host, "http://")
	} else if strings.HasPrefix(host, "https://") {
		host = strings.TrimPrefix(host, "https://")
	}
	if strings.Contains(host, "/") {
		host = strings.Split(host, "/")[0]
	}
	// remove port if explicitly provided for banner grab
	if strings.Contains(host, ":") {
		host, _, _ = net.SplitHostPort(host)
	}

	// 1. Check TLS Handshake & Filtering
	tr := network.GetHTTPTransport()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	resp, err := client.Get(targetURL)
	if err == nil {
		res.HTTPStatus = resp.StatusCode
		res.TLSEnabled = resp.TLS != nil
		res.Protocol = resp.Proto

		if altSvc := resp.Header.Get("Alt-Svc"); altSvc != "" {
			if strings.Contains(altSvc, "h3=") || strings.Contains(altSvc, "h3-") {
				res.SupportsH3 = true
			}
		}

		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			res.CertIssuer = cert.Issuer.CommonName
			res.CertExpiryDays = time.Until(cert.NotAfter).Hours() / 24.0
			res.CertSANs = cert.DNSNames
		}

		resp.Body.Close()

		// Simple filtering check: 403 or Block page title
		if resp.StatusCode == 403 {
			res.Filtered = true
		}
	}

	// 2. Banner Grabbing (SSH, SMTP)
	res.SSHBanner = getBanner(host, 22)
	res.SMTPBanner = getBanner(host, 25)

	return res
}

func getBanner(target string, port int) string {
	conn, err := network.DialTimeout("tcp", fmt.Sprintf("%s:%d", target, port), 2*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	reader := bufio.NewReader(conn)
	banner, _ := reader.ReadString('\n')
	return strings.TrimSpace(banner)
}
