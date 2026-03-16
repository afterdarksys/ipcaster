package dns

import (
	"context"
	"net"
	"sort"
	"time"

	"ipcaster/internal/output"
)

func Test(target string) *output.DNSResult {
	res := &output.DNSResult{
		Resolvers: []string{"System"},
	}

	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: time.Millisecond * time.Duration(2000),
			}
			return d.DialContext(ctx, network, address)
		},
	}

	// Multiple lookups to check for Round Robin / Load Balancing
	ips := make(map[string]bool)
	var recordList []string
	
	for i := 0; i < 5; i++ {
		addrs, err := r.LookupHost(context.Background(), target)
		if err == nil {
			for _, addr := range addrs {
				ips[addr] = true
			}
		}
	}

	for ip := range ips {
		recordList = append(recordList, ip)
	}
	sort.Strings(recordList)
	res.Records = recordList

	if len(recordList) > 1 {
		res.LBDetected = true
	}

	return res
}
