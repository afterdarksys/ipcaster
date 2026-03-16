package tunnel

import (
	"net"
	"strings"

	"ipcaster/internal/output"
)

func Test() *output.TunnelResult {
	res := &output.TunnelResult{}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, i := range ifaces {
			res.Interfaces = append(res.Interfaces, i.Name)
			// Check for ZeroTier or Tun/Tap interfaces
			if strings.HasPrefix(i.Name, "zt") || strings.Contains(i.Name, "zerotier") {
				res.HasZeroTier = true
			}
		}
	}

	return res
}
