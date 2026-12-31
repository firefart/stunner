package helper

import (
	"context"
	"net"
	"net/netip"
)

// ResolveName resolves a domain name to an IP address
func ResolveName(ctx context.Context, name string) ([]netip.Addr, error) {
	addr, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return []netip.Addr{}, err
	}
	// the resolver might return IPv4 addresses as IPv4-mapped IPv6 addresses
	for i := range addr {
		addr[i] = addr[i].Unmap()
	}
	return addr, nil
}
