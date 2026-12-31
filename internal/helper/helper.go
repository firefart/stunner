package helper

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"unicode"
)

var printRanges = []*unicode.RangeTable{
	unicode.L, unicode.M, unicode.N, unicode.P, unicode.Z,
}

// IsPrintable returns true if the string only contains printable characters
func IsPrintable(s string) bool {
	for _, r := range s {
		if !unicode.IsOneOf(printRanges, r) {
			return false
		}
	}
	return true
}

// RandomString generates a random string of specified length
func RandomString(length int) string {
	letterRunes := []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	b := make([]rune, length)
	for i := range b {
		b[i] = letterRunes[rand.IntN(len(letterRunes))] // nolint: gosec
	}
	return string(b)
}

// RandomBytes generates n cryptographically random bytes
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := cryptorand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// sharedAddressSpace is used for carrier-grade NAT and not publicly routable (RFC 6598)
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// IsPrivateIP returns true if the IP is not a public address
func IsPrivateIP(ip netip.Addr) bool {
	// handle IPv4-mapped IPv6 addresses like IPv4
	ip = ip.Unmap()
	// do not use IsGlobalUnicast here, it also returns true for public IPs
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() || sharedAddressSpace.Contains(ip)
}

// RandomChannelNumber generates a random valid channel number.
// RFC 5766 allows 0x4000 through 0x7FFF, but RFC 8656 §12 reduced this to
// 0x4000 through 0x4FFF and servers like coturn reject everything else. So only
// use the range that is valid in both.
func RandomChannelNumber() ([]byte, error) {
	token, err := RandomBytes(2)
	if err != nil {
		return nil, err
	}
	token[0] = 0x40 | (token[0] & 0x0f)
	return token, nil
}

// PutUint16 is a helper function to convert an uint16 to a buffer
func PutUint16(v uint16) []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, v)
	return buf
}

// PutUint32 is a helper function to convert an uint32 to a buffer
func PutUint32(v uint32) []byte {
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf, v)
	return buf
}
