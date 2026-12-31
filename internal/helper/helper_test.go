package helper

import (
	"net/netip"
	"testing"
)

func TestRandomChannelNumber(t *testing.T) {
	for range 1000 {
		channel, err := RandomChannelNumber()
		if err != nil {
			t.Fatal(err)
		}
		if channel[0] < 0x40 || channel[0] > 0x4F {
			t.Fail()
		}
	}
}

func TestPutUint16(t *testing.T) {
	t.Parallel()
	out := PutUint16(16)
	if len(out) != 2 {
		t.Error("UINT16 length is not 2")
	}
}

func TestPutUint32(t *testing.T) {
	t.Parallel()
	out := PutUint32(16)
	if len(out) != 4 {
		t.Error("UINT32 length is not 4")
	}
}

func TestIsPrintable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input string
		want  bool
	}{
		{"hello", true},
		{"Hello World", true},
		{"test123", true},
		{"", true}, // empty string has no non-printable chars
		{"\x00", false},
		{"\x01\x02\x03", false},
		{"valid\x00mixed", false},
	}
	for _, tt := range tests {
		got := IsPrintable(tt.input)
		if got != tt.want {
			t.Errorf("IsPrintable(%q): expected %v, got %v", tt.input, tt.want, got)
		}
	}
}

func TestRandomStringLength(t *testing.T) {
	t.Parallel()

	for _, length := range []int{0, 1, 5, 12, 32} {
		s := RandomString(length)
		if len(s) != length {
			t.Errorf("RandomString(%d): expected length %d, got %d", length, length, len(s))
		}
	}
}

func TestRandomStringUniqueness(t *testing.T) {
	t.Parallel()

	seen := make(map[string]bool, 100)
	for range 100 {
		s := RandomString(12)
		seen[s] = true
	}
	// With 52^12 possible values, collisions in 100 draws are astronomically unlikely
	if len(seen) < 95 {
		t.Errorf("expected high uniqueness from RandomString, got %d distinct values in 100 draws", len(seen))
	}
}

func TestIsPrivateIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.0.1", true},
		{"169.254.169.254", true},  // link-local, cloud metadata
		{"100.64.0.1", true},       // shared address space
		{"0.0.0.0", true},          // unspecified
		{"224.0.0.1", true},        // multicast
		{"::1", true},              // loopback
		{"fe80::1", true},          // link-local
		{"fd00::1", true},          // unique local
		{"::ffff:10.0.0.1", true},  // IPv4-mapped private
		{"::ffff:8.8.8.8", false},  // IPv4-mapped public
		{"8.8.8.8", false},         // public
		{"172.32.0.1", false},      // just outside of 172.16.0.0/12
		{"2606:4700::1111", false}, // public
	}
	for _, tt := range tests {
		if got := IsPrivateIP(netip.MustParseAddr(tt.ip)); got != tt.want {
			t.Errorf("IsPrivateIP(%q): expected %v, got %v", tt.ip, tt.want, got)
		}
	}
}
