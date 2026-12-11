package dnssd

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestWriteMsgPreservesDualStackSendErrors(t *testing.T) {
	listener4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener4.Close() })
	listener6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("requires IPv6 loopback: %v", err)
	}
	t.Cleanup(func() { listener6.Close() })

	// Exercise the real socket writes without depending on a multicast route.
	original4, original6 := AddrIPv4LinkLocalMulticast, AddrIPv6LinkLocalMulticast
	AddrIPv4LinkLocalMulticast = listener4.LocalAddr().(*net.UDPAddr)
	AddrIPv6LinkLocalMulticast = listener6.LocalAddr().(*net.UDPAddr)
	t.Cleanup(func() {
		AddrIPv4LinkLocalMulticast = original4
		AddrIPv6LinkLocalMulticast = original6
	})

	for _, tc := range []struct {
		name           string
		close4, close6 bool
		failures       int
	}{
		{name: "neither fails"},
		{name: "IPv4 fails", close4: true, failures: 1},
		{name: "IPv6 fails", close6: true, failures: 1},
		{name: "both fail", close4: true, close6: true, failures: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer sender4.Close()
			sender6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
			if err != nil {
				t.Fatal(err)
			}
			defer sender6.Close()
			conn := &mdnsConn{ipv4: ipv4.NewPacketConn(sender4), ipv6: ipv6.NewPacketConn(sender6)}
			if tc.close4 {
				sender4.Close()
			}
			if tc.close6 {
				sender6.Close()
			}

			message := new(dns.Msg)
			message.SetQuestion("_dual-stack-test._udp.local.", dns.TypePTR)
			err = conn.writeMsg(message, nil)
			switch tc.failures {
			case 0:
				if err != nil {
					t.Fatalf("send: %v", err)
				}
			case 1:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatalf("send error = %v, want the socket error", err)
				}
			case 2:
				joined, ok := err.(interface{ Unwrap() []error })
				if !ok || len(joined.Unwrap()) != 2 {
					t.Fatalf("send error = %v, want both socket errors", err)
				}
				for _, sendErr := range joined.Unwrap() {
					if !errors.Is(sendErr, net.ErrClosed) {
						t.Fatalf("send error = %v, want the socket error", sendErr)
					}
				}
			}
			if !tc.close4 {
				assertDualStackDatagram(t, listener4, message.Question[0])
			}
			if !tc.close6 {
				assertDualStackDatagram(t, listener6, message.Question[0])
			}
		})
	}
}

func assertDualStackDatagram(t *testing.T, listener *net.UDPConn, question dns.Question) {
	t.Helper()
	if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [512]byte
	n, _, err := listener.ReadFromUDP(packet[:])
	if err != nil {
		t.Fatal(err)
	}

	var message dns.Msg
	if err := message.Unpack(packet[:n]); err != nil || len(message.Question) != 1 || message.Question[0] != question {
		t.Fatalf("unexpected datagram: %v, %v", &message, err)
	}
}
