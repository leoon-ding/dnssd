package dnssd

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
)

func TestWindowsIPv4MulticastUsesRequestedInterface(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loopback *net.Interface
	for i := range interfaces {
		if interfaces[i].Flags&net.FlagLoopback != 0 {
			loopback = &interfaces[i]
			break
		}
	}
	if loopback == nil {
		t.Fatal("no Windows loopback interface")
	}

	group := net.IPv4(239, 255, 82, 42)
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: group})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { receiver.Close() })
	dest := &net.UDPAddr{IP: group, Port: receiver.LocalAddr().(*net.UDPAddr).Port}
	listener := ipv4.NewPacketConn(receiver)
	if err := listener.JoinGroup(loopback, dest); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetMulticastLoopback(true); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.Close() })
	conn := &mdnsConn{ipv4: ipv4.NewPacketConn(sender)}
	msg := new(dns.Msg)
	msg.SetQuestion("_dnssd-if-test._udp.local.", dns.TypePTR)
	if err := conn.writeMsgTo(msg, loopback, dest); err != nil {
		t.Fatal(err)
	}
	selected, err := conn.ipv4.MulticastInterface()
	if err != nil {
		t.Fatalf("multicast send did not select the requested interface: %v", err)
	}
	if selected == nil || selected.Index != loopback.Index {
		t.Fatalf("multicast interface = %v, want loopback index %d", selected, loopback.Index)
	}

	packet := make([]byte, 512)
	for {
		n, _, from, err := listener.ReadFrom(packet)
		if err != nil {
			t.Fatal(err)
		}
		var received dns.Msg
		if received.Unpack(packet[:n]) != nil || len(received.Question) != 1 ||
			received.Question[0] != msg.Question[0] {
			continue
		}
		if !from.(*net.UDPAddr).IP.IsLoopback() {
			t.Fatalf("multicast packet came from %v, want loopback", from)
		}
		break
	}
}
