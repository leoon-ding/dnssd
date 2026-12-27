package dnssd

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Each packet has a different host, as in a burst of unrelated mDNS replies.
// Keep packet construction and network I/O out of the measured browse loop.
func browseNoise(iface *net.Interface, count int) []*Request {
	packets := make([]*Request, count)
	for i := range packets {
		rr := &dns.AAAA{
			Hdr:  dns.RR_Header{Name: fmt.Sprintf("unrelated-%03d.local.", i), Rrtype: dns.TypeAAAA, Class: 0x8001, Ttl: 120},
			AAAA: net.ParseIP(fmt.Sprintf("fe80::%x", i+1)),
		}
		packets[i] = &Request{iface: iface, msg: &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}, Answer: []dns.RR{rr}}}
	}
	return packets
}

func BenchmarkBrowseBurst(b *testing.B) {
	_, peer, now := scheduleFixture()
	for _, n := range []int{16, 64, 128} {
		packets := browseNoise(peer.iface, n)
		for _, withPeer := range []bool{false, true} {
			b.Run(fmt.Sprintf("peer=%t/packets=%d", withPeer, n), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					records := newBrowseRecords("_scm._tcp.local.")
					s := newBrowseSchedule(now, BrowseOptions{Continuous: true})
					if withPeer {
						records.update(peer, now)
						records.snapshot(now)
					}
					for _, p := range packets {
						if records.update(p, now) {
							_ = records.snapshot(now).Services()
						}
						_ = s.next(records, now)
					}
				}
			})
		}
	}
}

func BenchmarkBrowseWithPeer(b *testing.B) {
	records, peer, now := scheduleFixture()
	for _, p := range browseNoise(peer.iface, 128) {
		records.update(p, now)
	}
	records.snapshot(now)
	s := newBrowseSchedule(now, BrowseOptions{Continuous: true})
	s.discovery = time.Time{}
	b.Run("duplicate", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if records.update(peer, now) {
				b.Fatal("duplicate invalidated snapshot")
			}
			_ = s.next(records, now)
		}
	})
	b.Run("snapshot", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = records.snapshot(now)
		}
	})
	b.Run("next", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = s.next(records, now)
		}
	})
}
