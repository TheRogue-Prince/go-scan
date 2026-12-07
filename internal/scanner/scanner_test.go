package scanner

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/TheRogue-Prince/go-scan/internal/config"
	"github.com/TheRogue-Prince/go-scan/internal/targets"
)

func TestScannerFindsOpenTCPAndClosedPorts(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()

	// Bind and immediately close a listener to get a reliably closed ephemeral port.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(closedLn.Addr().(*net.TCPAddr).Port)
	_ = closedLn.Close()

	p1 := uint16(ln1.Addr().(*net.TCPAddr).Port)
	p2 := uint16(ln2.Addr().(*net.TCPAddr).Port)

	ip := netip.MustParseAddr("127.0.0.1")
	opts := config.DefaultOptions()
	opts.BatchSize = 10
	opts.Timeout = 1000
	opts.Closed = true

	sc := New(
		[]targets.Target{{IP: ip, Original: "127.0.0.1"}},
		[]uint16{p1, closedPort, p2},
		opts,
		10,
	)

	var seenOpen []uint16
	sc.OnOpen = func(_ targets.Target, port uint16) {
		seenOpen = append(seenOpen, port)
	}

	summary := sc.Run(context.Background())
	gotOpen := summary.OpenByIP[ip]
	if len(gotOpen) != 2 {
		t.Fatalf("expected 2 open ports, got %v", gotOpen)
	}
	wantOpen := []uint16{p1, p2}
	if p2 < p1 {
		wantOpen = []uint16{p2, p1}
	}
	if !reflect.DeepEqual(gotOpen, wantOpen) {
		t.Fatalf("expected open %v, got %v", wantOpen, gotOpen)
	}
	if len(seenOpen) != 2 {
		t.Fatalf("expected OnOpen callback twice, got %d", len(seenOpen))
	}

	gotClosed := summary.ClosedByIP[ip]
	if !reflect.DeepEqual(gotClosed, []uint16{closedPort}) {
		t.Fatalf("expected closed [%d], got %v", closedPort, gotClosed)
	}
}

func TestScannerFindsRespondingUDPPort(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 256)
		n, addr, err := pc.ReadFrom(buf)
		if err == nil && n > 0 {
			_, _ = pc.WriteTo([]byte("pong"), addr)
		}
	}()

	ip := netip.MustParseAddr("127.0.0.1")
	opts := config.DefaultOptions()
	opts.UDP = true
	opts.Timeout = 1000
	opts.BatchSize = 2

	sc := New([]targets.Target{{IP: ip, Original: "127.0.0.1"}}, []uint16{port}, opts, 2)
	summary := sc.Run(context.Background())
	<-done

	if !reflect.DeepEqual(summary.OpenByIP[ip], []uint16{port}) {
		t.Fatalf("expected UDP port %d open, got %v", port, summary.OpenByIP[ip])
	}
}
