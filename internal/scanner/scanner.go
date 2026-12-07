package scanner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/TheRogue-Prince/go-scan/internal/config"
	"github.com/TheRogue-Prince/go-scan/internal/targets"
)

// PortState indicates whether a scanned port was open or actively closed.
type PortState int

const (
	StateOpen PortState = iota
	StateClosed
)

// PortResult records a discovered open or closed port on a target.
type PortResult struct {
	Target targets.Target
	Port   uint16
	State  PortState
}

// ScanSummary holds the aggregated open and closed ports grouped by IP.
type ScanSummary struct {
	OpenByIP    map[netip.Addr][]uint16
	ClosedByIP  map[netip.Addr][]uint16
	TargetOrder []targets.Target
}

// Scanner performs high-speed batched TCP or UDP port discovery.
type Scanner struct {
	Targets   []targets.Target
	Ports     []uint16
	BatchSize int
	Timeout   time.Duration
	Tries     int
	UDP       bool
	Closed    bool
	Interval  time.Duration
	OnOpen    func(target targets.Target, port uint16)
}

// New builds a Scanner from resolved targets, ports, and runtime options.
func New(tgts []targets.Target, portList []uint16, opts config.Options, batchSize int) *Scanner {
	tries := opts.Tries
	if tries <= 0 {
		tries = 1
	}
	return &Scanner{
		Targets:   tgts,
		Ports:     portList,
		BatchSize: batchSize,
		Timeout:   time.Duration(opts.Timeout) * time.Millisecond,
		Tries:     tries,
		UDP:       opts.UDP,
		Closed:    opts.Closed,
		Interval:  time.Duration(opts.Interval) * time.Millisecond,
	}
}

// Run executes the scan across all targets and ports using a bounded worker pool.
func (s *Scanner) Run(ctx context.Context) ScanSummary {
	summary := ScanSummary{
		OpenByIP:    make(map[netip.Addr][]uint16),
		ClosedByIP:  make(map[netip.Addr][]uint16),
		TargetOrder: append([]targets.Target(nil), s.Targets...),
	}

	batch := s.BatchSize
	if batch <= 0 {
		batch = 1
	}

	totalJobs := len(s.Targets) * len(s.Ports)
	workers := batch
	if totalJobs < workers {
		workers = totalJobs
	}
	if workers < 1 {
		return summary
	}

	type job struct {
		target targets.Target
		port   uint16
	}

	jobs := make(chan job, workers)
	var mu sync.Mutex
	var wg sync.WaitGroup

	workerFn := func() {
		defer wg.Done()
		for j := range jobs {
			if ctx.Err() != nil {
				return
			}
			state, record := s.scanOne(ctx, j.target, j.port)
			if record {
				mu.Lock()
				if state == StateOpen {
					summary.OpenByIP[j.target.IP] = append(summary.OpenByIP[j.target.IP], j.port)
					if s.OnOpen != nil {
						s.OnOpen(j.target, j.port)
					}
				} else if state == StateClosed && s.Closed {
					summary.ClosedByIP[j.target.IP] = append(summary.ClosedByIP[j.target.IP], j.port)
				}
				mu.Unlock()
			}
			if s.Interval > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(s.Interval):
				}
			}
		}
	}

	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go workerFn()
	}

	// Iterate ports outer, targets inner (matches RustScan socket iterator).
dispatch:
	for _, p := range s.Ports {
		for _, t := range s.Targets {
			select {
			case <-ctx.Done():
				break dispatch
			case jobs <- job{target: t, port: p}:
			}
		}
	}
	close(jobs)
	wg.Wait()

	for ip, list := range summary.OpenByIP {
		sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
		summary.OpenByIP[ip] = list
	}
	for ip, list := range summary.ClosedByIP {
		sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
		summary.ClosedByIP[ip] = list
	}

	return summary
}

func (s *Scanner) scanOne(ctx context.Context, target targets.Target, port uint16) (PortState, bool) {
	addr := net.JoinHostPort(target.IP.String(), strconv.Itoa(int(port)))
	for attempt := 0; attempt < s.Tries; attempt++ {
		if ctx.Err() != nil {
			return 0, false
		}
		if s.UDP {
			state, stop := s.probeUDP(ctx, addr, port)
			if state == StateOpen {
				return StateOpen, true
			}
			if stop {
				return StateClosed, s.Closed
			}
		} else {
			state, stop := s.probeTCP(ctx, addr)
			if state == StateOpen {
				return StateOpen, true
			}
			if stop {
				return StateClosed, s.Closed
			}
		}
	}
	return 0, false
}

func (s *Scanner) probeTCP(ctx context.Context, addr string) (state PortState, stop bool) {
	dialer := net.Dialer{Timeout: s.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err == nil {
		_ = conn.Close()
		return StateOpen, true
	}
	if isConnectionRefused(err) {
		return StateClosed, true
	}
	return StateClosed, false
}

func (s *Scanner) probeUDP(ctx context.Context, addr string, port uint16) (state PortState, stop bool) {
	dialer := net.Dialer{Timeout: s.Timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		if isConnectionRefused(err) {
			return StateClosed, true
		}
		return StateClosed, false
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	payload := udpProbePayload(port)
	if _, err := conn.Write(payload); err != nil {
		if isConnectionRefused(err) {
			return StateClosed, true
		}
		return StateClosed, false
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return StateOpen, true
	}
	if isConnectionRefused(err) {
		return StateClosed, true
	}
	return StateClosed, false
}

func udpProbePayload(port uint16) []byte {
	switch port {
	case 53:
		// Minimal DNS standard query for version.bind / root probe
		return []byte{
			0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
		}
	case 123:
		// NTPv3 client mode probe (48 bytes)
		b := make([]byte, 48)
		b[0] = 0x1b
		return b
	default:
		return []byte{0x00}
	}
}

func isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	// Windows WSAECONNREFUSED = 10061
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == 10061 {
		return true
	}
	return false
}
