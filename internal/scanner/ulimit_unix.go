//go:build unix

package scanner

import (
	"syscall"

	"github.com/TheRogue-Prince/go-scan/internal/config"
)

const (
	defaultFileDescriptorsLimit = 8000
	averageBatchSize            = 3000
)

// EffectiveBatchSize adjusts the OS file descriptor limit when requested and
// clamps batch size safely on Unix platforms, matching RustScan's behavior.
func EffectiveBatchSize(opts config.Options) (int, string) {
	limit := adjustUlimit(opts.Ulimit)
	return inferBatchSize(opts, limit)
}

func adjustUlimit(requested *int) int {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return 5000
	}
	if requested != nil && *requested > 0 {
		target := uint64(*requested)
		if target > rlim.Max {
			target = rlim.Max
		}
		rlim.Cur = target
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rlim)
	}
	return int(rlim.Cur)
}

func inferBatchSize(opts config.Options, ulimit int) (int, string) {
	batchSize := opts.BatchSize
	var hint string

	if ulimit < batchSize {
		if ulimit < 200 {
			batchSize = ulimit / 2
		} else if ulimit > defaultFileDescriptorsLimit {
			batchSize = averageBatchSize
		} else {
			batchSize = ulimit - 100
		}
		if batchSize < 1 {
			batchSize = 1
		}
		hint = "File limit is lower than default batch size. Consider upping with --ulimit."
	} else if ulimit+2 > batchSize && opts.Ulimit == nil {
		// No downgrade needed; optional speed hint omitted when ulimit is already sufficient.
	}

	return batchSize, hint
}
