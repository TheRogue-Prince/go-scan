//go:build !unix

package scanner

import "github.com/TheRogue-Prince/go-scan/internal/config"

// EffectiveBatchSize preserves the requested batch size on non-Unix platforms
// (such as Windows), matching RustScan's platform behavior.
func EffectiveBatchSize(opts config.Options) (int, string) {
	return opts.BatchSize, ""
}
