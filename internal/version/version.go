// SPDX-License-Identifier: MIT

// Package version carries build metadata injected at link time.
package version

// Build metadata, overridable with -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)
