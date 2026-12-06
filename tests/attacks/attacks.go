// Package attacks holds the end-to-end attack suite. Every case must fail
// (be rejected). Cases are added from Phase 1b onward; see README.md.
//
// Tests in this package run against a live stack and are guarded by the
// "attacks" build tag:
//
//	go test -tags attacks ./tests/attacks/...
package attacks
