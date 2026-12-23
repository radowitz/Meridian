//go:build !linux

package dnsjournal

func newRawWatch(string) rawWatch { return nil }
