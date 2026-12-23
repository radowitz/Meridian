//go:build !linux

package nftcounter

import "context"

func Read(context.Context, []string) []Counter { return nil }
