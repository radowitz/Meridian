//go:build !linux

package pathquality

import "context"

func echoBurst(context.Context, string, string) (LegSample, bool) { return LegSample{}, false }
