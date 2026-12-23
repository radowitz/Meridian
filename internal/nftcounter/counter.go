// Package nftcounter reads named counters in inet meridian without shelling out.
package nftcounter

// Counter is one cumulative nft named counter.
type Counter struct {
	Name    string `json:"name"`
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
	// Handle is the nft object handle: it changes when the table is
	// replaced (an apply), which also zeroes the counter.
	Handle uint64 `json:"handle"`
}
