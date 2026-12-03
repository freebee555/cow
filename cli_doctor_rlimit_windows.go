//go:build windows

package main

func getNofileLimit() (uint64, uint64, bool) {
	return 0, 0, false
}
