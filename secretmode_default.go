//go:build !goexperiment.runtimesecret

package main

func withSecretMode(f func()) {
	f()
}
