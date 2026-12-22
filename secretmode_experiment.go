//go:build goexperiment.runtimesecret

package main

import "runtime/secret"

func withSecretMode(f func()) {
	secret.Do(f)
}
