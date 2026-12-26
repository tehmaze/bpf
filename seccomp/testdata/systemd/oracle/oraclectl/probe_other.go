//go:build !linux

package main

import "errors"

func probe() error { return errors.New("probe needs Linux") }

func mdwe() error { return errors.New("mdwe needs Linux") }
