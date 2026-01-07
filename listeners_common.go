// Copyright 2023-2024 Mike Carlton
// Released under terms of the MIT License:
//   http://www.opensource.org/licenses/mit-license.php

package main

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
)

type PortNumber int
type OwnerId int // PID or UID

type Protocol struct {
	Files       []string
	ListenState string
	Enabled     bool
	Listeners   []Listener // flattened list of listening sockets
}

type Socket struct {
	Address string
	UID     int
	Inode   int
}

type OwnerInfo struct {
	User      string
	Cmd       []string
	Addresses map[string]bool
}

type Listener struct {
	Protocol  string   `json:"protocol"`
	Port      int      `json:"port"`
	Addresses []string `json:"addresses"`
	User      string   `json:"user"`
	PID       int      `json:"pid,omitempty"`
	Cmd       []string `json:"command,omitempty"`
}

func mustAtoi(s string) int {
	i, err := strconv.Atoi(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Unable to parse '%s' as an integer: %s", s, err)
		os.Exit(1)
	}
	return i
}

// return username for user id
func username(uid int) string {
	user, err := user.LookupId(fmt.Sprintf("%d", uid))
	if err != nil {
		return "----"
	}
	return user.Username
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func SetField(protocols map[string]*Protocol, name string, field string, value interface{}) {
	protocol, ok := protocols[name]
	if !ok {
		panic(fmt.Sprintf("protocol %s not found", name))
	}

	switch field {
	case "Files":
		files, ok := value.([]string)
		if !ok {
			panic(fmt.Sprintf("invalid value for Files: %v", value))
		}
		protocol.Files = files
	case "Enabled":
		enabled, ok := value.(bool)
		if !ok {
			panic(fmt.Sprintf("invalid value for Enabled: %v", value))
		}
		protocol.Enabled = enabled
	default:
		panic(fmt.Sprintf("unknown field: %s", field))
	}

	protocols[name] = protocol
}

func makePortFilter(ports string) *map[PortNumber]bool {
	portFilter := make(map[PortNumber]bool)
	for _, portRange := range strings.Split(ports, ",") {
		startStr, endStr, found := strings.Cut(portRange, "-")
		start := mustAtoi(startStr)
		end := start
		if found {
			end = mustAtoi(endStr)
		}

		if start > end {
			fmt.Fprintf(os.Stderr, "Invalid port range: '%s', start cannot be after end\n", portRange)
			os.Exit(1)
		}
		if start > end || start == 0 || end == 0 || start > 65535 || end > 65535 {
			fmt.Fprintf(os.Stderr, "Invalid port range: '%s', ports must be in the range 1..65535\n", portRange)
			os.Exit(1)
		}

		for i := start; i <= end; i++ {
			portFilter[PortNumber(i)] = true
		}
	}

	return &portFilter
}
