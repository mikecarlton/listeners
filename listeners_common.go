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

type Protocols struct {
	TCP *Protocol
	UDP *Protocol
}

// NewProtocols creates a new Protocols instance
func NewProtocols(tcpFiles, udpFiles []string, tcpState, udpState string) *Protocols {
	return &Protocols{
		TCP: &Protocol{Files: tcpFiles, ListenState: tcpState, Enabled: true},
		UDP: &Protocol{Files: udpFiles, ListenState: udpState, Enabled: true},
	}
}

// SetTCPFiles sets the files for TCP protocol
func (p *Protocols) SetTCPFiles(files []string) {
	p.TCP.Files = files
}

// SetUDPFiles sets the files for UDP protocol
func (p *Protocols) SetUDPFiles(files []string) {
	p.UDP.Files = files
}

// SetTCPEnabled enables or disables TCP protocol
func (p *Protocols) SetTCPEnabled(enabled bool) {
	p.TCP.Enabled = enabled
}

// SetUDPEnabled enables or disables UDP protocol
func (p *Protocols) SetUDPEnabled(enabled bool) {
	p.UDP.Enabled = enabled
}

// AllListeners returns all listeners from both TCP and UDP
func (p *Protocols) AllListeners() []Listener {
	all := make([]Listener, 0, len(p.UDP.Listeners)+len(p.TCP.Listeners))
	all = append(all, p.UDP.Listeners...)
	all = append(all, p.TCP.Listeners...)
	return all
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
