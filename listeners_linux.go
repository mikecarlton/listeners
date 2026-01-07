//go:build linux

// Copyright 2023-2024 Mike Carlton
// Released under terms of the MIT License:
//   http://www.opensource.org/licenses/mit-license.php

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	UDPv4 = "/proc/net/udp"
	UDPv6 = "/proc/net/udp6"
	TCPv4 = "/proc/net/tcp"
	TCPv6 = "/proc/net/tcp6"
)

// initProtocols returns the platform-specific protocol configuration
func initProtocols() *Protocols {
	return NewProtocols(
		[]string{TCPv4, TCPv6}, // TCP files
		[]string{UDPv4, UDPv6}, // UDP files
		"0A",                   // TCP listen state
		"07",                   // UDP listen state
	)
}

// setIPv4Only configures protocols to only show IPv4
func setIPv4Only(p *Protocols) {
	p.SetTCPFiles([]string{TCPv4})
	p.SetUDPFiles([]string{UDPv4})
}

// setIPv6Only configures protocols to only show IPv6
func setIPv6Only(p *Protocols) {
	p.SetTCPFiles([]string{TCPv6})
	p.SetUDPFiles([]string{UDPv6})
}

// adds entry to listeners if the socket is in listening state
// https://www.kernel.org/doc/html/v5.8/networking/proc_net_tcp.html
func collect(entry string, listeners map[PortNumber][]Socket, listenState string) {
	fields := strings.Fields(entry)
	localAddress := fields[1]
	state := fields[3]
	uid := fields[7]
	inode := fields[9]

	if state == listenState {
		address, portStr, found := strings.Cut(localAddress, ":")
		if !found {
			panic(fmt.Sprintf("invalid address string: %s", localAddress))
		}

		var port PortNumber
		_, err := fmt.Sscanf(portStr, "%x", &port)
		if err != nil {
			panic(fmt.Sprintf("invalid port: %d", port))
		}

		listeners[port] = append(listeners[port], Socket{
			Address: unpackIP(address),
			UID:     mustAtoi(uid),
			Inode:   mustAtoi(inode),
		})
	}
}

func unpackIP(data string) string {
	var ip net.IP

	switch len(data) {
	case 8:
		bytes := [4]byte{}
		_, err := fmt.Sscanf(data, "%2x%2x%2x%2x", &bytes[3], &bytes[2], &bytes[1], &bytes[0])
		if err != nil {
			panic(fmt.Sprintf("unable to scan hex IPv4 '%s'", data))
		}
		ip = net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3])
	case 32:
		bytes := [16]byte{}
		_, err := fmt.Sscanf(data, "%2x%2x%2x%2x%2x%2x%2x%2x%2x%2x%2x%2x%2x%2x%2x%2x",
			&bytes[3], &bytes[2], &bytes[1], &bytes[0],
			&bytes[7], &bytes[6], &bytes[5], &bytes[4],
			&bytes[11], &bytes[10], &bytes[9], &bytes[8],
			&bytes[15], &bytes[14], &bytes[13], &bytes[12],
		)
		if err != nil {
			panic(fmt.Sprintf("unable to scan hex IPv6 '%s'", data))
		}
		ip = net.IP(bytes[:])
	default:
		panic(fmt.Sprintf("invalid data length: %d", len(data)))
	}

	return ip.String()
}

func isRoot() bool {
	return os.Getuid() == 0
}

// return process name for process id
func processName(pid int, extended bool) []string {
	if pid < 0 {
		return []string{}
	}
	path := fmt.Sprintf("/proc/%d/cmdline", pid)
	if !exists(path) {
		return []string{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{}
	}
	words := strings.Split(string(data), "\000")
	numWords := len(words)
	if numWords > 0 && len(words[numWords-1]) == 0 {
		words = words[:numWords-1]
	}
	if !extended {
		words = words[:1]
	}
	return words
}

// collectListeners gathers all listening sockets for the specified protocols
func collectListeners(p *Protocols, portFilter *map[PortNumber]bool, singleUser string, singlePID int, extended bool) int {
	// map inodes to pids by scanning /proc/*/fd (requires root)
	inodeToPid := map[int]OwnerId{}
	if isRoot() {
		socketRE := regexp.MustCompile(`socket:\[(\d+)\]`)
		procRE := regexp.MustCompile(`^/proc/(\d+)/`)
		paths, _ := filepath.Glob("/proc/[0-9]*/fd/*")
		for _, path := range paths {
			if target, err := os.Readlink(path); err == nil {
				targetMatches := socketRE.FindStringSubmatch(target)
				if targetMatches != nil {
					inode := mustAtoi(targetMatches[1])
					procMatches := procRE.FindStringSubmatch(path)
					if procMatches != nil {
						inodeToPid[inode] = OwnerId(mustAtoi(procMatches[1]))
					}
				}
			}
		}
	}

	exitCode := 1

	// Process both UDP and TCP
	protocolsToProcess := []struct {
		name     string
		protocol *Protocol
	}{
		{"udp", p.UDP},
		{"tcp", p.TCP},
	}

	for _, protocolEntry := range protocolsToProcess {
		name := protocolEntry.name
		protocol := protocolEntry.protocol

		if !protocol.Enabled {
			continue
		}

		inputLines := []string{}
		for _, filename := range protocol.Files {
			if !exists(filename) { // e.g. if system does not support IPv6
				continue
			}

			data, err := os.ReadFile(filename)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Unable to read %s socket file '%s': %v\n", name, filename, err)
				os.Exit(1)
			}

			// skip the header line
			dataLines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
			inputLines = append(inputLines, dataLines[1:]...)
		}

		// collect listening sockets
		sockets := map[PortNumber][]Socket{}
		for _, line := range inputLines {
			collect(line, sockets, protocol.ListenState)
		}

		keys := make([]PortNumber, 0, len(sockets))
		for k := range sockets {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return keys[i] < keys[j]
		})

		// group matches
		for _, port := range keys {
			if portFilter != nil {
				if _, ok := (*portFilter)[port]; !ok {
					continue
				}
			}

			owners := map[OwnerId]*OwnerInfo{}

			// we want to group addresses listening on a port by pid (or by user id when pid not available)
			// note that a process can listen to a port on multiple addresses and more than one process
			// can listen on a given port or even a (address, port) tuple as long as same user
			for _, listener := range sockets[port] {
				user := username(listener.UID)
				if singleUser != "" && user != singleUser {
					continue
				}

				var owner *OwnerInfo
				if isRoot() {
					pid, ok := inodeToPid[listener.Inode]
					if !ok {
						// socket could have been created in the small window between making map and scanning sockets
						fmt.Fprintf(os.Stderr, "Unable to find process for inode %d", listener.Inode)
						pid = -1
					}
					if singlePID != -1 && pid != OwnerId(singlePID) {
						continue
					}

					if owner = owners[pid]; owner == nil {
						owner = &OwnerInfo{
							User:      user,
							Cmd:       processName(int(pid), extended),
							Addresses: make(map[string]bool),
						}
						owners[pid] = owner
					}
				} else {
					if owner = owners[OwnerId(listener.UID)]; owner == nil {
						owner = &OwnerInfo{
							User:      user,
							Cmd:       []string{},
							Addresses: make(map[string]bool),
						}
						owners[OwnerId(listener.UID)] = owner
					}
				}
				owner.Addresses[listener.Address] = true
			}

			for ownerId, owner := range owners {
				addresses := make([]string, 0, len(owner.Addresses))
				for address := range owner.Addresses {
					addresses = append(addresses, address)
				}
				sort.Slice(addresses, func(i, j int) bool {
					return addresses[i] < addresses[j]
				})
				listener := Listener{
					Protocol:  name,
					Port:      int(port),
					Addresses: addresses,
					User:      owner.User,
				}
				if isRoot() {
					listener.PID = int(ownerId)
					listener.Cmd = owner.Cmd
				}
				protocol.Listeners = append(protocol.Listeners, listener)
			}
		}

		if len(protocol.Listeners) > 0 {
			exitCode = 0
		}
	}

	return exitCode
}
