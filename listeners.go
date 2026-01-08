// Copyright 2023-2024 Mike Carlton
// Released under terms of the MIT License:
//   http://www.opensource.org/licenses/mit-license.php

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

const (
	USAGE = "Usage: %s [-h] [-q] [-x] [-4] [-6] [-u] [-t] [-j] [-H] [PORT(S) | USERNAME | @PID]\n"
)

func main() {
	protocols := initProtocols()

	var portFilter *map[PortNumber]bool
	singleUser := ""
	singlePID := -1
	quiet := false
	suppressHeaders := false
	extended := false
	jsonOutput := false

	userRE := regexp.MustCompile(`^[a-z][-a-z]*$`)
	pidRE := regexp.MustCompile(`^@\d+$`)
	portsRE := regexp.MustCompile(`^\d+(-\d+)?(,\d+(-\d+)?)*$`)

	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "-4":
			setIPv4Only(protocols)
		case "-6":
			setIPv6Only(protocols)
		case "-j":
			jsonOutput = true
		case "-t":
			protocols.SetTCPEnabled(true)
			protocols.SetUDPEnabled(false)
		case "-u":
			protocols.SetUDPEnabled(true)
			protocols.SetTCPEnabled(false)
		case "-q":
			quiet = true
		case "-x":
			extended = true
		case "-H":
			suppressHeaders = true
		case "-h":
			fmt.Printf(USAGE, os.Args[0])
			fmt.Println("    -4: show only IPv4 listeners")
			fmt.Println("    -6: show only IPv6 listeners")
			fmt.Println("    -u: show only UDP listeners")
			fmt.Println("    -t: show only TCP listeners")
			fmt.Println("    -q: no output, exit status only")
			fmt.Println("    -x: show extended process info (requires root access)")
			fmt.Println("    -j: JSON output")
			fmt.Println("    -H: suppress headers in text output")
			fmt.Println("    -h: show this help")
			fmt.Println("    PORT(S): show only listeners for PORT(S)")
			fmt.Println("    USERNAME: show only processes owned by USERNAME")
			fmt.Println("    ^PID: show only listeners owned by process PID (requires root access)")
			fmt.Println("  PORT(S) is a comma-separated list of ports or port ranges, e.g. '443' or '80,8000-8080'")
			fmt.Println("  Exits with status 0 (success) if any listeners are found, else exits with status 1")
			os.Exit(0)
		default:
			if pidRE.MatchString(os.Args[i]) {
				singlePID = mustAtoi(os.Args[i][1:])
			} else if userRE.MatchString(os.Args[i]) {
				singleUser = os.Args[i]
			} else if portsRE.MatchString(os.Args[i]) {
				portFilter = makePortFilter(os.Args[i])
			} else {
				fmt.Fprintf(os.Stderr, USAGE, os.Args[0])
				os.Exit(1)
			}
		}
	}

	if (extended || singlePID >= 0) && !isRoot() {
		fmt.Fprintf(os.Stderr, "Showing process info or filtering on PID requires root access\n")
		os.Exit(1)
	}

	// collect listeners using platform-specific implementation
	exitCode := collectListeners(protocols, portFilter, singleUser, singlePID, extended)

	if quiet {
		os.Exit(exitCode)
	}

	// display results
	if jsonOutput {
		fmt.Printf("[")
		separator := ""
		protocolsToOutput := []struct {
			name      string
			listeners []Listener
		}{
			{"udp", protocols.UDP.Listeners},
			{"tcp", protocols.TCP.Listeners},
		}
		for _, p := range protocolsToOutput {
			for _, listener := range p.listeners {
				json, err := json.Marshal(listener)
				if err != nil {
					panic(err)
				}
				fmt.Printf("%s\n  %s", separator, string(json))
				separator = ","
			}
		}
		fmt.Printf("\n]\n")
	} else {
		stanza := 0
		protocolsToOutput := []struct {
			name      string
			listeners []Listener
		}{
			{"udp", protocols.UDP.Listeners},
			{"tcp", protocols.TCP.Listeners},
		}
		for _, p := range protocolsToOutput {
			// Check if we have process info for any listener
			hasProcessInfo := false
			for _, listener := range p.listeners {
				if listener.PID != 0 {
					hasProcessInfo = true
					break
				}
			}

			lines := [][]string{}
			if !suppressHeaders {
				header := []string{strings.ToUpper(p.name), "ADDR", "USER"}
				if hasProcessInfo {
					header = append(header, "PID", "CMD")
				}
				lines = [][]string{header}
			}

			for _, listener := range p.listeners {
				line := []string{fmt.Sprintf("%d", listener.Port), strings.Join(listener.Addresses, ", "), listener.User}
				if hasProcessInfo {
					line = append(line, fmt.Sprintf("%d", listener.PID), strings.Join(listener.Cmd, " "))
				}
				lines = append(lines, line)
			}

			// print output
			if len(lines) <= 1 {
				continue
			}

			if stanza > 0 {
				fmt.Println()
			}
			stanza = 1

			// find max width of each column
			widths := make([]int, len(lines[0]))
			for _, line := range lines {
				for i, field := range line {
					widths[i] = max(widths[i], len(field))
				}
			}

			// left-justify certain columns
			widths[1] *= -1
			widths[2] *= -1

			for _, line := range lines {
				spacer := ""
				for i, width := range widths {
					if i == len(widths)-1 { // last column does not need width
						width = 0
					}
					fmt.Printf("%s%*s", spacer, width, line[i])
					spacer = " "
				}
				fmt.Println()
			}
		}
	}

	// exit success if any matches were found
	os.Exit(exitCode)
}
