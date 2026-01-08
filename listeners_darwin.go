//go:build darwin

// Copyright 2023-2024 Mike Carlton
// Released under terms of the MIT License:
//   http://www.opensource.org/licenses/mit-license.php

package main

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp_fsm.h>
#include <arpa/inet.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/sysctl.h>

// get process name by pid
static int get_proc_name(int pid, char *name, int namelen) {
    return proc_name(pid, name, namelen);
}

// get uid for a process
static int get_proc_uid(int pid) {
    struct proc_bsdinfo info;
    int ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info));
    if (ret <= 0) {
        return -1;
    }
    return info.pbi_uid;
}

// get username from uid
static const char* get_username(int uid) {
    struct passwd *pw = getpwuid(uid);
    if (pw == NULL) {
        return NULL;
    }
    return pw->pw_name;
}

// get current working directory for a process
static int get_proc_cwd(int pid, char *path, int pathlen) {
    struct proc_vnodepathinfo vpi;
    int ret = proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof(vpi));
    if (ret <= 0) {
        path[0] = '\0';
        return -1;
    }
    strncpy(path, vpi.pvi_cdir.vip_path, pathlen - 1);
    path[pathlen - 1] = '\0';
    return 0;
}

// socket info extraction - handles the union properly in C
typedef struct {
    int family;
    int sock_type;
    int protocol;
    int state;
    uint32_t laddr4;
    uint32_t raddr4;
    uint8_t laddr6[16];
    uint8_t raddr6[16];
    int lport;
    int rport;
} socket_info_t;

static int get_socket_info(int pid, int fd, socket_info_t *info) {
    struct socket_fdinfo si;
    int ret = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si));
    if (ret <= 0) {
        return -1;
    }

    info->family = si.psi.soi_family;
    info->sock_type = si.psi.soi_type;
    info->protocol = si.psi.soi_protocol;

    if (info->family == AF_INET) {
        if (info->sock_type == SOCK_STREAM) {
            // TCP
            info->state = si.psi.soi_proto.pri_tcp.tcpsi_state;
            info->laddr4 = si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr;
            info->raddr4 = si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_46.i46a_addr4.s_addr;
            info->lport = ntohs(si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
            info->rport = ntohs(si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport);
        } else if (info->sock_type == SOCK_DGRAM) {
            // UDP
            info->state = 0;
            info->laddr4 = si.psi.soi_proto.pri_in.insi_laddr.ina_46.i46a_addr4.s_addr;
            info->raddr4 = si.psi.soi_proto.pri_in.insi_faddr.ina_46.i46a_addr4.s_addr;
            info->lport = ntohs(si.psi.soi_proto.pri_in.insi_lport);
            info->rport = ntohs(si.psi.soi_proto.pri_in.insi_fport);
        }
    } else if (info->family == AF_INET6) {
        if (info->sock_type == SOCK_STREAM) {
            // TCP6
            info->state = si.psi.soi_proto.pri_tcp.tcpsi_state;
            memcpy(info->laddr6, &si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_6, 16);
            memcpy(info->raddr6, &si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_6, 16);
            info->lport = ntohs(si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
            info->rport = ntohs(si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport);
        } else if (info->sock_type == SOCK_DGRAM) {
            // UDP6
            info->state = 0;
            memcpy(info->laddr6, &si.psi.soi_proto.pri_in.insi_laddr.ina_6, 16);
            memcpy(info->raddr6, &si.psi.soi_proto.pri_in.insi_faddr.ina_6, 16);
            info->lport = ntohs(si.psi.soi_proto.pri_in.insi_lport);
            info->rport = ntohs(si.psi.soi_proto.pri_in.insi_fport);
        }
    }

    return 0;
}
*/
import "C"

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"unsafe"
)

// initProtocols returns the platform-specific protocol configuration
// On macOS, we don't use file paths, but we keep the structure for compatibility
func initProtocols() *Protocols {
	return NewProtocols(
		[]string{}, // No files on macOS
		[]string{}, // No files on macOS
		"",         // No state code needed
		"",         // No state code needed
	)
}

// setIPv4Only configures protocols to only show IPv4
// On macOS, this is handled during collection, not via files
func setIPv4Only(p *Protocols) {
	// Store in Files as a marker for filtering
	p.SetTCPFiles([]string{"ipv4"})
	p.SetUDPFiles([]string{"ipv4"})
}

// setIPv6Only configures protocols to only show IPv6
// On macOS, this is handled during collection, not via files
func setIPv6Only(p *Protocols) {
	// Store in Files as a marker for filtering
	p.SetTCPFiles([]string{"ipv6"})
	p.SetUDPFiles([]string{"ipv6"})
}

func isRoot() bool {
	return os.Geteuid() == 0
}

type socketEntry struct {
	protocol string // "tcp" or "udp"
	port     PortNumber
	address  string
	uid      int
	user     string
	pid      int
	cmd      []string
	isIPv6   bool
}

// collectListeners gathers all listening sockets for the specified protocols
func collectListeners(p *Protocols, portFilter *map[PortNumber]bool, singleUser string, singlePID int, extended bool) int {
	pids, err := listAllPids()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to list PIDs: %v\n", err)
		return 1
	}

	// Determine IP version filter
	ipv4Only := len(p.TCP.Files) > 0 && p.TCP.Files[0] == "ipv4"
	ipv6Only := len(p.TCP.Files) > 0 && p.TCP.Files[0] == "ipv6"

	// Collect all connections
	var sockets []socketEntry

	for _, pid := range pids {
		entries, err := getConnectionsForPid(pid, extended)
		if err != nil {
			continue
		}
		sockets = append(sockets, entries...)
	}

	// Group by protocol and port
	tcpSockets := make(map[PortNumber][]socketEntry)
	udpSockets := make(map[PortNumber][]socketEntry)

	for _, sock := range sockets {
		// Apply IP version filter
		if ipv4Only && sock.isIPv6 {
			continue
		}
		if ipv6Only && !sock.isIPv6 {
			continue
		}

		// Apply port filter
		if portFilter != nil {
			if _, ok := (*portFilter)[sock.port]; !ok {
				continue
			}
		}

		// Apply user filter
		if singleUser != "" && sock.user != singleUser {
			continue
		}

		// Apply PID filter
		if singlePID != -1 && sock.pid != singlePID {
			continue
		}

		if sock.protocol == "tcp" {
			tcpSockets[sock.port] = append(tcpSockets[sock.port], sock)
		} else if sock.protocol == "udp" {
			udpSockets[sock.port] = append(udpSockets[sock.port], sock)
		}
	}

	// Process TCP listeners
	exitCode := 1
	if p.TCP.Enabled {
		exitCode = processListeners(p.TCP, "tcp", tcpSockets)
		if exitCode == 0 {
			exitCode = 0
		}
	}

	// Process UDP listeners
	if p.UDP.Enabled {
		udpExitCode := processListeners(p.UDP, "udp", udpSockets)
		if udpExitCode == 0 {
			exitCode = 0
		}
	}

	return exitCode
}

func processListeners(protocol *Protocol, name string, sockets map[PortNumber][]socketEntry) int {
	if len(sockets) == 0 {
		return 1
	}

	keys := make([]PortNumber, 0, len(sockets))
	for k := range sockets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i] < keys[j]
	})

	for _, port := range keys {
		// Group by PID - on macOS we always have PID info via libproc
		owners := make(map[int]*OwnerInfo)

		for _, sock := range sockets[port] {
			pid := sock.pid

			owner, ok := owners[pid]
			if !ok {
				owner = &OwnerInfo{
					User:      sock.user,
					Cmd:       sock.cmd,
					Addresses: make(map[string]bool),
				}
				owners[pid] = owner
			}
			owner.Addresses[sock.address] = true
		}

		for pid, owner := range owners {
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
				PID:       pid,       // Always available on macOS via libproc
				Cmd:       owner.Cmd, // Always available on macOS via libproc
			}
			protocol.Listeners = append(protocol.Listeners, listener)
		}
	}

	return 0
}

func listAllPids() ([]int, error) {
	numPids := C.proc_listpids(C.PROC_ALL_PIDS, 0, nil, 0)
	if numPids <= 0 {
		return nil, fmt.Errorf("proc_listpids failed")
	}

	bufSize := C.int(numPids) * C.int(unsafe.Sizeof(C.int(0)))
	buf := make([]C.int, numPids)

	numPids = C.proc_listpids(C.PROC_ALL_PIDS, 0, unsafe.Pointer(&buf[0]), bufSize)
	if numPids <= 0 {
		return nil, fmt.Errorf("proc_listpids failed")
	}

	count := int(numPids) / int(unsafe.Sizeof(C.int(0)))
	pids := make([]int, 0, count)
	for i := 0; i < count; i++ {
		if buf[i] > 0 {
			pids = append(pids, int(buf[i]))
		}
	}

	return pids, nil
}

func getConnectionsForPid(pid int, extended bool) ([]socketEntry, error) {
	procName := getProcessName(pid)
	uid := int(C.get_proc_uid(C.int(pid)))
	user := ""
	if uid >= 0 {
		cUser := C.get_username(C.int(uid))
		if cUser != nil {
			user = C.GoString(cUser)
		} else {
			user = strconv.Itoa(uid)
		}
	}

	var cmd []string
	if extended {
		cmd = getProcessCmdline(pid)
	} else {
		if procName != "" {
			cmd = []string{procName}
		}
	}

	bufSize := C.proc_pidinfo(C.int(pid), C.PROC_PIDLISTFDS, 0, nil, 0)
	if bufSize <= 0 {
		return nil, fmt.Errorf("failed to get fd list size")
	}

	buf := make([]byte, bufSize)
	ret := C.proc_pidinfo(C.int(pid), C.PROC_PIDLISTFDS, 0, unsafe.Pointer(&buf[0]), bufSize)
	if ret <= 0 {
		return nil, fmt.Errorf("failed to get fd list")
	}

	fdInfoSize := int(unsafe.Sizeof(C.struct_proc_fdinfo{}))
	numFds := int(ret) / fdInfoSize

	var entries []socketEntry

	for i := 0; i < numFds; i++ {
		fdInfo := (*C.struct_proc_fdinfo)(unsafe.Pointer(&buf[i*fdInfoSize]))

		if fdInfo.proc_fdtype != C.PROX_FDTYPE_SOCKET {
			continue
		}

		entry, ok := extractSocketInfo(pid, int(fdInfo.proc_fd), user, uid, cmd)
		if ok {
			entries = append(entries, entry)
		}
	}

	return entries, nil
}

func extractSocketInfo(pid, fd int, user string, uid int, cmd []string) (socketEntry, bool) {
	var info C.socket_info_t

	ret := C.get_socket_info(C.int(pid), C.int(fd), &info)
	if ret != 0 {
		return socketEntry{}, false
	}

	// Only interested in IPv4 and IPv6
	if info.family != C.AF_INET && info.family != C.AF_INET6 {
		return socketEntry{}, false
	}

	// Only TCP and UDP
	if info.sock_type != C.SOCK_STREAM && info.sock_type != C.SOCK_DGRAM {
		return socketEntry{}, false
	}

	proto := "tcp"
	if info.sock_type == C.SOCK_DGRAM {
		proto = "udp"
	}

	isIPv6 := info.family == C.AF_INET6

	var laddr string
	if info.family == C.AF_INET {
		laddr = ipv4ToString(uint32(info.laddr4))
	} else {
		laddr = ipv6ToString(info.laddr6)
	}

	// Normalize wildcard addresses
	if laddr == "0.0.0.0" || laddr == "::" {
		laddr = "*"
	}

	// Only include listening sockets
	// For TCP: check if state is LISTEN
	// For UDP: check if remote address is unset (listening)
	isListening := false
	if info.sock_type == C.SOCK_STREAM {
		// TCP: state 1 is LISTEN (from tcp_fsm.h)
		isListening = int(info.state) == 1
	} else if info.sock_type == C.SOCK_DGRAM {
		// UDP: listening if remote address is zero and remote port is zero
		var raddr string
		if info.family == C.AF_INET {
			raddr = ipv4ToString(uint32(info.raddr4))
		} else {
			raddr = ipv6ToString(info.raddr6)
		}
		isListening = (raddr == "0.0.0.0" || raddr == "::") && int(info.rport) == 0
	}

	if !isListening {
		return socketEntry{}, false
	}

	entry := socketEntry{
		protocol: proto,
		port:     PortNumber(info.lport),
		address:  laddr,
		uid:      uid,
		user:     user,
		pid:      pid,
		cmd:      cmd,
		isIPv6:   isIPv6,
	}

	return entry, true
}

func getProcessName(pid int) string {
	var name [256]C.char
	ret := C.get_proc_name(C.int(pid), &name[0], 256)
	if ret <= 0 {
		return ""
	}
	return C.GoString(&name[0])
}

func getProcessCmdline(pid int) []string {
	// Use sysctl KERN_PROCARGS2 to get full command line
	// This is more complex but gives us the actual command with arguments

	// Try to get the size first
	mib := []C.int{C.CTL_KERN, C.KERN_PROCARGS2, C.int(pid)}
	var size C.size_t

	ret := C.sysctl(&mib[0], 3, nil, &size, nil, 0)
	if ret != 0 || size == 0 {
		// Fall back to just process name
		name := getProcessName(pid)
		if name == "" {
			return []string{}
		}
		return []string{name}
	}

	// Allocate buffer and get the data
	buf := make([]byte, size)
	ret = C.sysctl(&mib[0], 3, unsafe.Pointer(&buf[0]), &size, nil, 0)
	if ret != 0 {
		name := getProcessName(pid)
		if name == "" {
			return []string{}
		}
		return []string{name}
	}

	// Parse the buffer
	// Format: argc (int32) followed by exec_path and then argv strings separated by nulls
	if len(buf) < 4 {
		name := getProcessName(pid)
		if name == "" {
			return []string{}
		}
		return []string{name}
	}

	// Skip argc (first 4 bytes)
	data := buf[4:]

	// Split by null bytes
	var args []string
	start := 0
	for i, b := range data {
		if b == 0 {
			if i > start {
				arg := string(data[start:i])
				// Skip empty strings and the exec path (first entry is usually path)
				if arg != "" {
					args = append(args, arg)
				}
			}
			start = i + 1
		}
	}

	// If we got args, skip the first one (exec path) and return the rest
	// But if it's just one arg, return it as-is
	if len(args) > 1 {
		// Skip exec path, keep command and args
		// Actually, let's keep everything for full visibility
		return args
	} else if len(args) == 1 {
		return args
	}

	// Fall back to process name
	name := getProcessName(pid)
	if name == "" {
		return []string{}
	}
	return []string{name}
}

func ipv4ToString(addr uint32) string {
	ip := make(net.IP, 4)
	ip[0] = byte(addr)
	ip[1] = byte(addr >> 8)
	ip[2] = byte(addr >> 16)
	ip[3] = byte(addr >> 24)
	return ip.String()
}

func ipv6ToString(addr [16]C.uint8_t) string {
	ip := make(net.IP, 16)
	for i := 0; i < 16; i++ {
		ip[i] = byte(addr[i])
	}

	if ip.To4() != nil {
		return ip.To4().String()
	}

	return ip.String()
}
