package main

import (
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// simSwitch is a tiny stand-in for a Cisco switch console, used for tests and
// for trying the page on a machine without a switch. It echoes what is typed,
// handles backspace, and answers a few commands.
type simSwitch struct {
	mu     sync.Mutex
	out    []byte
	line   []byte
	enable bool
	closed bool
	breaks int
	cond   *sync.Cond
}

func newSim() *simSwitch {
	s := &simSwitch{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *simSwitch) emit(b string) { s.out = append(s.out, b...); s.cond.Broadcast() }

func (s *simSwitch) prompt() string {
	if s.enable {
		return "Switch#"
	}
	return "Switch>"
}

func (s *simSwitch) Read(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	deadline := time.Now().Add(250 * time.Millisecond)
	for len(s.out) == 0 && !s.closed && time.Now().Before(deadline) {
		s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		s.mu.Lock()
	}
	if s.closed {
		return 0, io.EOF
	}
	n := copy(b, s.out)
	s.out = s.out[n:]
	return n, nil
}

func (s *simSwitch) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range b {
		switch {
		case c == '\r':
			s.emit("\r\n")
			s.run(strings.TrimSpace(string(s.line)))
			s.line = s.line[:0]
			s.emit(s.prompt())
		case c == '\b' || c == 0x7f:
			if len(s.line) > 0 {
				s.line = s.line[:len(s.line)-1]
				s.emit("\b \b")
			}
		case c == 0x03 || c == 0x1a:
			s.line = s.line[:0]
			s.enable = s.enable && c == 0x1a
			s.emit("^Z\r\n" + s.prompt())
		case c >= ' ':
			s.line = append(s.line, c)
			s.emit(string(c))
		}
	}
	return len(b), nil
}

func (s *simSwitch) run(cmd string) {
	switch {
	case cmd == "":
	case cmd == "enable" || cmd == "en":
		s.enable = true
	case cmd == "disable":
		s.enable = false
	case strings.HasPrefix(cmd, "show ver") || strings.HasPrefix(cmd, "sh ver"):
		s.emit("Cisco IOS Software, C3560CX Software (C3560CX-UNIVERSALK9-M), Version 15.2(7)E (simulated)\r\n" +
			"Model number                    : WS-C3560CX-12PD-S\r\n --More-- \b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b")
	case strings.HasPrefix(cmd, "show ip int") || strings.HasPrefix(cmd, "sh ip int"):
		s.emit("Interface              IP-Address      OK? Method Status                Protocol\r\n" +
			"Vlan1                  192.168.10.2    YES NVRAM  up                    up      \r\n" +
			"GigabitEthernet0/1     unassigned      YES unset  up                    up      \r\n" +
			"GigabitEthernet0/2     unassigned      YES unset  down                  down    \r\n" +
			"GigabitEthernet0/3     unassigned      YES unset  up                    up      \r\n" +
			"GigabitEthernet0/4     unassigned      YES unset  administratively down down    \r\n")
	case s.enable && (strings.HasPrefix(cmd, "show run") || strings.HasPrefix(cmd, "sh run")):
		s.emit("Building configuration...\r\n\r\nCurrent configuration : 1873 bytes\r\n!\r\n" +
			"version 15.2\r\nhostname LAB-SW01\r\n!\r\nenable secret 9 <removed>\r\n!\r\n" +
			"interface GigabitEthernet0/1\r\n description Uplink to core\r\n switchport mode trunk\r\n!\r\n" +
			"interface Vlan1\r\n ip address 192.168.10.2 255.255.255.0\r\n!\r\n" +
			"line con 0\r\n logging synchronous\r\nline vty 0 4\r\n transport input ssh\r\n!\r\nend\r\n")
	default:
		s.emit("% Invalid input detected at '^' marker.\r\n\r\n")
	}
}

func (s *simSwitch) Break(time.Duration) error { s.mu.Lock(); s.breaks++; s.mu.Unlock(); return nil }

func (s *simSwitch) Close() error { s.mu.Lock(); s.closed = true; s.mu.Unlock(); return nil }

// sortPorts orders COM ports numerically (COM3 before COM10).
func sortPorts(ps []PortInfo) {
	num := func(n string) int {
		v, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(n), "COM"))
		if err != nil {
			return 1 << 30
		}
		return v
	}
	sort.Slice(ps, func(i, j int) bool { return num(ps[i].Name) < num(ps[j].Name) })
}
