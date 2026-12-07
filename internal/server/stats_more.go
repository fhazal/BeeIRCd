package server

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/fhazal/beeircd/internal/config"
	"github.com/fhazal/beeircd/internal/irc"
)

// STATS o, m, p, i and z, with the numerics UnrealIRCd and InspIRCd use.
const (
	rplStatsCommands = "212" // RPL_STATSCOMMANDS: <command> <count>
	rplStatsILine    = "215" // RPL_STATSILINE: I <who> * * <session limit> <class>
	rplStatsOLine    = "243" // RPL_STATSOLINE: O <hosts> * <name> <oper class> <flags>
	rplStatsDebug    = "249" // RPL_STATSDEBUG: free text (ports, memory)
)

// countCommand counts one use of a known command for STATS m. It runs on
// the loop, so a plain map is enough: one lookup per command.
func (s *Server) countCommand(name string) {
	if s.cmdUse == nil {
		s.cmdUse = make(map[string]uint64, len(commands))
	}
	s.cmdUse[name]++
}

// statsCommands is STATS m: how often each command was used here since
// the server started, by name.
func (s *Server) statsCommands(c *Client) {
	names := make([]string, 0, len(s.cmdUse))
	for name := range s.cmdUse {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		s.replyBare(c, rplStatsCommands, name, strconv.FormatUint(s.cmdUse[name], 10))
	}
}

// statsOpers is STATS o: who may /oper here, from which hosts, with
// which oper class and extra flags. Never passwords or certificates.
func (s *Server) statsOpers(c *Client) {
	line := func(name, class, flags string, hosts []string) {
		mask := strings.Join(hosts, ",")
		s.replyBare(c, rplStatsOLine, "O", orStr(mask, "*@*"), "*", name, orStr(class, "-"), orStr(flags, "-"))
	}
	admin := s.cfg.Services.Admin
	if admin != "" {
		line(admin, "netadmin", "", s.adminHosts()) // the admin from beeircd.conf
	}
	opers, err := s.store.Opers()
	if err != nil {
		s.log.Printf("services database: %v", err)
		return
	}
	for _, o := range opers {
		if admin != "" && irc.EqualFold(o.Account, admin) {
			continue // shown above: beeircd.conf decides their hosts
		}
		class := o.Class
		if o.Disabled != "" {
			class += "(disabled)"
		}
		line(o.Account, class, o.Flags, o.Hosts)
	}
}

// statsPorts is STATS p: the ports this server listens on.
func (s *Server) statsPorts(c *Client) {
	for _, l := range s.cfg.Listen {
		kinds := []string{"plain"}
		if l.TLS {
			kinds[0] = "TLS"
		}
		if l.WebSocket {
			kinds = append(kinds, "websocket")
		}
		if l.Proxy {
			kinds = append(kinds, "proxy")
		}
		s.reply(c, rplStatsDebug, l.Address+" (clients, "+strings.Join(kinds, ", ")+")")
	}
	if s.cfg.Link.Linked() && s.cfg.Link.Port > 0 {
		s.reply(c, rplStatsDebug, s.cfg.Link.Address+":"+strconv.Itoa(s.cfg.Link.Port)+" (servers, TLS)")
	}
}

// statsAllow is STATS i: who may connect, one line per connect class
// ([[class]] blocks, the default class last) with its session limit.
func (s *Server) statsAllow(c *Client) {
	line := func(k *config.ConnClass) {
		who := "*"
		if k != nil {
			who = orStr(strings.Join(k.SecurityGroup, ","), "*")
			if k.Deny {
				who = "!" + who // may not connect at all
			}
		}
		s.replyBare(c, rplStatsILine, "I", who, "*", "*", strconv.Itoa(s.cfg.LimitsOf(k).SessionLimit), className(k))
	}
	for i := range s.cfg.ConnClasses {
		line(&s.cfg.ConnClasses[i])
	}
	line(nil)
}

// statsMemory is STATS z: people, channels and the memory the server
// uses. ReadMemStats stops the program for a moment, fine for an oper
// command.
func (s *Server) statsMemory(c *Client) {
	unreg := 0
	for _, cl := range s.clients {
		if !cl.registered {
			unreg++
		}
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	mb := func(n uint64) string { return fmt.Sprintf("%.1f MB", float64(n)/(1<<20)) }
	for _, text := range []string{
		fmt.Sprintf("Connections: %d here (%d still logging in), %d people on the network", len(s.clients), unreg, s.net.UserCount()),
		fmt.Sprintf("Channels: %d", s.net.ChannelCount()),
		fmt.Sprintf("Goroutines: %d", runtime.NumGoroutine()),
		fmt.Sprintf("Memory: %s in use, %s taken from the system, %d garbage collections", mb(m.HeapAlloc), mb(m.Sys), m.NumGC),
		fmt.Sprintf("IP counts: %d places with connections, %d in the connect throttle", len(s.perIP), len(s.throttle.hits)),
	} {
		s.reply(c, rplStatsDebug, text)
	}
}
