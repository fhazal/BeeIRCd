package server

import (
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fhazal/beeircd/internal/irc"
)

type handler func(s *Server, c *Client, m irc.Message)

type command struct {
	min    int  // parameters needed
	preReg bool // allowed before registration
	run    handler
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"CAP":          {1, true, (*Server).cmdCap},
		"NICK":         {0, true, (*Server).cmdNick},
		"USER":         {4, true, (*Server).cmdUser},
		"PASS":         {1, true, (*Server).cmdPass},
		"WEBIRC":       {0, true, (*Server).cmdWebirc}, // counts its own params: a short one gets a clear quit
		"PING":         {0, true, (*Server).cmdPing},
		"PONG":         {0, true, (*Server).cmdPong},
		"QUIT":         {0, true, (*Server).cmdQuit},
		"JOIN":         {1, false, (*Server).cmdJoin},
		"PART":         {1, false, (*Server).cmdPart},
		"PRIVMSG":      {0, false, (*Server).cmdPrivmsg},
		"NOTICE":       {0, false, (*Server).cmdNotice},
		"TOPIC":        {1, false, (*Server).cmdTopic},
		"NAMES":        {0, false, (*Server).cmdNames},
		"LIST":         {0, false, (*Server).cmdList},
		"MODE":         {1, false, (*Server).cmdMode},
		"KICK":         {2, false, (*Server).cmdKick},
		"INVITE":       {0, false, (*Server).cmdInvite}, // alone it lists your invites
		"WHO":          {0, false, (*Server).cmdWho},
		"WHOIS":        {1, false, (*Server).cmdWhois},
		"WHOWAS":       {1, false, (*Server).cmdWhowas},
		"AWAY":         {0, true, (*Server).cmdAway},
		"ISON":         {1, false, (*Server).cmdIson},
		"USERHOST":     {1, false, (*Server).cmdUserhost},
		"MOTD":         {0, false, (*Server).cmdMotd},
		"LUSERS":       {0, false, (*Server).cmdLusers},
		"VERSION":      {0, false, (*Server).cmdVersion},
		"TIME":         {0, false, (*Server).cmdTime},
		"LINKS":        {0, false, (*Server).cmdLinks},
		"MAP":          {0, false, (*Server).cmdMap},
		"CONNECT":      {1, false, (*Server).cmdConnect},
		"SQUIT":        {1, false, (*Server).cmdSquit},
		"STATS":        {0, false, (*Server).cmdStats},
		"REPUTATION":   {0, false, (*Server).cmdReputation},
		"THROTTLE":     {0, false, (*Server).cmdThrottle},
		"ADMIN":        {0, false, (*Server).cmdAdmin},
		"KLINE":        {1, false, (*Server).cmdKline},
		"UNKLINE":      {1, false, (*Server).cmdUnkline},
		"TAGMSG":       {1, false, (*Server).cmdTagmsg},
		"CHATHISTORY":  {1, false, (*Server).cmdChathistory},
		"MARKREAD":     {0, false, (*Server).cmdMarkread},
		"METADATA":     {0, false, (*Server).cmdMetadata},
		"WEBPUSH":      {1, false, (*Server).cmdWebpush},
		"ISUPPORT":     {0, true, (*Server).cmdISupport},
		"BATCH":        {1, false, (*Server).cmdBatch},
		"REDACT":       {0, false, (*Server).cmdRedact},
		"RENAME":       {0, false, (*Server).cmdRename},
		"REGISTER":     {0, true, (*Server).cmdRegister},
		"VERIFY":       {0, true, (*Server).cmdVerify},
		"AUTHENTICATE": {1, true, (*Server).cmdAuthenticate},
		"AUTH":         {1, true, (*Server).cmdAuth},
		"NS":           {1, false, (*Server).cmdNS},
		"NICKSERV":     {1, false, (*Server).cmdNS},
		"MS":           {1, false, (*Server).cmdMS},
		"MEMOSERV":     {1, false, (*Server).cmdMS},
		"CS":           {1, false, (*Server).cmdCS},
		"CHANSERV":     {1, false, (*Server).cmdCS},
		"OS":           {1, false, (*Server).cmdOS},
		"OPERSERV":     {1, false, (*Server).cmdOS},
		"AS":           {1, false, (*Server).cmdAS},
		"HS":           {1, false, (*Server).cmdHS},
		"HOSTSERV":     {1, false, (*Server).cmdHS},
		"BS":           {1, false, (*Server).cmdBS},
		"BOTSERV":      {1, false, (*Server).cmdBS},
		"ADMINSERV":    {1, false, (*Server).cmdAS},
		"HE":           {1, false, (*Server).cmdHE},
		"HELPSERV":     {1, false, (*Server).cmdHE},
		"OPER":         {2, false, (*Server).cmdOper},
		"KILL":         {1, false, (*Server).cmdKill},
		"SPAMREPORT":   {1, false, (*Server).cmdSpamReport},
		"HELPOP":       {0, false, (*Server).cmdHelp},
		"HELP":         {0, false, (*Server).cmdHelp},
		"INFO":         {0, false, (*Server).cmdInfo},
		"WALLOPS":      {1, false, (*Server).cmdWallops},
		"GLOBOPS":      {1, false, (*Server).cmdGlobops},
		"SILENCE":      {0, false, (*Server).cmdSilence},
		"KNOCK":        {1, false, (*Server).cmdKnock},
		"SETNAME":      {1, false, (*Server).cmdSetname},
		"CHGNAME":      {2, false, (*Server).cmdChgname},
		"SETHOST":      {1, false, (*Server).cmdSethost},
		"SETIDENT":     {1, false, (*Server).cmdSetident},
		"CHGHOST":      {2, false, (*Server).cmdChghost},
		"CHGIDENT":     {2, false, (*Server).cmdChgident},
		"SAJOIN":       {2, false, (*Server).cmdSajoin},
		"REHASH":       {0, false, (*Server).cmdRehash},
		"SAPART":       {2, false, (*Server).cmdSapart},
		"SANICK":       {2, false, (*Server).cmdSanick},
		"SAMODE":       {2, false, (*Server).cmdSamode},
		"SATOPIC":      {2, false, (*Server).cmdSatopic},

		// [history] private (privhistory.go).
		"PRIVATEHISTORY": {0, false, (*Server).cmdPrivatehistory},
	}
}

// handleLine runs one line from c.
func (s *Server) handleLine(c *Client, line string) {
	if c.closed {
		return
	}
	c.lastRecv = time.Now()
	c.pingSent = time.Time{}
	// A client's commands run in the order it sent them: while one of its
	// passwords is being checked (off the loop), what follows waits (O1).
	if len(c.heldLines) > 0 || s.passwordBusy(c) {
		if len(c.heldLines) >= maxHeldLines {
			s.quit(c, "Excess flood")
			return
		}
		c.heldLines = append(c.heldLines, line)
		s.held[c] = struct{}{}
		return
	}
	s.runLine(c, line)
}

// maxHeldLines is how many lines one client may send while its password is
// checked; normal flood control slows a sender long before this.
const maxHeldLines = 512

// passwordBusy reports whether a password check or hash runs for c, here
// (SASL, /oper) or in services (IDENTIFY, REGISTER, ...).
func (s *Server) passwordBusy(c *Client) bool {
	return c.pwBusy || (c.user != nil && s.svc.PasswordBusy(c.uid))
}

// releaseHeld runs the held lines of every client whose check finished,
// in order, until one of them starts another check.
func (s *Server) releaseHeld() {
	for c := range s.held {
		for len(c.heldLines) > 0 && !c.closed && !s.passwordBusy(c) {
			line := c.heldLines[0]
			c.heldLines = c.heldLines[1:]
			s.runLine(c, line)
		}
		if c.closed || len(c.heldLines) == 0 {
			c.heldLines = nil
			delete(s.held, c)
		}
	}
}

// runLine parses and runs one line from c.
func (s *Server) runLine(c *Client, line string) {
	if c.closed {
		return
	}
	m, err := irc.Parse(line)
	if err != nil {
		return
	}
	if label := m.Tags["label"]; label != "" && c.caps["labeled-response"] {
		if m.Command == "BATCH" && strings.HasPrefix(m.Param(0), "+") && m.Param(1) == multilineCap {
			// The answer to a multiline batch comes at BATCH -: the label
			// waits for it.
			s.runCommand(c, m)
			if c.mlIn != nil {
				c.mlIn.label = label
			} else if c.capture == nil {
				s.flushLabeled(c, label, nil)
			}
			return
		}
		held := []string{}
		c.capture = &held
		s.runCommand(c, m)
		if c.capture != nil { // nil when the command closed the connection
			c.capture = nil
			s.flushLabeled(c, label, held)
		}
		return
	}
	s.runCommand(c, m)
}

func (s *Server) runCommand(c *Client, m irc.Message) {
	if c.greetWait {
		c.greetWait = false
		held := c.greetHeld
		c.greetHeld = nil
		if !c.registered && s.webRedirect(c, m) {
			return
		}
		for _, text := range held {
			s.notice(c, text)
		}
	}
	if in := c.mlIn; in != nil && c.registered && m.Command != "BATCH" {
		if id, ok := m.Tags["batch"]; ok && id == in.id {
			s.multilineLine(c, m)
			return
		}
	}
	cmd, ok := commands[m.Command]
	if !ok && c.registered {
		if f := s.showFile(m.Command); f != nil {
			if !c.tempShun && !s.svc.Shunned(c.user) && !s.restrictedCommand(c, m.Command) {
				s.runShowFile(c, f)
			}
			return
		}
		full, done := s.abbreviated(c, m.Command)
		if done {
			return
		}
		if full != "" {
			m.Command = full
			cmd, ok = commands[full]
		}
	}
	if !ok && !c.registered && s.webRedirect(c, m) {
		return
	}
	switch {
	case !ok && !c.registered:
		s.reply(c, irc.ErrNotRegistered, "You have not registered")
	case c.registered && !shunAllowed[m.Command] && (c.tempShun || s.svc.Shunned(c.user)):
		// Shunned: dropped without a word (UnrealIRCd), unknown commands
		// and missing parameters too.
		s.logShun(c)
	case !ok:
		s.reply(c, irc.ErrUnknownCommand, m.Command, "Unknown command")
	case !c.registered && !cmd.preReg:
		s.reply(c, irc.ErrNotRegistered, "You have not registered")
	case len(m.Params) < cmd.min:
		s.reply(c, irc.ErrNeedMoreParams, m.Command, "Not enough parameters")
	case c.registered && s.restrictedCommand(c, m.Command):
		// [[restrict]]: not yet for new people.
	case c.registered && !c.isOper() && s.commandOff(m.Command):
		s.reply(c, irc.ErrUnknownCommand, m.Command, "This command is switched off on this network")
	default:
		if c.registered && m.Command == "PART" && len(m.Params) > 1 && (c.tempShun || s.svc.Shunned(c.user)) {
			m.Params = m.Params[:1] // no part message either
		}
		if s.cfg.Limits.UTF8Only && !utf8Params(m) {
			c.send(irc.Message{Source: s.cfg.Server.Name, Command: "FAIL", Params: []string{m.Command, "INVALID_UTF8", "Message rejected, your IRC software MUST use UTF-8 encoding on this network"}, Trailing: true}.String())
			return
		}
		if c.registered && !s.spamCheck(c, &m) {
			return
		}
		s.countCommand(m.Command)
		s.runHandler(c, cmd.run, m)
	}
}

// runHandler runs c's command. While it runs, an oper check that passes
// (needOper, needFlag) logs it ([log] oper_commands) and marks what it
// sends as issued by that oper (issuedby.go).
func (s *Server) runHandler(c *Client, run handler, m irc.Message) {
	prevBy, prevIssuer := s.cmdBy, s.issuer
	s.cmdBy = c
	if c.registered && s.cfg.Log.OperCommands {
		mc := m         // a copy, so m stays off the heap when this is off
		c.operCmd = &mc // logged when an oper check passes (operlog.go)
	}
	defer func() { s.cmdBy, s.issuer, c.operCmd = prevBy, prevIssuer, nil }()
	run(s, c, m)
}

// utf8Params reports whether every parameter of m is UTF-8.
func utf8Params(m irc.Message) bool {
	for _, p := range m.Params {
		if !utf8.ValidString(p) {
			return false
		}
	}
	return true
}

// logShun posts the SHUN that holds c to the services log, once per
// connection.
func (s *Server) logShun(c *Client) {
	if c.shunLogged {
		return
	}
	c.shunLogged = true
	if b := s.svc.ShunBan(c.user); b != nil {
		s.svc.LogBanHit(b.Kind, b.Mask, c.logMask(c.nick), b.SetBy, b.Reason)
	}
}
