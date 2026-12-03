package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/fhazal/beeircd/internal/irc"
	"github.com/fhazal/beeircd/internal/state"
)

// elistLetters are the LIST conditions BeeIRCd knows (ISUPPORT ELIST):
// C created, M mask, N not-mask, T topic time, U users.
const elistLetters = "CMNTU"

// A big LIST goes out a part at a time: at most listChunk lines per loop
// turn (then the loop does other work and comes back), and only while the
// asker's send queue is under half full. When it is fuller, the rest waits
// listWait for the writer to catch up, so LIST never overflows the sendq.
const (
	listChunk = 50
	listWait  = 25 * time.Millisecond
)

// listFilter is what LIST's first parameter asks for: channel masks and
// conditions, comma-separated, like UnrealIRCd ("LIST >5,<100,#*bee*").
type listFilter struct {
	masks, notMasks    []string // a channel shows if it matches a mask (or there are none) and no not-mask
	minUsers, maxUsers int      // more than minUsers, fewer than maxUsers (-1: no limit)
	// Minutes since the channel was made and since its topic was set:
	// more than ...Over, fewer than ...Under (-1: no limit).
	createdOver, createdUnder int
	topicOver, topicUnder     int
}

// parseListFilter reads LIST's first parameter. Words it doesn't know
// are skipped, like UnrealIRCd does.
func parseListFilter(p string) listFilter {
	f := listFilter{minUsers: -1, maxUsers: -1, createdOver: -1, createdUnder: -1, topicOver: -1, topicUnder: -1}
	for _, w := range strings.Split(p, ",") {
		if w == "" {
			continue
		}
		num := func(s string) int {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				return -1
			}
			return n
		}
		switch {
		case w[0] == '>':
			f.minUsers = num(w[1:])
		case w[0] == '<':
			f.maxUsers = num(w[1:])
		case len(w) > 2 && (w[0] == 'C' || w[0] == 'c') && (w[1] == '>' || w[1] == '<'):
			if w[1] == '>' {
				f.createdOver = num(w[2:])
			} else {
				f.createdUnder = num(w[2:])
			}
		case len(w) > 2 && (w[0] == 'T' || w[0] == 't') && (w[1] == '>' || w[1] == '<'):
			if w[1] == '>' {
				f.topicOver = num(w[2:])
			} else {
				f.topicUnder = num(w[2:])
			}
		case w[0] == '!':
			if len(w) > 1 {
				f.notMasks = append(f.notMasks, w[1:])
			}
		default:
			f.masks = append(f.masks, w)
		}
	}
	return f
}

// names returns the channel names f asks for when it is only a list of
// plain names (no wildcards and nothing else): those are looked up one by
// one, in the order given, as LIST always did.
func (f listFilter) names() ([]string, bool) {
	if len(f.masks) == 0 || len(f.notMasks) > 0 || f.minUsers >= 0 || f.maxUsers >= 0 ||
		f.createdOver >= 0 || f.createdUnder >= 0 || f.topicOver >= 0 || f.topicUnder >= 0 {
		return nil, false
	}
	for _, m := range f.masks {
		if strings.ContainsAny(m, "*?") {
			return nil, false
		}
	}
	return f.masks, true
}

// shows reports whether ch passes f at now.
func (f listFilter) shows(ch *state.Channel, now time.Time) bool {
	n := len(ch.Members)
	if (f.minUsers >= 0 && n <= f.minUsers) || (f.maxUsers >= 0 && n >= f.maxUsers) {
		return false
	}
	if f.createdOver >= 0 || f.createdUnder >= 0 {
		age := now.Sub(time.Unix(ch.TS, 0))
		if (f.createdOver >= 0 && age <= time.Duration(f.createdOver)*time.Minute) ||
			(f.createdUnder >= 0 && age >= time.Duration(f.createdUnder)*time.Minute) {
			return false
		}
	}
	if f.topicOver >= 0 || f.topicUnder >= 0 {
		if ch.Topic == "" || ch.TopicAt.IsZero() {
			return false
		}
		age := now.Sub(ch.TopicAt)
		if (f.topicOver >= 0 && age <= time.Duration(f.topicOver)*time.Minute) ||
			(f.topicUnder >= 0 && age >= time.Duration(f.topicUnder)*time.Minute) {
			return false
		}
	}
	for _, m := range f.notMasks {
		if irc.Match(m, ch.Name) {
			return false
		}
	}
	if len(f.masks) == 0 {
		return true
	}
	for _, m := range f.masks {
		if irc.Match(m, ch.Name) {
			return true
		}
	}
	return false
}

// listJob is a LIST still being sent: the channel names left, by name so
// a channel that goes away meanwhile is simply skipped.
type listJob struct {
	names []string
	f     listFilter
	batch string // the labeled-response batch the lines go in, "" for none
}

func (s *Server) cmdList(c *Client, m irc.Message) {
	f := parseListFilter(m.Param(0))
	names, plain := f.names()
	if !plain {
		chans := s.net.Channels()
		names = make([]string, 0, len(chans))
		for _, ch := range chans {
			names = append(names, ch.Name)
		}
	}
	job := &listJob{names: names, f: f}
	// labeled-response holds every line until the command ends and then
	// sends them all at once, which a big LIST can overflow the send queue
	// with. So a labeled LIST stops that, opens the labeled batch itself
	// and goes out paced like any other; the command then ends with
	// nothing held, so no ACK or second batch follows.
	label := m.Tags["label"]
	var held []string
	labeled := c.capture != nil && label != ""
	if labeled {
		held = *c.capture
		c.capture = nil
	}
	s.listStop(c) // a LIST still going stops: this one replaces it
	if labeled && c.caps["batch"] {
		s.batchSeq++
		job.batch = strconv.FormatUint(s.batchSeq, 36)
		c.send(addTag(":"+s.cfg.Server.Name+" BATCH +"+job.batch+" labeled-response", "label", label))
	}
	for _, l := range held {
		s.listSend(c, job, l)
	}
	s.listOut(c, job, func() { s.reply(c, irc.RplListStart, "Channel", "Users  Name") })
	c.listing = job
	s.listTurn(c, job)
}

// listStop stops the LIST c still has going, closing its batch.
func (s *Server) listStop(c *Client) {
	if old := c.listing; old != nil {
		c.listing = nil
		if old.batch != "" {
			c.send(":" + s.cfg.Server.Name + " BATCH -" + old.batch)
		}
	}
}

// listSend sends one line of job, in its batch if it has one.
func (s *Server) listSend(c *Client, job *listJob, line string) {
	if job.batch != "" && !hasBatchTag(line) {
		line = addTag(line, "batch", job.batch)
	}
	c.send(line)
}

// listOut runs f, which replies to c, putting its lines in job's batch.
func (s *Server) listOut(c *Client, job *listJob, f func()) {
	if job.batch == "" {
		f()
		return
	}
	prev := c.capture
	var lines []string
	c.capture = &lines
	f()
	c.capture = prev
	for _, l := range lines {
		s.listSend(c, job, l)
	}
}

// listTurn sends the next part of job and, if more is left, asks the loop
// to come back for it soon.
func (s *Server) listTurn(c *Client, job *listJob) {
	if c.closed || c.listing != job {
		return
	}
	// Lines held for a caller that reads them all at once (an RPC, a
	// linked OperServ command) all go now. (labeled-response is not one:
	// cmdList stopped its holding.)
	all := c.capture != nil
	half := s.limitsOf(c).SendQ / 2
	now := time.Now()
	sent := 0
	for len(job.names) > 0 {
		if !all && c.queuedBytes()+irc.MaxLine+2 > half {
			// The queue is full enough: give the writer time.
			time.AfterFunc(listWait, func() { s.post(func() { s.listTurn(c, job) }) })
			return
		}
		if !all && sent >= listChunk {
			// Let the loop do other work first, then go on.
			go s.post(func() { s.listTurn(c, job) })
			return
		}
		name := job.names[0]
		job.names = job.names[1:]
		ch := s.net.Channel(name)
		if ch == nil || !job.f.shows(ch, now) {
			continue
		}
		if (ch.HasMode('s') || ch.HasMode('p')) && ch.Member(c.user) == nil && !c.can('h') {
			continue
		}
		modes, _ := ch.ModeString(false)
		s.listOut(c, job, func() {
			s.reply(c, irc.RplList, ch.Name, strconv.Itoa(len(ch.Members)), "["+modes+"] "+ch.Topic)
		})
		sent++
	}
	c.listing = nil
	s.listOut(c, job, func() { s.reply(c, irc.RplListEnd, "End of /LIST") })
	if job.batch != "" {
		c.send(":" + s.cfg.Server.Name + " BATCH -" + job.batch)
	}
}

// queuedBytes is how much is waiting in c's send queue.
func (c *Client) queuedBytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.queued
}
