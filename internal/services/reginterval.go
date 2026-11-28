package services

import "time"

// reg_interval (Anope's regdelay): the time one connection, or one IP,
// waits between two REGISTERs. Opers don't wait.

func (c *Client) regKey() string {
	if c.ip != "" {
		return "ip " + c.ip
	}
	return "uid " + c.user.UID
}

// regWait is how long c must still wait before it may REGISTER, 0 when it
// may now.
func (s *Services) regWait(c *Client) time.Duration {
	d := s.cfg.Services.RegIntervalOr()
	if d <= 0 || c.isOper() {
		return 0
	}
	last, ok := s.lastReg[c.regKey()]
	if !ok {
		return 0
	}
	return max(time.Until(last.Add(d)), 0)
}

// noteRegister keeps when c registered an account.
func (s *Services) noteRegister(c *Client) {
	if s.cfg.Services.RegIntervalOr() > 0 {
		s.lastReg[c.regKey()] = time.Now()
	}
}

// expireLastReg forgets REGISTER times reg_interval has passed for.
func (s *Services) expireLastReg(now time.Time) {
	d := s.cfg.Services.RegIntervalOr()
	for k, t := range s.lastReg {
		if !now.Before(t.Add(d)) {
			delete(s.lastReg, k)
		}
	}
}

// regWaitSeconds is regWait in whole seconds, rounded up, as Anope says it.
func regWaitSeconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }
