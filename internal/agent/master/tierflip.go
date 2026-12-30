package master

import "time"

// failOver moves clients to the reserve, unless the reserve is known to be dead: a
// primary that is down for a minute would cost them a tier that is down for good.
// There is no hold here — see defaultTierMinHold.
func (s *TierSelector) failOver(reserve []string) {
	if s.reserveKnownDead(reserve) {
		if s.log != nil {
			s.log.Warn("primary tier unusable, but so is the reserve; staying on the primary",
				"failed_passes", s.consecFail)
		}
		return
	}
	switch {
	case s.lastFlip.IsZero() || s.now().Sub(s.lastFlip) >= s.maxHold:
		s.repeats = 0
	case s.returnHold() < s.maxHold:
		s.repeats++
	}
	s.flip(true, "primary tier unusable")
}

// failBack returns clients to a recovered primary once the hold has passed, or at
// once when the reserve they are on is dead.
func (s *TierSelector) failBack(reserve []string) {
	why := "primary tier recovered"
	if s.reserveFail >= s.failStreak {
		why = "reserve tier unusable, primary tier usable"
	} else if held := s.now().Sub(s.lastFlip); !s.lastFlip.IsZero() && held < s.returnHold() {
		if s.log != nil {
			s.log.Info("return to the primary tier waits for the hold",
				"since_last_flip", held.Truncate(time.Second), "hold", s.returnHold())
		}
		return
	}
	// The reserve leaves the rotation, so there is nothing left to hold its members
	// out of; the evidence about them stays in samples.
	for _, m := range reserve {
		delete(s.heldOut, m)
	}
	s.flip(false, why)
}

// returnHold is how long the reserve must carry traffic before a return: minHold, doubled
// for every failover that came soon after the previous return, up to maxHold.
func (s *TierSelector) returnHold() time.Duration {
	h := s.minHold
	for range s.repeats {
		if h *= 2; h >= s.maxHold {
			return s.maxHold
		}
	}
	return h
}

// flip changes tiers. failOver and failBack decide whether it may.
func (s *TierSelector) flip(toReserve bool, why string) {
	s.reserveActive = toReserve
	s.lastFlip = s.now()
	s.consecFail, s.consecOK, s.reserveFail = 0, 0, 0
	s.reserveFirst = toReserve
	if s.log != nil {
		s.log.Warn("exit tier switched", "reserve_active", toReserve, "why", why, "next_return_hold", s.returnHold())
	}
}
