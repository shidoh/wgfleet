package grpcapi

import "strconv"

// maxLoggedAddr bounds how much of an unusable address is quoted in the log.
const maxLoggedAddr = 64

// addrField names one address field of one node.
type addrField struct{ node, field string }

// usableAddr reports whether a node-reported address should replace the stored
// one, given whether it is valid. An empty value means "not reported". An invalid
// one is logged when it appears or changes, not on every ~30s registration.
func (s *Service) usableAddr(nodeID, field, value string, valid bool) bool {
	key := addrField{node: nodeID, field: field}
	if value == "" || valid {
		s.badAddrMu.Lock()
		delete(s.badAddr, key)
		s.badAddrMu.Unlock()
		return value != ""
	}
	// Quoted to ASCII here rather than left to the log handler: the value is the
	// node's own text, and no output format may turn it into a line of its own.
	shown := strconv.QuoteToASCII(value[:min(len(value), maxLoggedAddr)])
	s.badAddrMu.Lock()
	known := s.badAddr[key] == shown
	if !known {
		if s.badAddr == nil {
			s.badAddr = make(map[addrField]string)
		}
		s.badAddr[key] = shown
	}
	s.badAddrMu.Unlock()
	if !known {
		s.log.Warn("node reported an unusable address; ignoring it and keeping the stored one",
			"node", nodeID, "field", field, "reported", shown)
	}
	return false
}
