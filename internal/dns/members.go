package dns

import (
	"net/netip"
	"reflect"
)

// MemberPatch always carries the actual original rows. Positions are local
// to the live set and are never inferred from the order of the draft.
type MemberPatch struct {
	Base    RRset
	Changes []MemberChange
}

type MemberChange struct {
	Original    *Record
	Replacement *Record
}

func replaceInput(set RRset) RRsetReplaceInput {
	input := RRsetReplaceInput{Name: set.Name, Type: set.Type, TTL: set.TTL, AutomaticTTL: set.AutomaticTTL, Records: set.Records}
	if input.AutomaticTTL {
		input.TTL = 0
	}
	input.Comments = set.Comments
	return input
}

func addresses(set RRset) (map[netip.Addr]int, error) {
	index := make(map[netip.Addr]int, len(set.Records))
	for i, r := range set.Records {
		ip, err := netip.ParseAddr(r.Content)
		if err != nil || ip.Zone() != "" || ip.Is4() != (set.Type == "A") {
			return nil, ErrZoneInput
		}
		if _, duplicate := index[ip]; duplicate {
			return nil, ErrMemberConflict
		}
		index[ip] = i
	}
	return index, nil
}

func (p *MemberPatch) merge(live RRset) (RRsetReplaceInput, error) {
	var empty RRsetReplaceInput
	if len(live.Options) > 0 || p.Base.Type != live.Type || !sameSet(live, p.Base.Name, p.Base.Type) {
		return empty, ErrZoneInput
	}
	if len(live.Records) == 0 {
		return empty, ErrMemberConflict
	}
	base, err := addresses(p.Base)
	if err != nil {
		return empty, err
	}
	current, err := addresses(live)
	if err != nil {
		return empty, err
	}
	edited := map[int]*Record{}
	destinations := map[netip.Addr]bool{}
	merged := replaceInput(live)
	merged.Records = make([]Record, 0, len(live.Records))
	for _, change := range p.Changes {
		from, to := change.Original, change.Replacement
		if from != nil {
			source, err := netip.ParseAddr(from.Content)
			i, exists := base[source]
			j, present := current[source]
			_, overlap := edited[j]
			if err != nil || !exists || !present || overlap || !reflect.DeepEqual(p.Base.Records[i], *from) || !reflect.DeepEqual(live.Records[j], *from) {
				return empty, ErrMemberConflict
			}
			edited[j] = to
		}
		if to != nil {
			ip, err := netip.ParseAddr(to.Content)
			if err != nil || ip.Zone() != "" || ip.Is4() != (live.Type == "A") {
				return empty, ErrZoneInput
			}
			if destinations[ip] {
				return empty, ErrMemberConflict
			}
			destinations[ip] = true
			if from == nil {
				merged.Records = append(merged.Records, *to)
			}
		}
	}
	// A move may reuse an address vacated by another verified change.
	// Check after collecting every source so change order is irrelevant.
	for ip := range destinations {
		_, before := base[ip]
		index, now := current[ip]
		_, vacated := edited[index]
		if before != now || now && !vacated {
			return empty, ErrMemberConflict
		}
	}
	for i, r := range live.Records {
		if to, changed := edited[i]; changed {
			if to != nil {
				merged.Records = append(merged.Records, *to)
			}
		} else {
			if r.Disabled != nil && *r.Disabled && len(r.Options) == 0 {
				return empty, ErrZoneUnsupported
			}
			merged.Records = append(merged.Records, r)
		}
	}
	if len(merged.Records) == 0 {
		return empty, ErrMemberConflict
	}
	return validateRRsetReplaceInput(merged)
}
