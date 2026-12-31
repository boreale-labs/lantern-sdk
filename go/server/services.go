// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// The services a server requires and proposes (SPEC.md § 5.12), and saves closed to new ones (§ 9.1).

// The levels a server's owner gives a service that may be required (Options.Services).
const (
	ServiceOptional = "optional" // the default: in neither list of `asks.services`
	ServiceProposed = "proposed" // the app may show it as chosen, saying that the server proposes it
	ServiceRequired = "required" // a device that offers it does not pair without it
)

// servicesLevelled are the services the owner gives a level: those that may be required, and `groups`, which may only
// be proposed.
var servicesLevelled = append(slices.Clone(lantern.ServicesRequirable), "groups")

// Services are the levels the owner set, without the services left optional.
func (s *Server) Services() map[string]string {
	levels := map[string]string{}
	if set := s.services.Load(); set != nil {
		maps.Copy(levels, *set)
	}
	return levels
}

// SetServices changes the levels of the services, from the next request: `app_backups` and `saves`, each
// ServiceOptional (as when left out), ServiceProposed or ServiceRequired, and `groups`, never required. A required one is asked at pairing alone:
// no paired device is held for it (L-5.12-10).
func (s *Server) SetServices(levels map[string]string) error {
	stored := map[string]bool{"app_backups": s.appBackups != nil, "saves": s.saves != nil, "groups": s.groups != nil}
	set := map[string]string{}
	for name, level := range levels {
		if !slices.Contains(servicesLevelled, name) || (name == "groups" && level == ServiceRequired) ||
			!slices.Contains([]string{ServiceOptional, ServiceProposed, ServiceRequired}, level) {
			return fmt.Errorf("lantern: services maps %s to optional, proposed or required, groups never required, not %q to %q",
				strings.Join(servicesLevelled, ", "), name, level)
		}
		if level == ServiceOptional {
			continue
		}
		if !stored[name] {
			return errors.New("lantern: services: " + name + " is " + level + " and has no store")
		}
		set[name] = level
	}
	s.services.Store(&set)
	return nil
}

// SavesNew is whether the server takes new saves (SPEC.md § 9.1).
func (s *Server) SavesNew() bool { return !s.savesClosed.Load() }

// SetSavesNew closes the saves to new ones, or opens them again, from the next request: closed, those kept are still
// listed, given and erased, and the handshake says `limits.saves_new` at false (L-9.1-4).
func (s *Server) SetSavesNew(open bool) { s.savesClosed.Store(!open) }

// savesOpen is the `403` of a new save on a server closed to them (L-9.1-4).
func (s *Server) savesOpen() *Problem {
	if s.SavesNew() {
		return nil
	}
	return NewProblem(403, "forbidden", "This server takes no new save.")
}

// servicesAsked is (required, proposed) as `asks.services` says them now: what the owner set, of the services that
// are offered and take new ones (L-5.12-1).
func (s *Server) servicesAsked() (required, proposed []string) {
	taking := map[string]bool{
		"app_backups": s.offered("app_backups") && s.AppBackupsMode() == AppBackupsOpen,
		"saves":       s.offered("saves") && s.SavesNew(),
		"groups":      s.offered("groups") && s.GroupsNew(),
	}
	levels := s.Services()
	for _, name := range servicesLevelled {
		switch {
		case !taking[name]:
		case levels[name] == ServiceRequired:
			required = append(required, name)
		case levels[name] == ServiceProposed:
			proposed = append(proposed, name)
		}
	}
	return required, proposed
}

// asks is the handshake's `asks`, the same for every caller (L-4.2-19): what telemetry asks and the services that
// are proposed or required; nil when there is neither.
func (s *Server) asks() *lantern.Asks {
	var said *lantern.Asks
	if s.telemetry != nil {
		said = s.telemetry.Asks()
	}
	required, proposed := s.servicesAsked()
	if len(required) == 0 && len(proposed) == 0 {
		return said
	}
	if said == nil {
		said = &lantern.Asks{}
	}
	said.Services = &lantern.ServicesAsks{Required: orEmpty(required), Proposed: orEmpty(proposed)}
	return said
}
