// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/http"
	"slices"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// One's own account (SPEC.md § 5.8): who it is, its devices, its activity, and signing a device out.

// deviceKeeper is the accounts' store as the family `account` needs it; nil when it does not implement it.
func (s *Server) deviceKeeper() DeviceKeeper {
	k, _ := s.accounts.(DeviceKeeper)
	return k
}

// RevokeDevice revokes a device's token at once: its next request gets 401 and its streams end (L-5.8-6). It is noted
// in its account's activity, and the telemetry it sent goes, as if all of it was stopped (L-5.10-33). A server's own
// pages call it, rather than Accounts.Revoke; false when there is no such
// device.
func (s *Server) RevokeDevice(ctx context.Context, deviceID string) (bool, error) {
	devices, err := s.accounts.Devices(ctx, "")
	if err != nil {
		return false, err
	}
	revoked, err := s.accounts.Revoke(ctx, deviceID)
	if err != nil || !revoked {
		return false, err
	}
	if i := slices.IndexFunc(devices, func(d Device) bool { return d.ID == deviceID }); i >= 0 {
		s.noteActivity(ctx, devices[i].User, deviceID, devices[i].Name, StoredActivity{Kind: "signed_out"})
		if s.telemetry != nil {
			err = s.telemetry.deviceGone(ctx, devices[i].User, deviceID)
		}
		err = errors.Join(err, s.eraseGroups(ctx, devices[i].User, "", deviceID))
	}
	s.wakeStreams()
	return true, err
}

// me is the caller's account, and its devices, as they are now; which of them it is calling with.
func (s *Server) me(r *http.Request) (*User, []Device, int, *Problem) {
	c := callerOf(r)
	user, err := s.accounts.User(r.Context(), c.name)
	if err != nil {
		return nil, nil, 0, s.fail(r, err)
	}
	devices, err := s.accounts.Devices(r.Context(), c.name)
	if err != nil {
		return nil, nil, 0, s.fail(r, err)
	}
	i := slices.IndexFunc(devices, func(d Device) bool { return d.ID == c.deviceID })
	if user == nil || i < 0 {
		return nil, nil, 0, unauthorized("Unknown, revoked or expired token.", true)
	}
	return user, devices, i, nil
}

// ownDevice is a device of the caller's account, for its user: no key, no address (L-5.8-4).
func ownDevice(c *caller, user *User, d Device) lantern.AccountDevice {
	doc := lantern.AccountDevice{ID: d.ID, Device: d.Name, Bound: d.Bound(), Created: utc(d.Created), App: d.App,
		Scopes:   slices.DeleteFunc(orEmpty(slices.Clone(d.Scopes)), func(scope string) bool { return !slices.Contains(user.Scopes, scope) }),
		LastUsed: timePtr(d.LastUsed), Expires: timePtr(d.Expires), RatingCap: lantern.StricterCap(d.RatingCap, user.RatingCap)}
	if d.ID == c.deviceID {
		doc.Current = ptr(true)
	}
	return doc
}

// handleAccount is GET <base>/v1/account: the account and the calling device, with the counts of what its token may
// list, and of nothing else (L-5.8-2).
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	c := callerOf(r)
	user, devices, current, p := s.me(r)
	if p != nil {
		return p
	}
	doc := lantern.AccountDetails{Schema: lantern.Schema, Name: user.Name, State: c.state, Created: timePtr(user.Created),
		Device: ownDevice(c, user, devices[current])}
	if s.allow(c, "account.read") == nil {
		doc.Scopes = OrderedScopes(orEmpty(user.Scopes))
		doc.Totals.Devices = ptr(int64(len(devices)))
	}
	if s.allow(c, "saves") == nil {
		s.savesMu.Lock()
		saves, err := s.saves.Saves(r.Context(), c.name)
		s.savesMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
		doc.Totals.Saves = ptr(int64(len(saves)))
	}
	if s.allow(c, "app_backups") == nil {
		s.appBackupsMu.Lock()
		backups, err := s.appBackups.Backups(r.Context(), c.name)
		s.appBackupsMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
		doc.Totals.AppBackups = ptr(int64(len(backups)))
	}
	if s.allow(c, "requests") == nil {
		s.requestsMu.Lock()
		requests, err := s.requests.Requests(r.Context(), c.name)
		s.requestsMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
		doc.Totals.Requests = ptr(int64(len(requests)))
	}
	if s.allow(c, "messages") == nil {
		s.messagesMu.Lock()
		n, err := s.messageCountsLocked(r.Context(), c.name)
		shares := false
		if err == nil {
			shares, err = s.messages.SharesViews(r.Context(), c.name)
		}
		s.messagesMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
		doc.Totals.Messages, doc.Totals.Unread = &n.all, &n.unread
		parts := s.MessageParts()
		if parts.Quiet {
			doc.Totals.UnreadQuiet = &n.quiet
		}
		if parts.Views {
			doc.Views = &shares
		}
	}
	if s.allow(c, "telemetry") == nil {
		entries, err := s.telemetry.Entries(r.Context(), c.name, "")
		if err != nil {
			return s.fail(r, err)
		}
		doc.Totals.Telemetry = ptr(int64(len(entries)))
	}
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

// handleAccountUpdate is PATCH <base>/v1/account: whether the account says which messages it saw (SPEC.md § 5.9), which
// it alone sets (L-5.9-53). It answers as GET.
func (s *Server) handleAccountUpdate(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := adminDocument[lantern.AccountUpdate](r, "A change is {schema, views}, true or false.")
	if p != nil {
		return p
	}
	s.messagesMu.Lock()
	offered := s.MessageParts().Views
	var err error
	if offered || !doc.Views {
		err = s.messages.ShareViews(r.Context(), callerOf(r).name, doc.Views)
	}
	s.messagesMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	if doc.Views && !offered {
		return NewProblem(403, "forbidden", "This server does not keep which messages were seen.")
	}
	return s.handleAccount(w, r)
}

// handleAccountDevices is GET <base>/v1/account/devices: the account's devices, the last paired first.
func (s *Server) handleAccountDevices(w http.ResponseWriter, r *http.Request) *Problem {
	c := callerOf(r)
	user, devices, _, p := s.me(r)
	if p != nil {
		return p
	}
	docs := make([]lantern.AccountDevice, 0, len(devices))
	for _, d := range devices {
		docs = append(docs, ownDevice(c, user, d))
	}
	pg, p := adminPage(s, r, docs, func(d lantern.AccountDevice) sortKey { return sortKey{-epoch(&d.Created), d.ID} },
		scope("account-devices", user.Name))
	if p != nil {
		return p
	}
	out := lantern.AccountDevices{Schema: lantern.Schema, Items: orEmpty(pg.items), Total: ptr(int64(pg.total))}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

// handleAccountDeviceUpdate is PATCH <base>/v1/account/devices/current: the calling device's name, its client's
// version; its id, its token and its scopes stay (L-5.8-5).
func (s *Server) handleAccountDeviceUpdate(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := adminDocument[lantern.AccountDeviceUpdate](r, "A change is {schema, device?, app?}.")
	if p != nil {
		return p
	}
	name := ""
	if doc.Device != nil {
		if name, p = deviceName(*doc.Device); p != nil {
			return p
		}
	}
	app, p := clientApp(doc.App)
	if p != nil {
		return p
	}
	if name == "" && app == nil {
		return badRequest("Give device (the device's new name), app, or both.")
	}
	user, _, _, p := s.me(r)
	if p != nil {
		return p
	}
	c := callerOf(r)
	device, err := s.deviceKeeper().UpdateDevice(r.Context(), c.deviceID, name, app)
	if err != nil {
		return s.fail(r, err)
	}
	if device == nil {
		return unauthorized("Unknown, revoked or expired token.", true)
	}
	out := ownDevice(c, user, *device)
	out.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

// handleSignOut is DELETE <base>/v1/account/devices/current: it revokes the caller's own token (L-5.8-6), a frozen
// account's too (L-5.8-7); nothing else goes.
func (s *Server) handleSignOut(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	// A suspended device leaves its key behind, so that pairing again does not lift the suspension (L-5.11-11).
	if keeper, ok := s.accounts.(HoldKeeper); ok {
		_, devices, current, p := s.me(r)
		if p != nil {
			return p
		}
		if device := devices[current]; device.Frozen(s.now()) {
			if err := keeper.Hold(r.Context(), device); err != nil {
				return s.fail(r, err)
			}
		}
	}
	if _, err := s.RevokeDevice(r.Context(), callerOf(r).deviceID); err != nil {
		return s.fail(r, err)
	}
	return noContent(w, r)
}

// handleActivity is GET and DELETE <base>/v1/account/activity.
func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) *Problem {
	c := callerOf(r)
	if r.Method == http.MethodDelete {
		if _, p := query(r); p != nil {
			return p
		}
		if s.activity != nil {
			if err := s.activity.Forget(r.Context(), c.name); err != nil {
				return s.fail(r, err)
			}
		}
		return noContent(w, r)
	}
	found, err := s.activityOf(r.Context(), c.name)
	if err != nil {
		return s.fail(r, err)
	}
	if c.cap != nil { // within the token's rating cap (L-5.8-13)
		hide, err := s.hider(r, c)
		if err != nil {
			return s.fail(r, err)
		}
		rated := map[[2]string][]lantern.Rating{}
		if source := s.homebrewSource(); source != nil {
			entries, err := source.Homebrew(r.Context(), nil)
			if err != nil {
				return s.fail(r, err)
			}
			for _, e := range entries {
				rated[[2]string{e.Platform, e.ID}] = e.Ratings
			}
		}
		found = slices.DeleteFunc(found, func(i StoredActivity) bool {
			return (i.TitleID != "" && hide(i.Platform, i.TitleID)) ||
				(i.Homebrew != "" && lantern.HiddenByCap(rated[[2]string{i.Platform, i.Homebrew}], c.cap))
		})
	}
	pg, p := adminPage(s, r, found, func(i StoredActivity) sortKey { return sortKey{-i.Seq} }, scope("account-activity", c.name))
	if p != nil {
		return p
	}
	out := lantern.AccountActivity{Schema: lantern.Schema, Items: []lantern.ActivityItem{}, Total: ptr(int64(pg.total))}
	for _, i := range pg.items {
		out.Items = append(out.Items, i.doc())
	}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}
