// SPDX-License-Identifier: MIT

package lantern

import (
	"fmt"
	"regexp"
)

// The system version a package asks of the device (SPEC.md § 6.1 `min_system`, Annex A.1): what a
// client says before it downloads a package the device's system is too old for, and when it may
// refuse it. Test vectors: vectors/min-system.json.

// SystemDecision is what a client does about an app's min_system on a device (L-6.1-8, L-6.1-9).
type SystemDecision string

// The three decisions of CheckMinSystem.
const (
	// SystemOK: nothing to say.
	SystemOK SystemDecision = "ok"
	// SystemWarn: say so before the download; a floor the server worked out, never a reason to refuse.
	SystemWarn SystemDecision = "warn"
	// SystemRefusable: say so; the package states this version itself (exact), so the client may refuse it.
	SystemRefusable SystemDecision = "refusable"
)

// SystemCheck is the result of CheckMinSystem.
type SystemCheck struct {
	Decision SystemDecision
	// Says is what to tell the user, with both versions ("system 18.1.0 or later; this device has
	// 17.0.2"); empty for SystemOK.
	Says string
}

var systemDotted = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}$`)

// CheckMinSystem compares an app's min_system with the device's system version, in the profile's
// own numbering (device: dotted, "18.1.0"). A client that cannot read the device's version (""), or
// an app with no min_system or one that is not of its form (a version that is not dotted), says
// nothing and installs as it would without the field (SPEC.md § 6.1).
func CheckMinSystem(want *MinSystem, device string) SystemCheck {
	ok := SystemCheck{Decision: SystemOK}
	if want == nil || !systemDotted.MatchString(want.Version) || !systemDotted.MatchString(device) {
		return ok
	}
	if CompareDotted(device, want.Version) >= 0 {
		return ok
	}
	d := SystemWarn
	if want.Exact {
		d = SystemRefusable
	}
	return SystemCheck{Decision: d, Says: fmt.Sprintf("system %s or later; this device has %s", want.Version, device)}
}

// SystemVersionFromPacked is the dotted version a Switch RequiredSystemVersion reads as (SPEC.md
// Annex A.1): the major version in bits 26 to 31, the minor in bits 20 to 25, the micro in bits 16
// to 19; the release step of the low 16 bits is no part of it. "" for a value below 65536 (it asks
// nothing) or above 32 bits.
func SystemVersionFromPacked(value int64) string {
	if value < 0x10000 || value > 0xffffffff {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", value>>26, (value>>20)&63, (value>>16)&15)
}
