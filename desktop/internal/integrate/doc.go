// Package integrate adds "Lock with Postlock" / "Unlock with Postlock" to the
// system's right-click menu and makes .age files open with Postlock.
//
// Windows: per-user registry entries (HKCU, no admin) plus "Send to"
// shortcuts for multi-file selections. Linux: a .desktop launcher, a MIME
// type for *.age, and scripts/service menus for Nautilus, Nemo, Caja and
// Dolphin. Every change is reversible with Uninstall.
package integrate
