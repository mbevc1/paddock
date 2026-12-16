package web

// Tab is one page of a menu section, shown to users with Perm.
type Tab struct {
	Href  string
	Label string
	Perm  Permission
}

// menuSections group the admin pages under one top menu item each; a section's pages show
// its tabs.
var menuSections = map[string][]Tab{
	"users": {
		{"/admin/owners", "Owners", PermOwners},
		{"/admin/admins", "Admins", PermServer},
		{"/admin/sessions", "Sessions", PermServer},
	},
	"server": {
		{"/admin/status", "Status", PermServer},
		{"/admin/php", "PHP", PermPHP},
		{"/admin/database", "Database", PermDatabase},
		{"/admin/phpmyadmin", "phpMyAdmin", PermPMA},
		{"/admin/backups", "Backups", PermBackups},
		{"/admin/settings", "Settings", PermSettings},
	},
}

func (p Page) allowed(section string) []Tab {
	var out []Tab
	for _, t := range menuSections[section] {
		if p.Identity.Can(t.Perm) {
			out = append(out, t)
		}
	}
	return out
}

// SectionHref is the first page of section the user may open, or "" for none.
func (p Page) SectionHref(section string) string {
	if tabs := p.allowed(section); len(tabs) > 0 {
		return tabs[0].Href
	}
	return ""
}

// InSection reports whether the current page belongs to section.
func (p Page) InSection(section string) bool {
	for _, t := range menuSections[section] {
		if p.Active(t.Href) {
			return true
		}
	}
	return false
}

// Tabs returns the tabs of the current page's section when the user may open more than one.
func (p Page) Tabs() []Tab {
	for name := range menuSections {
		if p.InSection(name) {
			if tabs := p.allowed(name); len(tabs) > 1 {
				return tabs
			}
		}
	}
	return nil
}
