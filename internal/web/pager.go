package web

import (
	"net/url"
	"slices"
	"strconv"
)

// Pager is one page of a filtered list: page Page of Pages, out of Total matching items. Its
// links and page-number form keep the filter.
type Pager struct {
	Path   string
	Filter url.Values
	Page   int
	Pages  int
	Total  int
	// Label names the pager for screen readers; Noun and One count the items, as in
	// "120 entries" and "1 entry".
	Label, Noun, One string
	// Steps titles the first, previous, next and last buttons.
	Steps [4]string
	// Fragment, when set, is the id of the list on the page, so its pages open at the list.
	Fragment string
}

// HiddenField is one filter value the page-number form sends again.
type HiddenField struct{ Name, Value string }

var (
	listSteps  = [4]string{"First", "Previous", "Next", "Last"}
	auditSteps = [4]string{"Newest", "Newer", "Older", "Oldest"}
)

// newPager clamps the requested page to the pages total items of size fill.
func newPager(path string, filter url.Values, requested, total, size int) Pager {
	pages := max(1, (total+size-1)/size)
	return Pager{Path: path, Filter: filter, Page: min(max(requested, 1), pages), Pages: pages, Total: total, Steps: listSteps}
}

// Offset is the index of the page's first item.
func (p Pager) Offset(size int) int { return (p.Page - 1) * size }

// Filtered reports whether the list shows only some items.
func (p Pager) Filtered() bool { return len(p.Filter) > 0 }

// URL returns the address of page n with the same filter.
func (p Pager) URL(n int) string {
	v := url.Values{}
	for k, vals := range p.Filter {
		v[k] = vals
	}
	if n > 1 {
		v.Set("page", strconv.Itoa(n))
	}
	out := p.Path
	if len(v) > 0 {
		out += "?" + v.Encode()
	}
	if p.Fragment != "" {
		out += "#" + p.Fragment
	}
	return out
}

// Action is where the page-number form goes.
func (p Pager) Action() string {
	if p.Fragment != "" {
		return p.Path + "#" + p.Fragment
	}
	return p.Path
}

// Hidden returns the filter as form fields, in name order.
func (p Pager) Hidden() []HiddenField {
	names := make([]string, 0, len(p.Filter))
	for k := range p.Filter {
		names = append(names, k)
	}
	slices.Sort(names)
	var out []HiddenField
	for _, k := range names {
		for _, v := range p.Filter[k] {
			out = append(out, HiddenField{k, v})
		}
	}
	return out
}

// filterValues keeps the non-empty values of a filter.
func filterValues(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			v.Set(kv[i], kv[i+1])
		}
	}
	return v
}
