package pma

import "testing"

const index = `{
  "version": "5.2.3",
  "date": "2026-10-01",
  "releases": [
    {"date": "2026-10-01", "php_versions": ">=7.2,<8.6", "version": "5.2.3", "mysql_versions": ">=5.5"},
    {"date": "2026-11-20", "php_versions": ">=8.2,<8.6", "version": "6.0.1", "mysql_versions": ">=5.7"},
    {"date": "2026-09-01", "php_versions": ">=7.2,<8.5", "version": "5.2.2", "mysql_versions": ">=5.5"},
    {"date": "2026-11-25", "php_versions": ">=8.2", "version": "6.1.0-rc1", "mysql_versions": ">=5.7"}
  ]
}`

func TestParseIndexAndNewest(t *testing.T) {
	releases, err := ParseIndex([]byte(index))
	if err != nil {
		t.Fatal(err)
	}
	if len(releases) != 3 {
		t.Fatalf("releases = %v, want the pre-release skipped", releases)
	}
	supported, newer := Newest(releases)
	if supported.Version.String() != "5.2.3" || supported.PHPVersions != ">=7.2,<8.6" {
		t.Errorf("supported = %+v", supported)
	}
	if newer == nil || newer.Version.String() != "6.0.1" {
		t.Errorf("newer = %+v", newer)
	}
}

func TestParseIndexRefusals(t *testing.T) {
	for _, b := range []string{`not json`, `{"releases": []}`, `{"releases": [{"version": "5.2.x"}]}`} {
		if _, err := ParseIndex([]byte(b)); err == nil {
			t.Errorf("ParseIndex(%s) succeeded", b)
		}
	}
}

func TestNewestWithoutNewerMajor(t *testing.T) {
	v, _ := ParseVersion("5.2.1")
	if _, newer := Newest([]Release{{Version: v}}); newer != nil {
		t.Errorf("newer = %+v", newer)
	}
}

func TestVersion(t *testing.T) {
	a, err := ParseVersion("5.2.10")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ParseVersion("5.2.9")
	if a.Less(b) || !b.Less(a) || a.Less(a) {
		t.Error("5.2.10 must sort after 5.2.9")
	}
	if !a.Supported() || a.Major() != 5 {
		t.Errorf("5.2.10 supported = %v", a.Supported())
	}
	if got := a.ArchiveURL(FilesURL + "/"); got != "https://files.phpmyadmin.net/phpMyAdmin/5.2.10/phpMyAdmin-5.2.10-all-languages.tar.gz" {
		t.Errorf("ArchiveURL = %s", got)
	}
	for _, s := range []string{"", "5.2", "5.2.1-rc1", "05.2.1", "5.2.1/../x", "5.2.1 "} {
		if _, err := ParseVersion(s); err == nil {
			t.Errorf("ParseVersion(%q) succeeded", s)
		}
	}
}

func TestRunsOn(t *testing.T) {
	r := Release{PHPVersions: ">=7.2,<8.5"}
	for php, want := range map[string]bool{"8.2": true, "8.4": true, "8.5": false, "7.1": false, "bad": false} {
		if got := r.RunsOn(php); got != want {
			t.Errorf("RunsOn(%s) = %v, want %v", php, got, want)
		}
	}
	for _, c := range []string{"", "~8.2", ">=x"} {
		if (Release{PHPVersions: c}).RunsOn("8.3") {
			t.Errorf("constraint %q accepted 8.3", c)
		}
	}
	if !(Release{PHPVersions: "> 8.2, <= 8.4"}).RunsOn("8.4") {
		t.Error("spaces around operators must be accepted")
	}
}

// publishedIndex is phpmyadmin.net's release index as served on 2026-12-01.
const publishedIndex = `{
    "version": "5.2.3",
    "date": "2025-10-08",
    "releases": [
        {
            "version": "5.2.3",
            "date": "2025-10-08",
            "php_versions": ">=7.2,<8.4",
            "mysql_versions": ">=5.5"
        },
        {
            "version": "4.9.11",
            "date": "2023-02-08",
            "php_versions": ">=5.5,<8.0",
            "mysql_versions": ">=5.5"
        }
    ]
}`

func TestPublishedIndex(t *testing.T) {
	releases, err := ParseIndex([]byte(publishedIndex))
	if err != nil {
		t.Fatal(err)
	}
	newest, newer := Newest(releases)
	if newest.Version.String() != "5.2.3" || newest.Date != "2025-10-08" || newer != nil {
		t.Fatalf("newest = %+v, newer = %+v", newest, newer)
	}
	for php, want := range map[string]bool{"8.2": true, "8.3": true, "8.4": false, "8.5": false} {
		if got := newest.RunsOn(php); got != want {
			t.Errorf("5.2.3 RunsOn(%s) = %v, want %v", php, got, want)
		}
	}
}
