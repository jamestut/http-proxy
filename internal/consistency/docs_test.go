package consistency

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// TestDocsLinks checks that the Markdown documentation of the repository
// points at things that exist: files, headings, and example configurations.
func TestDocsLinks(t *testing.T) {
	files := docFiles(t, moduleRoot)
	if len(files) == 0 {
		t.Fatal("no documentation found")
	}
	if problems := checkDocs(moduleRoot, files); len(problems) > 0 {
		t.Error("\n" + strings.Join(problems, "\n"))
	}
}

// docFiles returns README.md, CONTRIBUTING.md, and docs/*.md that exist under
// root, as paths relative to it.
func docFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, name := range []string{"README.md", "CONTRIBUTING.md"} {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			files = append(files, name)
		}
	}
	matches, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range matches {
		files = append(files, filepath.ToSlash(strings.TrimPrefix(match, root+string(filepath.Separator))))
	}
	return files
}

var (
	inlineLink = regexp.MustCompile(`!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)`)
	linkDef    = regexp.MustCompile(`^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$`)
	inlineCode = regexp.MustCompile("`[^`]*`")
	fence      = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})")
	heading    = regexp.MustCompile(`^ {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$`)
	scheme     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	example    = regexp.MustCompile(`examples/([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)`)
	headingURL = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	docRef     = regexp.MustCompile(`docs/[A-Za-z0-9_./-]*\.md(?:#[A-Za-z0-9_-]+)?`)
)

// checkDocs returns a description of every problem in the Markdown files,
// which are paths relative to root:
//
//   - a relative link to a file or directory that does not exist;
//   - a link to a heading, as "#heading" or "file.md#heading", that the
//     Markdown file does not have, with headings named as GitHub names them;
//   - a mention of examples/<name> that is not a file in examples;
//   - a reference to docs/<page>.md or docs/<page>.md#heading in an example,
//     from the root of the repository, that does not resolve.
//
// Absolute URLs, such as https: and mailto: links, are not checked, and
// neither is the text of code blocks and inline code for links. Examples are
// found anywhere in the text. Only headings written with leading # are known.
func checkDocs(root string, files []string) []string {
	var problems []string
	anchors := map[string]map[string]bool{}
	anchorsOf := func(file string) (map[string]bool, error) {
		if set, ok := anchors[file]; ok {
			return set, nil
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			return nil, err
		}
		set := map[string]bool{}
		counts := map[string]int{}
		for _, line := range prose(string(data)) {
			match := heading.FindStringSubmatch(line.text)
			if match == nil {
				continue
			}
			slug := slugify(match[1])
			if n := counts[slug]; n > 0 {
				set[fmt.Sprintf("%s-%d", slug, n)] = true
			} else {
				set[slug] = true
			}
			counts[slug]++
		}
		anchors[file] = set
		return set, nil
	}

	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		for _, name := range example.FindAllStringSubmatch(string(data), -1) {
			if info, err := os.Stat(filepath.Join(root, "examples", name[1])); err != nil || info.IsDir() {
				problems = append(problems, fmt.Sprintf("%s: examples/%s does not exist", file, name[1]))
			}
		}
		for _, line := range prose(string(data)) {
			text := inlineCode.ReplaceAllString(line.text, "")
			var targets []string
			for _, match := range inlineLink.FindAllStringSubmatch(text, -1) {
				targets = append(targets, match[1])
			}
			if match := linkDef.FindStringSubmatch(text); match != nil {
				targets = append(targets, match[1])
			}
			for _, target := range targets {
				if problem := checkLink(root, file, target, anchorsOf); problem != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: %s", file, line.number, problem))
				}
			}
		}
	}
	examples, _ := filepath.Glob(filepath.Join(root, "examples", "*.jsonc"))
	for _, match := range examples {
		file, _ := filepath.Rel(root, match)
		file = filepath.ToSlash(file)
		data, err := os.ReadFile(match)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		for i, text := range strings.Split(string(data), "\n") {
			for _, ref := range docRef.FindAllString(text, -1) {
				if problem := checkLink(root, file, "/"+ref, anchorsOf); problem != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: %s", file, i+1, problem))
				}
			}
		}
	}
	return problems
}

func checkLink(root, file, target string, anchorsOf func(string) (map[string]bool, error)) string {
	if scheme.MatchString(target) || strings.HasPrefix(target, "//") {
		return ""
	}
	location, fragment, _ := strings.Cut(target, "#")
	location, _, _ = strings.Cut(location, "?")
	linked := file
	if location != "" {
		unescaped, err := url.PathUnescape(location)
		if err != nil {
			return fmt.Sprintf("link %q is not a valid path", target)
		}
		if strings.HasPrefix(unescaped, "/") {
			linked = path.Clean(strings.TrimPrefix(unescaped, "/"))
		} else {
			linked = path.Join(path.Dir(file), unescaped)
		}
		if linked == ".." || strings.HasPrefix(linked, "../") {
			return fmt.Sprintf("link %q leaves the repository", target)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(linked))); err != nil {
			return fmt.Sprintf("link %q: %s does not exist", target, linked)
		}
	}
	if fragment == "" || !strings.HasSuffix(linked, ".md") {
		return ""
	}
	unescaped, err := url.PathUnescape(fragment)
	if err != nil {
		return fmt.Sprintf("link %q is not a valid anchor", target)
	}
	set, err := anchorsOf(linked)
	if err != nil {
		return fmt.Sprintf("link %q: %v", target, err)
	}
	if !set[unescaped] {
		return fmt.Sprintf("link %q: %s has no heading #%s", target, linked, unescaped)
	}
	return ""
}

type line struct {
	number int
	text   string
}

// prose returns the lines of a Markdown document outside fenced code blocks.
func prose(markdown string) []line {
	var lines []line
	var open string
	for i, text := range strings.Split(markdown, "\n") {
		text = strings.TrimSuffix(text, "\r")
		if match := fence.FindStringSubmatch(text); match != nil {
			switch {
			case open == "":
				open = match[1]
				continue
			case match[1][0] == open[0] && len(match[1]) >= len(open) && strings.Trim(strings.TrimSpace(text), string(open[0])) == "":
				open = ""
				continue
			}
		}
		if open == "" {
			lines = append(lines, line{i + 1, text})
		}
	}
	return lines
}

// slugify returns the anchor GitHub gives a heading: its text in lower case,
// with links reduced to their text, punctuation other than - and _ removed,
// and spaces turned into hyphens. Duplicate headings are told apart by the
// caller.
func slugify(heading string) string {
	heading = headingURL.ReplaceAllString(heading, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestSlugify(t *testing.T) {
	for heading, want := range map[string]string{
		"1. Build":                           "1-build",
		"Reverse proxy and agent":            "reverse-proxy-and-agent",
		"IPv4 and IPv6":                      "ipv4-and-ipv6",
		"`http-proxy`":                       "http-proxy",
		"Logs, errors & more!":               "logs-errors--more",
		"snake_case and kebab-case":          "snake_case-and-kebab-case",
		"A [link](https://example.com) here": "a-link-here",
		"Reload (SIGHUP) configuration":      "reload-sighup-configuration",
		"Trailing space ":                    "trailing-space-",
	} {
		if got := slugify(heading); got != want {
			t.Errorf("slugify(%q) = %q, want %q", heading, got, want)
		}
	}
}

// TestCheckDocs checks the checker itself on documents with good and bad links.
func TestCheckDocs(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("examples/a.example.jsonc", strings.Join([]string{
		"{",
		"  // Good: docs/guide.md, docs/guide.md#setup, docs/guide.md#setup-1, docs/guide.md#guide.",
		"  // Bad: docs/missing.md and docs/guide.md#nowhere.",
		"}",
	}, "\n"))
	write("docs/guide.md", "# Guide\n\n## Setup\n\n## Setup\n\n```sh\n# Not a heading\n```\n")
	write("README.md", strings.Join([]string{
		"# Title",
		"",
		"## Sub section",
		"",
		"Good: [a](#sub-section) [b](docs/guide.md#setup) [c](docs/guide.md#setup-1) [d](docs/guide.md) [e](https://example.com/#nope) [f](mailto:a@b.c)",
		"Good: [g](examples/a.example.jsonc) [h](./docs/guide.md#guide) [i](docs) [j](/docs/guide.md#guide) [k](docs/guide.md \"title\")",
		"Good: `[inline](missing.md)` and examples/a.example.jsonc.",
		"```",
		"[fenced](missing.md) examples/missing.json",
		"```",
		"Bad: [a](#missing) [b](missing.md) [c](docs/guide.md#setup-2) [d](docs/guide.md#not-a-heading) [e](docs/missing.md#x)",
		"Bad: examples/missing.jsonc and [f](../outside.md)",
		"[ref]: nowhere.md",
	}, "\n"))
	problems := strings.Join(checkDocs(root, []string{"README.md", "docs/guide.md"}), "\n")
	for _, want := range []string{
		`README.md:11: link "#missing": README.md has no heading #missing`,
		`README.md:11: link "missing.md": missing.md does not exist`,
		`README.md:11: link "docs/guide.md#setup-2": docs/guide.md has no heading #setup-2`,
		`README.md:11: link "docs/guide.md#not-a-heading": docs/guide.md has no heading #not-a-heading`,
		`README.md:11: link "docs/missing.md#x": docs/missing.md does not exist`,
		`README.md:12: link "../outside.md" leaves the repository`,
		`README.md:13: link "nowhere.md": nowhere.md does not exist`,
		`README.md: examples/missing.json does not exist`,
		`README.md: examples/missing.jsonc does not exist`,
		`examples/a.example.jsonc:3: link "/docs/missing.md": docs/missing.md does not exist`,
		`examples/a.example.jsonc:3: link "/docs/guide.md#nowhere": docs/guide.md has no heading #nowhere`,
	} {
		if !strings.Contains(problems, want) {
			t.Errorf("problems lack %q:\n%s", want, problems)
		}
	}
	if got := strings.Count(problems, "\n") + 1; got != 11 {
		t.Errorf("%d problems, want 11:\n%s", got, problems)
	}
}
