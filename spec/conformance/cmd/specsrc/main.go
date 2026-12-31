// Command specsrc is methodology tier 3: source-as-data. It reads the normative
// specification as DATA and checks every implementation against it.
//
// docs/PLAN.md §5 and docs/architecture.md §5 both list tier 3 as a
// per-language obligation, but no implementation ever had one. This is it,
// written once and pointed at all of them, because the question it answers --
// "did a spec edit land in the code, and does the code contain constants the spec
// never mentions?" -- is the same question in every language.
//
// # Why it parses the markdown
//
// The expected values come from spec/protocol.md and spec/security.md directly,
// not from a generated JSON or a shared Go constant. Generating an intermediate
// artifact and checking implementations against THAT would be the
// "test against a re-export of the thing you are checking" trap the methodology
// names: the artifact and the code could drift from the prose together and agree
// perfectly. The spec tree is excluded from the searched corpus for the same
// reason -- otherwise the spec would satisfy its own checks.
//
// The per-language source roots below are deliberately duplicated here rather
// than discovered, so that the duplication is itself the check.
//
// # What it proves, and what it does not
//
// It proves that the constants, tunable names and message-type tokens the spec
// pins are PRESENT in each implementation, and that each implementation reads no
// BONEMESH_* tunable the spec does not document. It does NOT prove they are used
// correctly -- a cap that is parsed but never enforced still passes here, and a
// constant sitting in a comment satisfies the search.
//
// It is also blind where two pinned constants share a value. 65536 is both the
// transport frame cap and the default rekey frame threshold, so changing
// TRANSPORT_CAP alone still finds 65536 elsewhere in the tree and passes. Measured,
// not assumed: mutating python/bonemesh/frame.py's TRANSPORT_CAP to 131072 does not
// fail this tool -- and IS caught by interop/check-framing-<impl>.sh, which compares
// the corpus's declared cap against the code's constant directly. That is the
// portfolio argument doing its job rather than a gap: the cheaper, more precise
// oracle owns that question.
//
// What this tier catches that no other can see: a tunable renamed in code and not
// in the spec (or added to code and never documented), a message type the spec
// gained that an implementation never learned, a message type an implementation
// EMITS that the spec never listed, a spec'd type with no corpus schema behind it,
// a corpus schema the spec does not list, a close reason §8 defines that an
// implementation never names (D22), and a field the spec claims for every inner
// object that the emitted-field allowlist does not give every type (D24).
//
// Three of those five run code -> spec, which is the direction decision #24 is
// about. Before 3.3.0 only the tunable check did, and the consequence is on the
// record: the broadcast() that only the Python port had survived the entire 8x7
// corpus grid run twice, this tool, the 49-cell matrix and tiers 5-10, and was
// caught by a human diffing two implementations method-for-method.
//
// What the emitted-type direction does NOT prove, stated because the gap is the
// interesting part: it sees the type TOKEN an implementation constructs, not the
// set of FIELDS it puts beside it. An implementation that emits a spec'd type with
// an extra member is still invisible here, and cannot be caught by making readers
// strict either, because protocol.md section 8 mandates tolerating unknown fields.
// Catching that needs an oracle over what a node actually WROTE -- the --capture
// flag and bonemesh-inspect already decode inner plaintext, so the pieces exist and
// are not yet wired into a gate. Public API surface (the broadcast() case itself) is
// likewise out of reach from source text: it needs a declared surface to compare
// against, which the spec does not yet have.
//
// Every extraction asserts that it actually extracted something. A parser that
// silently matches nothing would turn this whole tool into a vacuous pass, which
// is the most likely way for it to rot as the spec is reworded.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// implementation source roots (the deliberate duplication)
// ---------------------------------------------------------------------------

type impl struct {
	name  string
	roots []string // directories or files, relative to the repo root
	skip  []string // path fragments to exclude (tests, vendor, build output)
}

var impls = []impl{
	{"java", []string{"java/src/main/java/com/axonibyte/bonemesh/v3"}, nil},
	{"go", []string{"go/canon", "go/cert", "go/crypto", "go/frame", "go/handshake",
		"go/keyschedule", "go/message", "go/node", "go/routing", "go/transport"},
		[]string{"_test.go"}},
	{"rust", []string{"rust/src"}, nil},
	{"js", []string{"js/src"}, nil},
	{"php", []string{"php/src"}, nil},
	{"elixir", []string{"elixir/lib"}, nil},
	{"python", []string{"python/bonemesh"}, nil},
}

// Source extensions worth reading, so a stray binary or lockfile under a root
// cannot accidentally satisfy a check.
var sourceExt = map[string]bool{
	".java": true, ".go": true, ".rs": true, ".js": true,
	".php": true, ".ex": true, ".exs": true, ".py": true,
}

// ---------------------------------------------------------------------------

func main() {
	// -root lets the self-test (interop/check-spec.sh --self-test) point this at a
	// synthetic tree with a deliberately drifted constant, which is how the tool
	// is proven able to fail. Without it the tool could only ever be observed
	// passing, and an unfired check is an unmeasured one.
	rootFlag := flag.String("root", "", "repository root to check (default: search upward from the working directory)")
	flag.Parse()

	root := *rootFlag
	if root == "" {
		var err error
		if root, err = repoRoot(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	protocol := mustRead(filepath.Join(root, "spec", "protocol.md"))
	security := mustRead(filepath.Join(root, "spec", "security.md"))

	s := extractSpec(protocol, security)
	fmt.Printf("spec pins: %d literal constants, %d tunables, %d message types, %d close reasons\n",
		len(s.literals), len(s.tunables), len(s.messageTypes), len(s.closeReasons))

	failures := 0
	fail := func(format string, a ...any) {
		fmt.Printf("FAIL  "+format+"\n", a...)
		failures++
	}

	// --- D. spec vs corpus, before any implementation is consulted -----------
	// Two independent artifacts that must agree, neither derived from the other.
	corpusTypes, err := corpusSchemas(filepath.Join(root, "spec", "corpus", "messages.json"))
	if err != nil {
		fail("corpus: %v", err)
	} else {
		for _, t := range corpusTypes {
			// "envelope" is the transport carrier, named in protocol.md §4 rather
			// than in the Appendix A type table.
			if t == "envelope" {
				continue
			}
			if !contains(s.messageTypes, t) {
				fail("corpus messages.json uses schema %q, which the spec's type table does not list", t)
			}
		}
		// ...and the reverse, which is the direction that was missing. A type the
		// spec lists with no vector behind it is invisible: that is how bmx2, bmx3,
		// disco, probe, echo and rekey -- six of twelve -- reached 3.2.0 with no
		// corpus schema at all and nothing noticed (decision #24).
		for _, t := range s.messageTypes {
			if !contains(corpusTypes, t) {
				fail("spec lists message type %q, which corpus messages.json has no schema for", t)
			}
		}
		fmt.Printf("PASS  spec types and corpus schemas agree in both directions (%d)\n",
			len(corpusTypes))
	}

	// --- D2. spec vs the emitted-field allowlist, in both directions ---------
	// tier 12 checks what a node actually put on the wire against
	// corpus/emitted.json. That check is only as complete as the allowlist, so an
	// inner type added to the spec without an entry there would be emitted with
	// nothing watching its fields -- the same hole decision #24 closed for corpus
	// schemas, one artifact along. "envelope" is excluded for the same reason as
	// above: it is the transport carrier, not an inner type.
	emitTypes, err := emittedTypeList(filepath.Join(root, "spec", "corpus", "emitted.json"))
	if err != nil {
		fail("corpus emitted.json: %v", err)
	} else {
		for _, t := range emitTypes {
			if !contains(s.messageTypes, t) {
				fail("corpus emitted.json names %q, which the spec's type table does not list", t)
			}
		}
		for _, t := range s.messageTypes {
			if t == "envelope" || strings.HasPrefix(t, "bmx") {
				continue // handshake frames are not inner messages; tier 12 never sees them
			}
			if !contains(emitTypes, t) {
				fail("spec lists inner type %q, which corpus emitted.json declares no fields for", t)
			}
		}
		fmt.Printf("PASS  spec types and the emitted-field allowlist agree in both directions (%d)\n",
			len(emitTypes))
	}

	// --- D3. what the spec says EVERY inner object has, vs the allowlist ------
	// D24: §4 said every inner plaintext object has a `mid` from 3.0.0 until
	// 3.3.1, false for disco, probe, echo and bye, and nothing read the claim: D2
	// above compares type NAMES, and tier 12 compares what nodes emit against
	// emitted.json, which was pinned by hand. So a universal claim in the prose
	// could contradict both and pass. Here a field the spec says every inner
	// object has must be on every type's allowlist entry. At least one such
	// sentence must be found, so a reword cannot silently retire the check.
	if fieldsByType, err := emittedFieldMap(filepath.Join(root, "spec", "corpus", "emitted.json")); err != nil {
		fail("corpus emitted.json: %v", err)
	} else {
		known := map[string]bool{}
		for _, fs := range fieldsByType {
			for _, f := range fs {
				known[f] = true
			}
		}
		claims := universalFieldClaims(protocol)
		if len(claims) == 0 {
			fail("found no sentence in protocol.md stating what every inner plaintext object has; the wording changed and this check stopped reading it")
		}
		bad := 0
		for _, fields := range claims {
			for _, f := range fields {
				if !known[f] {
					continue // a backticked word that is not a field, e.g. a type name
				}
				for _, t := range sortedKeys(fieldsByType) {
					if !contains(fieldsByType[t], f) {
						fail("protocol.md says every inner plaintext object has `%s`, but corpus emitted.json gives %q no such field", f, t)
						bad++
					}
				}
			}
		}
		if bad == 0 && len(claims) > 0 {
			fmt.Printf("PASS  the spec's every-inner-object fields are on every emitted type (%d claim(s))\n",
				len(claims))
		}
	}

	// --- per implementation --------------------------------------------------
	present := 0
	for _, im := range impls {
		src, n, err := loadSource(root, im)
		if err != nil || n == 0 {
			fmt.Printf("SKIP  %-7s — no source found (not present in this tree)\n", im.name)
			continue
		}
		present++
		norm := normalize(src)
		// Digit-group separators are idiomatic in several of these languages --
		// Elixir writes 16_777_216 and Rust writes 1_000_000_000 -- and a plain
		// substring search for "16777216" does not find either. Searching a copy
		// with separators closed up finds both, and closing them only BETWEEN
		// DIGITS leaves identifiers like MAX_SEGMENT_BYTES intact, so the tunable
		// regex below is unaffected. The alternative was to make two ports spell
		// their constants un-idiomatically to suit the checker, which is fixing
		// the wrong thing.
		joined := closeDigitSeparators(src)
		bad := 0

		// A. literal constants the spec pins.
		for _, lit := range s.literals {
			hay := src
			needle := lit.value
			if lit.normalized {
				hay, needle = norm, normalize(lit.value)
			}
			if !strings.Contains(hay, needle) && !strings.Contains(joined, needle) {
				fail("%-7s missing %s (spec pins %q)", im.name, lit.what, lit.value)
				bad++
			}
		}

		// B. tunables, both directions.
		implTunables := tunableNames(src)
		for _, t := range s.tunables {
			if !contains(implTunables, t) {
				fail("%-7s does not read %s, which protocol.md §0 documents", im.name, t)
				bad++
			}
		}
		for _, t := range implTunables {
			if !contains(s.tunables, t) {
				fail("%-7s reads %s, which no spec document mentions", im.name, t)
				bad++
			}
		}

		// C. message types, both directions.
		//
		// spec -> code: every type the spec lists must be named in the source.
		for _, t := range s.messageTypes {
			if !strings.Contains(src, `"`+t+`"`) && !strings.Contains(src, `'`+t+`'`) &&
				!strings.Contains(src, `:`+t) {
				fail("%-7s never names message type %q", im.name, t)
				bad++
			}
		}
		// code -> spec: no implementation may EMIT a type the spec does not list.
		//
		// Scanned over the source MINUS the crypto modules. That exclusion is the
		// narrowest one that works and it covers exactly what it says: a key encoding
		// is named with the same `type:` property an inner message uses
		// (`privateKey.export({ type: 'pkcs8', format: 'der' })`), and no inner message
		// is ever constructed in a crypto module. Everything else -- the message
		// builders, the node, the transport, the handshake, the drivers -- stays in
		// scope. This check found that false positive on its first run, which is a
		// reasonable sign it is looking at something.
		// This is the direction decision #24 is about, and the reason it is worth
		// having is on the record: the `broadcast()` only Python had survived the
		// whole corpus grid twice, specsrc, the 49-cell matrix and tiers 5-10,
		// because every check ran spec -> code.
		//
		// It matches type ASSIGNMENTS, not bare occurrences -- the six shapes the
		// seven ports actually use to build a message -- so a token appearing in a
		// comment or a dispatch arm does not count as emitting it.
		emitSrc, _, emitErr := loadSource(root, im, "crypto")
		if emitErr != nil {
			emitSrc = src // a read failure must not silently skip the check
		}
		for _, t := range emittedTypes(emitSrc) {
			if !contains(s.messageTypes, t) {
				fail("%-7s emits inner type %q, which no spec document lists", im.name, t)
				bad++
			}
		}

		// E. every close reason §8 defines as sent must be named in the source.
		//
		// D22: §8 defined `rekey-failed`, which no port emitted and which
		// contradicted security.md §6; decision #23 calls a defined-but-unemitted
		// reason exactly the drift to stop. Like A and C this proves presence, not
		// use: the quoted token could sit in a comment. It is the spec -> code half
		// only, because §8 is not exhaustive and a receiver must accept any reason.
		for _, r := range s.closeReasons {
			if !strings.Contains(src, `"`+r+`"`) && !strings.Contains(src, `'`+r+`'`) {
				fail("%-7s never names close reason %q, which protocol.md §8 defines", im.name, r)
				bad++
			}
		}

		if bad == 0 {
			fmt.Printf("PASS  %-7s agrees with the spec (%d files, %d tunables)\n",
				im.name, n, len(implTunables))
		}
	}

	if present == 0 {
		fmt.Fprintln(os.Stderr, "FAIL: no implementation source found at all — wrong working directory?")
		os.Exit(1)
	}

	fmt.Println()
	if failures > 0 {
		fmt.Fprintf(os.Stderr, "%d spec/source disagreement(s)\n", failures)
		os.Exit(1)
	}
	fmt.Printf("every implementation present (%d) agrees with the pinned spec\n", present)
}

// ---------------------------------------------------------------------------
// spec extraction
// ---------------------------------------------------------------------------

type literal struct {
	what       string
	value      string
	normalized bool // compare with separators stripped and lowercased
}

type specPins struct {
	literals     []literal
	tunables     []string
	messageTypes []string
	closeReasons []string // §8's defined reasons a sender emits on a bye
}

// mustFind runs re against text and returns capture group 1, exiting non-zero if
// there is no match. Every extraction goes through this: a spec reword that
// breaks a pattern must fail loudly, never silently stop checking.
func mustFind(what, text string, re *regexp.Regexp) string {
	m := re.FindStringSubmatch(text)
	if m == nil {
		fmt.Fprintf(os.Stderr,
			"FAIL: cannot extract %s from the spec — the wording changed and this\n"+
				"      parser stopped checking it. Fix the pattern in specsrc, do not\n"+
				"      leave it silently matching nothing.\n", what)
		os.Exit(1)
	}
	return m[1]
}

func extractSpec(protocol, security string) specPins {
	var s specPins

	add := func(what, value string) {
		s.literals = append(s.literals, literal{what: what, value: value})
	}
	addNorm := func(what, value string) {
		s.literals = append(s.literals, literal{what: what, value: value, normalized: true})
	}

	// protocol.md §0 table.
	add("handshake frame cap",
		mustFind("handshake frame cap", protocol,
			regexp.MustCompile(`(?m)^\| Handshake frame max \| (\d+) bytes`)))
	add("transport frame cap",
		mustFind("transport frame cap", protocol,
			regexp.MustCompile(`(?m)^\| Transport frame max \| (\d+) bytes`)))

	// Two of §0's four splitting bounds are pinned here and two deliberately are
	// not. 24000 and 16777216 are distinctive enough that finding them in a tree
	// means something. A substring search for the other three -- 1024, 256 and 30000 --
	// is satisfied by any buffer size, port number or timeout already in the
	// source, so pinning them here would assert nothing while reading as
	// coverage. All four are pinned behaviourally by interop/check-chunk-<impl>.sh,
	// which splits a known payload and compares the segment boundaries, and by the
	// negative cases in corpus/messages.json, which drive n past 1024. That is the
	// same portfolio argument as the frame cap above.
	add("chunk segment max",
		mustFind("chunk segment max", protocol,
			regexp.MustCompile(`(?m)^\| Chunk segment max \| (\d+) bytes`)))
	add("reassembly buffer max",
		mustFind("reassembly buffer max", protocol,
			regexp.MustCompile(`(?m)^\| Reassembly buffer max \| (\d+) bytes`)))

	ttl := mustFind("ttl default/range", protocol,
		regexp.MustCompile(`(?m)^\| `+"`ttl`"+` default \| (\d+; range \d+–\d+)`))
	ttlParts := regexp.MustCompile(`(\d+); range (\d+)–(\d+)`).FindStringSubmatch(ttl)
	add("ttl default", ttlParts[1])
	add("ttl maximum", ttlParts[3])

	// protocol.md §0 operational-tunables prose.
	addNorm("latency EWMA alpha",
		mustFind("EWMA alpha", protocol,
			regexp.MustCompile(`latency EWMA \*\*α = ([0-9.]+)\*\*`)))
	add("dedup window",
		mustFind("dedup window", protocol,
			regexp.MustCompile(`dedup window \*\*(\d+)\*\*`)))

	// security.md §5 protocol name, and §8 key-log line prefixes.
	add("BMX protocol name",
		mustFind("protocol name", security,
			regexp.MustCompile(`SHA-256\("([A-Za-z0-9_]+)"\)`)))
	// Key-log line format, checked as COMPONENTS rather than as the concatenated
	// prefix. PHP and Elixir build the line from a template
	// (sprintf("BMX3_%s_TRAFFIC_%d", ...) / "BMX3_#{dir}_TRAFFIC_#{epoch}") and
	// pass the direction separately, so demanding the joined literal failed them
	// for writing correct code in a different shape -- and "passed" PHP's I2R half
	// only because the joined form appears in a comment there. A check that
	// dictates code shape is a check that will be worked around.
	klog := mustFind("key-log line format", security,
		regexp.MustCompile(`(BMX3_I2R_TRAFFIC_<epoch>[^\n]*)`))
	for _, part := range []struct{ what, value string }{
		{"key-log record prefix", "BMX3_"},
		{"key-log record infix", "_TRAFFIC_"},
		{"key-log initiator→responder direction", "I2R"},
		{"key-log responder→initiator direction", "R2I"},
	} {
		// Each component must genuinely come from the spec line, so a reworded
		// format cannot leave this loop asserting invented strings.
		if part.value != "R2I" && !strings.Contains(klog, part.value) {
			fmt.Fprintf(os.Stderr,
				"FAIL: key-log component %q is not in the spec's format line (%q)\n",
				part.value, klog)
			os.Exit(1)
		}
		add(part.what, part.value)
	}

	// security.md §11 primitive table. Normalized, because every language spells
	// these differently (MLDSA65PrivateKey / ml_dsa_65 / :mldsa65 / MLDSA65).
	prim := regexp.MustCompile(`(?m)^\| (?:Node identity signature|Root signature|Ephemeral KEM|Ephemeral DH|AEAD) \| \*{0,2}([A-Za-z0-9-]+)`)
	pm := prim.FindAllStringSubmatch(security, -1)
	if len(pm) < 5 {
		fmt.Fprintf(os.Stderr, "FAIL: extracted only %d of the 5 pinned primitives from security.md §11\n", len(pm))
		os.Exit(1)
	}
	for _, m := range pm {
		addNorm("primitive "+m[1], m[1])
	}

	// Tunables: every BONEMESH_* the spec documents.
	tun := regexp.MustCompile("BONEMESH_[A-Z0-9_]+")
	seen := map[string]bool{}
	for _, name := range append(tun.FindAllString(protocol, -1), tun.FindAllString(security, -1)...) {
		// protocol.md abbreviates the retry/rekey families as
		// BONEMESH_RETRY_BASE_MS/_CAP_MS/_MAX_MS; expand the suffix-only forms.
		if !seen[name] {
			seen[name] = true
			s.tunables = append(s.tunables, name)
		}
	}
	for _, fam := range []struct {
		prefix   string
		suffixes []string
	}{
		{"BONEMESH_RETRY", []string{"_BASE_MS", "_CAP_MS", "_MAX_MS"}},
		{"BONEMESH_REKEY", []string{"_MS", "_FRAMES", "_TIMEOUT_MS"}},
	} {
		for _, suf := range fam.suffixes {
			n := fam.prefix + suf
			if !seen[n] {
				seen[n] = true
				s.tunables = append(s.tunables, n)
			}
		}
	}
	sort.Strings(s.tunables)
	if len(s.tunables) < 9 {
		fmt.Fprintf(os.Stderr, "FAIL: extracted only %d tunables from the spec, expected at least 9\n", len(s.tunables))
		os.Exit(1)
	}

	// Appendix A message-type table. Cells can hold more than one token
	// ("`probe` / `echo`"), so every backticked token in the column counts.
	appendix := protocol[strings.Index(protocol, "## Appendix A"):]
	if i := strings.Index(appendix, "## Appendix B"); i > 0 {
		appendix = appendix[:i]
	}
	row := regexp.MustCompile("(?m)^\\| (?:handshake|transport) \\| ([^|]+) \\|")
	tok := regexp.MustCompile("`([a-z0-9]+)`")
	for _, m := range row.FindAllStringSubmatch(appendix, -1) {
		for _, t := range tok.FindAllStringSubmatch(m[1], -1) {
			if !contains(s.messageTypes, t[1]) {
				s.messageTypes = append(s.messageTypes, t[1])
			}
		}
	}
	sort.Strings(s.messageTypes)
	if len(s.messageTypes) < 10 {
		fmt.Fprintf(os.Stderr,
			"FAIL: extracted only %d message types from Appendix A (%v), expected at least 10\n",
			len(s.messageTypes), s.messageTypes)
		os.Exit(1)
	}

	// protocol.md §8's defined close reasons: the ones a conforming sender puts on
	// a bye. The sentence ends its list of SENT reasons at "plus", after which it
	// names `unsupported-version`, which the same sentence says is logged rather
	// than sent; so only the tokens before "plus" are reasons an implementation
	// must emit. A backticked token with a dot in it (`security.md`) is a
	// reference, not a reason, and the token pattern does not match it.
	reasons := mustFind("§8 defined close reasons", protocol,
		regexp.MustCompile("(?s)The \\*\\*defined\\*\\* close reasons on the `bye` control \\(§4\\.2\\) are (.*?)\\bplus\\b"))
	for _, m := range regexp.MustCompile("`([a-z]+(?:-[a-z]+)*)`").FindAllStringSubmatch(reasons, -1) {
		if !contains(s.closeReasons, m[1]) {
			s.closeReasons = append(s.closeReasons, m[1])
		}
	}
	if len(s.closeReasons) == 0 {
		fmt.Fprintf(os.Stderr, "FAIL: extracted no close reasons from protocol.md §8 (%q)\n", reasons)
		os.Exit(1)
	}
	return s
}

// universalFieldClaims returns, for each sentence of protocol.md that states what
// EVERY inner plaintext object has, the backticked tokens in it. That is the shape
// of D24's claim ("the inner plaintext object always has a `type` and a `mid`"),
// which stood from 3.0.0 to 3.3.1 although three link-local types carry no mid.
// Paragraphs are joined before splitting into sentences, so a claim wrapped across
// lines is still one sentence.
func universalFieldClaims(protocol string) [][]string {
	var out [][]string
	claim := regexp.MustCompile(`(?i)\binner plaintext object\b.*\bhas\b`)
	tok := regexp.MustCompile("`([a-z]+)`")
	for _, para := range regexp.MustCompile(`\n\s*\n`).Split(protocol, -1) {
		joined := strings.Join(strings.Fields(para), " ")
		for _, sentence := range regexp.MustCompile(`[.:;](?:\s|$)`).Split(joined, -1) {
			if !claim.MatchString(sentence) {
				continue
			}
			var fields []string
			for _, m := range tok.FindAllStringSubmatch(sentence, -1) {
				fields = append(fields, m[1])
			}
			out = append(out, fields)
		}
	}
	return out
}

// corpusSchemas returns the distinct "schema" values in messages.json, read as
// text so this tool needs no JSON dependency and no shared struct with the
// conformance packages.
func corpusSchemas(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`"schema"\s*:\s*"([a-z0-9]+)"`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		if !contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no schema names found in %s", path)
	}
	sort.Strings(out)
	return out, nil
}

// ---------------------------------------------------------------------------
// source loading
// ---------------------------------------------------------------------------

// closeDigitSeparators removes an underscore that sits between two digits, so
// 16_777_216 reads as 16777216 while MAX_SEGMENT_BYTES is left alone.
func closeDigitSeparators(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	for i := 0; i < len(src); i++ {
		if src[i] == '_' && i > 0 && i+1 < len(src) &&
			src[i-1] >= '0' && src[i-1] <= '9' && src[i+1] >= '0' && src[i+1] <= '9' {
			continue
		}
		b.WriteByte(src[i])
	}
	return b.String()
}

// emittedTypes finds the inner `type` values an implementation constructs.
//
// Deliberately narrow: it matches the shapes used to ASSIGN a type when building a
// message, not every occurrence of a token. A type named in a switch arm, a comment
// or a test fixture is reading or describing, not emitting, and flagging those would
// make the check noise rather than a gate.
//
// Six patterns for seven languages, because Go and Rust share one. Like the
// per-language source roots, they are duplicated here on purpose rather than derived:
// the duplication is what makes this an independent check.
func emittedTypes(src string) []string {
	pats := []*regexp.Regexp{
		regexp.MustCompile(`"type"\s*:\s*"([a-z0-9]+)"`),         // Go, Rust, JS object literals
		regexp.MustCompile(`'type'\s*=>\s*'([a-z0-9]+)'`),        // PHP
		regexp.MustCompile(`"type"\s*=>\s*"([a-z0-9]+)"`),        // Elixir
		regexp.MustCompile(`\.put\("type",\s*"([a-z0-9]+)"\)`), // Java
		regexp.MustCompile(`"type":\s*"([a-z0-9]+)"`),             // Python dict literals
		regexp.MustCompile(`type:\s*'([a-z0-9]+)'`),               // JS shorthand
	}
	seen := map[string]bool{}
	var out []string
	for _, re := range pats {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	return out
}

// loadSource concatenates an implementation's source. skipBase, when non-empty,
// additionally drops any file whose base name contains one of its entries -- used by
// the emitted-type check to leave the crypto modules out, and by nothing else.
func loadSource(root string, im impl, skipBase ...string) (string, int, error) {
	var b strings.Builder
	files := 0
	for _, r := range im.roots {
		p := filepath.Join(root, r)
		err := filepath.Walk(p, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil // a missing root just contributes nothing
			}
			if info.IsDir() {
				return nil
			}
			if !sourceExt[filepath.Ext(path)] {
				return nil
			}
			// Match exclusions against the path RELATIVE TO THE REPOSITORY ROOT,
			// never the absolute path. Testing the absolute path means any ancestor
			// directory that happens to be named build/, target/, vendor/ and so on
			// poisons the entire tree -- and Bitbucket Pipelines clones into
			// /opt/atlassian/pipelines/agent/build, so "/build/" matched every file
			// in the repository and tier 3 found no source at all. It failed loudly
			// rather than passing vacuously only because of the "no implementation
			// source found" guard below.
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return nil
			}
			rel = "/" + filepath.ToSlash(rel)
			for _, s := range skipBase {
				if strings.Contains(strings.ToLower(filepath.Base(rel)), s) {
					return nil
				}
			}
			for _, s := range im.skip {
				if strings.Contains(rel, s) {
					return nil
				}
			}
			// Never let a vendored or generated tree satisfy a check.
			if strings.Contains(rel, "/vendor/") || strings.Contains(rel, "/node_modules/") ||
				strings.Contains(rel, "/target/") || strings.Contains(rel, "/build/") ||
				strings.Contains(rel, "/_build/") || strings.Contains(rel, "__pycache__") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			b.Write(raw)
			b.WriteByte('\n')
			files++
			return nil
		})
		if err != nil {
			return "", 0, err
		}
	}
	return b.String(), files, nil
}

func tunableNames(src string) []string {
	re := regexp.MustCompile("BONEMESH_[A-Z0-9_]+")
	var out []string
	for _, n := range re.FindAllString(src, -1) {
		if !contains(out, n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// normalize lowercases and drops every non-alphanumeric character, so one spec
// spelling ("ML-DSA-65") matches every language's ("MLDSA65PrivateKey",
// "ml_dsa_65", ":mldsa65").
func normalize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func mustRead(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return string(raw)
}

// repoRoot walks up from the working directory looking for the tree that holds
// both spec/ and interop/, so the tool can be run from anywhere.
func repoRoot() (string, error) {
	d, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if st, err := os.Stat(filepath.Join(d, "spec", "protocol.md")); err == nil && !st.IsDir() {
			if _, err := os.Stat(filepath.Join(d, "interop")); err == nil {
				return d, nil
			}
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", fmt.Errorf("no repository root (a dir with spec/protocol.md and interop/) above the working directory")
		}
		d = parent
	}
}

// emittedFieldMap returns corpus/emitted.json's field allowlist, keyed by type.
func emittedFieldMap(path string) (map[string][]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Types map[string][]string `json:"types"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Types) == 0 {
		return nil, fmt.Errorf("declares no types")
	}
	return doc.Types, nil
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// emittedTypeList returns the inner types corpus/emitted.json declares fields for.
// Read as data, like every other corpus artifact, so the allowlist and the spec
// stay two independent statements that must agree rather than one derived from
// the other.
func emittedTypeList(path string) ([]string, error) {
	types, err := emittedFieldMap(path)
	if err != nil {
		return nil, err
	}
	return sortedKeys(types), nil
}
