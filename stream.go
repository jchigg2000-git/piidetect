package piidetect

import (
	"context"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// ErrNoSafeBoundary is reported by RedactStream and RedactStreamWith when a
// window could not be cut at a safe boundary (see RedactStream), so a value
// near the cut, or one whose reading depends on text the window no longer
// holds, may have been missed or masked differently than Redact would. Match
// it with errors.Is, and fail closed on it as on any other error.
var ErrNoSafeBoundary = errors.New("piidetect: stream had no safe boundary to cut at; a value near the cut may have been missed")

// Stream window sizes: each window rereads up to streamReach bytes already
// written, as the context the recognizers read before a value, and reads at
// most streamChunk more.
const (
	streamReach = 4 << 10
	streamChunk = 64 << 10
)

// maxStreamErrs bounds the distinct failures a stream keeps for its error.
const maxStreamErrs = 16

// streamSettle is how far past the start of a window's buffer, beyond its
// first byte other than a backslash, the window's normalized view may differ
// from the whole stream's: a JSON escape is at most 12 bytes, an HTML
// reference 13, a value percent-encoded three deep 27. A window's view is
// read only from viewLeftReach before the first byte it writes, so that is
// held this far from the buffer's start.
const streamSettle = 64

// RedactStream is Redact for input too large to hold: it reads src to the
// end and writes it to dst with every span the Chain finds replaced by its
// [TYPE] placeholder, holding about 72 KiB of it at a time.
//
// It runs the chain on one window of the stream at a time and writes each
// window only up to a safe boundary: a byte no match of any of the chain's
// regex recognizers can hold, inside no JSON, HTML or percent escape, with
// enough text after it in the window for every check that reads past a value.
// For the built-in recognizers that is a line break, unless it follows a
// label separator (- : = # >) or horizontal space, where an MRN may continue
// onto the next line, or sits within 32 bytes after a backslash, '&', '%' or
// '+'; or any of ! $ * < ? [ ] ^ ` { | } ~ and the ASCII control characters
// other than tab and carriage return. Nothing the regex floor reads crosses
// such a byte except context it reads a bounded way back, which each window
// rereads, so when a safe boundary occurs at least every 64 KiB the output is
// exactly Redact's on the whole stream. A pattern rule that can hold one of
// those bytes removes it from the set, and one that can match the empty
// string, or holds every ASCII byte, leaves none.
//
// Where no safe boundary exists (64 KiB on one line with none of those bytes,
// say, or a run of backslashes longer than the reread context), the window is
// cut short of any span it found, every span found is still masked, and the
// error includes ErrNoSafeBoundary: a value there may be missed. Detectors
// other than a Regex, such as Presidio, read each window as a text of its
// own, so their spans may differ from what they find in the whole text.
//
// The error joins each distinct failure of the chain's Run over the windows
// (up to 16), ErrNoSafeBoundary, and a failure to read src or write dst. As
// for Redact, a non-nil error means a value may have been missed, so fail
// closed on one wherever a leak matters: discard what dst received.
// RedactStream stops at the first read or write error, or once ctx is done,
// without writing the window in hand; any other error does not stop it.
func (c *Chain) RedactStream(ctx context.Context, dst io.Writer, src io.Reader) error {
	return c.redactStream(ctx, dst, src, nil, streamChunk, streamReach)
}

// RedactStreamWith is RedactStream with each merged span replaced by f(span,
// value) instead of [TYPE]; see MaskFunc. The span's offsets count bytes from
// the start of the stream. A nil f is RedactStream.
func (c *Chain) RedactStreamWith(ctx context.Context, dst io.Writer, src io.Reader, f MaskFunc) error {
	return c.redactStream(ctx, dst, src, f, streamChunk, streamReach)
}

// redactStream is RedactStream with the window sizes as arguments, so a test
// can make the windows small. The buffer holds up to reach bytes already
// written, buf[:done], then the bytes not yet written.
func (c *Chain) redactStream(ctx context.Context, dst io.Writer, src io.Reader, f MaskFunc, chunk, reach int) error {
	var errs []error
	addErr := func(err error) {
		if err == nil {
			return
		}
		parts := []error{err}
		if j, ok := err.(interface{ Unwrap() []error }); ok {
			parts = j.Unwrap()
		}
		for _, e := range parts {
			if len(errs) >= maxStreamErrs {
				return
			}
			seen := false
			for _, old := range errs {
				if old.Error() == e.Error() {
					seen = true
					break
				}
			}
			if !seen {
				errs = append(errs, e)
			}
		}
	}
	fail := func(err error) error {
		addErr(err)
		return errors.Join(errs...)
	}

	buf := make([]byte, 0, reach+chunk+reach)
	base := 0      // stream offset of buf[0]
	done := 0      // buf[:done] is written
	synced := true // done is a safe boundary, or the start of the stream
	eof, empty := false, 0
	for {
		for len(buf) < cap(buf) && !eof {
			n, err := src.Read(buf[len(buf):cap(buf)])
			buf = buf[:len(buf)+n]
			switch {
			case err == io.EOF:
				eof = true
			case err != nil:
				return fail(err)
			case n == 0:
				if empty++; empty >= 100 {
					return fail(io.ErrNoProgress)
				}
			default:
				empty = 0
			}
		}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		// A copy, not a view of buf: a MaskFunc may keep the value it is given.
		text := string(buf)
		// The boundaries are judged by the recognizers the Run read with; a
		// pattern pack swapped in during the Run sends it round again.
		var spans []Span
		var bounds *syncBytes
		for try := 0; ; try++ {
			before := c.regexPacks()
			bounds = syncBytesOf(before)
			var err error
			spans, err = c.Run(ctx, text)
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			if samePacks(before, c.regexPacks()) {
				addErr(err)
				break
			}
			if try == 2 {
				addErr(err)
				bounds = &syncBytes{} // no boundary is known to be safe
				break
			}
		}

		start := base == 0
		exact := synced && (start || settled(text, done))
		cut, next := len(text), true
		if !eof {
			if s := bounds.last(text, done, start); s > done {
				cut = s
			} else {
				cut, next, exact = streamCut(text, spans, done, len(text)-reach), false, false
			}
		}
		if !exact {
			addErr(ErrNoSafeBoundary)
		}
		// Spans in buf[:done] were written by an earlier window. Away from a
		// safe boundary one may reach past done or cut: it is masked up to it.
		var apply []Span
		for _, sp := range spans {
			if sp.End <= done || sp.Start >= cut {
				continue
			}
			sp.Start = max(sp.Start, done) - done
			sp.End = min(sp.End, cut) - done
			apply = append(apply, sp)
		}
		g := f
		if f != nil {
			at := base + done
			g = func(sp Span, value string) string {
				sp.Start += at
				sp.End += at
				return f(sp, value)
			}
		}
		if _, err := io.WriteString(dst, mask(text[done:cut], apply, g)); err != nil {
			return fail(err)
		}
		if eof {
			return errors.Join(errs...)
		}
		keep := max(cut-reach, 0)
		buf = buf[:copy(buf, buf[keep:])]
		base += keep
		done = cut - keep
		synced = next
	}
}

// regexPacks returns, for each detector of the chain a Run reads with, the
// recognizer set of a Regex, or nil for a detector of another kind.
func (c *Chain) regexPacks() []*[]recognizer {
	if len(c.Detectors) == 0 {
		return []*[]recognizer{&builtins}
	}
	packs := make([]*[]recognizer, len(c.Detectors))
	for i, d := range c.Detectors {
		if rx, ok := d.(*Regex); ok {
			if packs[i] = rx.compiled.Load(); packs[i] == nil {
				packs[i] = &builtins
			}
		}
	}
	return packs
}

func samePacks(a, b []*[]recognizer) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// syncBytes are the bytes a stream may be cut at, for one set of recognizers.
type syncBytes struct {
	// any marks the bytes that are a safe boundary wherever they stand: a
	// cut byte of every recognizer (window.go) that no JSON, HTML or percent
	// escape holds.
	any [utf8.RuneSelf]bool
	// newline is set when a line break is a cut byte of every recognizer but
	// the built-in MRN, which crosses one after a label separator.
	newline bool
	// mrn is set when that MRN recognizer is among them.
	mrn bool
}

// syncBytesOf returns the boundaries of the recognizers in packs; a nil pack
// (a detector of another kind) adds none.
func syncBytesOf(packs []*[]recognizer) *syncBytes {
	s := &syncBytes{newline: true}
	for c := range s.any {
		s.any[c] = !isAlnum(byte(c)) && strings.IndexByte("\\&;%+#\"/'\t\r\n ", byte(c)) < 0
	}
	for _, p := range packs {
		if p == nil {
			continue
		}
		for _, rec := range *p {
			if rec.cuts == nil {
				return &syncBytes{}
			}
			for c := range s.any {
				s.any[c] = s.any[c] && rec.cuts[c]
			}
			switch {
			case rec.cuts['\n']:
			case rec.findRE == mrnRE:
				s.mrn = true
			default:
				s.newline = false
			}
		}
	}
	return s
}

// at reports whether text may be cut at p, before text[p]. A line break may
// be when the MRN pattern cannot hold it: mrnRE crosses one only straight
// after [-:=#>] and horizontal space or a carriage return, and the byte
// before it must read the same in the normalized view, which holds when no
// escape or '+' starts within 32 bytes before it. start says text begins
// the stream, so nothing comes before it.
func (s *syncBytes) at(text string, p int, start bool) bool {
	c := text[p]
	if c >= utf8.RuneSelf {
		return false
	}
	if s.any[c] {
		return true
	}
	if c != '\n' || !s.newline {
		return false
	}
	if !s.mrn || p == 0 && start {
		return true
	}
	lo := p - 32
	if lo < 0 {
		if !start {
			return false
		}
		lo = 0
	}
	prev := text[p-1]
	return prev < utf8.RuneSelf && strings.IndexByte("\r\t -:=#>", prev) < 0 &&
		!strings.ContainsAny(text[lo:p], "\\&%+")
}

// last returns the last p after done that text may be cut at with every check
// that reads past a value ending there still inside text: at least
// viewRightReach non-blank bytes and an emailPathEnd byte follow it before
// the last streamSettle bytes, whose normalized view may be cut short. It is
// -1 when there is none.
func (s *syncBytes) last(text string, done int, start bool) int {
	end := len(text) - streamSettle
	nonBlank, pathEnd := 0, false
	for p := end - 1; p > done; p-- {
		if nonBlank >= viewRightReach && pathEnd && s.at(text, p, start) {
			return p
		}
		if c := text[p]; c != ' ' && c != '\t' {
			nonBlank++
		}
		pathEnd = pathEnd || isEmailPathEnd(text[p])
	}
	return -1
}

// settled reports whether the window text, which does not begin the stream,
// reads as the whole stream does from viewLeftReach before done: its first
// byte other than a backslash, where a JSON escape's pairing is settled, is
// at least streamSettle bytes before that.
func settled(text string, done int) bool {
	first := 0
	for first < len(text) && text[first] == '\\' {
		first++
	}
	return first+streamSettle+viewLeftReach <= done
}

// streamCut returns where a window with no safe boundary stops writing:
// target, moved off any span that crosses it, and never at or before done,
// so each window writes something. A span that starts after done is left
// whole for the next window; one that starts at or before done is written
// now, to its end. spans are Run's: sorted and apart. target is below
// len(text).
func streamCut(text string, spans []Span, done, target int) int {
	target = max(target, done+1)
	for i := 1; i < utf8.UTFMax && target > done+1 && !utf8.RuneStart(text[target]); i++ {
		target-- // keep a character in one write where that is free
	}
	for _, sp := range spans {
		if sp.Start < target && target < sp.End {
			if sp.Start > done {
				return sp.Start
			}
			return sp.End
		}
	}
	return target
}
