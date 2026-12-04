package piidetect

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrNoSafeBoundary is reported by RedactStream and RedactStreamWith when
// part of the stream had no safe boundary to cut at (see RedactStream). That
// part is not written: one [REDACTED] stands for it. Match it with errors.Is.
var ErrNoSafeBoundary = errors.New("piidetect: stream had no safe boundary to cut at; that part was written as [REDACTED]")

// ErrWindowedDetector is reported by RedactStream and RedactStreamWith when
// the chain holds a detector other than a Regex and the stream is longer than
// one window: such a detector reads each window as a text of its own, so its
// spans may differ from those it finds in the whole text. Match it with
// errors.Is.
var ErrWindowedDetector = errors.New("piidetect: a detector other than the regex floor read the stream window by window; its spans may differ from Redact's")

// streamUnsafe is what RedactStream writes for a stretch it could not cut
// safely.
const streamUnsafe = "[REDACTED]"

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
// For the built-in recognizers that is a line break (LF or CRLF), unless the
// line before it, decoded as the normalized view reads it (escapes, look-alikes,
// and '+' both as given and as a space), ends in a label separator
// (- : = # >), horizontal space or carriage return after an MRN label ("MRN:",
// "Medical Record No. -", "MRN%3A", "MRN:+"), where the MRN may continue on
// the next line; or any of ! $ * < ? [ ] ^ ` { | } ~ and the ASCII control
// characters other than tab and carriage return. Nothing the regex
// floor reads crosses one except a bounded look back, which the next window
// rereads.
//
// The guarantee: with a chain of Regex detectors, wherever a safe boundary
// occurs at least every 64 KiB, the stream masks every span Redact masks on
// the whole text, and may mask more where a '+' could be a form-encoded
// space; when the input holds no '+', as given or JSON- or HTML-escaped, its
// output is exactly Redact's. (Redact reads every '+' as a space once a %XX
// escape or a '+' between letters or digits occurs anywhere in the text, a
// fact a window cannot know, so a window holding a '+' is read both ways.) A
// pattern rule that can hold one of the boundary bytes removes it from the
// set, and one that can match the empty string or any ASCII byte leaves none.
//
// A stretch with no safe boundary (64 KiB on one line with none of those
// bytes, say, or a run of backslashes longer than the reread context) is not
// written: one [REDACTED] stands for it, from the last safe boundary to the
// next, and the error includes ErrNoSafeBoundary. Nothing from such a stretch
// reaches dst, so a caller that ignores the error still leaks nothing there.
//
// A chain holding any detector other than a Regex, such as Presidio, gets
// ErrWindowedDetector from every stream longer than one window, because such
// a detector reads each window as a text of its own and nothing bounds what
// it would find in the whole.
//
// The error joins each distinct failure of the chain's Run over the windows
// (up to 16), ErrNoSafeBoundary, ErrWindowedDetector, and a failure to read
// src or write dst. As for Redact, a non-nil error means a value may have
// been missed, so fail closed on one wherever a leak matters. RedactStream
// stops at the first read or write error, or once ctx is done, without
// writing the window in hand; any other error does not stop it.
func (c *Chain) RedactStream(ctx context.Context, dst io.Writer, src io.Reader) error {
	return c.redactStream(ctx, dst, src, nil, streamChunk, streamReach)
}

// RedactStreamWith is RedactStream with each merged span replaced by f(span,
// value) instead of [TYPE]; see MaskFunc. The span's offsets count bytes from
// the start of the stream. A stretch with no safe boundary is still written
// as [REDACTED], without a call to f. A nil f is RedactStream.
func (c *Chain) RedactStreamWith(ctx context.Context, dst io.Writer, src io.Reader, f MaskFunc) error {
	return c.redactStream(ctx, dst, src, f, streamChunk, streamReach)
}

// redactStream is RedactStream with the window sizes as arguments, so a test
// can make the windows small. The buffer holds buf[:done], already written or
// standing under a [REDACTED], then the bytes still to write.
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
	write := func(s string) error {
		_, err := io.WriteString(dst, s)
		return err
	}

	buf := make([]byte, 0, reach+chunk+reach)
	base := 0       // stream offset of buf[0]
	done := 0       // buf[:done] is dealt with
	synced := true  // done is a safe boundary, or the start of the stream
	hidden := false // the last thing written is a [REDACTED]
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
		start := base == 0
		// The boundaries are judged by the recognizers the Run read with; a
		// pattern pack swapped in during the Run sends it round again.
		//
		// Where reading every '+' as a space changes how the window decodes,
		// it is read both ways and every span either finds is masked: whether
		// the whole stream reads '+' as a space turns on whether a %XX or a
		// '+' between letters or digits occurs anywhere in it, before this
		// window or after, and one of the two readings is that one.
		form := plusMatters(text)
		var spans []Span
		var bounds *syncBytes
		for try := 0; ; try++ {
			before := c.regexPacks()
			bounds = syncBytesOf(before)
			var err error
			spans, err = c.Run(ctx, text)
			addErr(err)
			if form && ctx.Err() == nil {
				more, err := c.Run(context.WithValue(ctx, formPlusKey{}, formPlusKey{}), text)
				addErr(err)
				spans = merge(append(spans, more...))
			}
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			if samePacks(before, c.regexPacks()) {
				break
			}
			if try == 2 {
				bounds = &syncBytes{others: bounds.others} // no boundary is known to be safe
				break
			}
		}
		if bounds.others && !(start && eof) {
			addErr(ErrWindowedDetector)
		}

		if synced && !start && !settled(text, done) {
			synced = false
		}
		if !synced {
			// From done on, up to a safe boundary with settled context
			// before it, is a stretch that cannot be read as the whole
			// stream reads it: one [REDACTED] stands for it.
			addErr(ErrNoSafeBoundary)
			if !hidden {
				if err := write(streamUnsafe); err != nil {
					return fail(err)
				}
				hidden = true
			}
			if s := bounds.first(text, done, start); s >= 0 {
				done, synced = s, true
			} else if eof {
				return errors.Join(errs...)
			} else {
				keep := len(text) - reach
				buf = buf[:copy(buf, buf[keep:])]
				base += keep
				done = 0
				continue
			}
		}

		cut := len(text)
		if !eof {
			cut = bounds.last(text, done, start)
			if cut <= done {
				// Nothing up to the end of this window can be cut safely:
				// the stretch from done goes under a [REDACTED].
				synced = false
				keep := len(text) - reach
				buf = buf[:copy(buf, buf[keep:])]
				base += keep
				done = 0
				continue
			}
		}
		// Spans in buf[:done] were dealt with by an earlier window, and none
		// crosses done or cut, both safe boundaries.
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
		if cut > done {
			if err := write(mask(text[done:cut], apply, g)); err != nil {
				return fail(err)
			}
			hidden = false
		}
		if eof {
			return errors.Join(errs...)
		}
		keep := max(cut-reach, 0)
		buf = buf[:copy(buf, buf[keep:])]
		base += keep
		done = cut - keep
	}
}

// formPlusKey, set in a Run's context, makes a Regex read every '+' as a
// space in the normalized view (normalizedViewForm). Only redactStream sets
// it; the key is unexported, so no caller can.
type formPlusKey struct{}

// plusMatters reports whether reading every '+' as a space changes how text
// decodes: only then can the two readings of a window differ. A '+' reaches
// the percent stage as given or from a JSON or HTML escape.
func plusMatters(text string) bool {
	if !strings.ContainsAny(text, `+\&`) {
		return false
	}
	view, _, ok := normalizedView(text)
	if !ok {
		view = text
	}
	form, _, ok := normalizedViewForm(text, true)
	if !ok {
		form = text
	}
	return view != form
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
	// others is set when a detector other than a Regex is in the chain.
	others bool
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
			s.others = true
			continue
		}
		for _, rec := range *p {
			if rec.cuts == nil {
				return &syncBytes{others: s.others}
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

// mrnHead matches what mrnRE reads before the line break it may cross — the
// label, then a separator, the horizontal space after which at() strips — at
// the end of a text. It is mrnRE's own pattern up to that separator.
var mrnHead = regexp.MustCompile(mrnRE.String()[:strings.Index(mrnRE.String(), `(?:[-:=#>]{1,2}`)] + `[-:=#>]{1,2}$`)

// mrnHeadByte reports whether a match of mrnRE ending in a label separator
// may hold c: the letters of its labels, '.', '_', quotes, horizontal space,
// the separators, and any byte of a non-ASCII character, which (?i) may fold
// onto a label's letter.
func mrnHeadByte(c byte) bool {
	return c >= utf8.RuneSelf || isAlpha(c) || strings.IndexByte("._#\"'\t -:=>", c) >= 0
}

// decodeBarrier reports whether no decoding sequence holds c, at any stage of
// normalizedView: a JSON escape holds only '\', '/', '"' and letters and
// digits, an HTML reference '&', '#', ';', letters and digits, a percent
// escape '%' and hex digits, and every other stage reads one character at a
// time ('+' as a space, a look-alike folded, both non-ASCII apart from '+').
// No sequence crosses such a byte, and a backslash run starts fresh after it,
// so text decodes from it on as it does as a whole.
func decodeBarrier(c byte) bool {
	return c < utf8.RuneSelf && !isAlnum(c) && strings.IndexByte(`\/"&#;%`, c) < 0
}

// tailViews returns text[b:q] as the normalized view reads it, both with '+'
// as given and with every '+' a space, where b is the last decodeBarrier at or
// before from, looked for at most 128 bytes back, or the start of the stream.
// whole says b is the start of the stream. ok is false when there is none.
func tailViews(text string, from, q int, start bool) (views [2]string, whole, ok bool) {
	b := -1
	for i := min(from, q-1); i >= 0 && i > from-128; i-- {
		if decodeBarrier(text[i]) {
			b = i
			break
		}
	}
	if b < 0 {
		if !start || from-128 >= 0 {
			return views, false, false
		}
		b = 0 // the start of the stream: nothing before it to decode with
	}
	for i, form := range [...]bool{false, true} {
		v, _, decoded := normalizedViewForm(text[b:q], form)
		if !decoded {
			v = text[b:q]
		}
		views[i] = v
	}
	return views, start && b == 0, true
}

// at reports whether text may be cut at p, before text[p]. start says text
// begins the stream, so nothing comes before it.
//
// A line break is one when the MRN pattern cannot hold it. mrnRE crosses one
// only as label, separator ([-:=#>]), horizontal space (\t or \p{Zs}), at
// most one carriage return, then the break, all as the normalized view reads
// them; the break itself is never inside an escape. So the line is decoded
// from a decodeBarrier before it, both ways for '+' (the whole text's reading
// is one of them), and judged on that: safe when the last character before
// the break is no separator, space or carriage return, or when no MRN label
// and separator end the line.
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
	if !s.mrn {
		return true
	}
	q := p // the line before the break ends at q
	if q > 0 && text[q-1] == '\r' {
		q--
	}
	if q == 0 {
		return start // nothing before the line, or nothing known
	}
	// The line's last character, as both readings decode it.
	if views, _, ok := tailViews(text, q-1, q, start); ok && endsPlain(views[0]) && endsPlain(views[1]) {
		return true
	}
	// A separator or space ends the line: look for the label before it.
	views, whole, ok := tailViews(text, q-256, q, start)
	if !ok {
		return false
	}
	return noMRNHead(views[0], q < p, whole) && noMRNHead(views[1], q < p, whole)
}

// endsPlain reports whether view's last character is none an MRN may cross a
// line break after: a separator, horizontal space or carriage return.
func endsPlain(view string) bool {
	if view == "" {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(view)
	if r < utf8.RuneSelf {
		return strings.IndexByte("\r\t -:=#>", byte(r)) < 0
	}
	return !unicode.Is(unicode.Zs, r)
}

// noMRNHead reports whether no match of mrnRE can run from view, the decoded
// line, across the break after it. cr says a carriage return stands before
// the break as given; mrnRE holds at most one. whole says view starts the
// stream.
func noMRNHead(view string, cr, whole bool) bool {
	isSpace := func(r rune) bool { return r == '\t' || unicode.Is(unicode.Zs, r) }
	line := view
	if strings.HasSuffix(line, "\r") {
		if cr {
			return true // two carriage returns: mrnRE holds one
		}
		line = line[:len(line)-1]
	}
	line = strings.TrimRightFunc(line, isSpace)
	if line == "" {
		return whole // spaces back to the start of the stream; else unsure
	}
	if strings.IndexByte("-:=#>", line[len(line)-1]) < 0 {
		return true
	}
	if mrnHead.MatchString(line) {
		return false
	}
	// A match starting before the view would hold every byte of it.
	for i := 0; i < len(line); i++ {
		if !mrnHeadByte(line[i]) {
			return true
		}
	}
	return whole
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

// first returns the first p at or after from that text may be read on from as
// the whole stream reads it: a safe boundary with settled context before it.
// It is -1 when there is none.
func (s *syncBytes) first(text string, from int, start bool) int {
	for p := from; p < len(text); p++ {
		if s.at(text, p, start) && (start || settled(text, p)) {
			return p
		}
	}
	return -1
}

// settled reports whether the window text, which does not begin the stream,
// reads as the whole stream does from viewLeftReach before p: its first byte
// other than a backslash, where a JSON escape's pairing is settled, is at
// least streamSettle bytes before that.
func settled(text string, p int) bool {
	first := 0
	for first < len(text) && text[first] == '\\' {
		first++
	}
	return first+streamSettle+viewLeftReach <= p
}
