package piidetect

import (
	"context"
	"errors"
	"io"
	"unicode/utf8"
)

// ErrValueAcrossWindow is reported by RedactStream and RedactStreamWith when
// a value was found reaching back across a window edge into bytes already
// written, and those bytes had not been masked: the start of the value went
// out in the clear. It takes a value, or the text its recognizers read around
// it, longer than StreamReach; see RedactStream. Match it with errors.Is.
var ErrValueAcrossWindow = errors.New("piidetect: a value reached back across a stream window edge; its start was written unmasked")

// StreamReach is how far a stream window reaches past its edges: each window
// rereads up to StreamReach bytes already written, so the labels and context
// before a value are read, and holds back the last StreamReach bytes it read
// for the next window, so a value near its end is read whole. A value is
// masked in a stream exactly as Redact masks it in the whole text when it and
// the text its recognizers read around it fit within StreamReach bytes; every
// built-in recognizer fits with room to spare.
const StreamReach = 4 << 10

// streamChunk is how many new bytes a stream window reads at most, besides
// the StreamReach before and after them.
const streamChunk = 64 << 10

// maxStreamErrs bounds the distinct failures a stream keeps for its error.
const maxStreamErrs = 16

// RedactStream is Redact for input too large to hold: it reads src to the
// end, writes it to dst with every span the Chain finds replaced by its
// [TYPE] placeholder, and holds no more than about 72 KiB of it at once.
//
// It reads src in windows that overlap by StreamReach bytes on each side, runs
// the chain on each window, and writes a window's bytes only up to a point no
// span crosses, so a value that straddles a read or a window edge is masked
// once, whole. The output matches Redact's on the whole input when each value
// fits within StreamReach (see StreamReach); one that does not and is found
// only after its start was written is masked from the edge on and reported as
// ErrValueAcrossWindow.
//
// The error joins each distinct failure of the chain's Run over the windows
// (up to 16), ErrValueAcrossWindow, and a failure to read src or write dst.
// As for Redact, a non-nil error means a value may have been missed, so fail
// closed on one wherever a leak matters: discard what dst received. RedactStream
// stops at the first read or write error, or once ctx is done, without writing
// the window in hand; a Run error does not stop it, and every span found is
// still masked.
func (c *Chain) RedactStream(ctx context.Context, dst io.Writer, src io.Reader) error {
	return c.redactStream(ctx, dst, src, nil, streamChunk, StreamReach)
}

// RedactStreamWith is RedactStream with each merged span replaced by f(span,
// value) instead of [TYPE]; see MaskFunc. The span's offsets count bytes from
// the start of the stream, and a span reported with ErrValueAcrossWindow
// starts at the window edge, as does its value. A nil f is RedactStream.
func (c *Chain) RedactStreamWith(ctx context.Context, dst io.Writer, src io.Reader, f MaskFunc) error {
	return c.redactStream(ctx, dst, src, f, streamChunk, StreamReach)
}

// redactStream is RedactStream with the window sizes as arguments, so a test
// can make the windows small. The buffer holds, in order: up to reach bytes
// already written (context), then the bytes not yet written.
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
	base := 0       // stream offset of buf[0]
	done := 0       // buf[:done] is written
	var held []Span // what the last window masked in buf[:done], clipped to it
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
		spans, err := c.Run(ctx, text)
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		addErr(err)

		cut := len(text)
		if !eof {
			cut = streamCut(text, spans, done, len(text)-reach)
		}
		// Spans in buf[:done] were dealt with by an earlier window; one that
		// starts there and reaches past done is masked from done on.
		var apply []Span
		for _, sp := range spans {
			if sp.End <= done || sp.Start >= cut {
				continue
			}
			if sp.Start < done {
				if !covered(held, sp.Start, done) {
					addErr(ErrValueAcrossWindow)
				}
				sp.Start = done
			}
			sp.End = min(sp.End, cut)
			sp.Start -= done
			sp.End -= done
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

		// Keep up to reach bytes before cut as the next window's context, and
		// what was masked in them, in the next window's offsets.
		keep := max(cut-reach, 0)
		for _, sp := range apply {
			held = append(held, Span{Start: sp.Start + done, End: sp.End + done})
		}
		kept := held[:0]
		for _, sp := range held {
			if sp.End > keep {
				kept = append(kept, Span{Start: max(sp.Start-keep, 0), End: sp.End - keep})
			}
		}
		held = kept
		buf = buf[:copy(buf, buf[keep:])]
		base += keep
		done = cut - keep
	}
}

// streamCut returns where a window's writing stops: target, moved off any span
// that crosses it, and never at or before done, so each window writes
// something. A span that starts after done is left whole for the next window;
// one that starts at or before done is written now, to its end. spans are
// Run's: sorted and apart. target is below len(text).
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

// covered reports whether spans, sorted and apart, cover [from, to) whole.
func covered(spans []Span, from, to int) bool {
	for _, sp := range spans {
		if sp.Start > from {
			break
		}
		if sp.End > from {
			from = sp.End
		}
	}
	return from >= to
}
