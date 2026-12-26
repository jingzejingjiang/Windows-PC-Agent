// Read-only filter for an already opened file. No paths, network or shell.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"unicode/utf8"
)

func unusual(line []byte) bool {
	for _, c := range []byte("\r\v\f\x1c\x1d\x1e") {
		if bytes.IndexByte(line, c) >= 0 {
			return true
		}
	}
	return bytes.Contains(line, []byte("\u0085")) ||
		bytes.Contains(line, []byte("\u2028")) || bytes.Contains(line, []byte("\u2029"))
}

func render(src io.Reader, dst io.Writer, first, last, limit int) error {
	r := bufio.NewReaderSize(src, 128*1024)
	var out bytes.Buffer
	total, length := 0, 0
	add := func(b []byte) {
		n := utf8.RuneCount(b)
		if length+n <= limit {
			out.Write(b)
		} else if length < limit {
			for i := length; i < limit; i++ {
				_, width := utf8.DecodeRune(b)
				out.Write(b[:width])
				b = b[width:]
			}
		}
		length += n
	}
	for {
		raw, err := r.ReadSlice('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if len(raw) != 0 {
			line := bytes.TrimSuffix(raw, []byte("\n"))
			if len(line) < len(raw) {
				line = bytes.TrimSuffix(line, []byte("\r"))
			}
			// Defer unusual Python splitlines delimiters, long lines and
			// damaged UTF-8 to the reference implementation.
			if unusual(line) {
				return fmt.Errorf("reference decoder required")
			}
			total++
			if total >= first && (last == 0 || total <= last) {
				if !utf8.Valid(line) {
					return fmt.Errorf("reference decoder required")
				}
				if total > first {
					add([]byte("\n"))
				}
				add(strconv.AppendInt(nil, int64(total), 10))
				add([]byte(": "))
				add(line)
			}
		}
		if err == io.EOF {
			break
		}
	}
	if last == 0 || last > total {
		last = total
	}
	if first > last {
		_, err := fmt.Fprintf(dst, "(empty range %d-%d of %d lines)", first, last, total)
		return err
	}
	if length > limit {
		fmt.Fprintf(&out, "\n... [truncated %d chars]", length-limit)
	}
	fmt.Fprintf(&out, "\n[lines %d-%d of %d]", first, last, total)
	_, err := out.WriteTo(dst)
	return err
}

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	first, e1 := strconv.Atoi(os.Args[1])
	last, e2 := strconv.Atoi(os.Args[2])
	limit, e3 := strconv.Atoi(os.Args[3])
	if e1 != nil || e2 != nil || e3 != nil || first < 1 || limit < 1 || limit > 1000000 {
		os.Exit(2)
	}
	if render(os.Stdin, os.Stdout, first, last, limit) != nil {
		os.Exit(1)
	}
}
