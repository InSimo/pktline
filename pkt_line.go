package pktline

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	// MaxPacketLength is the maximum total (header+payload) length
	// encode-able within one packet using Git's pkt-line protocol.
	MaxPacketLength = 65516
)

type Pktline struct {
	r *bufio.Reader
	w *bufio.Writer
}

// NewPktline creates a new Pktline that reads from r and writes to w.
// Uses the default bufio buffer size.  For high-throughput use cases
// (e.g., streaming large binary packets), use NewPktlineSize with a
// larger buffer to reduce syscalls.
func NewPktline(r io.Reader, w io.Writer) *Pktline {
	return &Pktline{
		r: bufio.NewReader(r),
		w: bufio.NewWriter(w),
	}
}

// NewPktlineSize creates a new Pktline with the given buffer size for
// both reader and writer.  Use NewPktline for the default (64 KB).
func NewPktlineSize(r io.Reader, w io.Writer, bufSize int) *Pktline {
	return &Pktline{
		r: bufio.NewReaderSize(r, bufSize),
		w: bufio.NewWriterSize(w, bufSize),
	}
}

// ReadPacket reads a single packet entirely and returns the data encoded within
// it. Errors can occur in several cases, as described below.
//
//  1. If no data was present in the reader, and no more data could be read (the
//     pipe was closed, etc) than an io.EOF will be returned.
//  2. If there was some data to be read, but the pipe or reader was closed
//     before an entire packet (or header) could be ingested, an
//     io.ErrShortBuffer error will be returned.
//  3. If there was a valid header, but no body associated with the packet, an
//     "Invalid packet length." error will be returned.
//  4. If the data in the header could not be parsed as a hexadecimal length in
//     the Git Pktline format, the parse error will be returned.
//
// If none of the above cases fit the state of the data on the wire, the packet
// is returned along with a nil error.
func (p *Pktline) ReadPacket() ([]byte, error) {
	slice, _, err := p.ReadPacketWithLength()
	return slice, err
}

// ReadPacketWithLength is exactly like ReadPacket, but on success, it also
// returns the packet length header value.  This is useful to distinguish
// between flush and delim packets, which will return 0 and 1 respectively.  For
// data packets, the length will be four more than the number of bytes in the
// slice.
func (p *Pktline) ReadPacketWithLength() ([]byte, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
		return nil, 0, err
	}

	// Fast path for flush-pkt and delim-pkt (most common special packets).
	switch string(hdr[:]) {
	case "0000":
		return nil, 0, nil
	case "0001":
		return nil, 1, nil
	}

	pktLen, err := strconv.ParseInt(string(hdr[:]), 16, 0)
	if err != nil {
		return nil, 0, err
	}
	length := int(pktLen)

	if length < 4 {
		return nil, length, errors.New("Invalid packet length.")
	}

	// Allocate exactly the right size and read in one call, avoiding
	// the overhead of ioutil.ReadAll + io.LimitReader.
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(p.r, payload); err != nil {
		return nil, length, fmt.Errorf("reading pkt-line payload: %w", err)
	}
	return payload, length, nil
}

// ReadPacketText follows identical semantics to the `ReadPacket()` function,
// but additionally removes the trailing `\n` LF from the end of the packet, if
// present.
func (p *Pktline) ReadPacketText() (string, error) {
	data, err := p.ReadPacket()
	return strings.TrimSuffix(string(data), "\n"), err
}

// ReadPacketTextWithLength follows identical semantics to the
// `ReadPacketWithLength()` function, but additionally removes the trailing `\n`
// LF from the end of the packet, if present.  The length field is not modified.
func (p *Pktline) ReadPacketTextWithLength() (string, int, error) {
	data, pktLen, err := p.ReadPacketWithLength()
	return strings.TrimSuffix(string(data), "\n"), pktLen, err
}

// ReadPacketList reads as many packets as possible using the `ReadPacketText`
// function before encountering a flush packet. It returns a slice of all the
// packets it read, or an error if one was encountered.
func (p *Pktline) ReadPacketList() ([]string, error) {
	var list []string
	for {
		data, pktLen, err := p.ReadPacketTextWithLength()
		if err != nil {
			return nil, err
		}

		if pktLen == 0 {
			break
		}

		list = append(list, data)
	}

	return list, nil
}

// WritePacket writes the given data in "data" to the underlying data stream
// using Git's `pkt-line` format.
//
// If the data was longer than MaxPacketLength, an error will be returned. If
// there was any error encountered while writing any component of the packet
// (hdr, payload), it will be returned.
//
// NB: WritePacket does _not_ flush the underlying buffered writer. See instead:
// `WriteFlush()`.
func (p *Pktline) WritePacket(data []byte) error {
	if len(data) > MaxPacketLength {
		return errors.New("Packet length exceeds maximal length")
	}

	if _, err := p.w.WriteString(fmt.Sprintf("%04x", len(data)+4)); err != nil {
		return err
	}

	if _, err := p.w.Write(data); err != nil {
		return err
	}

	return nil
}

// WriteDelim writes the separating "delim" packet ("0001").
//
// Unlike WriteFlush, WriteDelim does NOT flush the underlying buffered
// writer.  Delim packets appear mid-message (between header and body
// sections), so the data should stay buffered until the message is
// complete and terminated by WriteFlush.
func (p *Pktline) WriteDelim() error {
	_, err := p.w.WriteString("0001")
	return err
}

// WriteFlush writes the terminating "flush" packet ("0000") and then flushes
// the underlying buffered writer to ensure data reaches the transport.
//
// If any error was encountered along the way, it will be returned immediately.
func (p *Pktline) WriteFlush() error {
	if _, err := p.w.WriteString("0000"); err != nil {
		return err
	}

	if err := p.w.Flush(); err != nil {
		return err
	}

	return nil
}

// WritePacketText follows the same semantics as `WritePacket`, but appends a
// trailing "\n" LF character to the end of the data.
func (p *Pktline) WritePacketText(data string) error {
	return p.WritePacket([]byte(data + "\n"))
}

// WritePacketList writes a slice of strings using the semantics of
// WritePacketText and then writes a terminating flush sequence afterwards.
//
// If any error was encountered, it will be returned immediately.
func (p *Pktline) WritePacketList(list []string) error {
	for _, i := range list {
		if err := p.WritePacketText(i); err != nil {
			return err
		}
	}

	return p.WriteFlush()
}
