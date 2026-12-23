package ptrace

import (
	"encoding/binary"

	"github.com/zxan/faultline/internal/proc"
	"github.com/zxan/faultline/internal/sys"
)

// Limits shared with the eBPF recorder.
const (
	maxIov  = 16 // iovec entries gathered per call (glibc's assert message uses 11)
	maxArgv = 16 // argv strings gathered per execve
	maxSock = 128
)

// capture copies the payloads a syscall's spec asks for at this phase.
func capture(mem proc.Mem, s *sys.Spec, args [6]uint64, ret int64, exit bool, max int) ([2]sys.Payload, bool) {
	var out [2]sys.Payload
	any := false
	for i, c := range s.Caps {
		if c.Kind == sys.CapNone || c.Exit != exit {
			continue
		}
		if exit && sys.IsError(ret) {
			continue // the kernel wrote nothing
		}
		ptr := args[c.Arg]
		if ptr == 0 {
			continue
		}
		any = true
		out[i] = read(mem, c, ptr, args, ret, max)
	}
	return out, any
}

func read(mem proc.Mem, c sys.Capture, ptr uint64, args [6]uint64, ret int64, max int) sys.Payload {
	length := func() int64 {
		if c.Len == sys.LenRet {
			return ret
		}
		return int64(args[c.Len])
	}
	switch c.Kind {
	case sys.CapStr:
		s, trunc, err := proc.CString(mem, ptr, max)
		return sys.Payload{Data: s, Trunc: trunc, Fault: err != nil}
	case sys.CapFixed:
		b := make([]byte, c.Fixed)
		_, err := mem.ReadAt(b, int64(ptr))
		return sys.Payload{Data: b, Fault: err != nil}
	case sys.CapBuf:
		n := length()
		if n <= 0 {
			return sys.Payload{Data: []byte{}}
		}
		return bounded(mem, ptr, n, max)
	case sys.CapSock:
		n := int64(args[c.Len])
		if c.LenPtr {
			var l [4]byte
			if _, err := mem.ReadAt(l[:], int64(n)); err != nil || n == 0 {
				return sys.Payload{Fault: n != 0}
			}
			n = int64(binary.LittleEndian.Uint32(l[:]))
		}
		if n > maxSock {
			n = maxSock
		}
		return bounded(mem, ptr, n, maxSock)
	case sys.CapIov:
		count := int(args[c.Len])
		clamped := count > maxIov
		if clamped {
			count = maxIov
		}
		total := int64(-1)
		if c.Exit {
			total = ret // readv: only ret bytes were filled
		}
		raw := make([]byte, 16*count)
		if _, err := mem.ReadAt(raw, int64(ptr)); err != nil {
			return sys.Payload{Fault: true}
		}
		var p sys.Payload
		p.Data = []byte{}
		for i := 0; i < count; i++ {
			base := binary.LittleEndian.Uint64(raw[16*i:])
			n := int64(binary.LittleEndian.Uint64(raw[16*i+8:]))
			if total >= 0 && n > total {
				n = total
			}
			if total >= 0 {
				total -= n
			}
			room := max - len(p.Data)
			if n > int64(room) {
				n, p.Trunc = int64(room), true
			}
			if n <= 0 {
				continue
			}
			b := make([]byte, n)
			if _, err := mem.ReadAt(b, int64(base)); err != nil {
				p.Fault = true
				break
			}
			p.Data = append(p.Data, b...)
		}
		p.Trunc = p.Trunc || clamped
		return p
	case sys.CapArgv:
		raw := make([]byte, 8*maxArgv)
		got, _ := mem.ReadAt(raw, int64(ptr))
		var p sys.Payload
		for i := 0; i+8 <= got; i += 8 {
			sp := binary.LittleEndian.Uint64(raw[i:])
			if sp == 0 {
				return p
			}
			room := max - len(p.Data)
			if room <= 1 {
				p.Trunc = true
				return p
			}
			s, trunc, err := proc.CString(mem, sp, room-1)
			if err != nil {
				p.Fault = true
				return p
			}
			p.Data = append(append(p.Data, s...), 0)
			if trunc {
				p.Trunc = true
				return p
			}
		}
		p.Trunc = got == len(raw) // more than maxArgv entries
		return p
	}
	return sys.Payload{}
}

func bounded(mem proc.Mem, ptr uint64, n int64, max int) sys.Payload {
	p := sys.Payload{}
	if n > int64(max) {
		n, p.Trunc = int64(max), true
	}
	b := make([]byte, n)
	got, err := mem.ReadAt(b, int64(ptr))
	p.Data = b[:got]
	p.Fault = err != nil && got == 0
	return p
}
