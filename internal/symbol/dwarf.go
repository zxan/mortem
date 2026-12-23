package symbol

import (
	"debug/dwarf"
	"debug/elf"
	"path/filepath"
	"sort"
)

// Loc is one source-level frame. An address inside inlined code yields
// several: the inlined function first, then each function it was inlined into.
type Loc struct {
	Func   string
	File   string // full path as recorded by the compiler
	Line   int
	Inline bool // this function was inlined into the next Loc
}

type cuRange struct {
	lo, hi uint64
	off    dwarf.Offset
}

// lineRow is one row of a CU's line table. end marks a sequence end: the
// address after the last instruction of a contiguous code range.
type lineRow struct {
	addr uint64
	file string
	line int
	end  bool
}

type cuLines struct {
	rows  []lineRow
	files []*dwarf.LineFile
}

// HasDWARF reports whether line information is available (in the file or a
// separate debug file).
func (f *File) HasDWARF() bool {
	f.loadDWARF()
	return f.dw != nil
}

// DebugPath is where DWARF was found, if anywhere.
func (f *File) DebugPath() string {
	f.loadDWARF()
	return f.dwPath
}

func (f *File) loadDWARF() {
	f.dwOnce.Do(func() {
		if f.ef.Section(".debug_info") != nil {
			if d, err := f.ef.DWARF(); err == nil {
				f.dw, f.dwPath = d, f.Path
			}
		}
		if f.dw == nil {
			if p := f.debugFile(); p != "" {
				if df, err := elf.Open(p); err == nil {
					if id := buildID(df); id == "" || f.BuildID == "" || id == f.BuildID {
						if d, err := df.DWARF(); err == nil {
							f.dw, f.dwPath = d, p
						}
						// The debug file's full symbol table names static
						// functions the stripped binary lost.
						if extra := symbols(df); len(extra) > len(f.syms) {
							f.syms = extra
						}
						f.dwFrame = section(df, ".debug_frame")
					}
				}
			}
		}
		if f.dw == nil {
			return
		}
		r := f.dw.Reader()
		for {
			e, err := r.Next()
			if err != nil || e == nil {
				break
			}
			if e.Tag == dwarf.TagCompileUnit || e.Tag == dwarf.TagPartialUnit {
				if rs, err := f.dw.Ranges(e); err == nil {
					for _, rg := range rs {
						f.cus = append(f.cus, cuRange{rg[0], rg[1], e.Offset})
					}
				}
			}
			r.SkipChildren()
		}
		sort.Slice(f.cus, func(i, j int) bool { return f.cus[i].lo < f.cus[j].lo })
	})
}

// DebugFrame returns .debug_frame from the binary or its debug file.
func (f *File) DebugFrameSection() Section {
	if len(f.DebugFrame.Data) > 0 {
		return f.DebugFrame
	}
	f.loadDWARF()
	return f.dwFrame
}

func (f *File) findCU(pc uint64) (dwarf.Offset, bool) {
	i := sort.Search(len(f.cus), func(i int) bool { return f.cus[i].lo > pc })
	for j := i - 1; j >= 0 && j >= i-8; j-- { // ranges rarely overlap; look back a little
		if pc >= f.cus[j].lo && pc < f.cus[j].hi {
			return f.cus[j].off, true
		}
	}
	return 0, false
}

// Locate returns the source frames for vaddr, innermost first. It returns
// nil when there is no line information.
func (f *File) Locate(vaddr uint64) []Loc {
	f.loadDWARF()
	if f.dw == nil {
		return nil
	}
	off, ok := f.findCU(vaddr)
	if !ok {
		return nil
	}
	r := f.dw.Reader()
	r.Seek(off)
	cu, err := r.Next()
	if err != nil || cu == nil {
		return nil
	}
	cl := f.cuLines(cu)
	files := cl.files
	file, line, lineOK := cl.find(vaddr)

	// Walk the CU's DIE tree down the path of entries whose ranges contain
	// vaddr, collecting the subprogram and every inlined call on the way.
	var chain []*dwarf.Entry
	depth := 1
	for depth > 0 {
		e, err := r.Next()
		if err != nil || e == nil {
			break
		}
		if e.Tag == 0 {
			depth--
			continue
		}
		descend := e.Tag == dwarf.TagNamespace
		switch e.Tag {
		case dwarf.TagSubprogram, dwarf.TagInlinedSubroutine, dwarf.TagLexDwarfBlock,
			dwarf.TagTryDwarfBlock, dwarf.TagCatchDwarfBlock:
			if rs, err := f.dw.Ranges(e); err == nil {
				for _, rg := range rs {
					if vaddr >= rg[0] && vaddr < rg[1] {
						descend = true
						if e.Tag == dwarf.TagSubprogram || e.Tag == dwarf.TagInlinedSubroutine {
							chain = append(chain, e)
						}
						break
					}
				}
			}
		}
		if e.Children {
			if descend {
				depth++
			} else {
				r.SkipChildren()
			}
		}
	}

	if len(chain) == 0 {
		if !lineOK {
			return nil
		}
		return []Loc{{File: file, Line: line}}
	}
	locs := make([]Loc, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		locs = append(locs, Loc{Func: f.dieName(chain[i]), File: file, Line: line, Inline: i > 0})
		if i > 0 {
			// The rest of the chain sits at chain[i]'s call site.
			file, line = "", 0
			if cf, ok := chain[i].Val(dwarf.AttrCallFile).(int64); ok && cf >= 0 && int(cf) < len(files) && files[cf] != nil {
				file = files[cf].Name
			}
			if cl, ok := chain[i].Val(dwarf.AttrCallLine).(int64); ok {
				line = int(cl)
			}
		}
	}
	return locs
}

// cuLines reads and indexes a CU's line table. The stdlib's SeekPC assumes
// sequences are in address order, which C++ COMDAT sections break.
func (f *File) cuLines(cu *dwarf.Entry) *cuLines {
	f.lineMu.Lock()
	defer f.lineMu.Unlock()
	if cl, ok := f.lines[cu.Offset]; ok {
		return cl
	}
	cl := &cuLines{}
	if lr, err := f.dw.LineReader(cu); err == nil && lr != nil {
		var le dwarf.LineEntry
		for lr.Next(&le) == nil {
			r := lineRow{addr: le.Address, line: le.Line, end: le.EndSequence}
			if le.File != nil {
				r.file = le.File.Name
			}
			cl.rows = append(cl.rows, r)
		}
		cl.files = lr.Files()
		// At equal addresses a sequence end sorts first, so the start of the
		// next sequence is what a lookup lands on.
		sort.SliceStable(cl.rows, func(i, j int) bool {
			a, b := cl.rows[i], cl.rows[j]
			if a.addr != b.addr {
				return a.addr < b.addr
			}
			return a.end && !b.end
		})
	}
	if f.lines == nil {
		f.lines = map[dwarf.Offset]*cuLines{}
	}
	f.lines[cu.Offset] = cl
	return cl
}

func (cl *cuLines) find(pc uint64) (string, int, bool) {
	i := sort.Search(len(cl.rows), func(i int) bool { return cl.rows[i].addr > pc }) - 1
	if i < 0 || cl.rows[i].end {
		return "", 0, false
	}
	return cl.rows[i].file, cl.rows[i].line, true
}

// dieName resolves a function's name through abstract origins and
// specifications, preferring the demangled linkage name.
func (f *File) dieName(e *dwarf.Entry) string {
	for hops := 0; e != nil && hops < 4; hops++ {
		if ln, ok := e.Val(dwarf.AttrLinkageName).(string); ok {
			return Demangle(ln)
		}
		if n, ok := e.Val(dwarf.AttrName).(string); ok {
			return n
		}
		ref, ok := e.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset)
		if !ok {
			if ref, ok = e.Val(dwarf.AttrSpecification).(dwarf.Offset); !ok {
				return ""
			}
		}
		r := f.dw.Reader()
		r.Seek(ref)
		e, _ = r.Next()
	}
	return ""
}

// ShortPath trims a compiler-recorded source path for display.
func ShortPath(p string) string {
	if p == "" {
		return ""
	}
	dir, base := filepath.Split(p)
	parent := filepath.Base(filepath.Clean(dir))
	if parent == "." || parent == "/" || parent == "" {
		return base
	}
	return filepath.Join(parent, base)
}
