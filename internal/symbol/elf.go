// Package symbol turns code addresses into names: ELF symbol tables, DWARF
// line tables and inline chains, separate debug files, and Fedora-style
// MiniDebugInfo. It also hands the unwinder the CFI sections it needs.
package symbol

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/ianlancetaylor/demangle"
	"github.com/ulikunitz/xz"
)

// Section is raw section bytes plus the address they load at.
type Section struct {
	Addr uint64
	Data []byte
}

// Sym is one function symbol.
type Sym struct {
	Addr, Size uint64
	Name       string
}

// File is a parsed ELF object.
type File struct {
	Path    string
	BuildID string
	// CFI sections for the unwinder. EhFrameHdr may be empty.
	EhFrame, EhFrameHdr, DebugFrame Section

	ef    *elf.File
	close io.Closer
	loads []elf.Prog
	syms  []Sym

	dwOnce  sync.Once
	dw      *dwarf.Data
	dwPath  string
	cus     []cuRange
	dwFrame Section // .debug_frame from the separate debug file, if any
	lineMu  sync.Mutex
	lines   map[dwarf.Offset]*cuLines
}

// Open parses an ELF file on disk.
func Open(path string) (*File, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	f, err := newFile(path, fh)
	if err != nil {
		fh.Close()
		return nil, err
	}
	f.close = fh
	return f, nil
}

// OpenBytes parses an in-memory ELF image (the vDSO).
func OpenBytes(name string, b []byte) (*File, error) {
	return newFile(name, bytes.NewReader(b))
}

func newFile(path string, r io.ReaderAt) (*File, error) {
	ef, err := elf.NewFile(r)
	if err != nil {
		return nil, err
	}
	if ef.Machine != elf.EM_X86_64 {
		return nil, errors.New("symbol: not an x86-64 ELF file")
	}
	f := &File{Path: path, ef: ef}
	for _, p := range ef.Progs {
		if p.Type == elf.PT_LOAD {
			f.loads = append(f.loads, *p)
		}
	}
	f.BuildID = buildID(ef)
	f.EhFrame = section(ef, ".eh_frame")
	f.EhFrameHdr = section(ef, ".eh_frame_hdr")
	f.DebugFrame = section(ef, ".debug_frame")
	f.syms = symbols(ef)
	return f, nil
}

// Close releases the underlying file.
func (f *File) Close() error {
	if f.close != nil {
		return f.close.Close()
	}
	return nil
}

func section(ef *elf.File, name string) Section {
	s := ef.Section(name)
	if s == nil || s.Type == elf.SHT_NOBITS {
		return Section{}
	}
	b, err := s.Data()
	if err != nil {
		return Section{}
	}
	return Section{Addr: s.Addr, Data: b}
}

func buildID(ef *elf.File) string {
	for _, s := range ef.Sections {
		if s.Type != elf.SHT_NOTE {
			continue
		}
		b, err := s.Data()
		if err != nil {
			continue
		}
		for len(b) >= 12 {
			nsz, dsz, typ := ef.ByteOrder.Uint32(b), ef.ByteOrder.Uint32(b[4:]), ef.ByteOrder.Uint32(b[8:])
			name := (nsz + 3) &^ 3
			desc := (dsz + 3) &^ 3
			if 12+uint64(name)+uint64(desc) > uint64(len(b)) {
				break
			}
			if typ == 3 && nsz == 4 && string(b[12:15]) == "GNU" { // NT_GNU_BUILD_ID
				return hex.EncodeToString(b[12+name : 12+name+dsz])
			}
			b = b[12+name+desc:]
		}
	}
	return ""
}

func symbols(ef *elf.File) []Sym {
	var all []elf.Symbol
	if s, err := ef.Symbols(); err == nil {
		all = append(all, s...)
	}
	if s, err := ef.DynamicSymbols(); err == nil {
		all = append(all, s...)
	}
	// MiniDebugInfo: an xz-compressed ELF holding the .symtab that was
	// stripped out of the main file (Fedora, RHEL).
	if sec := ef.Section(".gnu_debugdata"); sec != nil {
		if b, err := sec.Data(); err == nil {
			if xr, err := xz.NewReader(bytes.NewReader(b)); err == nil {
				if inner, err := io.ReadAll(xr); err == nil {
					if mf, err := elf.NewFile(bytes.NewReader(inner)); err == nil {
						if s, err := mf.Symbols(); err == nil {
							all = append(all, s...)
						}
					}
				}
			}
		}
	}
	seen := map[uint64]bool{}
	var out []Sym
	for _, s := range all {
		t := elf.ST_TYPE(s.Info)
		if (t != elf.STT_FUNC && t != elf.STT_GNU_IFUNC && t != elf.STT_NOTYPE) ||
			s.Value == 0 || s.Section == elf.SHN_UNDEF || s.Name == "" {
			continue
		}
		if t == elf.STT_NOTYPE && s.Size == 0 && strings.HasPrefix(s.Name, "$") {
			continue
		}
		if seen[s.Value] {
			continue
		}
		seen[s.Value] = true
		out = append(out, Sym{Addr: s.Value, Size: s.Size, Name: s.Name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

// Vaddr converts an offset in the file into the address it has in the ELF's
// own address space, which is what symbols, DWARF and CFI use.
func (f *File) Vaddr(off uint64) (uint64, bool) {
	for _, p := range f.loads {
		if off >= p.Off && off < p.Off+p.Filesz {
			return off - p.Off + p.Vaddr, true
		}
	}
	return 0, false
}

// Symbol finds the function containing vaddr.
func (f *File) Symbol(vaddr uint64) (Sym, bool) {
	i := sort.Search(len(f.syms), func(i int) bool { return f.syms[i].Addr > vaddr }) - 1
	if i < 0 {
		return Sym{}, false
	}
	s := f.syms[i]
	if s.Size > 0 && vaddr >= s.Addr+s.Size {
		return Sym{}, false
	}
	if s.Size == 0 && i+1 < len(f.syms) && vaddr >= f.syms[i+1].Addr {
		return Sym{}, false
	}
	return s, true
}

// Demangle makes C++ and Rust symbols readable, dropping parameter lists and
// the suffixes compilers give function clones (f.lto_priv.0, f.constprop.0,
// f.cold, f.isra.0, f.part.3): a reader wants the source function.
func Demangle(name string) string {
	name = demangle.Filter(name, demangle.NoParams, demangle.NoClones)
	for {
		i := strings.LastIndexByte(name, '.')
		if i <= 0 {
			return name
		}
		suffix := name[i+1:]
		if isDigits(suffix) {
			if j := strings.LastIndexByte(name[:i], '.'); j > 0 && cloneSuffix[name[j+1:i]] {
				name = name[:j]
				continue
			}
			return name
		}
		if !cloneSuffix[suffix] {
			return name
		}
		name = name[:i]
	}
}

var cloneSuffix = map[string]bool{"lto_priv": true, "constprop": true, "isra": true, "part": true,
	"cold": true, "localalias": true, "llvm": true, "specialized": true}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// debugFile locates separate debug information for f.
func (f *File) debugFile() string {
	exists := func(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }
	if id := f.BuildID; len(id) > 2 {
		cands := []string{"/usr/lib/debug/.build-id/" + id[:2] + "/" + id[2:] + ".debug"}
		cache := os.Getenv("DEBUGINFOD_CACHE_PATH")
		if cache == "" {
			if d, err := os.UserCacheDir(); err == nil {
				cache = filepath.Join(d, "debuginfod_client")
			}
		}
		if cache != "" {
			cands = append(cands, filepath.Join(cache, id, "debuginfo"))
		}
		for _, c := range cands {
			if exists(c) {
				return c
			}
		}
	}
	if s := f.ef.Section(".gnu_debuglink"); s != nil {
		if b, err := s.Data(); err == nil {
			if i := bytes.IndexByte(b, 0); i > 0 {
				name := string(b[:i])
				dir := filepath.Dir(f.Path)
				for _, c := range []string{filepath.Join(dir, name), filepath.Join(dir, ".debug", name),
					filepath.Join("/usr/lib/debug", dir, name)} {
					if c != f.Path && exists(c) {
						return c
					}
				}
			}
		}
	}
	return ""
}

// Cache shares parsed files between lookups.
type Cache struct {
	mu    sync.Mutex
	files map[string]*File
	errs  map[string]error
}

// NewCache returns an empty cache.
func NewCache() *Cache { return &Cache{files: map[string]*File{}, errs: map[string]error{}} }

// Open returns the parsed file for path, parsing it at most once.
func (c *Cache) Open(path string) (*File, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f, ok := c.files[path]; ok {
		return f, nil
	}
	if err, ok := c.errs[path]; ok {
		return nil, err
	}
	f, err := Open(path)
	if err != nil {
		c.errs[path] = err
		return nil, err
	}
	c.files[path] = f
	return f, nil
}

// Put registers an already-parsed file (e.g. the vDSO) under a name.
func (c *Cache) Put(name string, f *File) {
	c.mu.Lock()
	c.files[name] = f
	c.mu.Unlock()
}

// Close releases every cached file.
func (c *Cache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range c.files {
		f.Close()
	}
	c.files = map[string]*File{}
}

// SectionName returns the allocated section containing vaddr (".rodata").
func (f *File) SectionName(vaddr uint64) string {
	for _, s := range f.ef.Sections {
		if s.Flags&elf.SHF_ALLOC != 0 && vaddr >= s.Addr && vaddr < s.Addr+s.Size {
			return s.Name
		}
	}
	return ""
}
