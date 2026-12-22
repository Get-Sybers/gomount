package archive

// The decoder of PPMd variant I, revision 1, which zip calls method 98. It is
// a port of 7-Zip's Ppmd8.c and Ppmd8Dec.c (Igor Pavlov, public domain),
// after Dmitry Shkarin's PPMd var.I and Dmitry Subbotin's range coder (both
// public domain).
//
// The model lives in one block of memory whose size the archive names, and is
// thrown away or cut down when the block is full: which bytes come out
// depends on the allocator doing exactly what the packer's did, so it is kept
// as it is. References are offsets into the block, 0 for none.
//
//	context  count-1 (1), flags (1), then either
//	           sum of frequencies (2), its states (4), or
//	           its one state (6)
//	         and the next shorter context (4)
//	state    symbol (1), frequency (1), successor (4)
//	free     stamp (4), next (4), size in units (4)

import (
	"bufio"
	"encoding/binary"
	"io"

	"github.com/Get-Sybers/gopinfo/fileformat"
)

const (
	ppmdUnit      = 12
	ppmdState     = 6
	ppmdIndexes   = 38
	ppmdMaxFreq   = 124
	ppmdFree      = 0xffffffff // the stamp of a free block
	ppmdIntBits   = 7
	ppmdPeriod    = 7
	ppmdBinScale  = 1 << (ppmdIntBits + ppmdPeriod)
	ppmdRescaled  = 1 << 2 // context flags
	ppmdPrevHigh  = 1 << 4
	ppmdMaxOrder  = 16
	ppmdRestart   = 0 // what to do when the memory is full
	ppmdCutOff    = 1
	ppmdRangeTop  = 1 << 24
	ppmdRangeBot  = 1 << 15
	ppmdEnd       = -1
	ppmdDataError = -2
)

var (
	ppmdExpEscape  = [16]byte{25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2}
	ppmdInitBinEsc = [8]uint16{0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051}
)

type ppmdSee struct {
	summ         uint16
	shift, count byte
}

type ppmd8 struct {
	in    io.ByteReader
	inErr error

	mem                  []byte
	minContext           uint32
	maxContext           uint32
	found                uint32 // the state of the symbol just decoded
	orderFall            uint32
	initEsc, prevSuccess uint32
	maxOrder             uint32
	restore              int
	runLength, initRL    int32
	size, glueCount      uint32
	loUnit, hiUnit       uint32
	text, unitsStart     uint32
	rng, code, low       uint32
	indx2Units           [ppmdIndexes]byte
	units2Indx           [128]byte
	freeList, stamps     [ppmdIndexes]uint32
	ns2BSIndx            [256]byte
	ns2Indx              [260]byte
	dummySee             ppmdSee
	see                  [24][32]ppmdSee
	binSumm              [25][64]uint16
	masked               [256]bool
	done                 bool
}

// openPPMd reads zip's framing: the order, the memory and the restoration
// method in two bytes. mem is reused from member to member.
func openPPMd(r io.Reader, mem *[]byte) (io.Reader, error) {
	br := bufio.NewReader(r)
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, unexpected(err)
	}
	v := uint32(binary.LittleEndian.Uint16(h[:]))
	order, size, restore := v&0xf+1, (v>>4&0xff+1)<<20, int(v>>12)
	switch {
	case order < 2 || restore > 2:
		return nil, failf(fileformat.Corrupt, "zip: bad PPMd parameters")
	case restore == 2:
		return nil, failf(fileformat.Unsupported, "zip: PPMd with a model that freezes, whose revisions disagree on the bytes")
	}
	if uint32(len(*mem)) < size {
		*mem = make([]byte, size)
	}
	p := &ppmd8{in: br, mem: (*mem)[:size], size: size, maxOrder: order, restore: restore}
	p.tables()
	p.rng = 0xffffffff
	for range 4 {
		p.code = p.code<<8 | p.readByte()
	}
	if p.inErr != nil {
		return nil, p.inErr
	}
	p.restartModel()
	return p, nil
}

func (p *ppmd8) Read(b []byte) (int, error) {
	for i := range b {
		if p.done {
			return i, io.EOF
		}
		sym := p.decode()
		switch {
		case p.inErr != nil:
			return i, p.inErr
		case sym == ppmdEnd:
			p.done = true
			return i, io.EOF
		case sym < 0:
			p.inErr = failf(fileformat.Corrupt, "zip: PPMd data error")
			return i, p.inErr
		}
		b[i] = byte(sym)
	}
	return len(b), nil
}

func (p *ppmd8) readByte() uint32 {
	c, err := p.in.ReadByte()
	if err != nil && p.inErr == nil {
		p.inErr = unexpected(err)
	}
	return uint32(c)
}

func (p *ppmd8) tables() {
	k := 0
	for i := range p.indx2Units {
		step := 4
		if i < 12 {
			step = i>>2 + 1
		}
		for range step {
			p.units2Indx[k] = byte(i)
			k++
		}
		p.indx2Units[i] = byte(k)
	}
	p.ns2BSIndx[1] = 1 << 1
	for i := 2; i < 256; i++ {
		p.ns2BSIndx[i] = 2 << 1
		if i >= 11 {
			p.ns2BSIndx[i] = 3 << 1
		}
	}
	for i := range 5 {
		p.ns2Indx[i] = byte(i)
	}
	m, n := 5, 1
	for i := 5; i < len(p.ns2Indx); i++ {
		p.ns2Indx[i] = byte(m)
		if n--; n == 0 {
			m++
			n = m - 4
		}
	}
}

// ---- the block --------------------------------------------------------------

func (p *ppmd8) u32(at uint32) uint32         { return binary.LittleEndian.Uint32(p.mem[at:]) }
func (p *ppmd8) setU32(at, v uint32)          { binary.LittleEndian.PutUint32(p.mem[at:], v) }
func (p *ppmd8) numStats(c uint32) uint32     { return uint32(p.mem[c]) }
func (p *ppmd8) flags(c uint32) byte          { return p.mem[c+1] }
func (p *ppmd8) summFreq(c uint32) uint32     { return uint32(binary.LittleEndian.Uint16(p.mem[c+2:])) }
func (p *ppmd8) setSummFreq(c, v uint32)      { binary.LittleEndian.PutUint16(p.mem[c+2:], uint16(v)) }
func (p *ppmd8) stats(c uint32) uint32        { return p.u32(c + 4) }
func (p *ppmd8) setStats(c, s uint32)         { p.setU32(c+4, s) }
func (p *ppmd8) suffix(c uint32) uint32       { return p.u32(c + 8) }
func (p *ppmd8) oneState(c uint32) uint32     { return c + 2 }
func (p *ppmd8) symbol(s uint32) byte         { return p.mem[s] }
func (p *ppmd8) freq(s uint32) uint32         { return uint32(p.mem[s+1]) }
func (p *ppmd8) setFreq(s, v uint32)          { p.mem[s+1] = byte(v) }
func (p *ppmd8) successor(s uint32) uint32    { return p.u32(s + 2) }
func (p *ppmd8) setSuccessor(s, v uint32)     { p.setU32(s+2, v) }
func (p *ppmd8) copyState(to, from uint32)    { copy(p.mem[to:to+ppmdState], p.mem[from:from+ppmdState]) }
func (p *ppmd8) copyUnits(to, from, n uint32) { copy(p.mem[to:to+n*ppmdUnit], p.mem[from:]) }

func (p *ppmd8) swapStates(a, b uint32) {
	var t [ppmdState]byte
	copy(t[:], p.mem[a:])
	p.copyState(a, b)
	copy(p.mem[b:], t[:])
}

func (p *ppmd8) i2u(i uint32) uint32  { return uint32(p.indx2Units[i]) }
func (p *ppmd8) u2i(nu uint32) uint32 { return uint32(p.units2Indx[nu-1]) }

func (p *ppmd8) insertNode(node, i uint32) {
	p.setU32(node, ppmdFree)
	p.setU32(node+4, p.freeList[i])
	p.setU32(node+8, p.i2u(i))
	p.freeList[i] = node
	p.stamps[i]++
}

func (p *ppmd8) removeNode(i uint32) uint32 {
	node := p.freeList[i]
	p.freeList[i] = p.u32(node + 4)
	p.stamps[i]--
	return node
}

// insertUnits puts nu units on the free lists, in two blocks when no list has
// that size.
func (p *ppmd8) insertUnits(node, nu uint32) {
	i := p.u2i(nu)
	if p.i2u(i) != nu {
		i--
		k := p.i2u(i)
		p.insertNode(node+k*ppmdUnit, nu-k-1)
	}
	p.insertNode(node, i)
}

func (p *ppmd8) splitBlock(at, oldIndx, newIndx uint32) {
	p.insertUnits(at+p.i2u(newIndx)*ppmdUnit, p.i2u(oldIndx)-p.i2u(newIndx))
}

func (p *ppmd8) glueFreeBlocks() {
	p.glueCount = 1 << 13
	p.stamps = [ppmdIndexes]uint32{}
	if p.loUnit != p.hiUnit { // a guard
		p.setU32(p.loUnit, 0)
	}
	var head uint32
	set := func(v uint32) { head = v }
	for i := range p.freeList {
		next := p.freeList[i]
		p.freeList[i] = 0
		for next != 0 {
			node := next
			nu := p.u32(node + 8)
			set(node)
			next = p.u32(node + 4)
			if nu == 0 {
				continue
			}
			set = func(v uint32) { p.setU32(node+4, v) }
			for {
				after := node + nu*ppmdUnit
				if p.u32(after) != ppmdFree {
					break
				}
				nu += p.u32(after + 8)
				p.setU32(after+8, 0)
				p.setU32(node+8, nu)
			}
		}
	}
	set(0)
	for head != 0 {
		node := head
		nu := p.u32(node + 8)
		head = p.u32(node + 4)
		if nu == 0 {
			continue
		}
		for ; nu > 128; nu -= 128 {
			p.insertNode(node, ppmdIndexes-1)
			node += 128 * ppmdUnit
		}
		p.insertUnits(node, nu)
	}
}

// allocUnits returns 0 when the memory is full.
func (p *ppmd8) allocUnits(i uint32) uint32 {
	if p.freeList[i] != 0 {
		return p.removeNode(i)
	}
	n := p.i2u(i) * ppmdUnit
	if p.hiUnit-p.loUnit >= n {
		at := p.loUnit
		p.loUnit += n
		return at
	}
	return p.allocUnitsRare(i)
}

func (p *ppmd8) allocUnitsRare(indx uint32) uint32 {
	if p.glueCount == 0 {
		p.glueFreeBlocks()
		if p.freeList[indx] != 0 {
			return p.removeNode(indx)
		}
	}
	for i := indx + 1; i < ppmdIndexes; i++ {
		if p.freeList[i] != 0 {
			block := p.removeNode(i)
			p.splitBlock(block, i, indx)
			return block
		}
	}
	n := p.i2u(indx) * ppmdUnit
	p.glueCount--
	if p.unitsStart-p.text > n {
		p.unitsStart -= n
		return p.unitsStart
	}
	return 0
}

func (p *ppmd8) shrinkUnits(old, oldNU, newNU uint32) uint32 {
	i0, i1 := p.u2i(oldNU), p.u2i(newNU)
	if i0 == i1 {
		return old
	}
	if p.freeList[i1] != 0 {
		at := p.removeNode(i1)
		p.copyUnits(at, old, newNU)
		p.insertNode(old, i0)
		return at
	}
	p.splitBlock(old, i0, i1)
	return old
}

func (p *ppmd8) specialFreeUnit(at uint32) {
	if at != p.unitsStart {
		p.insertNode(at, 0)
	} else {
		p.unitsStart += ppmdUnit
	}
}

func (p *ppmd8) expandTextArea() {
	var count [ppmdIndexes]uint32
	if p.loUnit != p.hiUnit {
		p.setU32(p.loUnit, 0)
	}
	node := p.unitsStart
	for p.u32(node) == ppmdFree {
		nu := p.u32(node + 8)
		p.setU32(node, 0)
		count[p.u2i(nu)]++
		node += nu * ppmdUnit
	}
	p.unitsStart = node
	for i, n := range count {
		if n == 0 {
			continue
		}
		p.stamps[i] -= n
		prev := uint32(0) // the node before; 0 is the list's head
		for at := p.freeList[i]; n > 0; {
			next := p.u32(at + 4)
			switch {
			case p.u32(at) != 0:
				prev = at
			case prev == 0:
				p.freeList[i] = next
				n--
			default:
				p.setU32(prev+4, next)
				n--
			}
			at = next
		}
	}
}

func (p *ppmd8) usedMemory() uint32 {
	var v uint32
	for i, n := range p.stamps {
		v += n * p.i2u(uint32(i))
	}
	return p.size - (p.hiUnit - p.loUnit) - (p.unitsStart - p.text) - v*ppmdUnit
}

// ---- the model --------------------------------------------------------------

func (p *ppmd8) restartModel() {
	p.freeList, p.stamps = [ppmdIndexes]uint32{}, [ppmdIndexes]uint32{}
	p.text = 0
	p.hiUnit = p.size
	p.unitsStart = p.hiUnit - p.size/8/ppmdUnit*7*ppmdUnit
	p.loUnit = p.unitsStart
	p.glueCount = 0
	p.orderFall = p.maxOrder
	p.initRL = -int32(min(p.maxOrder, 12)) - 1
	p.runLength = p.initRL
	p.prevSuccess = 0

	p.hiUnit -= ppmdUnit
	c, s := p.hiUnit, p.loUnit
	p.loUnit += 256 / 2 * ppmdUnit
	p.minContext, p.maxContext, p.found = c, c, s
	p.mem[c], p.mem[c+1] = 255, 0
	p.setSummFreq(c, 256+1)
	p.setStats(c, s)
	p.setU32(c+8, 0)
	for i := range uint32(256) {
		p.mem[s], p.mem[s+1] = byte(i), 1
		p.setSuccessor(s, 0)
		s += ppmdState
	}

	i := 0
	for m := range p.binSumm {
		for int(p.ns2Indx[i]) == m {
			i++
		}
		for k, esc := range ppmdInitBinEsc {
			for r := 0; r < 64; r += 8 {
				p.binSumm[m][k+r] = ppmdBinScale - esc/uint16(i+1)
			}
		}
	}
	i = 0
	for m := range p.see {
		for int(p.ns2Indx[i+3]) == m+3 {
			i++
		}
		for k := range p.see[m] {
			p.see[m][k] = ppmdSee{summ: uint16((2*i + 5) << (ppmdPeriod - 4)), shift: ppmdPeriod - 4, count: 7}
		}
	}
	p.dummySee = ppmdSee{shift: ppmdPeriod, count: 64}
}

// high3 and high4 flag a symbol past the ASCII digits and punctuation.
func high3(sym byte) byte {
	if sym >= 0x40 {
		return 1 << 3
	}
	return 0
}
func high4(sym byte) byte { return high3(sym) << 1 }

// refresh is called when a context has lost symbols: their frequencies go to
// the escape.
func (p *ppmd8) refresh(c, oldNU, scale uint32) {
	n := p.numStats(c)
	s := p.shrinkUnits(p.stats(c), oldNU, (n+2)>>1)
	p.setStats(c, s)
	if p.summFreq(c) >= 1<<15 {
		scale |= 1
	}
	esc, sum, flags := p.summFreq(c), uint32(0), byte(0)
	for range n + 1 {
		f := p.freq(s)
		esc -= f
		f = (f + scale) >> scale
		sum += f
		p.setFreq(s, f)
		flags |= high3(p.symbol(s))
		s += ppmdState
	}
	p.setSummFreq(c, sum+(esc+scale)>>scale)
	p.mem[c+1] = p.mem[c+1]&(ppmdPrevHigh+ppmdRescaled*byte(scale)) + flags
}

// toOne turns a context that is left with the one state s into the short form.
func (p *ppmd8) toOne(c, s, freq uint32) {
	p.mem[c+1] = p.mem[c+1]&ppmdPrevHigh + high3(p.symbol(s))
	p.copyState(p.oneState(c), s)
	p.setFreq(p.oneState(c), freq)
}

// cutOff takes the contexts of the highest order, and those that lead
// nowhere, out of the tree.
func (p *ppmd8) cutOff(c, order uint32) uint32 {
	ns := int(p.numStats(c))
	if ns == 0 {
		s := p.oneState(c)
		if next := p.successor(s); next >= p.unitsStart {
			if order < p.maxOrder {
				next = p.cutOff(next, order+1)
			} else {
				next = 0
			}
			p.setSuccessor(s, next)
			if next != 0 || order <= 9 {
				return c
			}
		}
		p.specialFreeUnit(c)
		return 0
	}

	nu := uint32(ns+2) >> 1
	i := p.u2i(nu)
	stats := p.stats(c)
	if stats-p.unitsStart <= 1<<14 && stats <= p.freeList[i] {
		at := p.removeNode(i)
		p.setStats(c, at)
		p.copyUnits(at, stats, nu)
		if stats != p.unitsStart {
			p.insertNode(stats, i)
		} else {
			p.unitsStart += p.i2u(i) * ppmdUnit
		}
		stats = at
	}
	for k := ns; k >= 0; k-- {
		s := stats + uint32(k)*ppmdState
		next := p.successor(s)
		switch {
		case next < p.unitsStart:
			last := stats + uint32(ns)*ppmdState
			ns--
			if order != 0 {
				p.copyState(s, last)
			} else {
				p.swapStates(s, last)
				p.setSuccessor(last, 0)
			}
		case order < p.maxOrder:
			p.setSuccessor(s, p.cutOff(next, order+1))
		default:
			p.setSuccessor(s, 0)
		}
	}
	if ns != int(p.numStats(c)) && order != 0 {
		if ns < 0 {
			p.insertNode(stats, p.u2i(nu))
			p.specialFreeUnit(c)
			return 0
		}
		p.mem[c] = byte(ns)
		if ns == 0 {
			p.toOne(c, stats, (p.freq(stats)+11)>>3)
			p.insertNode(stats, p.u2i(nu))
		} else {
			scale := uint32(0)
			if p.summFreq(c) > 16*uint32(ns) {
				scale = 1
			}
			p.refresh(c, nu, scale)
		}
	}
	return c
}

// restoreModel is where a full memory leads: the symbol added to the contexts
// down to failed is taken back, and the model restarted or cut down.
func (p *ppmd8) restoreModel(failed uint32) {
	p.text = 0
	c := p.maxContext
	for ; c != failed; c = p.suffix(c) {
		p.mem[c]--
		if p.mem[c] == 0 {
			s := p.stats(c)
			p.toOne(c, s, (p.freq(s)+11)>>3)
			p.specialFreeUnit(s)
		} else {
			p.refresh(c, (p.numStats(c)+3)>>1, 0)
		}
	}
	for ; c != p.minContext; c = p.suffix(c) {
		if p.numStats(c) == 0 {
			s := p.oneState(c)
			p.setFreq(s, (p.freq(s)+1)>>1)
			continue
		}
		p.setSummFreq(c, p.summFreq(c)+4)
		if p.summFreq(c) > 128+4*p.numStats(c) {
			p.refresh(c, (p.numStats(c)+2)>>1, 1)
		}
	}
	if p.restore == ppmdRestart || p.usedMemory() < p.size>>1 {
		p.restartModel()
	} else {
		for p.suffix(p.maxContext) != 0 {
			p.maxContext = p.suffix(p.maxContext)
		}
		for {
			p.cutOff(p.maxContext, 0)
			p.expandTextArea()
			if p.usedMemory() <= 3*(p.size>>2) {
				break
			}
		}
		p.glueCount = 0
		p.orderFall = p.maxOrder
	}
	p.minContext = p.maxContext
}

// find is the state of sym in a context that has it.
func (p *ppmd8) find(c uint32, sym byte) uint32 {
	s := p.stats(c)
	for p.symbol(s) != sym {
		s += ppmdState
	}
	return s
}

// createSuccessors returns 0 when the memory is full.
func (p *ppmd8) createSuccessors(skip bool, s1, c uint32) uint32 {
	up := p.successor(p.found)
	var ps [ppmdMaxOrder + 1]uint32
	n := 0
	if !skip {
		ps[n] = p.found
		n++
	}
	for p.suffix(c) != 0 {
		c = p.suffix(c)
		var s uint32
		switch {
		case s1 != 0:
			s, s1 = s1, 0
		case p.numStats(c) != 0:
			s = p.find(c, p.symbol(p.found))
			if p.freq(s) < ppmdMaxFreq-9 {
				p.setFreq(s, p.freq(s)+1)
				p.setSummFreq(c, p.summFreq(c)+1)
			}
		default:
			s = p.oneState(c)
			if p.numStats(p.suffix(c)) == 0 && p.freq(s) < 24 {
				p.setFreq(s, p.freq(s)+1)
			}
		}
		if next := p.successor(s); next != up {
			c = next
			if n == 0 {
				return c
			}
			break
		}
		ps[n] = s
		n++
	}

	sym := p.mem[up]
	up++
	flags := high4(p.symbol(p.found)) + high3(sym)
	var freq uint32
	if p.numStats(c) == 0 {
		freq = p.freq(p.oneState(c))
	} else {
		cf := p.freq(p.find(c, sym)) - 1
		s0 := p.summFreq(c) - p.numStats(c) - cf
		switch {
		case 2*cf > s0:
			freq = 1 + (cf+2*s0-3)/s0
		case 5*cf > s0:
			freq = 2
		default:
			freq = 1
		}
	}
	for n > 0 {
		var c1 uint32
		switch {
		case p.hiUnit != p.loUnit:
			p.hiUnit -= ppmdUnit
			c1 = p.hiUnit
		case p.freeList[0] != 0:
			c1 = p.removeNode(0)
		default:
			if c1 = p.allocUnitsRare(0); c1 == 0 {
				return 0
			}
		}
		p.mem[c1], p.mem[c1+1] = 0, flags
		s := p.oneState(c1)
		p.mem[s] = sym
		p.setFreq(s, freq)
		p.setSuccessor(s, up)
		p.setU32(c1+8, c)
		n--
		p.setSuccessor(ps[n], c1)
		c = c1
	}
	return c
}

func (p *ppmd8) reduceOrder(s1, c uint32) uint32 {
	c1, up := c, p.text
	var s uint32
	p.setSuccessor(p.found, up)
	p.orderFall++
	for {
		if s1 != 0 {
			c = p.suffix(c)
			s, s1 = s1, 0
		} else {
			if p.suffix(c) == 0 {
				return c
			}
			c = p.suffix(c)
			if p.numStats(c) != 0 {
				s = p.find(c, p.symbol(p.found))
				if p.freq(s) < ppmdMaxFreq-9 {
					p.setFreq(s, p.freq(s)+2)
					p.setSummFreq(c, p.summFreq(c)+2)
				}
			} else {
				s = p.oneState(c)
				if p.freq(s) < 32 {
					p.setFreq(s, p.freq(s)+1)
				}
			}
		}
		if p.successor(s) != 0 {
			break
		}
		p.setSuccessor(s, up)
		p.orderFall++
	}
	if p.successor(s) <= up {
		was := p.found
		p.found = s
		p.setSuccessor(s, p.createSuccessors(false, 0, c))
		p.found = was
	}
	next := p.successor(s)
	if p.orderFall == 1 && c1 == p.maxContext {
		p.setSuccessor(p.found, next)
		p.text--
	}
	return next
}

func (p *ppmd8) updateModel() {
	minNext := p.successor(p.found)
	fFreq, fSymbol := p.freq(p.found), p.symbol(p.found)
	var s uint32
	if fFreq < ppmdMaxFreq/4 && p.suffix(p.minContext) != 0 {
		c := p.suffix(p.minContext)
		if p.numStats(c) == 0 {
			s = p.oneState(c)
			if p.freq(s) < 32 {
				p.setFreq(s, p.freq(s)+1)
			}
		} else {
			s = p.find(c, fSymbol)
			if s != p.stats(c) && p.freq(s) >= p.freq(s-ppmdState) {
				p.swapStates(s, s-ppmdState)
				s -= ppmdState
			}
			if p.freq(s) < ppmdMaxFreq-9 {
				p.setFreq(s, p.freq(s)+2)
				p.setSummFreq(c, p.summFreq(c)+2)
			}
		}
	}

	c := p.maxContext
	if p.orderFall == 0 && minNext != 0 {
		cs := p.createSuccessors(true, s, p.minContext)
		p.setSuccessor(p.found, cs)
		if cs == 0 {
			p.restoreModel(c)
			return
		}
		p.minContext, p.maxContext = cs, cs
		return
	}
	p.mem[p.text] = fSymbol
	p.text++
	if p.text >= p.unitsStart {
		p.restoreModel(c)
		return
	}
	maxNext := p.text
	switch {
	case minNext == 0:
		minNext = p.reduceOrder(s, p.minContext)
	case minNext < p.unitsStart:
		minNext = p.createSuccessors(false, s, p.minContext)
	}
	if minNext == 0 {
		p.restoreModel(c)
		return
	}
	if p.orderFall--; p.orderFall == 0 {
		maxNext = minNext
		if p.maxContext != p.minContext {
			p.text--
		}
	}

	ns := p.numStats(p.minContext)
	s0 := p.summFreq(p.minContext) - ns - fFreq
	for ; c != p.minContext; c = p.suffix(c) {
		ns1 := p.numStats(c)
		var sum uint32
		if ns1 != 0 {
			if ns1&1 != 0 { // one unit more
				oldNU := (ns1 + 1) >> 1
				if i := p.u2i(oldNU); i != p.u2i(oldNU+1) {
					at := p.allocUnits(i + 1)
					if at == 0 {
						p.restoreModel(c)
						return
					}
					old := p.stats(c)
					p.copyUnits(at, old, oldNU)
					p.insertNode(old, i)
					p.setStats(c, at)
				}
			}
			sum = p.summFreq(c)
			if 3*ns1+1 < ns {
				sum++
			}
		} else {
			at := p.allocUnits(0)
			if at == 0 {
				p.restoreModel(c)
				return
			}
			p.copyState(at, p.oneState(c))
			f := p.freq(at)
			if f < ppmdMaxFreq/4-1 {
				f <<= 1
			} else {
				f = ppmdMaxFreq - 4
			}
			p.setStats(c, at)
			p.setFreq(at, f)
			sum = f + p.initEsc
			if ns > 2 {
				sum++
			}
		}
		at := p.stats(c) + (ns1+1)*ppmdState
		cf, sf := 2*(sum+6)*fFreq, s0+sum
		p.mem[at] = fSymbol
		p.mem[c] = byte(ns1 + 1)
		p.setSuccessor(at, maxNext)
		p.mem[c+1] |= high3(fSymbol)
		if cf < 6*sf {
			cf = 1 + above(cf, sf) + above(cf+1, 4*sf)
			sum += 4
		} else {
			cf = 4 + above(cf, 9*sf) + above(cf, 12*sf) + above(cf, 15*sf)
			sum += cf
		}
		p.setSummFreq(c, sum)
		p.setFreq(at, cf)
	}
	p.minContext, p.maxContext = minNext, minNext
}

// above is 1 when a > b.
func above(a, b uint32) uint32 {
	if a > b {
		return 1
	}
	return 0
}

// rescale halves the frequencies of the context and keeps its states sorted
// by them.
func (p *ppmd8) rescale() {
	mc := p.minContext
	stats := p.stats(mc)
	toFront := func(s, to uint32) {
		var t [ppmdState]byte
		copy(t[:], p.mem[s:])
		copy(p.mem[to+ppmdState:s+ppmdState], p.mem[to:s])
		copy(p.mem[to:], t[:])
	}
	toFront(p.found, stats)
	s := stats
	sum := p.freq(s)
	esc := p.summFreq(mc) - sum
	adder := above(p.orderFall, 0)
	sum = (sum + 4 + adder) >> 1
	p.setFreq(s, sum)
	n := p.numStats(mc)
	for range n {
		s += ppmdState
		f := p.freq(s)
		esc -= f
		f = (f + adder) >> 1
		sum += f
		p.setFreq(s, f)
		if f > p.freq(s-ppmdState) {
			to := s - ppmdState
			for to != stats && f > p.freq(to-ppmdState) {
				to -= ppmdState
			}
			toFront(s, to)
		}
	}
	if p.freq(s) == 0 {
		gone := uint32(0)
		for p.freq(s) == 0 {
			gone++
			s -= ppmdState
		}
		esc += gone
		left := n - gone
		p.mem[mc] = byte(left)
		n0 := (n + 2) >> 1
		if left == 0 {
			f := min((2*p.freq(stats)+esc-1)/esc, ppmdMaxFreq/3)
			p.toOne(mc, stats, f)
			p.found = p.oneState(mc)
			p.insertNode(stats, p.u2i(n0))
			return
		}
		if n1 := (left + 2) >> 1; n0 != n1 {
			p.setStats(mc, p.shrinkUnits(stats, n0, n1))
		}
	}
	p.setSummFreq(mc, sum+esc-esc>>1)
	p.mem[mc+1] |= ppmdRescaled
	p.found = p.stats(mc)
}

func (p *ppmd8) escFreq(numMasked uint32) (*ppmdSee, uint32) {
	mc := p.minContext
	n := p.numStats(mc)
	if n == 0xff {
		return &p.dummySee, 1
	}
	see := &p.see[p.ns2Indx[n+2]-3][above(p.summFreq(mc), 11*(n+1))+
		2*above(p.numStats(p.suffix(mc))+numMasked, 2*n)+uint32(p.flags(mc))]
	r := see.summ >> see.shift
	see.summ -= r
	return see, uint32(max(r, 1))
}

func (p *ppmd8) nextContext() {
	if c := p.successor(p.found); p.orderFall == 0 && c >= p.unitsStart {
		p.minContext, p.maxContext = c, c
	} else {
		p.updateModel()
	}
}

// bump adds to the frequency of the symbol found.
func (p *ppmd8) bump() uint32 {
	f := p.freq(p.found) + 4
	p.setSummFreq(p.minContext, p.summFreq(p.minContext)+4)
	p.setFreq(p.found, f)
	return f
}

// ---- the range decoder ------------------------------------------------------

func (p *ppmd8) normalise() {
	for {
		if p.low^(p.low+p.rng) >= ppmdRangeTop {
			if p.rng >= ppmdRangeBot {
				return
			}
			p.rng = -p.low & (ppmdRangeBot - 1)
		}
		p.code = p.code<<8 | p.readByte()
		p.rng <<= 8
		p.low <<= 8
		if p.inErr != nil {
			return
		}
	}
}

func (p *ppmd8) take(start, size uint32) {
	start *= p.rng
	p.low += start
	p.code -= start
	p.rng *= size
}

// decode returns the next byte, ppmdEnd or ppmdDataError.
func (p *ppmd8) decode() int {
	mc := p.minContext
	clear(p.masked[:])
	if n := p.numStats(mc); n != 0 {
		s := p.stats(mc)
		total := min(p.summFreq(mc), p.rng)
		p.rng /= total
		count := p.code / p.rng
		if f := p.freq(s); count < f {
			p.take(0, f)
			p.normalise()
			p.found = s
			sym := p.symbol(s)
			p.prevSuccess = above(2*f+1, p.summFreq(mc))
			p.runLength += int32(p.prevSuccess)
			if p.bump() > ppmdMaxFreq {
				p.rescale()
			}
			p.nextContext()
			return int(sym)
		}
		p.prevSuccess = 0
		at := p.freq(s)
		for range n {
			s += ppmdState
			f := p.freq(s)
			if count < at+f {
				p.take(at, f)
				p.normalise()
				p.found = s
				sym := p.symbol(s)
				if f = p.bump(); f > p.freq(s-ppmdState) {
					p.swapStates(s, s-ppmdState)
					p.found = s - ppmdState
					if f > ppmdMaxFreq {
						p.rescale()
					}
				}
				p.nextContext()
				return int(sym)
			}
			at += f
		}
		if count >= total {
			return ppmdDataError
		}
		p.take(at, total-at)
		p.mask(mc)
	} else {
		s := p.oneState(mc)
		prob := &p.binSumm[p.ns2Indx[p.freq(s)-1]][p.prevSuccess+uint32(p.runLength>>26)&0x20+
			uint32(p.ns2BSIndx[p.numStats(p.suffix(mc))])+uint32(p.flags(mc))]
		size0 := p.rng >> 14 * uint32(*prob)
		*prob -= (*prob + 1<<(ppmdPeriod-2)) >> ppmdPeriod
		if p.code < size0 {
			*prob += 1 << ppmdIntBits
			p.rng = size0
			p.normalise()
			sym := p.symbol(s)
			p.found = s
			p.prevSuccess = 1
			p.runLength++
			if p.freq(s) < 196 {
				p.setFreq(s, p.freq(s)+1)
			}
			p.nextContext()
			return int(sym)
		}
		p.initEsc = uint32(ppmdExpEscape[*prob>>10])
		p.low += size0
		p.code -= size0
		p.rng = p.rng&^(ppmdBinScale-1) - size0
		p.masked[p.symbol(s)] = true
		p.prevSuccess = 0
	}

	for {
		p.normalise()
		if p.inErr != nil {
			return ppmdDataError
		}
		mc = p.minContext
		numMasked := p.numStats(mc)
		for {
			p.orderFall++
			if mc = p.suffix(mc); mc == 0 {
				return ppmdEnd
			}
			if p.numStats(mc) != numMasked {
				break
			}
		}
		p.minContext = mc
		hi := uint32(0)
		s := p.stats(mc)
		for range p.numStats(mc) + 1 {
			if !p.masked[p.symbol(s)] {
				hi += p.freq(s)
			}
			s += ppmdState
		}
		see, sum := p.escFreq(numMasked)
		sum += hi
		total := min(sum, p.rng)
		p.rng /= total
		count := p.code / p.rng
		if count < hi {
			at := uint32(0)
			for s = p.stats(mc); ; s += ppmdState {
				if p.masked[p.symbol(s)] {
					continue
				}
				if count < at+p.freq(s) {
					break
				}
				at += p.freq(s)
			}
			p.take(at, p.freq(s))
			p.normalise()
			if see.shift < ppmdPeriod {
				if see.count--; see.count == 0 {
					see.summ <<= 1
					see.count = 3 << see.shift
					see.shift++
				}
			}
			p.found = s
			sym := p.symbol(s)
			p.runLength = p.initRL
			if p.bump() > ppmdMaxFreq {
				p.rescale()
			}
			p.updateModel()
			return int(sym)
		}
		if count >= total {
			return ppmdDataError
		}
		p.take(hi, total-hi)
		see.summ += uint16(sum)
		p.mask(mc)
	}
}

func (p *ppmd8) mask(c uint32) {
	s := p.stats(c)
	for range p.numStats(c) + 1 {
		p.masked[p.symbol(s)] = true
		s += ppmdState
	}
}
