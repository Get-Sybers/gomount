package archive

// The Quantum decoder is clean-room, from the published description of the
// format: an arithmetic coder over adaptive models, one that selects what
// comes next — a literal from one of four quarters of the byte values, or a
// match of three, four or more bytes — and one for each of those. Windows are
// 1 KiB to 2 MiB. In a cabinet the coder starts afresh with every data block;
// the models and the window go on.

import "github.com/Get-Sybers/gopinfo/fileformat"

type quantum struct {
	window   []byte
	pos      int
	total    int // bytes unpacked, up to the window's size
	selector qModel
	literals [4]qModel
	near     qModel // the distance of a match of three
	mid      qModel // of four
	far      qModel // of more
	lengths  qModel

	in           []byte
	bit          uint
	high, low, c uint32
}

// qModel is an adaptive model: its symbols from the most frequent down, each
// with the sum of the frequencies from it on.
type qModel struct {
	symbol  []uint16
	sum     []uint32 // one longer, closed by 0
	rescale int      // halvings left until the symbols are sorted anew
}

const (
	qStep   = 8
	qMaxSum = 3800
)

var (
	qLengthBase = [27]int{0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126, 158, 190, 222, 254}
	qLengthBits = [27]uint{0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}

	errQuantum = failf(fileformat.Corrupt, "cab: Quantum data error")
)

func newQModel(first, n int) qModel {
	m := qModel{symbol: make([]uint16, n), sum: make([]uint32, n+1), rescale: 4}
	for i := range n {
		m.symbol[i], m.sum[i] = uint16(first+i), uint32(n-i)
	}
	return m
}

func newQuantum(bits uint) *quantum {
	slots := int(bits) * 2
	q := &quantum{window: make([]byte, 1<<bits), selector: newQModel(0, 7), lengths: newQModel(0, 27),
		near: newQModel(0, min(slots, 24)), mid: newQModel(0, min(slots, 36)), far: newQModel(0, slots)}
	for i := range q.literals {
		q.literals[i] = newQModel(i*64, 64)
	}
	return q
}

// add counts the ith symbol once more.
func (m *qModel) add(i int) {
	for ; i >= 0; i-- {
		m.sum[i] += qStep
	}
	if m.sum[0] <= qMaxSum {
		return
	}
	n := len(m.symbol)
	if m.rescale--; m.rescale > 0 {
		for i := n - 1; i >= 0; i-- {
			m.sum[i] = max(m.sum[i]>>1, m.sum[i+1]+1)
		}
		return
	}
	m.rescale = 50
	for i := range n { // from sums to frequencies, halved
		m.sum[i] = (m.sum[i] - m.sum[i+1] + 1) >> 1
	}
	for i := range n { // equal ones end up where this very exchange puts them
		for j := i + 1; j < n; j++ {
			if m.sum[i] < m.sum[j] {
				m.sum[i], m.sum[j] = m.sum[j], m.sum[i]
				m.symbol[i], m.symbol[j] = m.symbol[j], m.symbol[i]
			}
		}
	}
	for i := n - 1; i >= 0; i-- {
		m.sum[i] += m.sum[i+1]
	}
}

// bits takes n bits, zeros past the end: the coder looks ahead of its data.
func (q *quantum) bits(n uint) uint32 {
	var v uint32
	for range n {
		v <<= 1
		if at := q.bit / 8; at < uint(len(q.in)) {
			v |= uint32(q.in[at]>>(7-q.bit%8)) & 1
		}
		q.bit++
	}
	return v
}

func (q *quantum) next(m *qModel) int {
	width := q.high - q.low + 1
	all := m.sum[0]
	at := ((q.c-q.low+1)*all - 1) / width & 0xffff
	i := 0
	for i < len(m.symbol)-1 && m.sum[i+1] > at {
		i++
	}
	q.high = q.low + m.sum[i]*width/all - 1
	q.low += m.sum[i+1] * width / all
	sym := int(m.symbol[i])
	m.add(i)
	for {
		if (q.low^q.high)&0x8000 != 0 {
			if q.low&0x4000 == 0 || q.high&0x4000 != 0 {
				return sym
			}
			q.c ^= 0x4000
			q.low &= 0x3fff
			q.high |= 0x4000
		}
		q.low = q.low << 1 & 0xffff
		q.high = (q.high<<1 | 1) & 0xffff
		q.c = (q.c<<1 | q.bits(1)) & 0xffff
	}
}

func (q *quantum) distance(m *qModel) int {
	slot := q.next(m)
	if slot < 4 {
		return slot + 1
	}
	n := uint(slot/2 - 1)
	return (2+slot&1)<<n + int(q.bits(n)) + 1
}

// block unpacks one data block. No match goes past the 32 KiB of a full one;
// the last one may be cut shorter than what its matches make.
func (q *quantum) block(in []byte, size int) ([]byte, error) {
	q.in, q.bit = in, 0
	q.high, q.low = 0xffff, 0
	q.c = q.bits(16)
	out := make([]byte, 0, size)
	for len(out) < size {
		if q.bit > uint(len(in))*8+32 {
			return nil, errQuantum
		}
		kind := q.next(&q.selector)
		if kind < 4 {
			out = append(out, q.put(byte(q.next(&q.literals[kind]))))
			continue
		}
		var length, distance int
		switch kind {
		case 4:
			length, distance = 3, q.distance(&q.near)
		case 5:
			length, distance = 4, q.distance(&q.mid)
		default:
			l := q.next(&q.lengths)
			length = qLengthBase[l] + int(q.bits(qLengthBits[l])) + 5
			distance = q.distance(&q.far)
		}
		if length > cabBlock-len(out) || distance > q.total {
			return nil, errQuantum
		}
		for range length {
			out = append(out, q.put(q.window[(q.pos-distance)&(len(q.window)-1)]))
		}
	}
	return out[:size], nil
}

func (q *quantum) put(b byte) byte {
	q.window[q.pos] = b
	q.pos = (q.pos + 1) & (len(q.window) - 1)
	q.total = min(q.total+1, len(q.window))
	return b
}
