package crypto

import (
	"errors"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level L, Versions 1..14,
// capacity up to 458 bytes) with compact Unicode half-block terminal renderer so iPhone cameras
// can scan `agenthelm://pair?...` directly off any macOS/Linux terminal without external deps.

type qrVersionSpec struct {
	version        int
	totalCodewords int
	ecPerBlock     int
	numBlocks1     int
	dataPerBlock1  int
	numBlocks2     int
	dataPerBlock2  int
	alignCenters   []int
}

// Level L specifications for QR Versions 1..14 (ISO/IEC 18004 Table 9).
var qrSpecsL = []qrVersionSpec{
	{1, 26, 7, 1, 19, 0, 0, nil},
	{2, 44, 10, 1, 34, 0, 0, []int{6, 18}},
	{3, 70, 15, 1, 55, 0, 0, []int{6, 22}},
	{4, 100, 20, 1, 80, 0, 0, []int{6, 26}},
	{5, 134, 26, 1, 108, 0, 0, []int{6, 30}},
	{6, 172, 18, 2, 68, 0, 0, []int{6, 34}},
	{7, 196, 20, 2, 78, 0, 0, []int{6, 22, 38}},
	{8, 242, 24, 2, 97, 0, 0, []int{6, 24, 42}},
	{9, 292, 30, 2, 116, 0, 0, []int{6, 26, 46}},
	{10, 346, 18, 2, 68, 2, 69, []int{6, 28, 50}},
	{11, 404, 20, 4, 81, 0, 0, []int{6, 30, 54}},
	{12, 466, 24, 2, 92, 2, 93, []int{6, 32, 58}},
	{13, 532, 26, 4, 107, 0, 0, []int{6, 34, 62}},
	{14, 581, 30, 3, 115, 1, 116, []int{6, 26, 46, 66}},
}

// EncodeQR encodes data into a square boolean matrix (true = dark module) using ECC Level L.
func EncodeQR(data []byte) ([][]bool, error) {
	spec, err := selectQRSpec(len(data))
	if err != nil {
		return nil, err
	}
	codewords := buildDataAndECCodewords(data, spec)
	size := spec.version*4 + 17

	modules := make([][]bool, size)
	isFunc := make([][]bool, size)
	for i := range modules {
		modules[i] = make([]bool, size)
		isFunc[i] = make([]bool, size)
	}

	drawFunctionPatterns(modules, isFunc, spec, size)
	placeCodewords(modules, isFunc, codewords, size)

	// Select optimal mask pattern (0..7) by minimizing ISO 18004 penalty score.
	bestMask := 0
	bestPenalty := 1 << 30
	for mask := 0; mask < 8; mask++ {
		applyMask(modules, isFunc, mask, size)
		drawFormatBits(modules, isFunc, mask, size)
		p := penaltyScore(modules, size)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
		}
		applyMask(modules, isFunc, mask, size) // un-apply
	}
	applyMask(modules, isFunc, bestMask, size)
	drawFormatBits(modules, isFunc, bestMask, size)
	return modules, nil
}

// RenderTerminalQR renders a compact, high-contrast QR code using Unicode half-blocks
// with explicit ANSI black-on-white contrast so any terminal theme scans instantaneously.
func RenderTerminalQR(content string) (string, error) {
	mat, err := EncodeQR([]byte(content))
	if err != nil {
		return "", err
	}
	n := len(mat)
	quiet := 2
	total := n + quiet*2

	isDark := func(r, c int) bool {
		mr, mc := r-quiet, c-quiet
		if mr < 0 || mc < 0 || mr >= n || mc >= n {
			return false // white quiet zone
		}
		return mat[mr][mc]
	}

	// Explicit ANSI pure-white foreground (97) on pure-black background (40) so light modules
	// are solid white and dark modules are pure black regardless of terminal color scheme.
	var sb strings.Builder
	for r := 0; r < total; r += 2 {
		sb.WriteString("  \033[97;40m")
		for c := 0; c < total; c++ {
			topLight := !isDark(r, c)
			botLight := true
			if r+1 < total {
				botLight = !isDark(r+1, c)
			}
			switch {
			case topLight && botLight:
				sb.WriteRune('█')
			case topLight && !botLight:
				sb.WriteRune('▀')
			case !topLight && botLight:
				sb.WriteRune('▄')
			default:
				sb.WriteRune(' ')
			}
		}
		sb.WriteString("\033[0m\n")
	}
	return sb.String(), nil
}

func selectQRSpec(dataLen int) (qrVersionSpec, error) {
	for _, s := range qrSpecsL {
		capBytes := s.numBlocks1*s.dataPerBlock1 + s.numBlocks2*s.dataPerBlock2
		headerBits := 4 + 8 // Byte mode (4) + char count (8 for v1..9)
		if s.version >= 10 {
			headerBits = 4 + 16
		}
		if headerBits+dataLen*8 <= capBytes*8 {
			return s, nil
		}
	}
	return qrVersionSpec{}, errors.New("qr: payload exceeds max version 14 capacity")
}

func buildDataAndECCodewords(data []byte, spec qrVersionSpec) []byte {
	dataCapacity := spec.numBlocks1*spec.dataPerBlock1 + spec.numBlocks2*spec.dataPerBlock2
	var bits []byte
	appendBits := func(val, length int) {
		for i := length - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}

	// Byte mode indicator 0100
	appendBits(0b0100, 4)
	if spec.version < 10 {
		appendBits(len(data), 8)
	} else {
		appendBits(len(data), 16)
	}
	for _, b := range data {
		appendBits(int(b), 8)
	}

	// Terminator up to 4 zero bits
	rem := dataCapacity*8 - len(bits)
	if rem > 4 {
		rem = 4
	}
	appendBits(0, rem)
	// Pad to byte boundary
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}

	dataCW := make([]byte, 0, dataCapacity)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		dataCW = append(dataCW, b)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(dataCW) < dataCapacity; i++ {
		dataCW = append(dataCW, padBytes[i%2])
	}

	// Split into blocks and compute Reed-Solomon EC codewords
	gen := rsGeneratorPoly(spec.ecPerBlock)
	var dataBlocks [][]byte
	var ecBlocks [][]byte
	pos := 0
	for i := 0; i < spec.numBlocks1; i++ {
		blk := dataCW[pos : pos+spec.dataPerBlock1]
		pos += spec.dataPerBlock1
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
	}
	for i := 0; i < spec.numBlocks2; i++ {
		blk := dataCW[pos : pos+spec.dataPerBlock2]
		pos += spec.dataPerBlock2
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
	}

	// Interleave data codewords, then EC codewords
	out := make([]byte, 0, spec.totalCodewords)
	maxData := spec.dataPerBlock1
	if spec.dataPerBlock2 > maxData {
		maxData = spec.dataPerBlock2
	}
	for i := 0; i < maxData; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				out = append(out, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, blk := range ecBlocks {
			out = append(out, blk[i])
		}
	}
	return out
}

func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x1D)
		z ^= ((y >> i) & 1) * x
	}
	return z
}

func rsGeneratorPoly(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	var root byte = 1
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			result[j] = gfMul(result[j], root)
			if j+1 < degree {
				result[j] ^= result[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return result
}

func rsRemainder(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i := range gen {
			rem[i] ^= gfMul(gen[i], factor)
		}
	}
	return rem
}

func setFunc(modules, isFunc [][]bool, r, c int, dark bool) {
	if r >= 0 && c >= 0 && r < len(modules) && c < len(modules) {
		modules[r][c] = dark
		isFunc[r][c] = true
	}
}

func drawFinder(modules, isFunc [][]bool, cr, cc int) {
	for dr := -4; dr <= 4; dr++ {
		for dc := -4; dc <= 4; dc++ {
			dist := dr
			if dist < 0 {
				dist = -dist
			}
			ad := dc
			if ad < 0 {
				ad = -ad
			}
			if ad > dist {
				dist = ad
			}
			dark := dist != 2 && dist != 4
			setFunc(modules, isFunc, cr+dr, cc+dc, dark)
		}
	}
}

func drawAlignment(modules, isFunc [][]bool, cr, cc int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			dist := dr
			if dist < 0 {
				dist = -dist
			}
			ad := dc
			if ad < 0 {
				ad = -ad
			}
			if ad > dist {
				dist = ad
			}
			setFunc(modules, isFunc, cr+dr, cc+dc, dist != 1)
		}
	}
}

func drawFunctionPatterns(modules, isFunc [][]bool, spec qrVersionSpec, size int) {
	// Timing patterns
	for i := 0; i < size; i++ {
		setFunc(modules, isFunc, 6, i, i%2 == 0)
		setFunc(modules, isFunc, i, 6, i%2 == 0)
	}
	// 3 finder patterns
	drawFinder(modules, isFunc, 3, 3)
	drawFinder(modules, isFunc, 3, size-4)
	drawFinder(modules, isFunc, size-4, 3)

	// Alignment patterns
	nAlign := len(spec.alignCenters)
	for i := 0; i < nAlign; i++ {
		for j := 0; j < nAlign; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == nAlign-1) || (i == nAlign-1 && j == 0) {
				continue
			}
			drawAlignment(modules, isFunc, spec.alignCenters[i], spec.alignCenters[j])
		}
	}

	// Reserve format info & dark module
	drawFormatBits(modules, isFunc, 0, size)

	// Version info for Version >= 7
	if spec.version >= 7 {
		rem := spec.version
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := (spec.version << 12) | rem
		for i := 0; i < 18; i++ {
			bit := ((bits >> i) & 1) != 0
			a := size - 11 + i%3
			b := i / 3
			setFunc(modules, isFunc, a, b, bit)
			setFunc(modules, isFunc, b, a, bit)
		}
	}
}

func drawFormatBits(modules, isFunc [][]bool, mask, size int) {
	// ISO/IEC 18004 Section 7.9: ECC Level L format indicator = 01.
	data := (0b01 << 3) | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	// Copy 1 (around top-left finder):
	// bit 0 is at (0, 8) ... bit 14 is at (8, 0) per ISO 18004 Figure 25.
	for i := 0; i <= 5; i++ {
		setFunc(modules, isFunc, i, 8, ((bits>>i)&1) != 0)
	}
	setFunc(modules, isFunc, 7, 8, ((bits>>6)&1) != 0)
	setFunc(modules, isFunc, 8, 8, ((bits>>7)&1) != 0)
	setFunc(modules, isFunc, 8, 7, ((bits>>8)&1) != 0)
	for i := 9; i < 15; i++ {
		setFunc(modules, isFunc, 8, 14-i, ((bits>>i)&1) != 0)
	}

	// Copy 2 (top-right and bottom-left finders):
	// bits 0..7 along row 8 right edge (col size-1 down to size-8)
	for i := 0; i < 8; i++ {
		setFunc(modules, isFunc, 8, size-1-i, ((bits>>i)&1) != 0)
	}
	// bits 8..14 along col 8 bottom edge (row size-7 to size-1)
	for i := 8; i < 15; i++ {
		setFunc(modules, isFunc, size-15+i, 8, ((bits>>i)&1) != 0)
	}
	// Always-dark module at (size-8, 8)
	setFunc(modules, isFunc, size-8, 8, true)
}

func placeCodewords(modules, isFunc [][]bool, codewords []byte, size int) {
	bitIdx := 0
	totalBits := len(codewords) * 8
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				col := right - j
				upward := ((right + 1) & 2) == 0
				row := vert
				if upward {
					row = size - 1 - vert
				}
				if !isFunc[row][col] && bitIdx < totalBits {
					dark := ((codewords[bitIdx>>3] >> (7 - (bitIdx & 7))) & 1) != 0
					modules[row][col] = dark
					bitIdx++
				}
			}
		}
	}
}

func applyMask(modules, isFunc [][]bool, mask, size int) {
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if isFunc[r][c] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (r+c)%2 == 0
			case 1:
				invert = r%2 == 0
			case 2:
				invert = c%3 == 0
			case 3:
				invert = (r+c)%3 == 0
			case 4:
				invert = (r/2+c/3)%2 == 0
			case 5:
				invert = (r*c)%2+(r*c)%3 == 0
			case 6:
				invert = ((r*c)%2+(r*c)%3)%2 == 0
			case 7:
				invert = ((r+c)%2+(r*c)%3)%2 == 0
			}
			if invert {
				modules[r][c] = !modules[r][c]
			}
		}
	}
}

func penaltyScore(modules [][]bool, size int) int {
	score := 0
	// Rule 1: runs of 5+ identical modules in rows and columns
	for r := 0; r < size; r++ {
		runColor := modules[r][0]
		runLen := 1
		for c := 1; c < size; c++ {
			if modules[r][c] == runColor {
				runLen++
				if runLen == 5 {
					score += 3
				} else if runLen > 5 {
					score++
				}
			} else {
				runColor = modules[r][c]
				runLen = 1
			}
		}
	}
	for c := 0; c < size; c++ {
		runColor := modules[0][c]
		runLen := 1
		for r := 1; r < size; r++ {
			if modules[r][c] == runColor {
				runLen++
				if runLen == 5 {
					score += 3
				} else if runLen > 5 {
					score++
				}
			} else {
				runColor = modules[r][c]
				runLen = 1
			}
		}
	}
	// Rule 2: 2x2 blocks
	for r := 0; r < size-1; r++ {
		for c := 0; c < size-1; c++ {
			v := modules[r][c]
			if v == modules[r][c+1] && v == modules[r+1][c] && v == modules[r+1][c+1] {
				score += 3
			}
		}
	}
	return score
}
