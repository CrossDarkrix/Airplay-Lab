package main

// Sender-side FairPlay: the exact inverses of the receiver-side transforms
// in playfair.go. The receiver's playfairDecrypt / decryptMessage are
// byte-verified against a real iPhone sender, so these inverses are
// validated by round-trip tests: encrypt -> decrypt must be the identity
// for every mode and random inputs (see playfair_send_test.go).
//
// Why inversion is tractable (verified empirically, 2026-11-27):
//   - Every byte substitution table (tableS2/S3/S4/S10 segments) is a
//     permutation of 0..255, so each has an inverse table.
//   - Every 32-bit mix table (tableS5..S8, tableS9 segments) satisfies
//     T[x] = L(s(x)) ^ c with L GF(2)-linear: the difference set
//     {T[x]^T[0]} is an 8-dimensional GF(2)-linear subspace. The four
//     subspaces of a word mix form a direct sum (rank 32), so a word mix
//     y = A[w0]^B[w1]^C[w2]^D[w3] is inverted by decomposing y^F(0) over
//     the combined basis with a precomputed GF(2) solver, then mapping
//     each component back through its table.

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// ---------------------------------------------------------------------------
// GF(2) linear algebra over uint32 vectors (XOR as addition).
// ---------------------------------------------------------------------------

// gf2Solver decomposes a vector into coefficients over a fixed basis of 32
// independent uint32 vectors.
type gf2Solver struct {
	pivotVal   [32]uint32 // reduced basis vector keyed by its highest set bit
	pivotCoeff [32]uint32 // coefficient mask producing pivotVal from the basis
	hasPivot   [32]bool
}

func newGF2Solver(basis []uint32) (*gf2Solver, error) {
	if len(basis) != 32 {
		return nil, fmt.Errorf("need 32 basis vectors, got %d", len(basis))
	}
	s := &gf2Solver{}
	// Working rows: value in low 32 bits of the key space, coefficients in a
	// parallel mask. Reduce by highest set bit.
	vals := make([]uint32, 32)
	coeffs := make([]uint32, 32)
	copy(vals, basis)
	for i := range coeffs {
		coeffs[i] = 1 << uint(i)
	}
	for i := 0; i < 32; i++ {
		// Find a row at position >= i whose value has the highest bit among
		// the remaining rows; swap it into place.
		best := -1
		bestBit := -1
		for j := i; j < 32; j++ {
			if vals[j] == 0 {
				continue
			}
			b := 31
			for vals[j]&(1<<uint(b)) == 0 {
				b--
			}
			if b > bestBit {
				bestBit = b
				best = j
			}
		}
		if best < 0 {
			return nil, fmt.Errorf("basis is rank deficient at step %d", i)
		}
		vals[i], vals[best] = vals[best], vals[i]
		coeffs[i], coeffs[best] = coeffs[best], coeffs[i]
		// Eliminate this bit from all other rows below.
		for j := i + 1; j < 32; j++ {
			if vals[j]&(1<<uint(bestBit)) != 0 {
				vals[j] ^= vals[i]
				coeffs[j] ^= coeffs[i]
			}
		}
		s.pivotVal[bestBit] = vals[i]
		s.pivotCoeff[bestBit] = coeffs[i]
		s.hasPivot[bestBit] = true
	}
	return s, nil
}

// solve returns the coefficient mask c such that XOR of basis[i] for i set
// in c equals z. z must lie in the span (here: always, rank 32).
func (s *gf2Solver) solve(z uint32) uint32 {
	var coeff uint32
	for z != 0 {
		b := 31
		for z&(1<<uint(b)) == 0 {
			b--
		}
		if !s.hasPivot[b] {
			return 0 // not in span; cannot happen with a full-rank basis
		}
		z ^= s.pivotVal[b]
		coeff ^= s.pivotCoeff[b]
	}
	return coeff
}

// ---------------------------------------------------------------------------
// Word-mix inversion: y = T0[w0] ^ T1[w1] ^ T2[w2] ^ T3[w3], each Tp a
// 256-entry uint32 table whose difference set is an 8-dim GF(2) subspace.
// ---------------------------------------------------------------------------

type mixInverter struct {
	tables [4][]uint32 // unkeyed tables, indexed by byte position
	basis  [4][]uint32 // 8 independent difference vectors per position
	solver *gf2Solver
}

func newMixInverter(t0, t1, t2, t3 []uint32) (*mixInverter, error) {
	m := &mixInverter{tables: [4][]uint32{t0, t1, t2, t3}}
	var combined []uint32
	for p := 0; p < 4; p++ {
		t := m.tables[p]
		var indep []uint32
		// Find 8 linearly independent differences t[x]^t[0].
		var piv [32]uint32
		var has [32]bool
		for x := 0; x < 256 && len(indep) < 8; x++ {
			v := t[x] ^ t[0]
			w := v
			for w != 0 {
				b := 31
				for w&(1<<uint(b)) == 0 {
					b--
				}
				if has[b] {
					w ^= piv[b]
				} else {
					piv[b] = w
					has[b] = true
					indep = append(indep, v)
					break
				}
			}
		}
		if len(indep) != 8 {
			return nil, fmt.Errorf("table %d difference rank is %d, want 8", p, len(indep))
		}
		m.basis[p] = indep
		combined = append(combined, indep...)
	}
	solver, err := newGF2Solver(combined)
	if err != nil {
		return nil, err
	}
	m.solver = solver
	return m, nil
}

// invertWithKeys inverts the mix where each byte is first XORed with a key
// byte: y = T0[w0^k0] ^ T1[w1^k1] ^ T2[w2^k2] ^ T3[w3^k3].
func (m *mixInverter) invertWithKeys(y uint32, key uint32) uint32 {
	var keyed [4][]uint32
	var maps [4]map[uint32]byte
	var f0 uint32
	for p := 0; p < 4; p++ {
		kb := byte(key >> (8 * uint(p)))
		kt := make([]uint32, 256)
		for x := 0; x < 256; x++ {
			kt[x] = m.tables[p][x^int(kb)]
		}
		keyed[p] = kt
		f0 ^= kt[0]
		mp := make(map[uint32]byte, 256)
		for x := 0; x < 256; x++ {
			mp[kt[x]^kt[0]] = byte(x)
		}
		maps[p] = mp
	}
	coeff := m.solver.solve(y ^ f0)
	var w uint32
	for p := 0; p < 4; p++ {
		var v uint32
		for j := 0; j < 8; j++ {
			if coeff&(1<<uint(p*8+j)) != 0 {
				v ^= m.basis[p][j]
			}
		}
		w |= uint32(maps[p][v]) << (8 * uint(p))
	}
	return w
}

// invert inverts the unkeyed mix.
func (m *mixInverter) invert(y uint32) uint32 {
	return m.invertWithKeys(y, 0)
}

// ---------------------------------------------------------------------------
// Inverse byte-substitution tables (built once).
// ---------------------------------------------------------------------------

func invertByteTable(t []byte) []byte {
	inv := make([]byte, 256)
	for i, v := range t {
		inv[v] = byte(i)
	}
	return inv
}

var (
	invS3     [][]byte // 16 segments of tableS3
	invS10    [][]byte // 16 segments of tableS10
	invS2ByIx [][]byte // messageTableIndex(i) inverses, i in 0..143
	invS4ByIx [][]byte // permuteTable2(i) inverses, i in 0..143

	cycleMixInv *mixInverter // tables by byte position: S8, S7, S6, S5
	msgMixInv   *mixInverter // tableS9 segments 0,1,2,3
)

func init() {
	invS3 = make([][]byte, 16)
	invS10 = make([][]byte, 16)
	for seg := 0; seg < 16; seg++ {
		invS3[seg] = invertByteTable(tableS3[seg*256 : seg*256+256])
		invS10[seg] = invertByteTable(tableS10[seg*256 : seg*256+256])
	}
	invS2ByIx = make([][]byte, 144)
	invS4ByIx = make([][]byte, 144)
	for i := 0; i < 144; i++ {
		invS2ByIx[i] = invertByteTable(messageTableIndex(i))
		invS4ByIx[i] = invertByteTable(permuteTable2(i))
	}
	var err error
	cycleMixInv, err = newMixInverter(tableS8[:], tableS7[:], tableS6[:], tableS5[:])
	if err != nil {
		panic("cycle mix inverter: " + err.Error())
	}
	msgMixInv, err = newMixInverter(
		tableS9[0x000:0x100], tableS9[0x100:0x200],
		tableS9[0x200:0x300], tableS9[0x300:0x400])
	if err != nil {
		panic("message mix inverter: " + err.Error())
	}
}

// ---------------------------------------------------------------------------
// Inverse substitution steps. All substitution layers in playfair.go share
// one byte-position permutation sigma:
//
//	target 0<-0, 4<-4, 8<-8, 12<-12 (fixed positions)
//	target 13<-9, 9<-5, 5<-1, 1<-13  (4-cycle)
//	target 2<-10, 10<-2; 6<-14, 14<-6 (2-cycles)
//	target 3<-7, 7<-11, 11<-15, 15<-3 (4-cycle)
//
// Forward: out[t] = S_t(in[sigma(t)]) (^ key). Inverse below recovers
// in[sigma(t)] = invS_t(out[t] (^ key)) for every target t.
// ---------------------------------------------------------------------------

// substSource gives, for each target position, the source position.
var substSource = [16]int{
	0, 13, 10, 7,
	4, 1, 14, 11,
	8, 5, 2, 15,
	12, 9, 6, 3,
}

// invertSubst applies the inverse of a substitution layer whose per-target
// inverse tables are inv (inv[t] undoes the S-box applied at target t).
// key, when non-nil, is XORed with the output byte before the inverse S-box
// (undoing the forward layer's trailing XOR).
func invertSubst(block []byte, inv [][]byte, key []byte) {
	var out [16]byte
	copy(out[:], block)
	for t := 0; t < 16; t++ {
		v := out[t]
		if key != nil {
			v ^= key[t]
		}
		block[substSource[t]] = inv[t][v]
	}
}

// permuteBlock1Inverse undoes permuteBlock1. Note playfair.go's
// permuteBlock1 uses a permuted segment assignment (target -> segment):
// 0->0, 4->4, 8->8, 12->12, 13->1, 9->13, 5->9, 1->5, 2->10, 10->2,
// 6->14, 14->6, 3->15, 7->3, 11->7, 15->11.
var permute1Seg = [16]int{
	0, 5, 10, 15,
	4, 9, 14, 3,
	8, 13, 2, 7,
	12, 1, 6, 11,
}

func permuteBlock1Inverse(block []byte) {
	inv := make([][]byte, 16)
	for t := 0; t < 16; t++ {
		inv[t] = invS3[permute1Seg[t]]
	}
	invertSubst(block, inv, nil)
}

// permuteBlock2Inverse undoes permuteBlock2(block, round): its tables are
// indexed by target position, permuteTable2(round*16 + t).
func permuteBlock2Inverse(block []byte, round int) {
	inv := make([][]byte, 16)
	for t := 0; t < 16; t++ {
		inv[t] = invS4ByIx[round*16+t]
	}
	invertSubst(block, inv, nil)
}

// ---------------------------------------------------------------------------
// cycleInverse undoes cycle() in place.
// Forward:  block ^= ks[10]; permuteBlock1;
//           9 rounds r=0..8 { wordMix(ks[9-r]); permuteBlock2(8-r) };
//           block ^= ks[0].
// ---------------------------------------------------------------------------

func cycleInverse(block []byte, keySchedule *[11][4]uint32) {
	xorKey := func(ks [4]uint32) {
		for k := 0; k < 4; k++ {
			v := binary.LittleEndian.Uint32(block[4*k:]) ^ ks[k]
			binary.LittleEndian.PutUint32(block[4*k:], v)
		}
	}
	xorKey(keySchedule[0])
	for r := 8; r >= 0; r-- {
		permuteBlock2Inverse(block, 8-r)
		ks := keySchedule[9-r]
		for k := 0; k < 4; k++ {
			w := binary.LittleEndian.Uint32(block[4*k:])
			binary.LittleEndian.PutUint32(block[4*k:], cycleMixInv.invertWithKeys(w, ks[k]))
		}
	}
	permuteBlock1Inverse(block)
	xorKey(keySchedule[10])
}

// ---------------------------------------------------------------------------
// playfairEncrypt is the inverse of playfairDecrypt: given the 164-byte
// keymsg and the desired 16-byte key output, produce a 72-byte ekey that
// playfairDecrypt maps back to that key.
// Forward:  blockIn = cycle(zXor(chunk2)); keyOut = zXor(xXor(blockIn^chunk1))
// where chunk1 = ekey[16:32], chunk2 = ekey[56:72].
// ---------------------------------------------------------------------------

func playfairEncrypt(keymsg []byte, keyOut []byte) []byte {
	sapKey := generateSessionKey(defaultSap, keymsg)
	var keySchedule [11][4]uint32
	generateKeySchedule(sapKey, &keySchedule)

	// Undo the outer XOR layers (zXor and xXor are involutions and commute).
	tmp := make([]byte, 16)
	copy(tmp, keyOut)
	zXor(tmp, tmp, 1)
	xXor(tmp, tmp, 1)

	chunk1 := make([]byte, 16)
	_, _ = rand.Read(chunk1)
	block := make([]byte, 16)
	for i := 0; i < 16; i++ {
		block[i] = tmp[i] ^ chunk1[i]
	}
	cycleInverse(block, &keySchedule)
	chunk2 := make([]byte, 16)
	zXor(block, chunk2, 1)

	ekey := make([]byte, 72)
	_, _ = rand.Read(ekey)
	copy(ekey[16:32], chunk1)
	copy(ekey[56:72], chunk2)
	return ekey
}

// ---------------------------------------------------------------------------
// encryptMessage is the inverse of decryptMessage: it encrypts a 128-byte
// plaintext into the 128 ciphertext bytes carried in a 164-byte keymsg
// (offsets 16..144). All modes use CBC chaining (P = D(C) ^ Cprev); they
// differ only in the IV and the messageKey table.
// Forward per block: 9 rounds j=0..8 { subst(base=0x80-0x10*j); S9 mix };
// final S10 subst; XOR with previous ciphertext block (or IV).
// ---------------------------------------------------------------------------

func encryptBlockCore(block []byte, mode int) {
	// Undo the final S10 substitution first.
	inv := make([][]byte, 16)
	for t := 0; t < 16; t++ {
		inv[t] = invS10[t]
	}
	invertSubst(block, inv, nil)
	// Then the 9 rounds in reverse: inverse S9 mix, inverse substitution.
	for j := 8; j >= 0; j-- {
		for k := 0; k < 4; k++ {
			w := binary.LittleEndian.Uint32(block[4*k:])
			binary.LittleEndian.PutUint32(block[4*k:], msgMixInv.invert(w))
		}
		base := 0x80 - 0x10*j
		invR := make([][]byte, 16)
		key := make([]byte, 16)
		for t := 0; t < 16; t++ {
			invR[t] = invS2ByIx[base+t]
			key[t] = messageKey[mode][base+t]
		}
		invertSubst(block, invR, key)
	}
}

func encryptMessage(plain []byte, mode int) []byte {
	out := make([]byte, 128)
	prev := messageKeyIV(mode)
	for i := 0; i < 8; i++ {
		block := make([]byte, 16)
		for j := 0; j < 16; j++ {
			block[j] = plain[16*i+j] ^ prev[j]
		}
		encryptBlockCore(block, mode)
		copy(out[16*i:16*i+16], block)
		prev = out[16*i : 16*i+16]
	}
	return out
}

// buildKeymsg assembles a 164-byte FairPlay handshake message whose
// decrypted payload is the given 128-byte plaintext. Byte 4 is 0x03 and
// byte 12 carries the mode, as the receiver's fp-setup handler requires.
func buildKeymsg(plain []byte, mode int) []byte {
	msg := make([]byte, 164)
	_, _ = rand.Read(msg)
	msg[4] = 0x03
	msg[12] = byte(mode)
	copy(msg[16:144], encryptMessage(plain, mode))
	return msg
}
