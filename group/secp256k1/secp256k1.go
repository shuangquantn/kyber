package secp256k1

import (
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"math/big"
	"reflect"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/secp256k1"
	"go.dedis.ch/fixbuf"
	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/compatible/compatiblemod"
	"go.dedis.ch/kyber/v4/group/internal/marshalling"
	"go.dedis.ch/kyber/v4/util/random"
	"go.dedis.ch/kyber/v4/xof/blake2xb"
)

var ec = ethcrypto.S256()
var order = new(big.Int).Set(ec.Params().N)
var modulus = compatiblemod.FromBigInt(order)
var errEncoding = errors.New("invalid secp256k1 encoding")

func fixed(x *big.Int) []byte   { b := make([]byte, 32); x.FillBytes(b); return b }
func reduced(b []byte) *big.Int { return new(big.Int).Mod(new(big.Int).SetBytes(b), order) }

type Curve struct{}

func (*Curve) String() string       { return "secp256k1" }
func (*Curve) ScalarLen() int       { return 32 }
func (*Curve) PointLen() int        { return 33 }
func (*Curve) Scalar() kyber.Scalar { return new(scalar) }
func (*Curve) Point() kyber.Point   { return new(point) }
func (c *Curve) NewKeyAndSeedWithInput(input []byte) (kyber.Scalar, []byte, []byte) {
	d := sha512.Sum512(input)
	return c.Scalar().SetBytes(d[:32]), input, append([]byte(nil), d[32:]...)
}
func (c *Curve) NewKeyAndSeed(stream cipher.Stream) (kyber.Scalar, []byte, []byte) {
	b := make([]byte, 32)
	random.Bytes(b, stream)
	return c.NewKeyAndSeedWithInput(b)
}
func (c *Curve) NewKey(stream cipher.Stream) kyber.Scalar {
	s, _, _ := c.NewKeyAndSeed(stream)
	return s
}

type scalar struct{ v big.Int }

func asScalar(s kyber.Scalar) *scalar             { return s.(*scalar) }
func (s *scalar) Equal(t kyber.Scalar) bool       { return s.v.Cmp(&asScalar(t).v) == 0 }
func (s *scalar) Set(t kyber.Scalar) kyber.Scalar { s.v.Set(&asScalar(t).v); return s }
func (s *scalar) Clone() kyber.Scalar             { return new(scalar).Set(s) }
func (s *scalar) SetInt64(v int64) kyber.Scalar   { s.v.SetInt64(v); s.v.Mod(&s.v, order); return s }
func (s *scalar) Zero() kyber.Scalar              { s.v.SetInt64(0); return s }
func (s *scalar) One() kyber.Scalar               { s.v.SetInt64(1); return s }
func (s *scalar) Add(a, b kyber.Scalar) kyber.Scalar {
	s.v.Add(&asScalar(a).v, &asScalar(b).v)
	s.v.Mod(&s.v, order)
	return s
}
func (s *scalar) Sub(a, b kyber.Scalar) kyber.Scalar {
	s.v.Sub(&asScalar(a).v, &asScalar(b).v)
	s.v.Mod(&s.v, order)
	return s
}
func (s *scalar) Neg(a kyber.Scalar) kyber.Scalar {
	s.v.Neg(&asScalar(a).v)
	s.v.Mod(&s.v, order)
	return s
}
func (s *scalar) Mul(a, b kyber.Scalar) kyber.Scalar {
	s.v.Mul(&asScalar(a).v, &asScalar(b).v)
	s.v.Mod(&s.v, order)
	return s
}
func (s *scalar) Div(a, b kyber.Scalar) kyber.Scalar {
	t := new(big.Int).ModInverse(&asScalar(b).v, order)
	if t == nil {
		panic("division by zero")
	}
	s.v.Mul(&asScalar(a).v, t)
	s.v.Mod(&s.v, order)
	return s
}
func (s *scalar) Inv(a kyber.Scalar) kyber.Scalar {
	t := new(big.Int).ModInverse(&asScalar(a).v, order)
	if t == nil {
		panic("inverse of zero")
	}
	s.v.Set(t)
	return s
}
func (s *scalar) Pick(r cipher.Stream) kyber.Scalar {
	s.v.Set(random.Int(modulus, r).ToBigInt())
	return s
}
func (s *scalar) SetBytes(b []byte) kyber.Scalar { s.v.Set(reduced(b)); return s }
func (s *scalar) ByteOrder() kyber.ByteOrder     { return kyber.BigEndian }
func (s *scalar) GroupOrder() *compatiblemod.Mod { return modulus }
func (s *scalar) String() string                 { return hex.EncodeToString(fixed(&s.v)) }
func (s *scalar) MarshalSize() int               { return 32 }
func (s *scalar) MarshalBinary() ([]byte, error) { return fixed(&s.v), nil }
func (s *scalar) MarshalID() [8]byte             { return [8]byte{'s', 'e', 'c', 'p', '.', 's', 'c', 'a'} }
func (s *scalar) UnmarshalBinary(b []byte) error {
	if !s.IsCanonical(b) {
		return errEncoding
	}
	s.v.SetBytes(b)
	return nil
}
func (s *scalar) IsCanonical(b []byte) bool {
	return len(b) == 32 && new(big.Int).SetBytes(b).Cmp(order) < 0
}
func (s *scalar) MarshalTo(w io.Writer) (int, error) { return marshalling.ScalarMarshalTo(s, w) }
func (s *scalar) UnmarshalFrom(r io.Reader) (int, error) {
	return marshalling.ScalarUnmarshalFrom(s, r)
}

type point struct{ x, y *big.Int }

func (p *point) isNull() bool      { return p.x == nil }
func (p *point) Null() kyber.Point { p.x, p.y = nil, nil; return p }
func (p *point) Base() kyber.Point {
	p.x = new(big.Int).Set(ec.Params().Gx)
	p.y = new(big.Int).Set(ec.Params().Gy)
	return p
}
func (p *point) Set(q kyber.Point) kyber.Point {
	a := q.(*point)
	if a.isNull() {
		return p.Null()
	}
	p.x = new(big.Int).Set(a.x)
	p.y = new(big.Int).Set(a.y)
	return p
}
func (p *point) Clone() kyber.Point { return new(point).Set(p) }
func (p *point) Equal(q kyber.Point) bool {
	a := q.(*point)
	if p.isNull() || a.isNull() {
		return p.isNull() && a.isNull()
	}
	return p.x.Cmp(a.x) == 0 && p.y.Cmp(a.y) == 0
}
func (p *point) Add(a, b kyber.Point) kyber.Point {
	x, y := a.(*point), b.(*point)
	if x.isNull() {
		return p.Set(y)
	}
	if y.isNull() {
		return p.Set(x)
	}
	if x.x.Cmp(y.x) == 0 && x.y.Cmp(y.y) != 0 {
		return p.Null()
	}
	p.x, p.y = ec.Add(x.x, x.y, y.x, y.y)
	return p
}
func (p *point) Neg(a kyber.Point) kyber.Point {
	q := a.(*point)
	if q.isNull() {
		return p.Null()
	}
	p.x = new(big.Int).Set(q.x)
	p.y = new(big.Int).Neg(q.y)
	p.y.Mod(p.y, ec.Params().P)
	return p
}
func (p *point) Sub(a, b kyber.Point) kyber.Point { return p.Add(a, new(point).Neg(b)) }
func (p *point) Mul(s kyber.Scalar, q kyber.Point) kyber.Point {
	v := asScalar(s)
	if v.v.Sign() == 0 {
		return p.Null()
	}
	if q == nil {
		p.x, p.y = ec.ScalarBaseMult(fixed(&v.v))
		return p
	}
	a := q.(*point)
	if a.isNull() {
		return p.Null()
	}
	p.x, p.y = ec.ScalarMult(a.x, a.y, fixed(&v.v))
	return p
}
func (p *point) String() string   { b, _ := p.MarshalBinary(); return hex.EncodeToString(b) }
func (p *point) MarshalSize() int { return 33 }
func (p *point) MarshalBinary() ([]byte, error) {
	if p.isNull() {
		return make([]byte, 33), nil
	}
	return secp256k1.CompressPubkey(p.x, p.y), nil
}
func (p *point) MarshalID() [8]byte { return [8]byte{'s', 'e', 'c', 'p', '.', 'p', 't', '.'} }
func (p *point) IsCanonical(b []byte) bool {
	if len(b) != 33 {
		return false
	}
	if b[0] == 0 {
		for _, v := range b[1:] {
			if v != 0 {
				return false
			}
		}
		return true
	}
	if b[0] != 2 && b[0] != 3 {
		return false
	}
	x, y := secp256k1.DecompressPubkey(b)
	return x != nil && y != nil && ec.IsOnCurve(x, y)
}
func (p *point) UnmarshalBinary(b []byte) error {
	if !p.IsCanonical(b) {
		return errEncoding
	}
	if b[0] == 0 {
		p.Null()
		return nil
	}
	p.x, p.y = secp256k1.DecompressPubkey(b)
	return nil
}
func (p *point) MarshalTo(w io.Writer) (int, error)     { return marshalling.PointMarshalTo(p, w) }
func (p *point) UnmarshalFrom(r io.Reader) (int, error) { return marshalling.PointUnmarshalFrom(p, r) }
func (p *point) HasSmallOrder() bool                    { return p.isNull() }
func (p *point) Hash(m []byte, dst string) kyber.Point {
	var counter uint32
	for {
		h := sha512.New()
		h.Write([]byte("kyber-secp256k1-hash-v1"))
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(dst)))
		h.Write(n[:])
		h.Write([]byte(dst))
		binary.BigEndian.PutUint64(n[:], uint64(len(m)))
		h.Write(n[:])
		h.Write(m)
		binary.BigEndian.PutUint32(n[:4], counter)
		h.Write(n[:4])
		v := reduced(h.Sum(nil))
		if v.Sign() != 0 {
			return p.Mul(new(scalar).SetBytes(v.Bytes()), nil)
		}
		counter++
	}
}
func (p *point) EmbedLen() int { return 28 }
func (p *point) Embed(data []byte, r cipher.Stream) kyber.Point {
	if data == nil {
		return p.Mul(new(scalar).Pick(r), nil)
	}
	if len(data) > p.EmbedLen() {
		data = data[:p.EmbedLen()]
	}
	for {
		b := make([]byte, 32)
		random.Bytes(b, r)
		b[0] = byte(len(data))
		copy(b[1:], data)
		b[29], b[30], b[31] = 0, 0, 0
		random.Bytes(b[29:], r)
		enc := append([]byte{2}, b...)
		if p.UnmarshalBinary(enc) == nil {
			return p
		}
	}
}
func (p *point) Pick(r cipher.Stream) kyber.Point { return p.Embed(nil, r) }
func (p *point) Data() ([]byte, error) {
	if p.isNull() {
		return nil, errEncoding
	}
	b := fixed(p.x)
	n := int(b[0])
	if n > p.EmbedLen() {
		return nil, errEncoding
	}
	return append([]byte(nil), b[1:1+n]...), nil
}

type SuiteSecp256k1 struct {
	Curve
	r cipher.Stream
}

func (*SuiteSecp256k1) Hash() hash.Hash          { return sha256.New() }
func (*SuiteSecp256k1) XOF(key []byte) kyber.XOF { return blake2xb.New(key) }
func (s *SuiteSecp256k1) RandomStream() cipher.Stream {
	if s.r != nil {
		return s.r
	}
	return random.New()
}
func (s *SuiteSecp256k1) Read(r io.Reader, objs ...any) error         { return fixbuf.Read(r, s, objs...) }
func (s *SuiteSecp256k1) Write(w io.Writer, objs ...any) error        { return fixbuf.Write(w, objs...) }
func (s *SuiteSecp256k1) New(t reflect.Type) any                      { return marshalling.GroupNew(s, t) }
func NewBlakeSHA256Secp256k1() *SuiteSecp256k1                        { return new(SuiteSecp256k1) }
func NewBlakeSHA256Secp256k1WithRand(r cipher.Stream) *SuiteSecp256k1 { return &SuiteSecp256k1{r: r} }
