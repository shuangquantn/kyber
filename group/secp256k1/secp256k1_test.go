package secp256k1

import (
	"bytes"
	"testing"
)

func TestArithmeticAndEncoding(t *testing.T) {
	c := new(Curve)
	a := c.Scalar().SetInt64(7)
	b := c.Scalar().SetInt64(11)
	if !c.Scalar().Sub(c.Scalar().Add(a, b), b).Equal(a) {
		t.Fatal("scalar arithmetic")
	}
	p := c.Point().Mul(a, nil)
	q := c.Point().Mul(b, nil)
	if !c.Point().Sub(c.Point().Add(p, q), q).Equal(p) {
		t.Fatal("point arithmetic")
	}
	for _, v := range []struct {
		name      string
		b         []byte
		unmarshal func([]byte) error
	}{
		{"point", mustPoint(p), c.Point().UnmarshalBinary},
		{"scalar", mustScalar(a), c.Scalar().UnmarshalBinary},
	} {
		if err := v.unmarshal(v.b); err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
	}
	if c.Point().(*point).IsCanonical(make([]byte, 32)) {
		t.Fatal("short point accepted")
	}
	if c.Scalar().(*scalar).IsCanonical(order.Bytes()) {
		t.Fatal("order accepted")
	}
	if !c.Point().Null().(*point).HasSmallOrder() || p.(*point).HasSmallOrder() {
		t.Fatal("order check")
	}
}
func mustPoint(p interface{ MarshalBinary() ([]byte, error) }) []byte {
	b, _ := p.MarshalBinary()
	return b
}
func mustScalar(s interface{ MarshalBinary() ([]byte, error) }) []byte {
	b, _ := s.MarshalBinary()
	return b
}
func TestHelpersAndSuite(t *testing.T) {
	c := new(Curve)
	a, _, seed := c.NewKeyAndSeedWithInput([]byte("seed"))
	b, _, seed2 := c.NewKeyAndSeedWithInput([]byte("seed"))
	if !a.Equal(b) || !bytes.Equal(seed, seed2) {
		t.Fatal("key derivation")
	}
	p := c.Point().(*point).Hash([]byte("message"), "domain")
	q := c.Point().(*point).Hash([]byte("message"), "domain")
	if !p.Equal(q) || p.(*point).HasSmallOrder() {
		t.Fatal("hash")
	}
	s := NewBlakeSHA256Secp256k1()
	var buf bytes.Buffer
	if err := s.Write(&buf, a, p); err != nil {
		t.Fatal(err)
	}
	x, y := s.Scalar(), s.Point()
	if err := s.Read(&buf, x, y); err != nil {
		t.Fatal(err)
	}
	if !x.Equal(a) || !y.Equal(p) {
		t.Fatal("suite round trip")
	}
}

func TestEmbedding(t *testing.T) {
	c := new(Curve)
	data := []byte("embedded bytes")
	p := c.Point().Embed(data, NewBlakeSHA256Secp256k1().RandomStream())
	got, err := p.Data()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("embedding: %x %v", got, err)
	}
}
