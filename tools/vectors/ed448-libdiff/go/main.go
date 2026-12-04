package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	circl "github.com/cloudflare/circl/sign/ed448"
	gocrypto "go.entitychurch.org/entity-core-go/core/crypto"
)

type V struct{ Name, Public_key, Message, Signature, Expect string }

func main() {
	var doc struct{ Vectors []V }
	b, _ := os.ReadFile(os.Args[1])
	if err := json.Unmarshal(b, &doc); err != nil {
		panic(err)
	}
	for _, v := range doc.Vectors {
		pk, _ := hex.DecodeString(v.Public_key)
		m, _ := hex.DecodeString(v.Message)
		s, _ := hex.DecodeString(v.Signature)
		raw := func() (ok bool) {
			defer func() {
				if recover() != nil {
					ok = false
				}
			}()
			return circl.Verify(circl.PublicKey(pk), m, s, "")
		}()
		seat := gocrypto.Verify(gocrypto.KeyTypeEd448, pk, m, s)
		fmt.Printf("%s\t%s\tcircl=%v\tgo-seat=%v\n", v.Name, v.Expect, raw, seat)
	}
}
