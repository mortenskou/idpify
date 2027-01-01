package server

import (
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"sync"
	"sync/atomic"
)

// The server tests build hundreds of servers, and making a 2048-bit RSA key
// for each (and for each extra algorithm and rotation) was most of their
// time. TestMain replaces newRSAKey with fastRSAKeys: keys built from pairs
// of 1024-bit primes made once, in parallel, so each call still gets a key
// no other call got, valid and of 2048 bits, at a fraction of the cost.

// testPrimes is how many primes are made: every pair of them is one key,
// 4950 keys in all; after that, keys are generated as in production.
const testPrimes = 100

var (
	primePool []*big.Int
	nextKey   atomic.Int64
)

// fastRSAKeys makes the primes and returns the key source for newRSAKey.
func fastRSAKeys() func() (*rsa.PrivateKey, error) {
	primePool = make([]*big.Int, testPrimes)
	e := big.NewInt(65537)
	one := big.NewInt(1)
	var wg sync.WaitGroup
	for i := range primePool {
		wg.Go(func() {
			for {
				p, err := rand.Prime(rand.Reader, 1024)
				if err == nil && new(big.Int).GCD(nil, nil, e, new(big.Int).Sub(p, one)).Cmp(one) == 0 {
					primePool[i] = p
					return
				}
			}
		})
	}
	wg.Wait()
	return func() (*rsa.PrivateKey, error) {
		k := int(nextKey.Add(1) - 1)
		n := len(primePool)
		for i := range n {
			if k < n-1-i {
				if key, err := keyFromPrimes(primePool[i], primePool[i+1+k]); err == nil {
					return key, nil
				}
				break
			}
			k -= n - 1 - i
		}
		return rsa.GenerateKey(rand.Reader, 2048)
	}
}

// keyFromPrimes is the RSA key with the primes p and q and exponent 65537.
func keyFromPrimes(p, q *big.Int) (*rsa.PrivateKey, error) {
	n := new(big.Int).Mul(p, q)
	if n.BitLen() != 2048 {
		return nil, errShortModulus
	}
	one := big.NewInt(1)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	d := new(big.Int).ModInverse(big.NewInt(65537), phi)
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 65537}, D: d, Primes: []*big.Int{p, q}}
	if err := key.Validate(); err != nil {
		return nil, err
	}
	key.Precompute()
	return key, nil
}

type keyError string

func (e keyError) Error() string { return string(e) }

const errShortModulus = keyError("the primes give a modulus shorter than 2048 bits")
