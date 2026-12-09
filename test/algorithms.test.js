import assert from 'node:assert/strict'
import { test } from 'node:test'

import { calculateJwkThumbprint, EmbeddedJWK, jwtVerify } from 'jose'

import { calculateThumbprint, generateKeyPair, generateProof } from '../build/index.js'

const algorithms = [
  'ES256',
  'ES384',
  'Ed25519',
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
]

// @ts-ignore
if (SubtleCrypto.supports?.('generateKey', 'ML-DSA-44')) {
  algorithms.push('ML-DSA-44')
}

test('DPoP proofs and thumbprints verify with jose', async () => {
  for (const alg of algorithms) {
    const keypair = await generateKeyPair(alg)
    const proof = await generateProof(keypair, 'https://example.com', 'GET')
    const { protectedHeader } = await jwtVerify(proof, EmbeddedJWK)
    const thumbprint = await calculateJwkThumbprint(protectedHeader.jwk)
    assert.equal(await calculateThumbprint(keypair.publicKey), thumbprint)
  }
})
