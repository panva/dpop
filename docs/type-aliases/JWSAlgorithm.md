# Type Alias: JWSAlgorithm

[💗 Help the project](https://github.com/sponsors/panva)

Support from the community to continue maintaining and improving this module is welcome. If you find the module useful, please consider supporting the project by [becoming a sponsor](https://github.com/sponsors/panva).

***

• **JWSAlgorithm** = `"ES256"` \| `"ES384"` \| `"Ed25519"` \| `"ML-DSA-44"` \| `"RS256"` \| `"RS384"` \| `"RS512"` \| `"PS256"` \| `"PS384"` \| `"PS512"`

Supported JWS `alg` Algorithm identifiers.

## Examples

**CryptoKey algorithm for the ES256 JWS Algorithm Identifier**

```ts
interface ES256Algorithm extends EcKeyAlgorithm {
  name: 'ECDSA'
  namedCurve: 'P-256'
}
```

**CryptoKey algorithm for the ES384 JWS Algorithm Identifier**

```ts
interface ES384Algorithm extends EcKeyAlgorithm {
  name: 'ECDSA'
  namedCurve: 'P-384'
}
```

**CryptoKey algorithm for the Ed25519 JWS Algorithm Identifier**

```ts
interface Ed25519Algorithm extends Algorithm {
  name: 'Ed25519'
}
```

**CryptoKey algorithm for the ML-DSA-44 JWS Algorithm Identifier**

```ts
interface MlDsa44Algorithm extends Algorithm {
  name: 'ML-DSA-44'
}
```

**CryptoKey algorithm for the PS256 JWS Algorithm Identifier**

```ts
interface PS256Algorithm extends RsaHashedKeyAlgorithm {
  name: 'RSA-PSS'
  hash: { name: 'SHA-256' }
}
```

**CryptoKey algorithm for the PS384 JWS Algorithm Identifier**

```ts
interface PS384Algorithm extends RsaHashedKeyAlgorithm {
  name: 'RSA-PSS'
  hash: { name: 'SHA-384' }
}
```

**CryptoKey algorithm for the PS512 JWS Algorithm Identifier**

```ts
interface PS512Algorithm extends RsaHashedKeyAlgorithm {
  name: 'RSA-PSS'
  hash: { name: 'SHA-512' }
}
```

**CryptoKey algorithm for the RS256 JWS Algorithm Identifier**

```ts
interface RS256Algorithm extends RsaHashedKeyAlgorithm {
  name: 'RSASSA-PKCS1-v1_5'
  hash: { name: 'SHA-256' }
}
```

**CryptoKey algorithm for the RS384 JWS Algorithm Identifier**

```ts
interface RS384Algorithm extends RsaHashedKeyAlgorithm {
  name: 'RSASSA-PKCS1-v1_5'
  hash: { name: 'SHA-384' }
}
```

**CryptoKey algorithm for the RS512 JWS Algorithm Identifier**

```ts
interface RS512Algorithm extends RsaHashedKeyAlgorithm {
  name: 'RSASSA-PKCS1-v1_5'
  hash: { name: 'SHA-512' }
}
```
