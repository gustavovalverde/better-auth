---
"better-auth": patch
"@better-auth/oauth-provider": patch
---

Add ML-DSA-65 to JWT signing key configurations and OAuth resource signing policies. The JWT plugin publishes the public key as an RFC 9964 AKP JWK on runtimes that support ML-DSA.
