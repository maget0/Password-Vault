# Secure Password Manager

A secure, efficient password manager built on the [SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto) API, implementing authenticated encryption, keyed hashing, and password-based key derivation to protect a key-value store of domain/password pairs.

> **Note:** This is an educational implementation built for a cryptography course assignment. It is not a substitute for a production password manager — several real-world security considerations (secure deletion, memory scrubbing, hardware-backed key storage, etc.) are out of scope.

## Features

- **Confidentiality & integrity** for every stored password via AES-GCM authenticated encryption
- **Hidden domain names** — the key-value store never stores a domain name in the clear; it stores `HMAC(domain)` instead
- **Hidden password lengths** — every password is padded to a fixed length before encryption, so ciphertext size reveals nothing about the real password's length
- **Swap-attack resistant** — each ciphertext is cryptographically bound to its domain name via AES-GCM associated data
- **Rollback-attack resistant** — `dump()` returns a SHA-256 checksum that `load()` can verify against trusted storage
- **Slow, salted key derivation** — PBKDF2 (100,000 iterations) turns the master password into a master key, which is then fanned out into purpose-specific sub-keys via HMAC

## File Structure

```
.
├── password-manager.js      # Keychain class — the implementation
├── lib.js                   # Buffer/string/Base64 conversion helpers
└── test/
    └── test-password-manager.js   # Mocha + expect.js test suite
```

## Setup

Requires [Node.js](https://nodejs.org/).

```bash
npm install mocha expect.js
```

## Running the Tests

```bash
npx mocha test/test-password-manager.js
```

All 11 tests (functionality + security) should pass.

## API

| Method | Description |
|---|---|
| `Keychain.init(password)` | Creates a new, empty keychain protected by `password`. |
| `Keychain.load(password, repr, trustedDataCheck)` | Restores a keychain from a serialized string. Throws if `password` is wrong or if `trustedDataCheck` doesn't match (rollback detection). |
| `keychain.set(name, value)` | Stores or updates the password for domain `name`. |
| `keychain.get(name)` | Returns the password for `name`, or `null` if it isn't stored. |
| `keychain.remove(name)` | Deletes the entry for `name`. Returns `true`/`false`. |
| `keychain.dump()` | Returns `[serializedJSON, checksum]` for persistence. |

## How It Works

### Key derivation

```
master password
      │  PBKDF2 (100,000 iterations, random 128-bit salt)
      ▼
   master key                      (never stored)
      │
      ├── HMAC(masterKey, "hmac-key-derivation") → hmacKey   (hides domain names)
      └── HMAC(masterKey, "aes-key-derivation")  → aesKey    (encrypts passwords)
```

A single slow PBKDF2 call produces one master key, which is then cheaply split into two purpose-specific sub-keys using HMAC as a pseudorandom function (PRF). This avoids paying PBKDF2's deliberate cost more than once per unlock.

A `passwordCheck` value — `HMAC(hmacKey, "password-check")` — is stored alongside the vault so `load()` can verify a candidate password is correct without ever storing the password itself.

### Storage layout

```js
// Persisted (safe for an adversary to see)
this.data = {
  kvs: {
    "<base64 HMAC(domain)>": {
      iv:    "<base64, 12-byte random nonce>",
      value: "<base64 AES-GCM ciphertext>"
    },
    ...
  },
  salt: "<base64>",
  passwordCheck: "<base64>"
}

// In-memory only, never serialized
this.secrets = { hmacKey, aesKey }
```

### Setting a password

1. Hide the domain: `key = HMAC(hmacKey, domain)`.
2. Pad the password to `MAX_PASSWORD_LENGTH` (64 bytes) with null bytes, so ciphertext length is constant regardless of the real password length.
3. Encrypt with AES-GCM using a fresh random IV, passing the **plaintext domain name** as associated data (authenticated but not encrypted).
4. Store `{ iv, value }` under `key`.

### Getting a password

1. Recompute `key = HMAC(hmacKey, domain)` and look it up.
2. Decrypt with AES-GCM, passing the same domain name as associated data.
3. Strip the trailing null-byte padding and return the result.

If an entry's ciphertext was swapped with a different domain's (a **swap attack**), the associated data won't match what was used at encryption time, and `decrypt` throws rather than silently returning the wrong password.

### Persistence and rollback protection

`dump()` returns `[JSON.stringify(this.data), SHA256(that JSON)]`. The checksum is meant to be kept somewhere the attacker cannot modify (e.g. a separate trusted store). `load()`, given that checksum, recomputes the hash of the data it's restoring and refuses to proceed if it doesn't match — this is what detects a **rollback attack**, where an adversary replaces the current (valid, encrypted) database with an older, also-valid version.

## Security Notes

- **Password length hiding**: achieved via fixed-length padding before encryption (see `set`/`get`).
- **Swap-attack defense**: achieved via AES-GCM associated data binding each ciphertext to its domain.
- **Rollback defense**: requires a trusted, adversary-inaccessible location to store the checksum returned by `dump()` — the checksum alone, stored alongside the data it protects, cannot defend against rollback.
- **Record-count leakage**: the current implementation leaks the exact number of stored entries (the size of `kvs`). A possible mitigation is padding `kvs` with dummy entries up to the next power of two.
- All functions call PBKDF2 at most once, as required — sub-keys are derived cheaply via HMAC afterward.

## Known Limitations

- No UI; this is a library only (see the companion browser demo if a visual walkthrough is needed).
- No secure erasure of key material from memory.
- Assumes passwords are at most 64 characters (`MAX_PASSWORD_LENGTH`).
