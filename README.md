# AleCGN.Security.Cryptography [![Nuget version (AleCGN.Security.Cryptography)](https://img.shields.io/nuget/v/AleCGN.Security.Cryptography)](https://nuget.org/packages/AleCGN.Security.Cryptography)  

Easy-to-use, misuse-resistant cryptographic library for .NET. High-level, interface-based APIs over vetted primitives (native .NET cryptography and BouncyCastle), with safe defaults, self-contained payload formats and fixed-time verification everywhere.

```
dotnet add package AleCGN.Security.Cryptography
dotnet add package AleCGN.Security.Cryptography.DependencyInjection   # optional DI integration
```

## Algorithms at a glance

| Category | Algorithms |
|---|---|
| Hash | SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512, BLAKE2b, BLAKE3 (MD5 and SHA-1 for interop) |
| Message authentication | HMAC with SHA-2 and SHA-3 (MD5 and SHA-1 for interop) |
| Key derivation | HKDF, Argon2id, scrypt, PBKDF2 |
| Password storage | Argon2id, scrypt, bcrypt, PBKDF2 |
| Symmetric encryption | AES-GCM, AES-CBC + HMAC, ChaCha20-Poly1305, XChaCha20-Poly1305 (128/192/256-bit AES keys) |
| Public-key encryption | RSA-OAEP, **ML-KEM**, **X-Wing** |
| Digital signatures | Ed25519, ECDSA, RSA-PSS, RSA PKCS#1 v1.5, **ML-DSA**, **SLH-DSA** |
| Key agreement and encapsulation | X25519, ECDH, **ML-KEM**, **X-Wing** |
| Encoding | Base64, Base64Url, Base32, hexadecimal |

In **bold**: resistant to quantum computers (see [Post-quantum cryptography](#post-quantum-cryptography)). Everything is also available in the [command-line interface](#command-line-interface-crypto).

**Verified conformance:** the implementations follow the official NIST (FIPS) and IETF (RFC) specifications and are tested on every framework against 5,826 vectors of [Project Wycheproof](https://github.com/C2SP/wycheproof) and of the NIST ACVP program, including malformed inputs that must be rejected. See [Standards and conformance](#standards-and-conformance), which also explains what this means for FIPS 140-3.

## Contents

- [Supported frameworks and backends](#supported-frameworks-and-backends)
- [Design principles](#design-principles)
- [Sync and async APIs](#sync-and-async-apis)
- [Encoders](#encoders)
- [Hashing](#hashing)
- [HMAC (message authentication)](#hmac-message-authentication)
- [Key derivation](#key-derivation)
  - [PBKDF2](#pbkdf2)
  - [Argon2id](#argon2id)
  - [scrypt](#scrypt)
  - [HKDF](#hkdf)
- [Password hashing (PasswordHasher)](#password-hashing-passwordhasher)
- [Authenticated encryption (AEAD)](#authenticated-encryption-aead)
  - [AES-GCM](#aes-gcm)
  - [AES-CBC + HMAC](#aes-cbc--hmac)
  - [ChaCha20-Poly1305](#chacha20-poly1305)
  - [XChaCha20-Poly1305](#xchacha20-poly1305)
- [Password-based encryption](#password-based-encryption)
- [File encryption](#file-encryption)
- [Windows DPAPI (DataProtection)](#windows-dpapi-dataprotection)
- [Asymmetric cryptography](#asymmetric-cryptography)
  - [Key pair generation (PEM)](#key-pair-generation-pem)
  - [RSA-OAEP encryption](#rsa-oaep-encryption)
  - [Digital signatures](#digital-signatures)
  - [Key agreement (X25519 and ECDH)](#key-agreement-x25519-and-ecdh)
- [Post-quantum cryptography](#post-quantum-cryptography)
  - [ML-KEM and X-Wing (encryption and key encapsulation)](#ml-kem-and-x-wing-encryption-and-key-encapsulation)
  - [ML-DSA and SLH-DSA (signatures)](#ml-dsa-and-slh-dsa-signatures)
- [Helpers](#helpers)
- [Dependency injection](#dependency-injection)
- [Command-line interface (crypto)](#command-line-interface-crypto)
- [Payload format reference](#payload-format-reference)
- [Thread safety](#thread-safety)
- [Error handling](#error-handling)
- [Standards and conformance](#standards-and-conformance)
- [Security notes](#security-notes)

---

## Supported frameworks and backends

The library multi-targets `netstandard2.0`, `netstandard2.1`, `net8.0` and `net10.0`. Consumers automatically get the best implementation available for their runtime — .NET 10 applications load a dedicated `net10.0` build (same modern code paths as `net8.0`, compiled and validated against the .NET 10 runtime):

| Feature            | netstandard2.0 (.NET Framework 4.6.1+, .NET Core 2.x) | netstandard2.1 (.NET Core 3.x, Mono, Xamarin)                    | net8.0 / net10.0                             |
| ------------------ | ----------------------------------------------------- | ---------------------------------------------------------------- | -------------------------------------------- |
| AES-GCM            | BouncyCastle`GcmBlockCipher`                        | Native`System.Security.Cryptography.AesGcm` (spans, zero-copy) | Native`AesGcm` (hardware intrinsics)       |
| AES-CBC + HMAC     | Native                                                | Native                                                           | Native                                       |
| ChaCha20-Poly1305  | BouncyCastle                                          | BouncyCastle                                                     | BouncyCastle                                 |
| XChaCha20-Poly1305 | BouncyCastle + HChaCha20                              | BouncyCastle + HChaCha20                                         | BouncyCastle + HChaCha20                     |
| PBKDF2             | BouncyCastle`Pkcs5S2ParametersGenerator`            | `Rfc2898DeriveBytes`                                           | Static one-shot`Rfc2898DeriveBytes.Pbkdf2` |
| Argon2id           | BouncyCastle                                          | BouncyCastle                                                     | BouncyCastle                                 |
| HKDF               | BouncyCastle`HkdfBytesGenerator`                    | BouncyCastle                                                     | Native`System.Security.Cryptography.HKDF`  |
| SHA-3, BLAKE2b, BLAKE3 | BouncyCastle                                       | BouncyCastle                                                     | BouncyCastle                                 |
| scrypt, bcrypt     | BouncyCastle                                          | BouncyCastle                                                     | BouncyCastle                                 |
| Hash / HMAC        | Native                                                | Native                                                           | Native                                       |
| RSA / ECDSA / PEM  | BouncyCastle                                          | BouncyCastle                                                     | BouncyCastle                                 |
| Ed25519, X25519, ML-KEM, ML-DSA, SLH-DSA | BouncyCastle                    | BouncyCastle                                                     | BouncyCastle                                 |
| X-Wing             | Composition of BouncyCastle primitives                | Composition of BouncyCastle primitives                           | Composition of BouncyCastle primitives       |
| Random             | Shared`RandomNumberGenerator` instance              | `RandomNumberGenerator.Fill`                                   | `RandomNumberGenerator.Fill`               |
| Fixed-time compare | Constant-time loop                                    | `CryptographicOperations.FixedTimeEquals`                      | `CryptographicOperations.FixedTimeEquals`  |

All payload formats are **byte-for-byte identical across frameworks**: data encrypted or signed on .NET Framework 4.8 decrypts and verifies on .NET 8 and vice versa (covered by cross-framework functional checks in the sample suite).

Dependencies: [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.6.2, [System.Security.Cryptography.ProtectedData](https://www.nuget.org/packages/System.Security.Cryptography.ProtectedData) 10.0.9.

## Design principles

- **Interface-first.** Every service has an interface (`IAesGcm256`, `IPasswordHasher`, `ISHA256`, ...) for testability and DI.
- **Pluggable string encoding.** Classes that produce or consume strings take an [`IEncoder`](#encoders) in the constructor; the same operation can emit Base64, Base64Url, Base32 or hexadecimal without changing call sites.
- **Self-describing outputs.** Every encrypted payload, password hash and signature uses a canonical envelope that names the algorithm, format version and each field explicitly — nothing is ever inferred from byte positions or sizes. Text APIs emit PHC-style strings (`$aes256-gcm$v=1$<nonce>$<tag>$<ciphertext>`); binary APIs emit an equivalent tagged binary envelope with length-prefixed fields (see [Payload format reference](#payload-format-reference)). Everything needed to reverse the operation later (nonce, tag, salt, KDF parameters) travels inside the payload, and parameter upgrades never break old data.
- **Fixed-time verification.** All `Verify*` APIs (hash, HMAC, derived keys, passwords) compare in constant time to prevent timing attacks.
- **Defensive key handling.** Keys passed in are copied (caller mutations don't affect the instance); replaced or disposed keys are zeroed in memory.
- **Fail loudly on bad input.** Arguments are validated up front with descriptive `ArgumentException`s; authentication failures throw `CryptographicException` (or the BouncyCastle equivalent) rather than returning garbage.
- **Sync and async everywhere.** Every operation that performs I/O or non-trivial compute has an `*Async` counterpart accepting a `CancellationToken` (see [Sync and async APIs](#sync-and-async-apis)).

## Sync and async APIs

Every hash, HMAC, KDF, password-hashing, encryption, signing and key-generation operation is available in both forms. The async variants follow a consistent pattern:

- **I/O-bound operations** (file hashing/HMAC, file encryption, file signing, file encoding) are *truly asynchronous*: files are opened with `FileOptions.Asynchronous` and read/written with `ReadAsync`/`WriteAsync`. The `CancellationToken` is observed between buffer reads/chunks, so cancellation is responsive even on multi-gigabyte files. `IProgress<int>` reports percentage progress.
- **CPU-bound operations** (KDF derivation, AEAD encryption, RSA/ECDSA operations, key pair generation) are *offloaded to the thread pool* (`Task.Run`), keeping UI threads and ASP.NET request threads free during expensive work — an Argon2id derivation or a 4096-bit RSA key generation can take from hundreds of milliseconds to seconds. The `CancellationToken` cancels the work if it has not started yet; once the underlying primitive is running it completes (crypto primitives are not interruptible mid-computation).
- **Methods with `out` parameters** get dedicated async result types instead: `HashResult`/`FileHashResult` (`EncodedHash` + `HashBytes`), `KeyDerivationResult` (`Key` + `Salt`), `EncodedKeyDerivationResult` (`EncodedKey` + `EncodedSalt`), `KeyEncapsulationResult` and `EncodedKeyEncapsulationResult`.
- Exceptions from async methods (including validation errors) are delivered through the returned `Task`; cancellation surfaces as `OperationCanceledException`.

Deliberately sync-only: in-memory encoding (`IEncoder`), `SymmetricKeyHelper`, `CryptographyHelper` and `SetOrUpdateKey` — constant-time, allocation-only operations where an async wrapper would add overhead without ever unblocking anything.

```csharp
// Examples
HashResult hash = await sha256.ComputeTextHashAsync("abc", cancellationToken: ct);
KeyDerivationResult derived = await argon2id.DeriveKeyAsync(passwordBytes, ct);   // .Key + random .Salt
string phc = await passwordHasher.HashPasswordAsync(password, ct);
byte[] payload = await aes.EncryptDataAsync(data, associatedData, ct);
AsymmetricKeyPair pair = await rsaKeyPairHelper.GenerateKeyPairAsync(RsaKeySizes.KeySize4096Bits, ct);
```

---

## Encoders

Namespace: `AleCGN.Security.Cryptography.Encoders`

All encoders implement a single interface and are stateless (safe to share and reuse):

```csharp
public interface IEncoder
{
    string Encode(byte[] data);
    string Encode(string text);      // UTF-8 bytes of the text
    byte[] Decode(string encodedData);
}
```

They also implement `IFileEncoder`, which converts files of any size in blocks (constant memory), with the same result of encoding the whole content at once:

```csharp
public interface IFileEncoder
{
    void EncodeFile(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64, IProgress<int> progress = null);
    void DecodeFile(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64, IProgress<int> progress = null);
    Task EncodeFileAsync(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
    Task DecodeFileAsync(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
}
```

`DecodeFile` ignores line breaks, spaces and tabs, so files with wrapped lines (MIME, `base64` command) are accepted.

| Class                  | Format                                                                                         | Typical use                                             |
| ---------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| `Base64Encoder`      | Standard Base64 (RFC 4648 §4)                                                                 | General-purpose, storage, transport                     |
| `Base64UrlEncoder`   | URL-safe Base64, unpadded (RFC 4648 §5)                                                       | URLs, file names, JWT-like tokens, query strings        |
| `Base32Encoder`      | Base32, uppercase padded output (RFC 4648 §6); decoding accepts lowercase and missing padding | TOTP/2FA secrets, case-insensitive identifiers          |
| `HexadecimalEncoder` | Uppercase hex; decoding accepts lowercase and an optional`0x` prefix                         | Hash digests, debugging, interop with hex-based systems |

```csharp
IEncoder hex = new HexadecimalEncoder();
hex.Encode("abc");                   // "616263"
hex.Decode("0x616263");              // byte[] { 0x61, 0x62, 0x63 }

IEncoder b64url = new Base64UrlEncoder();
b64url.Encode(tokenBytes);           // no '+', '/', '=' — safe in URLs

IEncoder b32 = new Base32Encoder();
b32.Encode("foobar");                // "MZXW6YTBOI======"
b32.Decode("mzxw6ytboi");            // lowercase + unpadded accepted
```

Implementation notes: the hexadecimal encoder uses a lookup table and single-buffer conversion (no per-byte allocations); Base64 validation converts `FormatException` into a descriptive `ArgumentException`.

---

## Hashing

Namespace: `AleCGN.Security.Cryptography.Hash`

Classes: `MD5`, `SHA1`, `SHA256`, `SHA384`, `SHA512`, `SHA3_256`, `SHA3_384`, `SHA3_512` (FIPS 202), `BLAKE2b` (RFC 7693, 512 bits) and `BLAKE3` (256 bits) — all inherit `HashBase` and implement `IHash` (plus a marker interface each: `IMD5`, `ISHA256`, `IBLAKE3`, ...). All of them are available on **every** target framework and operating system.

```csharp
public interface IHash : IDisposable
{
    string ComputeHash(byte[] data, out byte[] hashBytes, int offset = 0, int count = 0);
    string ComputeTextHash(string text, out byte[] hashBytes, int offset = 0, int count = 0);
    string ComputeFileHash(string filePath, out byte[] hashBytes, int bufferSizeInKB = 64, long offset = 0, long count = 0);
    bool VerifyHash(byte[] data, byte[] hash, int offset = 0, int count = 0);
    bool VerifyTextHash(string text, string hash, int offset = 0, int count = 0);
    bool VerifyFileHash(string filePath, byte[] hash, long offset = 0, long count = 0);
    bool VerifyFileHash(string filePath, string hash, long offset = 0, long count = 0);

    // Async counterparts (CancellationToken everywhere; file overloads also take IProgress<int>)
    Task<HashResult> ComputeHashAsync(byte[] data, int offset = 0, int count = 0, CancellationToken cancellationToken = default);
    Task<HashResult> ComputeTextHashAsync(string text, int offset = 0, int count = 0, CancellationToken cancellationToken = default);
    Task<FileHashResult> ComputeFileHashAsync(string filePath, int bufferSizeInKB = 64, long offset = 0,
        long count = 0, IProgress<int> progress = null, CancellationToken cancellationToken = default);
    Task<bool> VerifyHashAsync(byte[] data, byte[] hash, int offset = 0, int count = 0, CancellationToken cancellationToken = default);
    Task<bool> VerifyTextHashAsync(string text, string hash, int offset = 0, int count = 0, CancellationToken cancellationToken = default);
    Task<bool> VerifyFileHashAsync(string filePath, byte[] hash, long offset = 0, long count = 0,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
    Task<bool> VerifyFileHashAsync(string filePath, string hash, long offset = 0, long count = 0,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
}
```

Semantics:

- The return value is the digest encoded with the injected `IEncoder`; the raw bytes come out via the `out` parameter (or `FileHashResult.HashBytes` in the async API).
- `offset`/`count` select a slice of the input; `count = 0` means "everything after `offset`".
- File hashing streams the file with a configurable buffer (default 64 KB), `FileShare.Read` and `FileOptions.SequentialScan` — constant memory for any file size. Progress is reported as an integer percentage via the `OnComputeFileHashProgressChanged` event (sync) or `IProgress<int>` (async).
- A `HashAlgorithm` instance is created and disposed **per operation**, so instances are reusable and thread-safe.
- All `Verify*` overloads use fixed-time comparison.

```csharp
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;

using var sha256 = new SHA256(new HexadecimalEncoder());

// Data / text
string digest = sha256.ComputeTextHash("abc", out byte[] raw);
// "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
bool ok = sha256.VerifyTextHash("abc", digest);

// Large file with progress + cancellation
var result = await sha256.ComputeFileHashAsync(@"C:\isos\image.iso",
    bufferSizeInKB: 256,
    progress: new Progress<int>(p => Console.Write($"\r{p}%")),
    cancellationToken: cts.Token);
Console.WriteLine(result.EncodedHash);

// Verify a downloaded file against a published checksum
bool intact = sha256.VerifyFileHash(@"C:\downloads\tool.zip", publishedSha256Hex);
```

**Use cases:** file integrity/checksum verification, content-addressed storage keys, deduplication, ETag generation, non-security fingerprinting (MD5/SHA1).

**Which one?** SHA-256 is the default choice. SHA-3 has a completely different design, useful as an alternative to SHA-2 or when a standard requires it. BLAKE2b and BLAKE3 are popular in checksums and deduplication; they are not accepted inside other algorithms (HMAC, HKDF, RSA, ECDSA), which have no standards for them.

> The names `SHA3_256`, `SHA256`, `HMACSHA3_256` etc. also exist in `System.Security.Cryptography`: import only one of the namespaces, or use an alias.

> ⚠️ MD5 and SHA-1 are broken for collision resistance. They are provided for interop and checksums only — never use them for signatures, certificates or password hashing.

---

## HMAC (message authentication)

Namespace: `AleCGN.Security.Cryptography.Hmac`

Classes: `HMACMD5`, `HMACSHA1`, `HMACSHA256`, `HMACSHA384`, `HMACSHA512`, `HMACSHA3_256`, `HMACSHA3_384`, `HMACSHA3_512` — all inherit `HmacBase` and implement `IHmac`. The API mirrors the hash module (data/text/file, sync/async, fixed-time `Verify*`), plus key management:

```csharp
public interface IHmac : IDisposable
{
    void SetOrUpdateKey(byte[] key);
    void SetOrUpdateKey(string encodedKey);
    string ComputeHmac(byte[] data, out byte[] hmacBytes, int offset = 0, int count = 0);
    string ComputeTextHmac(string text, out byte[] hmacBytes, int offset = 0, int count = 0);
    string ComputeFileHmac(string filePath, out byte[] hmacBytes, int bufferSizeInKB = 64, long offset = 0, long count = 0);
    bool VerifyHmac(byte[] data, byte[] hmac, int offset = 0, int count = 0);
    bool VerifyTextHmac(string text, string encodedHmac, int offset = 0, int count = 0);
    bool VerifyFileHmac(string filePath, byte[] hmac, long offset = 0, long count = 0);
    bool VerifyFileHmac(string filePath, string encodedHmac, long offset = 0, long count = 0);

    // Async counterparts, mirroring IHash: ComputeHmacAsync / ComputeTextHmacAsync (Task<HashResult>),
    // ComputeFileHmacAsync (Task<FileHashResult>, IProgress<int>), VerifyHmacAsync / VerifyTextHmacAsync /
    // VerifyFileHmacAsync (Task<bool>) — all accepting a CancellationToken.
}
```

Constructors: `(IEncoder)`, `(IEncoder, byte[] key)`, `(IEncoder, string encodedKey)`. HMAC accepts keys of any non-zero length; a key at least as long as the digest output is recommended (use [`SymmetricKeyHelper`](#helpers)). Keys are defensively copied and zeroed on replacement/`Dispose`. Using an instance before setting a key throws `CryptographicException`.

```csharp
using AleCGN.Security.Cryptography.Hmac;

byte[] key = new SymmetricKeyHelper(new Base64Encoder()).GenerateSecureRandom256BitKey();
using var hmac = new HMACSHA256(new HexadecimalEncoder(), key);

// Sign an outgoing webhook payload
string signature = hmac.ComputeTextHmac(jsonPayload, out _);

// Verify an incoming webhook (fixed-time — safe against timing attacks)
bool authentic = hmac.VerifyTextHmac(receivedPayload, receivedSignatureHeader);

// Authenticate a file
string fileMac = hmac.ComputeFileHmac(@"C:\exports\report.csv", out _);
```

**Use cases:** webhook signatures, API request signing, cookie/token integrity, authenticating files or messages between services that share a secret. For encrypting *and* authenticating in one step, prefer [AES-GCM](#aes-gcm).

---

## Key derivation

Namespace: `AleCGN.Security.Cryptography.KeyDerivation`

Four KDFs, two jobs:

| Class        | Algorithm           | Input                                 | Use when                                                |
| ------------ | ------------------- | ------------------------------------- | ------------------------------------------------------- |
| `Pbkdf2`   | PBKDF2 (RFC 8018)   | Low-entropy password                  | FIPS-constrained environments, interop                  |
| `Argon2id` | Argon2id (RFC 9106) | Low-entropy password                  | Best-practice password hashing/derivation (memory-hard) |
| `Scrypt`   | scrypt (RFC 7914)   | Low-entropy password                  | Memory-hard, when Argon2id is not an option or for interop |
| `Hkdf`     | HKDF (RFC 5869)     | **Already-strong** key material | Expanding a master key into sub-keys                    |

### PBKDF2

```csharp
// Configuration: PRF, iterations, salt size (bytes), derived key size (bytes)
var config = new Pbkdf2Configuration(Pbkdf2PseudoRandomFunction.HMACSHA256,
    iterations: 600_000, saltSize: 16, derivedKeySize: 32);

IPbkdf2 pbkdf2 = new Pbkdf2(new Base64Encoder());          // = Pbkdf2Configuration.Default (above values)
IPbkdf2 custom = new Pbkdf2(new Base64Encoder(), config);

// Derive with a generated random salt (out param)
byte[] key = pbkdf2.DeriveKey(passwordBytes, out byte[] salt);
string encodedKey = pbkdf2.DeriveTextKey("password", out string encodedSalt);

// Derive with a known salt (e.g. re-deriving for verification / interop)
byte[] again = pbkdf2.DeriveKey(passwordBytes, salt);

// Fixed-time verification
bool match = pbkdf2.VerifyKey(passwordBytes, salt, expectedKey);
bool match2 = pbkdf2.VerifyTextKey("password", encodedSalt, encodedKey);

// Async (out params become result objects)
KeyDerivationResult result = await pbkdf2.DeriveKeyAsync(passwordBytes, ct);          // .Key + .Salt
EncodedKeyDerivationResult text = await pbkdf2.DeriveTextKeyAsync("password", ct);    // .EncodedKey + .EncodedSalt
byte[] key2 = await pbkdf2.DeriveKeyAsync(passwordBytes, salt, ct);
bool ok = await pbkdf2.VerifyKeyAsync(passwordBytes, salt, expectedKey, ct);
```

- `Pbkdf2PseudoRandomFunction`: `HMACSHA1`, `HMACSHA256`, `HMACSHA384`, `HMACSHA512`.
- Defaults follow the OWASP recommendation (PBKDF2-HMAC-SHA256, 600,000 iterations).
- Configured salt size must be ≥ 8 bytes (RFC 8018); externally supplied salts are accepted at any non-zero length for interop.

### Argon2id

Memory-hard KDF — the current best practice for passwords. Backed by BouncyCastle on all frameworks (identical output everywhere).

```csharp
// memorySizeInKB, iterations, parallelism, saltSize, derivedKeySize
var config = new Argon2idConfiguration(19_456, 2, 1, 16, 32);   // = Argon2idConfiguration.Default (OWASP)

IArgon2id argon2 = new Argon2id(new Base64Encoder());           // default config
byte[] key = argon2.DeriveKey(passwordBytes, out byte[] salt);
bool ok = argon2.VerifyKey(passwordBytes, salt, key);           // fixed-time
```

API shape is identical to `Pbkdf2` (`DeriveKey`/`DeriveTextKey`/`VerifyKey`/`VerifyTextKey` plus the `*Async` counterparts with `CancellationToken`). Tune memory/iterations to your hardware budget; OWASP's minimum baseline is 19 MiB / t=2 / p=1. Argon2id is deliberately expensive — prefer `DeriveKeyAsync` on UI/server threads.

### scrypt

Memory-hard KDF, with the same API shape of `Pbkdf2` and `Argon2id`.

```csharp
// costFactor (N, power of 2), blockSize (r), parallelism (p), saltSize, derivedKeySize
var config = new ScryptConfiguration(131_072, 8, 1, 16, 32);    // = ScryptConfiguration.Default (OWASP)
IScrypt scrypt = new Scrypt(new Base64Encoder());               // default config

byte[] key = scrypt.DeriveKey(passwordBytes, out byte[] salt);
bool ok = scrypt.VerifyKey(passwordBytes, salt, key);           // fixed-time
```

The memory in use is `128 * N * r` bytes: 128 MiB with the default configuration.

### HKDF

Expands strong input key material (a master key, an ECDH shared secret, ...) into any number of purpose-bound sub-keys. **Not for passwords** — it is not designed to be slow.

```csharp
IHkdf hkdf = new Hkdf(new Base64Encoder());                          // HMAC-SHA256
IHkdf sha512 = new Hkdf(new Base64Encoder(), HashAlgorithmKind.SHA512);   // SHA-2 or SHA-3

byte[] encryptionKey = hkdf.DeriveKey(masterKey, derivedKeySize: 32,
    salt: appSalt,                                   // optional, recommended
    info: "encryption"u8.ToArray());                 // context binding — different info => independent key

byte[] macKey = hkdf.DeriveKey(masterKey, 32, appSalt, "mac"u8.ToArray());

string textKey = hkdf.DeriveTextKey("master-material", 32, salt: "app", info: "cache-signing");
byte[] asyncKey = await hkdf.DeriveKeyAsync(masterKey, 32, appSalt, infoBytes, ct);
```

**Use case:** one stored master secret, many independent keys — one per purpose (`info`) — with domain separation guaranteed by the KDF.

---

## Password hashing (PasswordHasher)

Namespace: `AleCGN.Security.Cryptography.KeyDerivation`

The recommended way to **store and verify user passwords**. Produces a single self-contained string in the PHC format — algorithm, version, parameters, salt and hash all embedded:

```
$argon2id$v=19$m=19456,t=2,p=1$<salt-b64>$<hash-b64>
$scrypt$ln=17,r=8,p=1$<salt-b64>$<hash-b64>
$2b$12$<salt and hash>                                (bcrypt, in its own standard format)
$pbkdf2-sha256$i=600000$<salt-b64>$<hash-b64>
```

```csharp
public interface IPasswordHasher
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string hashedPassword);   // fixed-time
    bool NeedsRehash(string hashedPassword);

    Task<string> HashPasswordAsync(string password, CancellationToken cancellationToken = default);
    Task<bool> VerifyPasswordAsync(string password, string hashedPassword, CancellationToken cancellationToken = default);
    Task<bool> NeedsRehashAsync(string hashedPassword, CancellationToken cancellationToken = default);
}
```

```csharp
IPasswordHasher hasher = new PasswordHasher();                     // Argon2id, OWASP defaults
// or: new PasswordHasher(new Argon2idConfiguration(...));
// or: new PasswordHasher(new Pbkdf2Configuration(...));           // PBKDF2 mode (e.g. FIPS)
// or: new PasswordHasher(new ScryptConfiguration(...));
// or: new PasswordHasher(new BcryptConfiguration(cost: 12));      // compatibility with other systems

// Registration
string stored = hasher.HashPassword(newUserPassword);              // store this single string

// Login
if (hasher.VerifyPassword(typedPassword, stored))
{
    // Parameter upgrade path: rehash transparently after a successful login
    if (hasher.NeedsRehash(stored))
    {
        stored = hasher.HashPassword(typedPassword);               // persist the new value
    }
}
```

Key properties:

- `VerifyPassword` parses the stored string and derives with the **stored** parameters — verification keeps working forever, even after you change the configured algorithm or costs.
- `NeedsRehash` returns `true` when the stored hash was produced with anything different from the current configuration (different algorithm, iterations, memory, salt/hash sizes) — the hook for gradual migration, including PBKDF2 or bcrypt → Argon2id.
- **bcrypt** only processes 72 bytes of the password. Instead of silently ignoring the rest, `HashPassword` rejects longer passwords and `VerifyPassword` returns `false` for them. Hashes of other systems with the `$2a$`, `$2b$` and `$2y$` prefixes are accepted.
- Malformed strings throw a descriptive `ArgumentException`; salts/hashes are unpadded Base64 per the PHC convention (interoperable with passlib and friends).

---

## Authenticated encryption (AEAD)

All AEAD ciphers share the same conventions:

- **Self-describing output:** text APIs return `$<algorithm>$v=1$<nonce>$<tag>$<ciphertext>` (unpadded Base64 fields); binary APIs return the equivalent tagged binary envelope. Algorithm, version and every field are explicit — a payload produced by `AesGcm128` is rejected by `AesGcm256` with a clear format error instead of a confusing authentication failure.
- A **fresh random nonce** (IV in AES-CBC) is generated per encryption (CSPRNG). You never manage nonces manually, which removes the classic catastrophic GCM misuse (nonce reuse).
- Optional **associated data (AAD)**: authenticated but not encrypted. Decryption fails if the AAD differs.
- `SetOrUpdateKey(byte[] | string)` swaps the key; old key material is zeroed. `Dispose()` zeroes the key.
- Tampering (any bit of ciphertext, tag, nonce or AAD) ⇒ authentication exception, never corrupted plaintext.

### AES-GCM

Namespace: `AleCGN.Security.Cryptography.Encryption.Algorithms.Aes`

Classes: `AesGcm128`, `AesGcm192`, `AesGcm256` (key sizes 16/24/32 bytes), implementing `IAesGcm128/192/256 : IAesGcmBase`:

```csharp
public interface IAesGcmBase : IEncryptionOperations, IDisposable
{
    byte[] EncryptData(byte[] data);                                   // from IEncryptionOperations
    byte[] EncryptData(byte[] data, byte[] associatedData);
    string EncryptText(string text);
    string EncryptText(string text, byte[] associatedData);
    byte[] DecryptData(byte[] encryptedDataWithMetadata);
    byte[] DecryptData(byte[] encryptedDataWithMetadata, byte[] associatedData);
    string DecryptText(string encryptedTextWithMetadata);
    string DecryptText(string encryptedTextWithMetadata, byte[] associatedData);

    // Async counterparts: every method above has an *Async version with a CancellationToken,
    // with and without associatedData (EncryptDataAsync, EncryptTextAsync, DecryptDataAsync, DecryptTextAsync).

    void SetOrUpdateKey(byte[] key);
    void SetOrUpdateKey(string encodedKey);
}
```

```csharp
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;

var encoder = new Base64Encoder();
byte[] key = new SymmetricKeyHelper(encoder).GenerateSecureRandom256BitKey();

using IAesGcm256 aes = new AesGcm256(encoder, key);
// also: new AesGcm256(encoder)                    -> call SetOrUpdateKey later
// also: new AesGcm256(encoder, encodedKeyString)  -> key stored as Base64/hex/etc.

// Text in, encoded text out (encoding = injected IEncoder)
string encrypted = aes.EncryptText("sensitive data");
string decrypted = aes.DecryptText(encrypted);

// Binding ciphertext to a context with AAD:
byte[] context = Encoding.UTF8.GetBytes($"user:{userId}|field:ssn");
byte[] payload = aes.EncryptData(ssnBytes, context);
// Moving this payload to another user's row makes decryption fail:
byte[] original = aes.DecryptData(payload, context);

// Async variants for large payloads / responsive threads:
byte[] payloadAsync = await aes.EncryptDataAsync(ssnBytes, context, ct);
string textAsync = await aes.DecryptTextAsync(encrypted, ct);
```

**Use cases:** encrypting database columns, secrets at rest, tokens, cache entries, message payloads. AAD is the right tool to bind a ciphertext to its owner/purpose (row id, tenant, field name) without storing extra data.

### AES-CBC + HMAC

Namespace: `AleCGN.Security.Cryptography.Encryption.Algorithms.Aes`

Classes: `AesCbc128`, `AesCbc192`, `AesCbc256` (key sizes 16/24/32 bytes), implementing `IAesCbc128/192/256 : IAesCbcBase` — the exact same API shape as AES-GCM, including associated data. CBC alone does not detect modified content, so the library only offers it authenticated, in the encrypt-then-MAC composition of RFC 7518 (section 5.2):

| Class | Composition | Tag |
|---|---|---|
| `AesCbc128` | AES-128-CBC + HMAC-SHA256 | 16 bytes |
| `AesCbc192` | AES-192-CBC + HMAC-SHA384 | 24 bytes |
| `AesCbc256` | AES-256-CBC + HMAC-SHA512 | 32 bytes |

```csharp
using IAesCbc256 aes = new AesCbc256(encoder, key);

string encrypted = aes.EncryptText("sensitive data", context);
string decrypted = aes.DecryptText(encrypted, context);
```

- You provide a single key with the usual size; the independent MAC and encryption keys are derived from it with HKDF.
- PKCS#7 padding. The tag is verified (fixed time) **before** decrypting, so padding errors are never revealed (no padding oracle).
- Safe to share between threads, unlike the AES-GCM classes.

**When to prefer it over AES-GCM:** only when CBC is a requirement (policies, hardware or environments without GCM). AES-GCM is faster and has smaller payloads.

### ChaCha20-Poly1305

Namespace: `AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20`

`ChaCha20Poly1305` (RFC 8439), 256-bit key only, implementing `IChaCha20Poly1305` — the exact same API shape and payload layout as AES-GCM. Backed by BouncyCastle on all frameworks, so it works everywhere with identical output (no OS/hardware dependency).

```csharp
using AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20;

using var chacha = new ChaCha20Poly1305(encoder, key256);
string encrypted = chacha.EncryptText("secret", "context"u8.ToArray());
string decrypted = chacha.DecryptText(encrypted, "context"u8.ToArray());
```

**When to prefer it over AES-GCM:** environments without AES hardware acceleration (older ARM/mobile/embedded), constant-time software guarantees, or protocol interop (TLS 1.3, WireGuard, age).

### XChaCha20-Poly1305

`XChaCha20Poly1305` (draft-irtf-cfrg-xchacha, compatible with libsodium), implementing `IXChaCha20Poly1305` — same API and key size (256 bits) of ChaCha20-Poly1305, with a 192-bit nonce.

```csharp
using var xchacha = new XChaCha20Poly1305(encoder, key256);
string encrypted = xchacha.EncryptText("secret", "context"u8.ToArray());
```

**When to prefer it:** when the same key encrypts a huge number of messages. Random nonces of 12 bytes limit AES-GCM and ChaCha20-Poly1305 to about 2³² messages per key; with 24 bytes, there is no practical limit.

---

## Password-based encryption

Namespace: `AleCGN.Security.Cryptography.Encryption.PasswordBased`

“Encrypt this with this password” in one call: PBKDF2 derives a 256-bit key, AES-GCM-256 encrypts, and the output is fully self-describing — `$pbe-aes256-gcm$v=1$pbkdf2-sha256,i=600000$<salt>$<nonce>$<tag>$<ciphertext>` — with the KDF parameters and salt **bound as associated data**: tampering with the stored parameters invalidates the ciphertext.

```csharp
public interface IPasswordBasedEncryption
{
    byte[] EncryptData(byte[] data, string password);
    string EncryptText(string text, string password);
    byte[] DecryptData(byte[] encryptedDataWithMetadata, string password);
    string DecryptText(string encryptedTextWithMetadata, string password);

    // + EncryptDataAsync / EncryptTextAsync / DecryptDataAsync / DecryptTextAsync (CancellationToken) —
    // recommended, since every call runs a full PBKDF2 derivation.
}
```

```csharp
using AleCGN.Security.Cryptography.Encryption.PasswordBased;

IPasswordBasedEncryption pbe = new PasswordBasedEncryption(new Base64Encoder());
// or with custom KDF cost: new PasswordBasedEncryption(encoder, new Pbkdf2Configuration(...))

string vault = pbe.EncryptText("my API token", masterPassword);
string token = pbe.DecryptText(vault, masterPassword);       // wrong password => CryptographicException
```

Decryption reads the KDF parameters from the payload itself, so **payloads created with older configurations keep decrypting** after you raise the iteration count. The derived key is zeroed after each operation.

**Use cases:** password-protected exports/backups, "remember this locally" vaults, config secrets protected by an operator passphrase.

---

## File encryption

Namespace: `AleCGN.Security.Cryptography.Encryption.Files`

Streaming, chunked encryption on top of any `IAesGcmBase`, `IAesCbcBase`, `IChaCha20Poly1305` or `IXChaCha20Poly1305` — files of any size with constant memory. Each chunk is an independent AEAD payload whose AAD binds the file id, the chunk index and a final-chunk flag, so **reordering, truncating, duplicating or dropping chunks makes decryption fail**.

```csharp
public interface IFileEncryption
{
    void EncryptFile(string inputFilePath, string outputFilePath, IProgress<int> progress = null);
    void DecryptFile(string inputFilePath, string outputFilePath, IProgress<int> progress = null);
    Task EncryptFileAsync(string inputFilePath, string outputFilePath,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
    Task DecryptFileAsync(string inputFilePath, string outputFilePath,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
}
```

```csharp
using AleCGN.Security.Cryptography.Encryption.Files;

using IAesGcm256 aes = new AesGcm256(new Base64Encoder(), key);
IFileEncryption files = new FileEncryption(aes);              // default chunk: 1 MB
// or: new FileEncryption(aes, chunkSizeInKB: 4096)
// or: new FileEncryption(chaCha20Poly1305) / new FileEncryption(aesCbc)

await files.EncryptFileAsync(@"D:\backups\db.bak", @"D:\backups\db.bak.enc",
    progress: new Progress<int>(p => Console.Write($"\r{p}%")),
    cancellationToken: cts.Token);

await files.DecryptFileAsync(@"D:\backups\db.bak.enc", @"D:\backups\db.bak.restored");
```

Details: decryption reads the chunk size from the file header (an instance configured differently still decrypts any file); a chunk flagged "last" must actually be the last (and must exist) or decryption fails; empty input files are rejected. See the exact byte layout in the [format reference](#payload-format-reference).

To encrypt files with a **password**, use `PasswordBasedFileEncryption` (PBKDF2 + chunked AES-256-GCM), which has the same methods with an additional `password` parameter:

```csharp
IPasswordBasedFileEncryption files = new PasswordBasedFileEncryption();   // = Pbkdf2Configuration.Default, 1 MB chunks
// or: new PasswordBasedFileEncryption(new Pbkdf2Configuration(...), chunkSizeInKB: 4096)

await files.EncryptFileAsync(@"D:\backups\db.bak", @"D:\backups\db.bak.enc", password, progress, cts.Token);
await files.DecryptFileAsync(@"D:\backups\db.bak.enc", @"D:\backups\db.bak.restored", password);
```

The KDF parameters and salt are stored in the file header and authenticated by every chunk, so files encrypted with older configurations keep decrypting and tampering with the parameters is detected. This format is different from the single payload produced by `PasswordBasedEncryption.EncryptData`: decrypt each one with the class that created it.

To encrypt files with **RSA**, **ML-KEM**, **X-Wing** or **Windows DPAPI**, which cannot process large contents by themselves, use `EnvelopeFileEncryption` (hybrid encryption). Each file is encrypted in AES-256-GCM chunks with its own random key, and only that key is encrypted by the algorithm you provide:

```csharp
// Anyone with the public key can encrypt; only the owner of the private key can decrypt
IFileEncryption sender = new EnvelopeFileEncryption(new RsaOaepEncryption(encoder, publicKeyPem: publicPem));
await sender.EncryptFileAsync(@"D:\backups\db.bak", @"D:\backups\db.bak.enc");

IFileEncryption receiver = new EnvelopeFileEncryption(new RsaOaepEncryption(encoder, privateKeyPem: privatePem));
await receiver.DecryptFileAsync(@"D:\backups\db.bak.enc", @"D:\backups\db.bak.restored");

// Post-quantum: see "ML-KEM and X-Wing"
IFileEncryption hybrid = new EnvelopeFileEncryption(new KemEncryption(encoder, new XWing(encoder, publicKeyPem: xWingPublicPem)));

// Windows DPAPI
IFileEncryption dpapiFiles = new EnvelopeFileEncryption(new DataProtection(encoder, DataProtectionConfiguration.Default));
```

**Use cases:** encrypted backups, large export files, media at rest — anywhere loading the whole file in memory is not an option.

---

## Windows DPAPI (DataProtection)

Namespace: `AleCGN.Security.Cryptography.Encryption.WindowsSelfManaged`

Wrapper over Windows `ProtectedData` (DPAPI): the **operating system owns the key**, removing key management entirely. Windows-only (annotated `[SupportedOSPlatform("windows")]` on .NET 8; throws `PlatformNotSupportedException` elsewhere).

```csharp
using AleCGN.Security.Cryptography.Encryption.WindowsSelfManaged;

var dp = new DataProtection(new Base64Encoder(), DataProtectionConfiguration.Default);
// Default = no extra entropy, DataProtectionScope.LocalMachine
// or: new DataProtectionConfiguration(optionalEntropy: extraSecretBytes, DataProtectionScope.CurrentUser)

string protectedValue = dp.EncryptText("connection string");
string plain = dp.DecryptText(protectedValue);
// Async: EncryptDataAsync / EncryptTextAsync / DecryptDataAsync / DecryptTextAsync
```

- `DataProtectionScope.CurrentUser`: only the same Windows user can decrypt.
- `DataProtectionScope.LocalMachine`: any process on the same machine can decrypt — combine with `optionalEntropy` (an app-specific secret required again at decryption) to restrict it.

**Use cases:** protecting local configuration secrets, cached credentials and connection strings on Windows services/desktop apps without managing keys.

---

## Asymmetric cryptography

Backed by BouncyCastle on all frameworks; keys travel as **PEM strings**.

### Key pair generation (PEM)

Namespace: `AleCGN.Security.Cryptography` (helpers live alongside `SymmetricKeyHelper`)

```csharp
// RSA — RsaKeySizes.KeySize2048Bits (default) | KeySize3072Bits | KeySize4096Bits
AsymmetricKeyPair rsaPair = new RsaKeyPairHelper().GenerateKeyPair(RsaKeySizes.KeySize2048Bits);

// ECDSA and ECDH — EcdsaCurves.NistP256 (default) | NistP384 | NistP521 | Secp256k1
AsymmetricKeyPair ecPair = new EcdsaKeyPairHelper().GenerateKeyPair(EcdsaCurves.NistP256);

// RSA key generation is expensive (hundreds of ms to seconds for 4096-bit) — prefer async:
AsymmetricKeyPair pair = await new RsaKeyPairHelper().GenerateKeyPairAsync(RsaKeySizes.KeySize4096Bits, ct);

// Same shape for all the others:
AsymmetricKeyPair edPair     = new Ed25519KeyPairHelper().GenerateKeyPair();                                // signatures
AsymmetricKeyPair x25519Pair = new X25519KeyPairHelper().GenerateKeyPair();                                 // key agreement
AsymmetricKeyPair mlKemPair  = new MlKemKeyPairHelper().GenerateKeyPair(MlKemParameterSets.MlKem768);       // 512 | 768 (default) | 1024
AsymmetricKeyPair xWingPair  = new XWingKeyPairHelper().GenerateKeyPair();                                  // hybrid X25519 + ML-KEM-768
AsymmetricKeyPair mlDsaPair  = new MlDsaKeyPairHelper().GenerateKeyPair(MlDsaParameterSets.MlDsa65);        // 44 | 65 (default) | 87
AsymmetricKeyPair slhDsaPair = new SlhDsaKeyPairHelper().GenerateKeyPair(SlhDsaParameterSets.Sha2_128s);    // 12 parameter sets

rsaPair.PublicKeyPem;    // "-----BEGIN PUBLIC KEY----- ..."
rsaPair.PrivateKeyPem;   // "-----BEGIN RSA PRIVATE KEY----- ..." — store securely!
```

PEM parsing is lenient about what you pass: a private-key PEM also satisfies a `publicKeyPem` parameter (the public half is extracted). Invalid PEM, keys of another algorithm and elliptic curve keys with explicit parameters (instead of a named curve) throw a descriptive `ArgumentException`. The PEM files are interoperable with OpenSSL (3.5+ for the post-quantum algorithms, except X-Wing).

### RSA-OAEP encryption

Namespace: `AleCGN.Security.Cryptography.Encryption.Algorithms.Rsa`

```csharp
var rsa = new RsaOaepEncryption(new Base64Encoder(),
    publicKeyPem:  rsaPair.PublicKeyPem,     // needed for Encrypt*
    privateKeyPem: rsaPair.PrivateKeyPem,    // needed for Decrypt*
    oaepDigest:    HashAlgorithmKind.SHA256); // default

string encrypted = rsa.EncryptText("an AES key or small secret");
string plain = rsa.DecryptText(encrypted);

// Async: EncryptDataAsync / EncryptTextAsync / DecryptDataAsync / DecryptTextAsync (CancellationToken)
string encryptedAsync = await rsa.EncryptTextAsync("secret", ct);
```

RSA encrypts **small payloads only**. Maximum plaintext with OAEP-SHA256:

| Key size | Max plaintext |
| -------- | ------------- |
| 2048-bit | 190 bytes     |
| 3072-bit | 318 bytes     |
| 4096-bit | 446 bytes     |

**Standard pattern (hybrid encryption):** generate a random AES-256 key, encrypt the data with [AES-GCM](#aes-gcm), encrypt the AES key with RSA-OAEP, ship both. For files, [`EnvelopeFileEncryption`](#file-encryption) does all of this.

### Digital signatures

Namespace: `AleCGN.Security.Cryptography.Signatures`

| Class | Algorithm | Signature size | Use when |
|---|---|---|---|
| `Ed25519Signer` | Ed25519 (RFC 8032) | 64 bytes | Default choice for new systems |
| `EcdsaSigner` | ECDSA: P-256, P-384, P-521, secp256k1 | ~70 to 139 bytes | Interop, standards that require NIST curves, Bitcoin/Ethereum curve |
| `RsaPssSigner` | RSA-PSS | 256 to 512 bytes | RSA is required |
| `RsaPkcs1Signer` | RSA PKCS#1 v1.5 | 256 to 512 bytes | Interop only (e.g. JWT `RS256`, older systems) |
| `MlDsaSigner` | **ML-DSA** (FIPS 204) | 2,420 to 4,627 bytes | Post-quantum signatures: [see below](#ml-dsa-and-slh-dsa-signatures) |
| `SlhDsaSigner` | **SLH-DSA** (FIPS 205) | 7,856 to 49,856 bytes | Conservative post-quantum signatures: [see below](#ml-dsa-and-slh-dsa-signatures) |

All of them share `DigitalSignerBase` / `IDigitalSigner`:

```csharp
public interface IDigitalSigner
{
    byte[] SignData(byte[] data);                                  // requires private key
    string SignText(string text);
    bool VerifySignature(byte[] data, byte[] signature);           // requires public key
    bool VerifyTextSignature(string text, string encodedSignature);
    byte[] SignFile(string filePath, int bufferSizeInKB = 64);
    bool VerifyFileSignature(string filePath, byte[] signature, int bufferSizeInKB = 64);

    Task<byte[]> SignDataAsync(byte[] data, CancellationToken cancellationToken = default);
    Task<string> SignTextAsync(string text, CancellationToken cancellationToken = default);
    Task<bool> VerifySignatureAsync(byte[] data, byte[] signature, CancellationToken cancellationToken = default);
    Task<bool> VerifyTextSignatureAsync(string text, string encodedSignature, CancellationToken cancellationToken = default);
    Task<byte[]> SignFileAsync(string filePath, int bufferSizeInKB = 64,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
    Task<bool> VerifyFileSignatureAsync(string filePath, byte[] signature, int bufferSizeInKB = 64,
        IProgress<int> progress = null, CancellationToken cancellationToken = default);
}
```

```csharp
using AleCGN.Security.Cryptography.Signatures;

// Signing side — private key
var signer = new RsaPssSigner(new Base64Encoder(), privateKeyPem: rsaPair.PrivateKeyPem);
string signature = signer.SignText(documentJson);

// Verifying side — public key only
var verifier = new RsaPssSigner(new Base64Encoder(), publicKeyPem: rsaPair.PublicKeyPem);
bool authentic = verifier.VerifyTextSignature(documentJson, signature);

// ECDSA is identical (smaller keys/signatures, faster):
var ecdsa = new EcdsaSigner(new Base64Encoder(), ecPair.PrivateKeyPem, ecPair.PublicKeyPem,
    hashAlgorithmKind: HashAlgorithmKind.SHA256);  // SHA-1, SHA-2 or SHA-3

// Ed25519, ML-DSA and SLH-DSA have no hash algorithm to choose:
var ed25519 = new Ed25519Signer(new Base64Encoder(), edPair.PrivateKeyPem, edPair.PublicKeyPem);

// Files of any size, read in blocks (constant memory):
byte[] fileSignature = await signer.SignFileAsync(@"C:\releases\setup.exe");
bool untouched = await verifier.VerifyFileSignatureAsync(@"C:\releases\setup.exe", fileSignature);
```

Signatures created by `SignFile` are also accepted by `VerifySignature`, and the ones created by `SignData` by `VerifyFileSignature`, for the same content. Ed25519 and SLH-DSA require the whole content in memory, so `SignFile` uses their standard pre-hash variants (Ed25519ph and HashSLH-DSA), identified in the signature; the only case in which a file is loaded into memory is the verification of a signature that `SignData` created with one of these two algorithms.

Malformed signatures return `false` from `Verify*` (they never throw); missing keys throw `CryptographicException`. RSA-PSS signatures are randomized (two signatures of the same data differ — both verify).

**Use cases:** signing documents/licenses/manifests, verifying update packages, service-to-service authenticity where the verifier must not hold a secret (unlike HMAC).

### Key agreement (X25519 and ECDH)

Namespace: `AleCGN.Security.Cryptography.KeyAgreement`

Two parties obtain the same key, each one with its own private key and the public key of the other:

```csharp
using AleCGN.Security.Cryptography.KeyAgreement;

IKeyAgreement alice = new X25519KeyAgreement(encoder, alicePair.PrivateKeyPem);
IKeyAgreement bob   = new X25519KeyAgreement(encoder, bobPair.PrivateKeyPem);

byte[] aliceKey = alice.DeriveKey(bobPair.PublicKeyPem, derivedKeySize: 32, salt: null, info: "chat"u8.ToArray());
byte[] bobKey   = bob.DeriveKey(alicePair.PublicKeyPem, derivedKeySize: 32, salt: null, info: "chat"u8.ToArray());   // same key

// ECDH, with keys generated by EcdsaKeyPairHelper (both parties on the same curve):
IKeyAgreement ecdh = new EcdhKeyAgreement(encoder, ecPair.PrivateKeyPem);
```

- `DeriveKey`/`DeriveTextKey` apply HKDF (SHA-256 by default, selectable in the constructor) to the shared secret: the result is ready to be used as a key. `ComputeSharedSecret` returns the raw secret, only for interop.
- The agreement does **not authenticate** the parties: obtain the public keys from a trusted source or sign them.
- Not resistant to quantum computers: for that, use [X-Wing or ML-KEM](#ml-kem-and-x-wing-encryption-and-key-encapsulation).

---

## Post-quantum cryptography

A large enough quantum computer would break RSA, ECDSA, Ed25519, ECDH and X25519. Such a machine does not exist yet, but encrypted data can be **collected today and decrypted later**, so data that must remain secret for many years should already be protected. Signatures only need to be replaced before these computers exist. Symmetric algorithms and hashes are not significantly affected: prefer 256-bit keys.

| Need | Algorithm | Standard | Classes |
|---|---|---|---|
| Encryption / sharing keys | ML-KEM-512, 768 and 1024 | FIPS 203 | `MlKem`, `KemEncryption` |
| Encryption / sharing keys (hybrid) | X-Wing: X25519 + ML-KEM-768 | [IETF draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) | `XWing`, `KemEncryption` |
| Signatures | ML-DSA-44, 65 and 87 | FIPS 204 | `MlDsaSigner` |
| Signatures (hash-based) | SLH-DSA, 12 parameter sets | FIPS 205 | `SlhDsaSigner` |

They work on every supported framework and operating system, without native dependencies.

### ML-KEM and X-Wing (encryption and key encapsulation)

Namespaces: `AleCGN.Security.Cryptography.KeyEncapsulation` and `AleCGN.Security.Cryptography.Encryption.Algorithms.Kem`

**Which one?** X-Wing is the recommended choice: it combines ML-KEM-768 with X25519, so the content remains safe even if a flaw is found in one of them. Use ML-KEM alone when a standard requires it. X-Wing is still an IETF draft (its construction has been stable), so avoid it if you need a final standard.

To **encrypt** texts and data with a public key, use `KemEncryption`, which implements the same `IEncryptionOperations` of the other algorithms. There is no size limit as in RSA:

```csharp
using AleCGN.Security.Cryptography.Encryption.Algorithms.Kem;
using AleCGN.Security.Cryptography.KeyEncapsulation;

AsymmetricKeyPair pair = new XWingKeyPairHelper().GenerateKeyPair();

// Sender: public key only
IKemEncryption sender = new KemEncryption(encoder, new XWing(encoder, publicKeyPem: pair.PublicKeyPem));
string encrypted = sender.EncryptText("secret");                 // "$x-wing-aes256-gcm$v=1$..."

// Receiver: private key
IKemEncryption receiver = new KemEncryption(encoder, new XWing(encoder, privateKeyPem: pair.PrivateKeyPem));
string decrypted = receiver.DecryptText(encrypted);

// ML-KEM: the parameter set comes from the key
var mlKem = new KemEncryption(encoder, new MlKem(encoder, publicKeyPem: mlKemPair.PublicKeyPem));

// Files of any size
await new EnvelopeFileEncryption(sender).EncryptFileAsync("backup.zip", "backup.zip.enc");
```

To only **share a secret** (e.g. in your own protocol), use the KEMs directly:

```csharp
IKeyEncapsulation senderKem = new MlKem(encoder, publicKeyPem: pair.PublicKeyPem);
byte[] encapsulatedKey = senderKem.Encapsulate(out byte[] sharedSecret);     // send encapsulatedKey, keep sharedSecret

IKeyEncapsulation receiverKem = new MlKem(encoder, privateKeyPem: pair.PrivateKeyPem);
byte[] sameSecret = receiverKem.Decapsulate(encapsulatedKey);

KeyEncapsulationResult result = await senderKem.EncapsulateAsync(ct);         // .EncapsulatedKey + .SharedSecret
```

`Decapsulate` does not fail with a modified key or with the wrong private key: by design of these algorithms, it returns an unrelated secret. `KemEncryption` detects both cases. As in RSA encryption, anyone with the public key can encrypt, so the content says nothing about who sent it; add a signature if you need that.

| | Public key | Private key (PEM content) | Encapsulated key |
|---|---|---|---|
| ML-KEM-512 | 800 bytes | seed and expanded key | 768 bytes |
| ML-KEM-768 | 1,184 bytes | seed and expanded key | 1,088 bytes |
| ML-KEM-1024 | 1,568 bytes | seed and expanded key | 1,568 bytes |
| X-Wing | 1,216 bytes | 32-byte seed | 1,120 bytes |

### ML-DSA and SLH-DSA (signatures)

Same API of the other [digital signatures](#digital-signatures); the parameter set comes from the key:

```csharp
AsymmetricKeyPair pair = new MlDsaKeyPairHelper().GenerateKeyPair(MlDsaParameterSets.MlDsa65);

IDigitalSigner signer = new MlDsaSigner(encoder, privateKeyPem: pair.PrivateKeyPem);
string signature = signer.SignText("contract");                  // "$ml-dsa-65$v=1$..."

bool valid = new MlDsaSigner(encoder, publicKeyPem: pair.PublicKeyPem).VerifyTextSignature("contract", signature);
```

**Which one?** ML-DSA is the general-purpose choice: fast, with signatures of 2 to 5 KB. SLH-DSA depends only on the security of hash functions, a more conservative assumption, at the cost of signatures of 8 to 50 KB and slow signing: seconds in the `s` variants (smaller signatures), much less in the `f` variants. It suits signatures that are created rarely and must last for a long time, such as firmware and root certificates.

---

## Helpers

Namespace: `AleCGN.Security.Cryptography` / `AleCGN.Security.Cryptography.Helpers`

```csharp
// Symmetric key generation (CSPRNG), raw or encoded with the injected IEncoder
ISymmetricKeyHelper keys = new SymmetricKeyHelper(new Base64Encoder());
byte[] k128 = keys.GenerateSecureRandom128BitKey();
byte[] k192 = keys.GenerateSecureRandom192BitKey();
byte[] k256 = keys.GenerateSecureRandom256BitKey();
string k256Encoded = keys.GenerateSecureRandom256BitEncodedKey();   // store/transport friendly

// Lower-level utilities
byte[] nonce = CryptographyHelper.GenerateSecureRandomBytes(12);    // any length, CSPRNG
bool equal = CryptographyHelper.FixedTimeEquals(mac1, mac2);        // timing-attack-safe comparison
```

`FixedTimeEquals` runs in time dependent only on length — use it whenever comparing MACs, hashes or derived keys yourself.

---

## Dependency injection

Package: `AleCGN.Security.Cryptography.DependencyInjection` (targets `netstandard2.0`, `net8.0` and `net10.0`)

One call registers everything as singletons:

```csharp
using AleCGN.Security.Cryptography.DependencyInjection;

services.AddAleCGNCryptography(options =>
{
    options.Encoder = EncoderKind.Base64;            // Base64 | Base64Url | Base32 | Hexadecimal
    options.AesGcm256Key = key;                      // register IAesGcm256 already keyed
    options.AesCbc256Key = key;                      // register IAesCbc256 already keyed
    options.XChaCha20Poly1305Key = key;              // same for ChaCha20Poly1305Key
    options.HmacKey = hmacKey;                       // register IHMAC* already keyed
    options.Pbkdf2Configuration  = Pbkdf2Configuration.Default;
    options.Argon2idConfiguration = Argon2idConfiguration.Default;
    options.ScryptConfiguration = ScryptConfiguration.Default;
    options.BcryptConfiguration = BcryptConfiguration.Default;
    options.PasswordHashing = PasswordHashingKind.Argon2id;   // Argon2id (default) | Pbkdf2 | Scrypt | Bcrypt
    options.RsaPublicKeyPem = pubPem;                // keys for IRsaOaepEncryption / IRsaPssSigner / IRsaPkcs1Signer
    options.RsaPrivateKeyPem = privPem;
    options.EcdsaPublicKeyPem = ecPubPem;            // keys for IEcdsaSigner
    options.EcdsaPrivateKeyPem = ecPrivPem;
    // Same pattern: Ed25519*, MlDsa*, SlhDsa*, MlKem* and XWing* (public and private keys),
    // X25519PrivateKeyPem and EcdhPrivateKeyPem
    options.DataProtectionConfiguration = DataProtectionConfiguration.Default; // opt-in, Windows-only
    options.FileEncryptionChunkSizeInKB = 1024;
});
```

| Service                                                                 | Notes                                                                                             |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `IEncoder`                                                            | Per`options.Encoder`; injected into every other service                                         |
| `IFileEncoder`                                                        | Same encoder, for files                                                                           |
| `IMD5`, `ISHA1`, `ISHA256` ... `ISHA3_512`, `IBLAKE2b`, `IBLAKE3`     | Always registered                                                                                 |
| `IHMACMD5` ... `IHMACSHA512`, `IHMACSHA3_256/384/512`                 | Keyed when`HmacKey` is set, keyless otherwise                                                   |
| `IAesGcm128/192/256`, `IAesCbc128/192/256`, `IChaCha20Poly1305`, `IXChaCha20Poly1305` | Keyed when the corresponding key option is set, keyless otherwise (`SetOrUpdateKey` before use) |
| `IPbkdf2`, `IArgon2id`, `IScrypt`, `IHkdf`, `IPasswordHasher`         | Use the corresponding configurations; the password hashing algorithm is `options.PasswordHashing` |
| `IPasswordBasedEncryption`, `IPasswordBasedFileEncryption`           | Use the configured `Pbkdf2Configuration`                                                      |
| `IFileEncryption`                                                     | Uses the registered `IAesGcm256`                                                              |
| `ISymmetricKeyHelper` and all `I*KeyPairHelper`                      | Always registered                                                                                 |
| `IRsaOaepEncryption`, all `I*Signer`, `IMlKem`, `IXWing`, `IX25519KeyAgreement`, `IEcdhKeyAgreement` | Registered with the configured PEM keys (may be keyless)                                          |
| `IDataProtection`                                                     | Only when`DataProtectionConfiguration` is set (Windows)                                         |

```csharp
public class UserService(IPasswordHasher passwordHasher, IAesGcm256 aes)
{
    public void Register(string password) => Save(passwordHasher.HashPassword(password));
    public string ProtectSsn(string ssn) => aes.EncryptText(ssn);
}
```

---

## Command-line interface (crypto)

The [src/crypto](https://github.com/alecgn/AleCGN.Security.Cryptography/tree/master/src/crypto) project is a cross-platform CLI (.NET 10) with all the algorithms of the library.

### Download

For Windows x64, download [crypto.exe](https://github.com/alecgn/AleCGN.Security.Cryptography/releases/latest/download/crypto.exe) from the [latest release](https://github.com/alecgn/AleCGN.Security.Cryptography/releases/latest). It is a native executable of about 7 MB, built by the CI, which does not require .NET installed.

To check the download, also get [crypto.exe.sha256](https://github.com/alecgn/AleCGN.Security.Cryptography/releases/latest/download/crypto.exe.sha256) and let `crypto` verify itself, in PowerShell:

```powershell
.\crypto.exe hash -a sha256 -t file -i crypto.exe --verify (Get-Content crypto.exe.sha256).Split()[0]
```

The result must be `MATCH`. This detects a corrupted download, but a tampered executable could lie about itself. For an independent check, before running it for the first time, use the tool of Windows, which must return `True`:

```powershell
(Get-FileHash crypto.exe).Hash -eq (Get-Content crypto.exe.sha256).Split()[0]
```

The executable is not digitally signed, so Windows SmartScreen may display a warning.

### Publishing

To build the executable yourself, there are two ways to generate a single file that does not require .NET installed:

| | Command | Size (win-x64) | Requirements |
|---|---|---|---|
| Self-contained | `dotnet publish src/crypto -c Release -r win-x64` | ~79 MB | .NET 10 SDK |
| Native AOT | `dotnet publish src/crypto -c Release -r win-x64 -p:NativeAot=true` | ~7 MB | .NET 10 SDK and a native toolchain |

The executable is created in `src/crypto/bin/Release/net10.0/<rid>/publish`; add `-o <folder>` to choose another folder. The `.pdb` and `.xml` files next to it are not needed to run it. For other systems, replace `win-x64` with `linux-x64`, `osx-arm64`, etc.

**Native AOT** compiles the application to machine code, which results in a much smaller file and faster startup. It requires the [prerequisites of the platform](https://learn.microsoft.com/dotnet/core/deploying/native-aot/#prerequisites), and the build must run on the target operating system (e.g. a Linux executable must be built on Linux):

- **Windows:** Visual Studio or its Build Tools, with the *Desktop development with C++* workload
- **Linux:** `clang` and the zlib development package (`zlib1g-dev` on Ubuntu and Debian)
- **macOS:** Command Line Tools for Xcode

If the Windows build fails with `'vswhere.exe' is not recognized`, add the Visual Studio Installer folder to the `PATH` of the session and publish again:

```powershell
$env:Path += ";${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
dotnet publish src/crypto -c Release -r win-x64 -p:NativeAot=true -o C:\Tools\bin
```

### Commands

| Command | Algorithms |
|---|---|
| `encrypt` / `decrypt` | `aes128-gcm`, `aes192-gcm`, `aes256-gcm`, `aes128-cbc`, `aes192-cbc`, `aes256-cbc`, `chacha20-poly1305`, `xchacha20-poly1305`, `password`, `rsa-oaep`, `ml-kem`, `x-wing`, `dpapi` |
| `hash` | `md5`, `sha1`, `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512`, `blake2b`, `blake3` |
| `hmac` | Same as `hash`, except `blake2b` and `blake3` |
| `password hash` / `verify` / `needs-rehash` | `argon2id`, `scrypt`, `bcrypt`, `pbkdf2` |
| `kdf` | `pbkdf2`, `argon2id`, `scrypt`, `hkdf` |
| `sign` / `verify` | `ed25519`, `ecdsa`, `rsa-pss`, `rsa-pkcs1`, `ml-dsa`, `slh-dsa` |
| `agree` | `x25519`, `ecdh` |
| `kem encapsulate` / `decapsulate` | `ml-kem`, `x-wing` |
| `keygen` | `symmetric`, `rsa`, `ecdsa` (also for ECDH), `ed25519`, `x25519`, `ml-kem`, `x-wing`, `ml-dsa`, `slh-dsa` |
| `encode` / `decode` | `base64`, `base64url`, `base32`, `hex` |
| `random` | |

```
# Hash of a file, and verification
crypto hash -a sha256 -t file -i setup.exe
crypto hash -a sha256 -t file -i setup.exe --verify <expected>

# Symmetric encryption of a file (creates backup.zip.enc)
crypto keygen symmetric -o key.txt
crypto encrypt aes256-gcm --key-file key.txt -t file -i backup.zip
crypto decrypt aes256-gcm --key-file key.txt -t file -i backup.zip.enc -o restored.zip

# With a password, which is prompted without being displayed
crypto encrypt password -t file -i backup.zip

# Post-quantum encryption with a public key
crypto keygen x-wing --public-key pub.pem --private-key priv.pem
crypto encrypt x-wing --public-key pub.pem -t file -i backup.zip
crypto decrypt x-wing --private-key priv.pem -t file -i backup.zip.enc -o restored.zip

# Post-quantum signature of a file (creates setup.exe.sig)
crypto keygen ml-dsa --public-key sign-pub.pem --private-key sign-priv.pem
crypto sign -a ml-dsa --private-key sign-priv.pem -t file -i setup.exe
crypto verify -a ml-dsa --public-key sign-pub.pem -t file -i setup.exe

# Shared key between two parties
crypto agree -a x25519 --private-key my-priv.pem --public-key their-pub.pem --info "chat"
```

- `-t string` (the default) processes the text of `-i`, or of the standard input; `-t file` processes a file of any size, in blocks. `crypto <command> --help` lists all the options.
- Results go to the standard output, or to the file defined by `-o`. Existing files are only overwritten with `--force`, and an output file is only created if the operation succeeds.
- Prefer `--key-file`, `--password-file` or the password prompt: command-line arguments are visible in the shell history and in the process list.
- Payloads, password hashes and signatures contain `$`: put them between single quotes in PowerShell and Unix shells.
- Exit codes: `0` = success, `1` = error, `2` = the verification failed (no match, invalid signature or hash that needs to be regenerated).

---

## Payload format reference

Every payload produced by the library is **self-describing**: the algorithm, format version and each field are explicit — nothing is inferred from byte positions or sizes. There is one canonical envelope with two representations.

### String envelope (all `*Text` APIs and `SignText`)

PHC-style, with **unpadded Base64** fields (fixed encoding, independent of the injected `IEncoder`):

```
$<algorithm>$v=1$[<parameters>$]<field1>$<field2>$...
```

| Algorithm | Format |
|---|---|
| AES-GCM | `$aes128-gcm\|aes192-gcm\|aes256-gcm$v=1$<nonce>$<tag>$<ciphertext>` |
| AES-CBC + HMAC | `$aes128-cbc-hmac-sha256\|aes192-cbc-hmac-sha384\|aes256-cbc-hmac-sha512$v=1$<iv>$<tag>$<ciphertext>` |
| ChaCha20-Poly1305 | `$chacha20-poly1305$v=1$<nonce>$<tag>$<ciphertext>` |
| XChaCha20-Poly1305 | `$xchacha20-poly1305$v=1$<nonce>$<tag>$<ciphertext>` |
| Password-based encryption | `$pbe-aes256-gcm$v=1$pbkdf2-<sha1\|sha256\|sha384\|sha512>,i=<iterations>$<salt>$<nonce>$<tag>$<ciphertext>` |
| RSA-OAEP | `$rsa-oaep-<digest>$v=1$<ciphertext>` |
| KEM encryption | `$ml-kem-512\|ml-kem-768\|ml-kem-1024\|x-wing` + `-aes256-gcm$v=1$<encapsulated-key>$<nonce>$<tag>$<ciphertext>` |
| Windows DPAPI | `$dpapi$v=1$<protected-blob>` |
| RSA-PSS signature | `$rsa-pss-<digest>$v=1$<signature>` |
| ECDSA signature | `$ecdsa-<digest>$v=1$<signature>` |
| RSA PKCS#1 v1.5 signature | `$rsa-pkcs1-<digest>$v=1$<signature>` |
| Ed25519 signature | `$ed25519\|ed25519ph$v=1$<signature>` |
| ML-DSA signature | `$ml-dsa-44\|ml-dsa-65\|ml-dsa-87$v=1$<signature>` |
| SLH-DSA signature | `$slh-dsa-<parameter set>[-with-<pre-hash>]$v=1$<signature>` |

### Binary envelope (all `*Data` APIs and `SignData`)

The same information in tagged binary form. All multi-byte integers are **little-endian**:

```
+-----------+--------+---------------+----------------+   +--------------------+---------------+
| "ACGN"(4) | ver(1) | algorithm(1)  | field count(1) |   | field length(4 LE) | field bytes   |  ... per field
+-----------+--------+---------------+----------------+   +--------------------+---------------+
```

| Algorithm id | Algorithm | Fields (in order) |
|---|---|---|
| 1 / 2 / 3 | aes128-gcm / aes192-gcm / aes256-gcm | nonce(12), tag(16), ciphertext |
| 4 | chacha20-poly1305 | nonce(12), tag(16), ciphertext |
| 5 | pbe-aes256-gcm | kdf = prf(1)+iterations(4), salt, nonce(12), tag(16), ciphertext |
| 6 | rsa-oaep | digest(1), ciphertext |
| 7 | dpapi | protected blob |
| 8 | rsa-pss | digest(1), signature |
| 9 | ecdsa | digest(1), signature |
| 10 / 11 / 12 | aes128-cbc-hmac-sha256 / aes192-cbc-hmac-sha384 / aes256-cbc-hmac-sha512 | iv(16), tag(16 / 24 / 32), ciphertext |
| 13 | xchacha20-poly1305 | nonce(24), tag(16), ciphertext |
| 14 | rsa-pkcs1 | digest(1), signature |
| 15 | ed25519 | mode(1): 0 = pure, 1 = pre-hash; signature |
| 16 | ml-dsa | parameter set(1): 44, 65 or 87; signature |
| 17 | slh-dsa | parameter set(1): value of `SlhDsaParameterSets`, plus 0x80 for pre-hash; signature |
| 18 | KEM + aes256-gcm | KEM name (UTF-8), encapsulated key, nonce(12), tag(16), ciphertext |

The `digest` field is the numeric value of `HashAlgorithmKind`.

Parsing validates magic, version, algorithm id, field count and every field length (including trailing bytes); any mismatch throws a descriptive `ArgumentException` — a payload from the wrong algorithm/key size is rejected by format, never by garbled output. String and binary payloads carry identical fields, so either form can be reconstructed from the other.

**Password-based encryption AAD:** the canonical byte sequence `version(1) ‖ algorithm(1) ‖ prf(1) ‖ iterations(4 LE) ‖ salt` is bound as associated data — identical for payloads produced via the string and binary APIs; modifying any KDF parameter invalidates the tag.

**AES-CBC + HMAC keys and tag:** with `n` = key size, `HKDF(key, no salt, info = algorithm name, 2n bytes)` yields `macKey(n) ‖ encryptionKey(n)`, using the same hash of the HMAC. The tag is the first `n` bytes of `HMAC(macKey, associatedData ‖ iv ‖ ciphertext ‖ associatedDataBits(8, big-endian))`.

**KEM encryption key and AAD:** the AES-256-GCM key is `HKDF-SHA256(sharedSecret, no salt, info = algorithm name, 32 bytes)`, where the algorithm name is the one of the string envelope (e.g. `x-wing-aes256-gcm`). The associated data is `algorithm name ‖ encapsulated key`.

### Encrypted file (chunked)

```
header:  +-----------+--------+------------+--------------+
         | "ACFE"(4) | ver(1) | fileId(8)  | chunkSize(4) |
         +-----------+--------+------------+--------------+     ver = 2
chunk:   +-------------+-------------------------------------+
         | length(4)   | AEAD binary envelope (see above)    |   ... repeated
         +-------------+-------------------------------------+
AAD per chunk: fileId(8) ‖ chunkIndex(4 LE) ‖ isLastChunk(1)
```

### Password-encrypted file

```
header:  +-----------+--------+--------+-----------------+----------------+----------+
         | "ACPE"(4) | ver(1) | prf(1) | iterations(4)   | saltLength(4)  | salt     |     ver = 1
         +-----------+--------+--------+-----------------+----------------+----------+
content: encrypted file (chunked), as above, with aes256-gcm envelopes

AAD per chunk: fileId(8) ‖ chunkIndex(4 LE) ‖ isLastChunk(1) ‖ header
```

### Envelope-encrypted file (RSA, ML-KEM, X-Wing, DPAPI)

```
header:  +-----------+--------+---------------------+---------------------------------------------+
         | "ACKE"(4) | ver(1) | protectedKeyLen(4)  | protectedKey (binary envelope, see above)   |     ver = 1
         +-----------+--------+---------------------+---------------------------------------------+
content: encrypted file (chunked), as above, with aes256-gcm envelopes

AAD per chunk: fileId(8) ‖ chunkIndex(4 LE) ‖ isLastChunk(1) ‖ header
```

### Password hash (PHC string)

```
$argon2id$v=19$m=<KB>,t=<iters>,p=<lanes>$<salt-b64-unpadded>$<hash-b64-unpadded>
$scrypt$ln=<log2 of N>,r=<block size>,p=<parallelism>$<salt-b64-unpadded>$<hash-b64-unpadded>
$2b$<cost>$<salt and hash, in the bcrypt encoding>
$pbkdf2-<sha1|sha256|sha384|sha512>$i=<iterations>$<salt-b64-unpadded>$<hash-b64-unpadded>
```

### Deliberately plain (no envelope)

Hash digests, HMAC values, derived keys and generated keys are **single opaque fields** — there is no positional ambiguity to describe, and they must interoperate with external systems (published `SHA256SUMS`, webhook signature headers, keys fed into other tools). They are returned encoded with the injected `IEncoder`, exactly as before.

---

## Thread safety

| Component                                              | Thread-safe?           | Notes                                                                      |
| ------------------------------------------------------ | ---------------------- | -------------------------------------------------------------------------- |
| Encoders                                               | ✅                     | Stateless                                                                  |
| Hash classes (`SHA256`, ...)                         | ✅                     | Algorithm instance created per operation                                   |
| HMAC classes                                           | ✅ for compute/verify  | `SetOrUpdateKey`/`Dispose` must not race with operations               |
| `Pbkdf2`, `Argon2id`, `Scrypt`, `Hkdf`, `PasswordHasher` | ✅                     | Stateless per operation                                                    |
| AES-GCM classes                                        | ❌                     | Shared cipher state — use one instance per thread or synchronize          |
| AES-CBC classes                                        | ✅ for encrypt/decrypt | Cipher created per operation; key updates must not race                    |
| `ChaCha20Poly1305`, `XChaCha20Poly1305`              | ✅ for encrypt/decrypt | Cipher created per operation; key updates must not race                    |
| `PasswordBasedEncryption`                            | ✅                     | Creates its AES instance per operation                                     |
| `PasswordBasedFileEncryption`                        | ✅                     | Creates its AES instance per operation                                     |
| `EnvelopeFileEncryption`                             | ✅                     | Creates its AES instance per operation; RSA and DPAPI are thread-safe      |
| `FileEncryption`                                     | ❌                     | Inherits the constraints of the cipher instance                            |
| Key pair helpers, signers, KEMs, key agreements, `KemEncryption`, `RsaOaepEncryption` | ✅                     | Signer/engine created per operation; keys are immutable after construction |

---

## Error handling

| Situation                                                                                                         | Exception                                                                                                                                                                                    |
| ----------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Null/empty/whitespace argument, invalid encoded string, malformed PHC hash, corrupted payload header, invalid PEM | `ArgumentException` (message names the parameter)                                                                                                                                          |
| File not found                                                                                                    | `FileNotFoundException`                                                                                                                                                                    |
| Operating without a key / missing PEM key                                                                         | `CryptographicException`                                                                                                                                                                   |
| Authentication failure (wrong key/password/AAD, tampering, truncation)                                            | `CryptographicException` on native paths; `Org.BouncyCastle.Crypto.InvalidCipherTextException` on BouncyCastle paths — catch `Exception` or both when handling "wrong password" flows |
| Cancellation of async file APIs                                                                                   | `OperationCanceledException`                                                                                                                                                               |
| DPAPI on non-Windows                                                                                              | `PlatformNotSupportedException`                                                                                                                                                            |

`Verify*` methods return `false` for mismatches (and for malformed signatures) — they only throw for invalid *arguments*.

---

## Standards and conformance

### Specifications

"FIPS-approved" indicates whether NIST approves the **algorithm** for use by the US federal government, with the conditions of the last column.

| Algorithm | Specification | FIPS-approved | Conditions and notes |
|---|---|---|---|
| SHA-256, SHA-384, SHA-512 | FIPS 180-4 | ✅ | |
| SHA3-256, SHA3-384, SHA3-512 | FIPS 202 | ✅ | |
| SHA-1 | FIPS 180-4 | ⚠️ | Being retired by NIST; not allowed to generate signatures |
| MD5 | RFC 1321 | ❌ | Interop only |
| BLAKE2b, BLAKE3 | RFC 7693, BLAKE3 specification | ❌ | |
| HMAC (SHA-1, SHA-2, SHA-3) | FIPS 198-1, RFC 2104 | ✅ | Keys of at least 112 bits; not with MD5 |
| AES-GCM | FIPS 197, SP 800-38D | ✅ | Random 96-bit nonces: at most 2³² encryptions per key |
| AES-CBC + HMAC | FIPS 197, SP 800-38A, FIPS 198-1; composition of RFC 7518 | ⚠️ | The components are approved. The separation of the key with HKDF is specific to this library |
| ChaCha20-Poly1305 | RFC 8439 | ❌ | |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha | ❌ | |
| PBKDF2 | SP 800-132, RFC 8018 | ✅ | Salt of at least 16 bytes and 1,000 iterations (the defaults exceed both) |
| HKDF | RFC 5869, SP 800-56C Rev. 2 | ✅ | Approved to derive keys from the secret of a key establishment, such as ECDH |
| Argon2id, scrypt | RFC 9106, RFC 7914 | ❌ | |
| bcrypt | OpenBSD format (`$2b$`) | ❌ | |
| RSA-OAEP | RFC 8017, SP 800-56B Rev. 2 | ✅ | Transport of keys, with RSA keys of at least 2048 bits |
| RSA-PSS, RSA PKCS#1 v1.5 (signatures) | FIPS 186-5, RFC 8017 | ✅ | RSA keys of at least 2048 bits; SHA-2 or SHA-3 |
| ECDSA P-256, P-384, P-521 | FIPS 186-5 | ✅ | SHA-2 or SHA-3 |
| ECDSA and ECDH secp256k1 | SEC 2 | ❌ | |
| Ed25519, Ed25519ph | FIPS 186-5, RFC 8032 | ✅ | |
| ECDH P-256, P-384, P-521 | SP 800-56A Rev. 3 | ✅ | |
| X25519 | RFC 7748 | ❌ | |
| ML-KEM | FIPS 203 | ✅ | |
| ML-DSA | FIPS 204 | ✅ | |
| SLH-DSA, HashSLH-DSA | FIPS 205 | ✅ | |
| X-Wing | draft-connolly-cfrg-xwing-kem | ❌ | Combines ML-KEM-768 (approved) and X25519 |
| Base64, Base64Url, Base32, hexadecimal | RFC 4648 | n/a | Decoding is lenient with white space in Base64 and in files, and with missing Base32 padding |
| PEM keys | RFC 7468, 5958, 5480 and 8410 | n/a | Elliptic curves must be named: explicit parameters are rejected |

Random numbers (keys, nonces, salts and signatures) always come from the generator of the operating system.

### How it is verified

- **Third-party vectors**, executed through the public API on .NET 8, .NET 10 and .NET Framework 4.8: AES-GCM, AES-CBC + HMAC, ChaCha20-Poly1305, XChaCha20-Poly1305, HMAC, HKDF, PBKDF2, RSA-OAEP, RSA-PSS, RSA PKCS#1 v1.5, ECDSA, Ed25519, ECDH, X25519, ML-KEM, ML-DSA and SLH-DSA (all 12 parameter sets). The repository has a selection of 5,826 vectors; the script to run the complete set of 21,424 [is included](https://github.com/alecgn/AleCGN.Security.Cryptography/tree/master/tests/AleCGN.Security.Cryptography.Tests/Standards).
- **Examples of the specifications** for the remaining ones: SHA-2, SHA-3, Argon2id, scrypt, X-Wing, BLAKE3 and the encoders.
- **Keys and signatures generated by OpenSSL**: Ed25519, Ed25519ph, ML-DSA, ML-KEM, RSA and ECDSA.

### FIPS 140-3

**This library is not a FIPS 140-3 validated module.** Implementing approved algorithms correctly is different from having a cryptographic module certified by the CMVP (the NIST validation program), which is what "FIPS compliant" usually means in contracts and regulations. Neither this library nor the edition of BouncyCastle it uses has this certification.

If you have this requirement:

- On .NET 8 and .NET 10, AES-GCM, AES-CBC, SHA-1/SHA-2 (and the corresponding HMAC and HKDF) and PBKDF2 are executed by the cryptography of the operating system (CNG on Windows, OpenSSL on Linux), which may be validated, depending on its version and configuration. All the other algorithms are executed by BouncyCastle, and therefore outside a validated module.
- To use only approved algorithms, choose the ones marked with ✅. In particular: `PasswordHasher` with `Pbkdf2Configuration` instead of the default Argon2id, and `KemEncryption` with `MlKem` instead of `XWing`.
- Confirm the applicability with your auditor: this section is informative, not a certification.

---

## Security notes

- **Choosing an algorithm:** user passwords → `PasswordHasher` (Argon2id). Encrypt with a password → `PasswordBasedEncryption` (files: `PasswordBasedFileEncryption`). Encrypt with a key → `AesGcm256` (or `ChaCha20Poly1305` without AES hardware, `XChaCha20Poly1305` for a huge number of messages). Sub-keys from a master key → `Hkdf`. Integrity with a shared secret → `HMACSHA256`. Integrity verifiable by anyone → `Ed25519Signer` (post-quantum: `MlDsaSigner`). Encrypt with a public key → `KemEncryption` with `XWing` (files: `EnvelopeFileEncryption`). Shared key between two parties → `X25519KeyAgreement`.
- **Nonces are handled for you** — random 12-byte nonce per AEAD encryption. With random nonces, keep well below ~2³² encryptions per key (NIST SP 800-38D); rotate keys with `SetOrUpdateKey` if you approach that volume.
- **Key storage is out of scope:** protect keys with DPAPI (Windows), a KMS/HSM, or at minimum OS-level ACLs. The library zeroes its internal key copies on replacement/dispose, but the arrays *you* hold are your responsibility.
- **MD5/SHA-1/HMAC-MD5**, **RSA PKCS#1 v1.5** and **bcrypt** exist for interop only.
- **Deliberately not included**, for being obsolete or insecure: DES/3DES, RC4, Blowfish, AES-ECB, unauthenticated AES-CBC, RSA PKCS#1 v1.5 *encryption* and DSA.
- **Post-quantum algorithms are recent**: their standards are final (except X-Wing), but the implementations have less history than the classical ones. Where possible, prefer the hybrid option.
- **AAD is authenticated, not encrypted** — never put secrets in associated data.
- Verification of hashes, MACs, derived keys and passwords is **always fixed-time** in this library; keep it that way in your own code by using `CryptographyHelper.FixedTimeEquals`.

---

## Building, testing and releasing

```
dotnet build src/AleCGN.Security.Cryptography/AleCGN.Security.Cryptography.csproj -c Release
dotnet test  tests/AleCGN.Security.Cryptography.Tests/AleCGN.Security.Cryptography.Tests.csproj -c Release
```

The test suite (xUnit, 466 tests per framework) validates the implementations against [5,826 vectors of Project Wycheproof and NIST ACVP](#standards-and-conformance) and against the vectors of the specifications — RFC 4231/2202 (HMAC), RFC 5869 (HKDF), RFC 6070 (PBKDF2), RFC 7518 composition (AES-CBC + HMAC), RFC 7914 (scrypt), RFC 8032 (Ed25519), RFC 7748 (X25519), the X-Wing and XChaCha20 drafts, the official BLAKE3 vectors, signatures and keys generated by OpenSSL (Ed25519, ML-DSA, ML-KEM), RFC 4648 (Base32/Base64Url), FIPS 180-2 (SHA family) — plus roundtrip, tampering, truncation, misuse, async-parity and cancellation checks. It multi-targets `net8.0`, `net10.0` **and** `net48`, so the native code paths are exercised on both modern runtimes and the netstandard2.0/BouncyCastle backend on .NET Framework, on every run (1,398 test executions in total).

CI/CD (GitHub Actions, [.github/workflows/ci-cd.yml](.github/workflows/ci-cd.yml)): every push and pull request builds all target frameworks and the CLI, and runs the full test suite on .NET 8, .NET 10 and .NET Framework 4.8; pushes to `main`/`master` that pass additionally pack both NuGet packages and publish them to NuGet.org (with [Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing), so no API key is stored; already-published versions are skipped) and create a GitHub release with the native `crypto.exe` for Windows x64. The .NET 8 sample remains available as a runnable functional walkthrough.

## License

MIT — see [LICENSE.txt](LICENSE.txt).
