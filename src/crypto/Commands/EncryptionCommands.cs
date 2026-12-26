using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.CLI.Options;
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Kem;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Rsa;
using AleCGN.Security.Cryptography.Encryption.Files;
using AleCGN.Security.Cryptography.Encryption.PasswordBased;
using AleCGN.Security.Cryptography.Encryption.WindowsSelfManaged;
using AleCGN.Security.Cryptography.KeyDerivation;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using Org.BouncyCastle.Crypto;
using System.CommandLine;
using System.Security.Cryptography;
using ChaCha20Poly1305 = AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20.ChaCha20Poly1305;
using XChaCha20Poly1305 = AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20.XChaCha20Poly1305;

namespace AleCGN.Security.Cryptography.CLI.Commands
{
    /// <summary>
    /// "encrypt" and "decrypt" commands. Each algorithm is a subcommand, so only the options that make
    /// sense for it are accepted.
    /// </summary>
    internal static class EncryptionCommands
    {
        private const string _encryptedFileExtension = ".enc";
        private const string _streamingNote = " Files of any size are processed in chunks.";
        private const int _defaultChunkSize = 1024;

        // First bytes of the payloads that the library produces with its EncryptData methods.
        private static readonly byte[] _singlePayloadMagicBytes = "ACGN"u8.ToArray();

        // Payloads use fixed Base64 fields and keys are decoded by the CLI, so the encoder never affects the results.
        private static readonly IEncoder _encoder = new Base64Encoder();

        private delegate Task ProcessFile(string inputPath, string outputPath, IProgress<int> progress, CancellationToken cancellationToken);

        /// <summary>
        /// The operation of an algorithm in a single direction (encryption or decryption).
        /// </summary>
        private sealed record Cipher(Func<string, CancellationToken, Task<string>> ProcessText, ProcessFile ProcessFile, IDisposable? Resource = null);

        /// <summary>
        /// Common shape of <see cref="IAesGcmBase"/>, <see cref="IAesCbcBase"/> and <see cref="ChaCha20Poly1305"/>.
        /// </summary>
        private sealed record Aead(
            Func<string, byte[]?, CancellationToken, Task<string>> EncryptText,
            Func<string, byte[]?, CancellationToken, Task<string>> DecryptText,
            Func<byte[], byte[]?, CancellationToken, Task<byte[]>> DecryptData,
            Func<int, FileEncryption> CreateFileEncryption,
            IDisposable Resource);

        public static Command CreateEncrypt()
            => Create("encrypt", "Encrypt a string or file.", encrypt: true);

        public static Command CreateDecrypt()
            => Create("decrypt", "Decrypt a string or file produced by the \"encrypt\" command or by the library.", encrypt: false);

        private static Command Create(string name, string description, bool encrypt)
            => new(name, description)
            {
                CreateAesGcm("aes128-gcm", 128, encrypt, key => new AesGcm128(_encoder, key)),
                CreateAesGcm("aes192-gcm", 192, encrypt, key => new AesGcm192(_encoder, key)),
                CreateAesGcm("aes256-gcm", 256, encrypt, key => new AesGcm256(_encoder, key)),
                CreateAesCbc("aes128-cbc", 128, "HMAC-SHA256", encrypt, key => new AesCbc128(_encoder, key)),
                CreateAesCbc("aes192-cbc", 192, "HMAC-SHA384", encrypt, key => new AesCbc192(_encoder, key)),
                CreateAesCbc("aes256-cbc", 256, "HMAC-SHA512", encrypt, key => new AesCbc256(_encoder, key)),
                CreateChaCha20Poly1305(encrypt),
                CreateXChaCha20Poly1305(encrypt),
                CreatePassword(encrypt),
                CreateRsaOaep(encrypt),
                CreateKem(
                    "ml-kem",
                    "ML-KEM (post-quantum) + AES-256-GCM. The parameter set comes from the key.",
                    encrypt,
                    (publicKeyPem, privateKeyPem) => new MlKem(_encoder, publicKeyPem, privateKeyPem)),
                CreateKem(
                    "x-wing",
                    "X-Wing (hybrid post-quantum: X25519 + ML-KEM-768) + AES-256-GCM.",
                    encrypt,
                    (publicKeyPem, privateKeyPem) => new XWing(_encoder, publicKeyPem, privateKeyPem)),
                CreateDpapi(encrypt)
            };

        #region Algorithms

        private static Command CreateAesGcm(string name, int keySize, bool encrypt, Func<byte[], IAesGcmBase> createCipher)
            => CreateAead(name, $"AES-GCM with a {keySize}-bit key.", keySize, encrypt, key =>
            {
                var cipher = createCipher(key);

                return new Aead(
                    cipher.EncryptTextAsync,
                    cipher.DecryptTextAsync,
                    cipher.DecryptDataAsync,
                    chunkSize => new FileEncryption(cipher, chunkSize),
                    cipher);
            });

        private static Command CreateAesCbc(string name, int keySize, string hmac, bool encrypt, Func<byte[], IAesCbcBase> createCipher)
            => CreateAead(name, $"AES-CBC authenticated with {hmac}, with a {keySize}-bit key. Prefer AES-GCM unless CBC is required.", keySize, encrypt, key =>
            {
                var cipher = createCipher(key);

                return new Aead(
                    cipher.EncryptTextAsync,
                    cipher.DecryptTextAsync,
                    cipher.DecryptDataAsync,
                    chunkSize => new FileEncryption(cipher, chunkSize),
                    cipher);
            });

        private static Command CreateChaCha20Poly1305(bool encrypt)
            => CreateAead("chacha20-poly1305", "ChaCha20-Poly1305 with a 256-bit key.", 256, encrypt, key =>
            {
                var cipher = new ChaCha20Poly1305(_encoder, key);

                return new Aead(
                    cipher.EncryptTextAsync,
                    cipher.DecryptTextAsync,
                    cipher.DecryptDataAsync,
                    chunkSize => new FileEncryption(cipher, chunkSize),
                    cipher);
            });

        private static Command CreateXChaCha20Poly1305(bool encrypt)
            => CreateAead("xchacha20-poly1305", "XChaCha20-Poly1305 with a 256-bit key and extended nonce.", 256, encrypt, key =>
            {
                var cipher = new XChaCha20Poly1305(_encoder, key);

                return new Aead(
                    cipher.EncryptTextAsync,
                    cipher.DecryptTextAsync,
                    cipher.DecryptDataAsync,
                    chunkSize => new FileEncryption(cipher, chunkSize),
                    cipher);
            });

        private static Command CreateAead(string name, string description, int keySize, bool encrypt, Func<byte[], Aead> createAead)
        {
            var command = new Command(name, $"{description}{_streamingNote}");
            var key = new KeyOptions(command);
            var associatedData = new Option<string?>("--associated-data")
            {
                Description = "Text authenticated but not encrypted, required again for decryption. Not available for file encryption.",
                HelpName = "text"
            };

            command.Options.Add(associatedData);

            var chunkSize = encrypt ? AddChunkSizeOption(command) : null;

            return Configure(command, encrypt, (parseResult, isFile) =>
            {
                var associatedBytes = parseResult.GetValue(associatedData) is { } text ? TextFormat.StrictUtf8.GetBytes(text) : null;

                if (encrypt && isFile && associatedBytes is not null)
                {
                    throw new CliException("File encryption does not support --associated-data.");
                }

                var aead = createAead(ReadKey(parseResult, key, keySize));

                var fileEncryption = aead.CreateFileEncryption(ReadChunkSize(parseResult, chunkSize));

                if (encrypt)
                {
                    return new Cipher(
                        (text, cancellationToken) => aead.EncryptText(text, associatedBytes, cancellationToken),
                        fileEncryption.EncryptFileAsync,
                        aead.Resource);
                }

                return new Cipher(
                    (text, cancellationToken) => aead.DecryptText(text, associatedBytes, cancellationToken),
                    ChunkedOrSinglePayload(
                        (inputPath, outputPath, progress, cancellationToken) => associatedBytes is null
                            ? fileEncryption.DecryptFileAsync(inputPath, outputPath, progress, cancellationToken)
                            : throw new CliException("This file was encrypted without associated data; remove --associated-data."),
                        InMemory((data, cancellationToken) => aead.DecryptData(data, associatedBytes, cancellationToken))),
                    aead.Resource);
            });
        }

        private static Command CreatePassword(bool encrypt)
        {
            var command = new Command("password", $"Password-based encryption (PBKDF2 + AES-256-GCM).{_streamingNote}");
            var password = new PasswordOptions(command, confirm: encrypt);

            // Decryption reads the PBKDF2 parameters and the chunk size from the encrypted content.
            var pbkdf2 = encrypt ? new Pbkdf2Options(command) : null;
            var chunkSize = encrypt ? AddChunkSizeOption(command) : null;

            return Configure(command, encrypt, (parseResult, _) =>
            {
                var passwordValue = password.Read(parseResult);
                var configuration = pbkdf2?.Read(parseResult) ?? Pbkdf2Configuration.Default;
                var cipher = new PasswordBasedEncryption(_encoder, configuration);
                var fileCipher = new PasswordBasedFileEncryption(
                    configuration, ReadChunkSize(parseResult, chunkSize));

                return encrypt
                    ? new Cipher(
                        (text, cancellationToken) => cipher.EncryptTextAsync(text, passwordValue, cancellationToken),
                        (inputPath, outputPath, progress, cancellationToken)
                            => fileCipher.EncryptFileAsync(inputPath, outputPath, passwordValue, progress, cancellationToken))
                    : new Cipher(
                        (text, cancellationToken) => cipher.DecryptTextAsync(text, passwordValue, cancellationToken),
                        ChunkedOrSinglePayload(
                            (inputPath, outputPath, progress, cancellationToken)
                                => fileCipher.DecryptFileAsync(inputPath, outputPath, passwordValue, progress, cancellationToken),
                            InMemory((data, cancellationToken) => cipher.DecryptDataAsync(data, passwordValue, cancellationToken))));
            });
        }

        private static Command CreateRsaOaep(bool encrypt)
        {
            var command = new Command("rsa-oaep", "RSA-OAEP. Strings are limited by the key size (190 bytes with RSA-2048 and SHA-256); " +
                "files of any size are encrypted with a random AES-256-GCM key, protected with RSA-OAEP.");
            var pem = encrypt ? PemOption.CreatePublicKey() : PemOption.CreatePrivateKey();
            var digest = new ChoiceOption<Hash.HashAlgorithmKind>("--digest", null, "OAEP hash algorithm.", Choices.InnerHashAlgorithms, "sha256");

            command.Options.Add(pem);
            command.Options.Add(digest);

            var chunkSize = encrypt ? AddChunkSizeOption(command) : null;

            return Configure(command, encrypt, (parseResult, _) => FromOperations(
                encrypt,
                new RsaOaepEncryption(
                    _encoder,
                    publicKeyPem: encrypt ? pem.Read(parseResult) : null,
                    privateKeyPem: encrypt ? null : pem.Read(parseResult),
                    digest.Read(parseResult)),
                ReadChunkSize(parseResult, chunkSize)));
        }

        private static Command CreateKem(string name, string description, bool encrypt, Func<string?, string?, IKeyEncapsulation> createKem)
        {
            var command = new Command(name, $"{description}{_streamingNote}");
            var pem = encrypt ? PemOption.CreatePublicKey() : PemOption.CreatePrivateKey();

            command.Options.Add(pem);

            var chunkSize = encrypt ? AddChunkSizeOption(command) : null;

            return Configure(command, encrypt, (parseResult, _) => FromOperations(
                encrypt,
                new KemEncryption(_encoder, encrypt ? createKem(pem.Read(parseResult), null) : createKem(null, pem.Read(parseResult))),
                ReadChunkSize(parseResult, chunkSize)));
        }

        private static Command CreateDpapi(bool encrypt)
        {
            var command = new Command("dpapi", "Windows Data Protection API, with keys managed by the operating system (Windows only). " +
                "Files of any size are encrypted with a random AES-256-GCM key, protected with DPAPI.");
            var isCurrentUserScope = new ChoiceOption<bool>(
                "--scope",
                null,
                "Who can decrypt: only the current user or any process of this machine.",
                [("local-machine", false), ("current-user", true)],
                "local-machine");
            var entropy = new Option<string?>("--entropy")
            {
                Description = "Additional secret text, required again for decryption.",
                HelpName = "text"
            };

            command.Options.Add(isCurrentUserScope);
            command.Options.Add(entropy);

            var chunkSize = encrypt ? AddChunkSizeOption(command) : null;

            return Configure(command, encrypt, (parseResult, _) =>
            {
                if (!OperatingSystem.IsWindows())
                {
                    throw new CliException("DPAPI is only available on Windows.");
                }

                var entropyBytes = parseResult.GetValue(entropy) is { } text ? TextFormat.StrictUtf8.GetBytes(text) : null;

                var scope = isCurrentUserScope.Read(parseResult) ? DataProtectionScope.CurrentUser : DataProtectionScope.LocalMachine;

                return FromOperations(
                    encrypt,
                    new DataProtection(_encoder, new DataProtectionConfiguration(entropyBytes, scope)),
                    ReadChunkSize(parseResult, chunkSize));
            });
        }

        #endregion Algorithms


        #region Execution

        private static Command Configure(Command command, bool encrypt, Func<ParseResult, bool, Cipher> createCipher)
        {
            var input = new InputOptions(command);
            var output = new OutputOptions(command, encrypt
                ? $"Output file (default: standard output for strings, <input>{_encryptedFileExtension} for files)."
                : $"Output file (default: standard output for strings, the input path without {_encryptedFileExtension} for files).");
            var deleteSource = new Option<bool>("--delete-source-file", "-d")
            {
                Description = "Delete the input file after success (not a secure erase)."
            };

            command.Options.Add(deleteSource);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var source = input.Read(parseResult);
                var outputPath = source.IsFile
                    ? GetOutputPath(source.Value, output.ReadPath(parseResult), encrypt)
                    : output.ReadPath(parseResult);

                if (!source.IsFile && parseResult.GetValue(deleteSource))
                {
                    throw new CliException("Option --delete-source-file requires --input-type file.");
                }

                if (outputPath is not null)
                {
                    // Fail before prompting for a password or doing expensive work.
                    OutputFile.EnsureCanWrite(outputPath, output.ReadForce(parseResult));
                }

                if (source.IsFile)
                {
                    FileContent.EnsureNotEmpty(source.Value);
                }

                var cipher = createCipher(parseResult, source.IsFile);

                using (cipher.Resource)
                {
                    try
                    {
                        if (!source.IsFile)
                        {
                            await output.WriteTextAsync(
                                parseResult, await cipher.ProcessText(source.Value, cancellationToken), isPrivate: !encrypt, cancellationToken);

                            return ExitCode.Success;
                        }

                        await OutputFile.WriteAsync(
                            outputPath!,
                            output.ReadForce(parseResult),
                            async temporaryPath =>
                            {
                                using var progress = new ConsoleProgressBar();

                                await cipher.ProcessFile(source.Value, temporaryPath, progress, cancellationToken);
                            },
                            isPrivate: !encrypt);
                    }
                    catch (Exception exception) when (!encrypt && exception is CryptographicException or InvalidCipherTextException)
                    {
                        throw new CliException("Decryption failed: wrong key, password, associated data or entropy, or the content was modified.");
                    }
                }

                if (parseResult.GetValue(deleteSource))
                {
                    File.Delete(source.Value);
                }

                return ExitCode.Success;
            });

            return command;
        }

        private static string GetOutputPath(string inputPath, string? outputPath, bool encrypt)
        {
            if (outputPath is null)
            {
                if (encrypt)
                {
                    return inputPath + _encryptedFileExtension;
                }

                return inputPath.EndsWith(_encryptedFileExtension, StringComparison.OrdinalIgnoreCase)
                    ? inputPath[..^_encryptedFileExtension.Length]
                    : throw new CliException($"Use --output to define the decrypted file: the input file does not have the {_encryptedFileExtension} extension.");
            }

            // --delete-source-file would delete the result.
            return string.Equals(Path.GetFullPath(inputPath), Path.GetFullPath(outputPath), StringComparison.OrdinalIgnoreCase)
                ? throw new CliException("The input and output files must be different.")
                : outputPath;
        }

        private static Cipher FromOperations(bool encrypt, IEncryptionOperations operations, int chunkSize)
        {
            var fileEncryption = new EnvelopeFileEncryption(operations, chunkSize);

            return encrypt
                ? new Cipher(operations.EncryptTextAsync, fileEncryption.EncryptFileAsync)
                : new Cipher(
                    operations.DecryptTextAsync,
                    ChunkedOrSinglePayload(fileEncryption.DecryptFileAsync, InMemory(operations.DecryptDataAsync)));
        }

        private static ProcessFile InMemory(Func<byte[], CancellationToken, Task<byte[]>> process)
            => async (inputPath, outputPath, _, cancellationToken) =>
            {
                var data = await FileContent.ReadBytesAsync(inputPath, cancellationToken);

                await File.WriteAllBytesAsync(outputPath, await process(data, cancellationToken), cancellationToken);
            };

        /// <summary>
        /// Files are encrypted as a chunked stream, but the ones that hold a single payload, produced with
        /// the EncryptData methods of the library, can also be decrypted.
        /// </summary>
        private static ProcessFile ChunkedOrSinglePayload(ProcessFile processChunked, ProcessFile processSinglePayload)
            => async (inputPath, outputPath, progress, cancellationToken) =>
            {
                var process = await FileContent.StartsWithAsync(inputPath, _singlePayloadMagicBytes, cancellationToken)
                    ? processSinglePayload
                    : processChunked;

                await process(inputPath, outputPath, progress, cancellationToken);
            };

        #endregion Execution


        #region Option helpers

        private static Option<int> AddChunkSizeOption(Command command)
        {
            var chunkSize = NumberOptions.Create("--chunk-size", "Chunk size for files, in KB.", _defaultChunkSize, 1, 1024 * 1024);

            command.Options.Add(chunkSize);

            return chunkSize;
        }

        /// <summary>
        /// Decryption does not have the option, because the chunk size is read from the encrypted file.
        /// </summary>
        private static int ReadChunkSize(ParseResult parseResult, Option<int>? chunkSize)
            => chunkSize is null ? _defaultChunkSize : parseResult.GetValue(chunkSize);

        private static byte[] ReadKey(ParseResult parseResult, KeyOptions options, int keySize)
        {
            var key = options.Read(parseResult);

            return key.Length * 8 == keySize
                ? key
                : throw new CliException($"This algorithm requires a {keySize}-bit key, but the provided key has {key.Length * 8} bits.");
        }

        #endregion Option helpers
    }
}
