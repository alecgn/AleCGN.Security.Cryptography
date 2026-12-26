using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.CLI.Options;
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.Hmac;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Commands
{
    /// <summary>
    /// "hash" and "hmac" commands, which differ only by the key.
    /// </summary>
    internal static class DigestCommands
    {
        public static Command CreateHash()
        {
            var command = new Command("hash", "Compute or verify the hash of a string or file.");
            var options = new DigestOptions(command, Choices.HashAlgorithms);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                using var hash = CreateHash(options.Algorithm.Read(parseResult), options.Encoding.Read(parseResult));

                return await RunAsync(
                    options,
                    parseResult,
                    (text, offset, count) => hash.ComputeTextHashAsync(text, offset, count, cancellationToken),
                    async (path, bufferSize, offset, count, progress) =>
                        await hash.ComputeFileHashAsync(path, bufferSize, offset, count, progress, cancellationToken));
            });

            return command;
        }

        public static Command CreateHmac()
        {
            var command = new Command("hmac", "Compute or verify the HMAC of a string or file.");
            var options = new DigestOptions(command, Choices.InnerHashAlgorithms);
            var key = new KeyOptions(command, allowUtf8Key: true);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                using var hmac = CreateHmac(
                    options.Algorithm.Read(parseResult), options.Encoding.Read(parseResult), key.Read(parseResult));

                return await RunAsync(
                    options,
                    parseResult,
                    (text, offset, count) => hmac.ComputeTextHmacAsync(text, offset, count, cancellationToken),
                    async (path, bufferSize, offset, count, progress) =>
                        await hmac.ComputeFileHmacAsync(path, bufferSize, offset, count, progress, cancellationToken));
            });

            return command;
        }

        private static async Task<int> RunAsync(
            DigestOptions options,
            ParseResult parseResult,
            Func<string, int, int, Task<HashResult>> computeText,
            Func<string, int, long, long, IProgress<int>, Task<HashResult>> computeFile)
        {
            var input = options.Input.Read(parseResult);
            var offset = parseResult.GetValue(options.Offset);
            var count = parseResult.GetValue(options.Count);
            var expected = ReadExpectedDigest(options, parseResult);

            CheckRange(input, offset, count);

            HashResult result;

            if (input.IsFile)
            {
                using var progress = new ConsoleProgressBar();

                result = await computeFile(input.Value, parseResult.GetValue(options.BufferSize), offset, count, progress);
            }
            else
            {
                result = await computeText(input.Value, (int)offset, (int)count);
            }

            if (expected is null)
            {
                Console.WriteLine(result.EncodedHash);

                return ExitCode.Success;
            }

            return Verification.Report(CryptographyHelper.FixedTimeEquals(result.HashBytes, expected));
        }

        private static byte[]? ReadExpectedDigest(DigestOptions options, ParseResult parseResult)
            => parseResult.GetValue(options.Verify) is { } expected ? options.Encoding.Read(parseResult).Decode(expected.Trim()) : null;

        private static void CheckRange(CommandInput input, long offset, long count)
        {
            // The library counts bytes in files and characters in strings.
            var (length, unit) = input.IsFile
                ? (new FileInfo(input.Value).Length, "bytes")
                : (input.Value.Length, "characters");

            if (offset > length || count > length - offset || (!input.IsFile && offset == length))
            {
                throw new CliException($"The range defined by --offset and --count exceeds the input length ({length} {unit}).");
            }
        }

        private static IHash CreateHash(HashAlgorithmKind algorithm, IEncoder encoder)
            => algorithm switch
            {
                HashAlgorithmKind.MD5 => new MD5(encoder),
                HashAlgorithmKind.SHA1 => new SHA1(encoder),
                HashAlgorithmKind.SHA256 => new SHA256(encoder),
                HashAlgorithmKind.SHA384 => new SHA384(encoder),
                HashAlgorithmKind.SHA512 => new SHA512(encoder),
                HashAlgorithmKind.SHA3_256 => new SHA3_256(encoder),
                HashAlgorithmKind.SHA3_384 => new SHA3_384(encoder),
                HashAlgorithmKind.SHA3_512 => new SHA3_512(encoder),
                HashAlgorithmKind.BLAKE2b => new BLAKE2b(encoder),
                HashAlgorithmKind.BLAKE3 => new BLAKE3(encoder),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
            };

        private static IHmac CreateHmac(HashAlgorithmKind algorithm, IEncoder encoder, byte[] key)
            => algorithm switch
            {
                HashAlgorithmKind.MD5 => new HMACMD5(encoder, key),
                HashAlgorithmKind.SHA1 => new HMACSHA1(encoder, key),
                HashAlgorithmKind.SHA256 => new HMACSHA256(encoder, key),
                HashAlgorithmKind.SHA384 => new HMACSHA384(encoder, key),
                HashAlgorithmKind.SHA512 => new HMACSHA512(encoder, key),
                HashAlgorithmKind.SHA3_256 => new HMACSHA3_256(encoder, key),
                HashAlgorithmKind.SHA3_384 => new HMACSHA3_384(encoder, key),
                HashAlgorithmKind.SHA3_512 => new HMACSHA3_512(encoder, key),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
            };

        private sealed class DigestOptions
        {
            public DigestOptions(Command command, (string Name, HashAlgorithmKind Value)[] algorithms)
            {
                Algorithm = new ChoiceOption<HashAlgorithmKind>(
                    "--algorithm", "-a", "Hash algorithm (MD5 and SHA-1 are only suitable for checksums and interop).", algorithms, null);

                command.Options.Add(Algorithm);
                Input = new InputOptions(command);
                command.Options.Add(Encoding);
                command.Options.Add(Verify);
                command.Options.Add(Offset);
                command.Options.Add(Count);
                command.Options.Add(BufferSize);
            }

            public ChoiceOption<HashAlgorithmKind> Algorithm { get; }

            public InputOptions Input { get; }

            public ChoiceOption<EncoderBase> Encoding { get; } = Choices.CreateEncodingOption("Encoding of the result and of --verify.", "hex");

            public Option<string?> Verify { get; } = new("--verify", "-c")
            {
                Description = "Expected value to compare with the computed one. Exit code: 0 = match, 2 = no match.",
                HelpName = "expected"
            };

            public Option<long> Offset { get; } = NumberOptions.Create(
                "--offset", "Position where the processing starts (bytes in files, characters in strings).", 0L, 0L, long.MaxValue);

            public Option<long> Count { get; } = NumberOptions.Create(
                "--count", "Amount to process after the offset (0 = everything).", 0L, 0L, long.MaxValue);

            public Option<int> BufferSize { get; } = NumberOptions.CreateBufferSize();
        }
    }
}
