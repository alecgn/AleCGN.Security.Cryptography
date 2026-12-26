using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.CLI.Options;
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Signatures;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Commands
{
    internal static class SignatureCommands
    {
        private const string _signatureFileExtension = ".sig";

        private delegate IDigitalSigner CreateSigner(string? privateKeyPem, string? publicKeyPem, HashAlgorithmKind digest);

        /// <param name="Create">Creates the signer.</param>
        /// <param name="HasDigest">Whether the hash algorithm is a choice; otherwise, it is defined by the algorithm.</param>
        private sealed record SignatureAlgorithm(CreateSigner Create, bool HasDigest);

        // Signatures use fixed Base64 fields, so the encoder never affects the results.
        private static readonly IEncoder _encoder = new Base64Encoder();

        private static readonly (string Name, SignatureAlgorithm Value)[] _algorithms =
        [
            ("rsa-pss", new(
                (privateKeyPem, publicKeyPem, digest) => new RsaPssSigner(_encoder, privateKeyPem, publicKeyPem, digest), HasDigest: true)),
            ("rsa-pkcs1", new(
                (privateKeyPem, publicKeyPem, digest) => new RsaPkcs1Signer(_encoder, privateKeyPem, publicKeyPem, digest), HasDigest: true)),
            ("ecdsa", new(
                (privateKeyPem, publicKeyPem, digest) => new EcdsaSigner(_encoder, privateKeyPem, publicKeyPem, digest), HasDigest: true)),
            ("ed25519", new(
                (privateKeyPem, publicKeyPem, _) => new Ed25519Signer(_encoder, privateKeyPem, publicKeyPem), HasDigest: false)),
            ("ml-dsa", new(
                (privateKeyPem, publicKeyPem, _) => new MlDsaSigner(_encoder, privateKeyPem, publicKeyPem), HasDigest: false)),
            ("slh-dsa", new(
                (privateKeyPem, publicKeyPem, _) => new SlhDsaSigner(_encoder, privateKeyPem, publicKeyPem), HasDigest: false))
        ];

        public static Command CreateSign()
        {
            var command = new Command("sign", "Sign a string or file with a private key (RSA, ECDSA, Ed25519 and the post-quantum ML-DSA and SLH-DSA).");
            var algorithm = CreateAlgorithmOption();
            var privateKey = PemOption.CreatePrivateKey();
            var digest = CreateDigestOption();

            command.Options.Add(algorithm);
            command.Options.Add(privateKey);
            command.Options.Add(digest);
            AddDigestValidator(command, algorithm, digest);

            var input = new InputOptions(command);
            var bufferSize = NumberOptions.CreateBufferSize();

            command.Options.Add(bufferSize);

            var output = new OutputOptions(
                command, $"Signature file (default: standard output for strings, <input>{_signatureFileExtension} for files).");

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var source = input.Read(parseResult);
                var signer = algorithm.Read(parseResult).Create(privateKey.Read(parseResult), null, digest.Read(parseResult));

                if (source.IsFile)
                {
                    FileContent.EnsureNotEmpty(source.Value);

                    var signaturePath = output.ReadPath(parseResult) ?? source.Value + _signatureFileExtension;

                    // Fail before reading a possibly large file.
                    OutputFile.EnsureCanWrite(signaturePath, output.ReadForce(parseResult));

                    byte[] signature;

                    using (var progress = new ConsoleProgressBar())
                    {
                        signature = await signer.SignFileAsync(
                            source.Value, parseResult.GetValue(bufferSize), progress, cancellationToken);
                    }

                    await OutputFile.WriteBytesAsync(signaturePath, output.ReadForce(parseResult), signature, cancellationToken);
                }
                else
                {
                    var signature = await signer.SignTextAsync(source.Value, cancellationToken);

                    await output.WriteTextAsync(parseResult, signature, isPrivate: false, cancellationToken);
                }

                return ExitCode.Success;
            });

            return command;
        }

        public static Command CreateVerify()
        {
            var command = new Command("verify", "Verify the signature of a string or file with a public key. Exit code: 0 = valid, 2 = invalid.");
            var algorithm = CreateAlgorithmOption();
            var publicKey = PemOption.CreatePublicKey();
            var digest = CreateDigestOption();
            var signature = new Option<string?>("--signature", "-s")
            {
                Description = "Signature of the string (use single quotes in PowerShell and Unix shells, because it contains \"$\") " +
                    $"or path of the signature file (default: <input>{_signatureFileExtension}).",
                HelpName = "signature|path"
            };
            var signatureFile = new Option<string?>("--signature-file")
            {
                Description = "File with the signature of the string or file. Required for signatures that exceed the command-line limits (SLH-DSA).",
                HelpName = "path"
            };

            command.Options.Add(algorithm);
            command.Options.Add(publicKey);
            command.Options.Add(digest);
            AddDigestValidator(command, algorithm, digest);
            command.Options.Add(signature);
            command.Options.Add(signatureFile);
            command.Validators.Add(result =>
            {
                if (result.GetResult(signature) is not null && result.GetResult(signatureFile) is not null)
                {
                    result.AddError("Options --signature and --signature-file cannot be used together.");
                }
            });

            var input = new InputOptions(command);
            var bufferSize = NumberOptions.CreateBufferSize();

            command.Options.Add(bufferSize);


            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var source = input.Read(parseResult);
                var signer = algorithm.Read(parseResult).Create(null, publicKey.Read(parseResult), digest.Read(parseResult));
                var signatureValue = parseResult.GetValue(signature);
                var signatureFilePath = parseResult.GetValue(signatureFile);
                bool isValid;

                if (source.IsFile)
                {
                    var signaturePath = signatureFilePath ?? signatureValue ?? source.Value + _signatureFileExtension;

                    if (!File.Exists(signaturePath))
                    {
                        throw new CliException($"Signature file not found: {signaturePath}");
                    }

                    FileContent.EnsureNotEmpty(source.Value);

                    var signatureBytes = await FileContent.ReadBytesAsync(signaturePath, cancellationToken);

                    using var progress = new ConsoleProgressBar();

                    isValid = await signer.VerifyFileSignatureAsync(
                        source.Value, signatureBytes, parseResult.GetValue(bufferSize), progress, cancellationToken);
                }
                else
                {
                    if (signatureFilePath is not null)
                    {
                        signatureValue = TextFormat.TrimFinalLineBreak(await File.ReadAllTextAsync(signatureFilePath, cancellationToken));
                    }

                    isValid = await signer.VerifyTextSignatureAsync(
                        source.Value,
                        signatureValue ?? throw new CliException("No signature provided: use --signature or --signature-file."),
                        cancellationToken);
                }

                return Verification.Report(isValid, "VALID SIGNATURE", "INVALID SIGNATURE");
            });

            return command;
        }

        private static ChoiceOption<SignatureAlgorithm> CreateAlgorithmOption()
            => new("--algorithm", "-a", "Signature algorithm. In ML-DSA and SLH-DSA, the parameter set comes from the key.", _algorithms, null);

        private static void AddDigestValidator(
            Command command, ChoiceOption<SignatureAlgorithm> algorithm, ChoiceOption<HashAlgorithmKind> digest)
            => command.Validators.Add(result =>
            {
                var name = result.GetResult(algorithm)?.Tokens.SingleOrDefault()?.Value;
                var isFixed = _algorithms.Any(candidate =>
                    string.Equals(candidate.Name, name, StringComparison.OrdinalIgnoreCase) && !candidate.Value.HasDigest);

                if (isFixed && result.GetResult(digest) is { Implicit: false })
                {
                    result.AddError($"Option --digest is not available for {name}.");
                }
            });

        private static ChoiceOption<HashAlgorithmKind> CreateDigestOption()
            => new(
                "--digest",
                null,
                "Hash algorithm of the RSA and ECDSA signatures; the same one is required to verify them.",
                [.. Choices.InnerHashAlgorithms.Where(algorithm => algorithm.Value != HashAlgorithmKind.MD5)],
                "sha256");
    }
}
