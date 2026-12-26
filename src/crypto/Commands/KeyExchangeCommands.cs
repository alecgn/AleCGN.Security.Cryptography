using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.CLI.Options;
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.KeyAgreement;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Commands
{
    /// <summary>
    /// "agree" (Diffie-Hellman) and "kem" (key encapsulation) commands: two ways of sharing a key.
    /// </summary>
    internal static class KeyExchangeCommands
    {
        private delegate IKeyAgreement CreateAgreement(IEncoder encoder, string privateKeyPem, HashAlgorithmKind hashAlgorithm);

        private delegate IKeyEncapsulation CreateKem(IEncoder encoder, string? publicKeyPem, string? privateKeyPem);

        private static readonly (string Name, CreateAgreement Value)[] _agreements =
        [
            ("x25519", (encoder, privateKeyPem, hashAlgorithm) => new X25519KeyAgreement(encoder, privateKeyPem, hashAlgorithm)),
            ("ecdh", (encoder, privateKeyPem, hashAlgorithm) => new EcdhKeyAgreement(encoder, privateKeyPem, hashAlgorithm))
        ];

        private static readonly (string Name, CreateKem Value)[] _kems =
        [
            ("ml-kem", (encoder, publicKeyPem, privateKeyPem) => new MlKem(encoder, publicKeyPem, privateKeyPem)),
            ("x-wing", (encoder, publicKeyPem, privateKeyPem) => new XWing(encoder, publicKeyPem, privateKeyPem))
        ];

        public static Command CreateAgree()
        {
            var command = new Command(
                "agree", "Derive a key shared with another party from your private key and their public key (X25519 or ECDH, with HKDF).");
            var algorithm = new ChoiceOption<CreateAgreement>("--algorithm", "-a", "Key agreement algorithm.", _agreements, null);
            var privateKey = new PemOption("--private-key", "PEM file with your private key.");
            var publicKey = new PemOption("--public-key", "PEM file with the public key of the other party.");
            var hashAlgorithm = new ChoiceOption<HashAlgorithmKind>("--digest", null, "Hash algorithm of the HKDF.", Choices.InnerHashAlgorithms, "sha256");
            var keySize = SizeOptions.CreateKeySize();
            var salt = new Option<string?>("--salt") { Description = "Optional salt, encoded according to --encoding.", HelpName = "salt" };
            var info = new Option<string?>("--info") { Description = "Text that identifies the purpose of the key.", HelpName = "text" };
            var encoding = Choices.CreateEncodingOption("Encoding of the key and of --salt.", "base64");
            var raw = new Option<bool>("--raw")
            {
                Description = "Output the shared secret without HKDF, for interoperability. Do not use it directly as a key."
            };

            command.Options.Add(algorithm);
            command.Options.Add(privateKey);
            command.Options.Add(publicKey);
            command.Options.Add(hashAlgorithm);
            command.Options.Add(keySize);
            command.Options.Add(salt);
            command.Options.Add(info);
            command.Options.Add(encoding);
            command.Options.Add(raw);
            command.Validators.Add(result =>
            {
                if (result.GetValue(raw) &&
                    new Option[] { hashAlgorithm, keySize, salt, info }.Any(option => result.GetResult(option) is { Implicit: false }))
                {
                    result.AddError("Option --raw cannot be used with the HKDF options (--digest, --key-size, --salt and --info).");
                }
            });

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var encoder = encoding.Read(parseResult);
                var agreement = algorithm.Read(parseResult)(encoder, privateKey.Read(parseResult), hashAlgorithm.Read(parseResult));
                var publicKeyPem = publicKey.Read(parseResult);
                var key = parseResult.GetValue(raw)
                    ? await agreement.ComputeSharedSecretAsync(publicKeyPem, cancellationToken)
                    : await agreement.DeriveKeyAsync(
                        publicKeyPem,
                        parseResult.GetValue(keySize),
                        parseResult.GetValue(salt) is { } encodedSalt ? encoder.Decode(encodedSalt) : null,
                        parseResult.GetValue(info) is { } text ? TextFormat.StrictUtf8.GetBytes(text) : null,
                        cancellationToken);

                Console.WriteLine(encoder.Encode(key));

                return ExitCode.Success;
            });

            return command;
        }

        public static Command CreateKemCommand()
            => new("kem", "Share a random secret with the owner of a private key (post-quantum ML-KEM and X-Wing).")
            {
                CreateEncapsulate(),
                CreateDecapsulate()
            };

        private static Command CreateEncapsulate()
        {
            var command = new Command("encapsulate", "Generate a shared secret and its encapsulated form, to be sent to the owner of the private key.");
            var algorithm = CreateKemOption();
            var publicKey = PemOption.CreatePublicKey();
            var encoding = Choices.CreateEncodingOption("Encoding of the results.", "base64");

            command.Options.Add(algorithm);
            command.Options.Add(publicKey);
            command.Options.Add(encoding);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var kem = algorithm.Read(parseResult)(encoding.Read(parseResult), publicKey.Read(parseResult), null);
                var result = await kem.EncapsulateTextAsync(cancellationToken);

                Console.WriteLine($"Shared secret: {result.EncodedSharedSecret}");
                Console.WriteLine($"Encapsulated key: {result.EncodedEncapsulatedKey}");

                return ExitCode.Success;
            });

            return command;
        }

        private static Command CreateDecapsulate()
        {
            var command = new Command("decapsulate", "Recover the shared secret. A modified encapsulated key results in an unrelated secret, not in an error.");
            var algorithm = CreateKemOption();
            var privateKey = PemOption.CreatePrivateKey();
            var encoding = Choices.CreateEncodingOption("Encoding of the encapsulated key and of the result.", "base64");
            var encapsulatedKey = new Option<string>("--input", "-i")
            {
                Description = "Encapsulated key.",
                HelpName = "encapsulated-key",
                Required = true
            };

            command.Options.Add(algorithm);
            command.Options.Add(privateKey);
            command.Options.Add(encapsulatedKey);
            command.Options.Add(encoding);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var kem = algorithm.Read(parseResult)(encoding.Read(parseResult), null, privateKey.Read(parseResult));

                Console.WriteLine(await kem.DecapsulateTextAsync(parseResult.GetRequiredValue(encapsulatedKey), cancellationToken));

                return ExitCode.Success;
            });

            return command;
        }

        private static ChoiceOption<CreateKem> CreateKemOption()
            => new("--algorithm", "-a", "Key encapsulation algorithm. In ML-KEM, the parameter set comes from the key.", _kems, null);
    }
}
