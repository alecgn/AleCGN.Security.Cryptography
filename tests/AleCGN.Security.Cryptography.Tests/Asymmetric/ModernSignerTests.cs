using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Signatures;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.InteropVectors;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.Asymmetric
{
    public class ModernSignerTests
    {
        private static readonly Base64Encoder _encoder = new Base64Encoder();
        private static readonly ConcurrentDictionary<string, AsymmetricKeyPair> _keyPairs = new ConcurrentDictionary<string, AsymmetricKeyPair>();

        private static AsymmetricKeyPair GetKeyPair(string algorithm)
            => _keyPairs.GetOrAdd(algorithm, _ => GenerateKeyPair(algorithm));

        private static AsymmetricKeyPair GenerateKeyPair(string algorithm)
        {
            switch (algorithm)
            {
                case "rsa-pkcs1-sha256":
                case "rsa-pkcs1-sha3-256":
                    return new RsaKeyPairHelper().GenerateKeyPair();
                case "ecdsa-sha256":
                case "ecdsa-sha3-256":
                    return new EcdsaKeyPairHelper().GenerateKeyPair(EcdsaCurves.Secp256k1);
                case "ed25519":
                    return new Ed25519KeyPairHelper().GenerateKeyPair();
                case "ml-dsa-44":
                    return new MlDsaKeyPairHelper().GenerateKeyPair(MlDsaParameterSets.MlDsa44);
                case "ml-dsa-65":
                    return new MlDsaKeyPairHelper().GenerateKeyPair();
                case "ml-dsa-87":
                    return new MlDsaKeyPairHelper().GenerateKeyPair(MlDsaParameterSets.MlDsa87);
                case "slh-dsa-sha2-128f":
                    return new SlhDsaKeyPairHelper().GenerateKeyPair(SlhDsaParameterSets.Sha2_128f);
                default:
                    return new SlhDsaKeyPairHelper().GenerateKeyPair(SlhDsaParameterSets.Shake_128f);
            }
        }

        private static IDigitalSigner Create(string algorithm, string privateKeyPem, string publicKeyPem)
        {
            var hash = algorithm.EndsWith("sha3-256") ? HashAlgorithmKind.SHA3_256 : HashAlgorithmKind.SHA256;

            switch (algorithm.Split('-')[0])
            {
                case "rsa":
                    return new RsaPkcs1Signer(_encoder, privateKeyPem, publicKeyPem, hash);
                case "ecdsa":
                    return new EcdsaSigner(_encoder, privateKeyPem, publicKeyPem, hash);
                case "ed25519":
                    return new Ed25519Signer(_encoder, privateKeyPem, publicKeyPem);
                case "ml":
                    return new MlDsaSigner(_encoder, privateKeyPem, publicKeyPem);
                default:
                    return new SlhDsaSigner(_encoder, privateKeyPem, publicKeyPem);
            }
        }

        [Theory]
        [InlineData("rsa-pkcs1-sha256")]
        [InlineData("rsa-pkcs1-sha3-256")]
        [InlineData("ecdsa-sha256")]
        [InlineData("ecdsa-sha3-256")]
        [InlineData("ed25519")]
        [InlineData("ml-dsa-44")]
        [InlineData("ml-dsa-65")]
        [InlineData("ml-dsa-87")]
        [InlineData("slh-dsa-sha2-128f")]
        [InlineData("slh-dsa-shake-128f")]
        public async Task SignAndVerify_TextDataAndFile(string algorithm)
        {
            var keyPair = GetKeyPair(algorithm);
            var signer = Create(algorithm, keyPair.PrivateKeyPem, null);
            var verifier = Create(algorithm, null, keyPair.PublicKeyPem);
            var content = Enumerable.Range(0, 5_000).Select(value => (byte)value).ToArray();
            var path = CreateTempFile(content);

            try
            {
                var textSignature = signer.SignText("document");

                Assert.StartsWith("$" + algorithm + "$v=1$", textSignature);
                Assert.True(verifier.VerifyTextSignature("document", textSignature));
                Assert.False(verifier.VerifyTextSignature("other document", textSignature));
                Assert.False(verifier.VerifyTextSignature("document", "garbage"));

                var dataSignature = await signer.SignDataAsync(content);
                var fileSignature = await signer.SignFileAsync(path, bufferSizeInKB: 1);

                // Files may be signed with a pre-hash variant, but both forms are always accepted
                Assert.True(verifier.VerifySignature(content, dataSignature));
                Assert.True(verifier.VerifySignature(content, fileSignature));
                Assert.True(verifier.VerifyFileSignature(path, dataSignature));
                Assert.True(verifier.VerifyFileSignature(path, fileSignature, bufferSizeInKB: 1));

                fileSignature[fileSignature.Length - 1] ^= 0x01;
                content[4_999] ^= 0x01;

                Assert.False(verifier.VerifyFileSignature(path, fileSignature));
                Assert.False(verifier.VerifySignature(content, dataSignature));
            }
            finally
            {
                DeleteFiles(path);
            }
        }

        [Theory]
        [InlineData("ed25519")]
        [InlineData("ml-dsa-65")]
        [InlineData("slh-dsa-sha2-128f")]
        public void OtherKey_FailsVerification_AndMissingKeysThrow(string algorithm)
        {
            var keyPair = GetKeyPair(algorithm);
            var signature = Create(algorithm, keyPair.PrivateKeyPem, null).SignText("document");

            Assert.False(Create(algorithm, null, GenerateKeyPair(algorithm).PublicKeyPem).VerifyTextSignature("document", signature));
            Assert.Throws<CryptographicException>(() => Create(algorithm, null, keyPair.PublicKeyPem).SignText("document"));
            Assert.Throws<CryptographicException>(() => Create(algorithm, keyPair.PrivateKeyPem, null).VerifyTextSignature("document", signature));
        }

        // Also proves that signatures of a parameter set are not accepted by keys of another one
        [Fact]
        public void MlDsa_OtherParameterSet_FailsVerification()
        {
            var signature = Create("ml-dsa-44", GetKeyPair("ml-dsa-44").PrivateKeyPem, null).SignData(Utf8("document"));

            Assert.False(Create("ml-dsa-65", null, GetKeyPair("ml-dsa-65").PublicKeyPem).VerifySignature(Utf8("document"), signature));
        }

        [Theory]
        [InlineData("rsa-pkcs1-sha256")]
        [InlineData("ecdsa-sha256")]
        [InlineData("ml-dsa-65")]
        [InlineData("slh-dsa-sha2-128f")]
        public void KeyOfAnotherAlgorithm_IsRejected(string algorithm)
        {
            var keyPair = GetKeyPair("ed25519");

            Assert.Throws<ArgumentException>(() => Create(algorithm, keyPair.PrivateKeyPem, null));
            Assert.Throws<ArgumentException>(() => Create(algorithm, null, keyPair.PublicKeyPem));
        }

        [Fact]
        public void SlhDsa_AllParameterSets_HaveConsistentNames()
        {
            foreach (SlhDsaParameterSets parameterSet in Enum.GetValues(typeof(SlhDsaParameterSets)))
            {
                // The "s" variants take seconds to sign
                if (!parameterSet.ToString().EndsWith("f"))
                {
                    continue;
                }

                var keyPair = new SlhDsaKeyPairHelper().GenerateKeyPair(parameterSet);
                var signature = new SlhDsaSigner(_encoder, keyPair.PrivateKeyPem).SignText("document");
                var expectedName = "slh-dsa-" + parameterSet.ToString().ToLowerInvariant().Replace('_', '-');

                Assert.StartsWith("$" + expectedName + "$v=1$", signature);
                Assert.True(new SlhDsaSigner(_encoder, publicKeyPem: keyPair.PublicKeyPem).VerifyTextSignature("document", signature));
            }
        }

        // RFC 8032: Ed25519 signatures are deterministic
        [Fact]
        public void Ed25519_Rfc8032Vector()
        {
            var signature = new Ed25519Signer(_encoder, Ed25519PrivateKeyPem).SignData(new byte[] { 0x72 });
            var rawSignature = signature.Skip(signature.Length - 64).ToArray();

            Assert.Equal(
                "92A009A9F0D4CAB8720E820B5F642540A2B27B5416503F8FB3762223EBDB69DA" +
                "085AC1E43E15996E458F3613D0F11D8C387B2EAEB4302AEEB00D291612BB0C00",
                new HexadecimalEncoder().Encode(rawSignature));
        }

        // The public keys are extracted from the private ones
        [Fact]
        public void OpenSslSignatures_AreValid()
        {
            var ed25519Signer = new Ed25519Signer(_encoder, Ed25519PrivateKeyPem, Ed25519PrivateKeyPem);

            Assert.Equal("$ed25519$v=1$" + OpenSslEd25519Signature, ed25519Signer.SignText(OpenSslSignedText));
            Assert.True(ed25519Signer.VerifyTextSignature(OpenSslSignedText, "$ed25519ph$v=1$" + OpenSslEd25519phSignature));
            Assert.False(ed25519Signer.VerifyTextSignature(OpenSslSignedText, "$ed25519$v=1$" + OpenSslEd25519phSignature));
            Assert.True(new MlDsaSigner(_encoder, publicKeyPem: OpenSslMlDsa44PrivateKeyPem).VerifyTextSignature(
                OpenSslSignedText, "$ml-dsa-44$v=1$" + OpenSslMlDsa44Signature));
        }

        // PKCS#8 private keys, the format of OpenSSL, used as public keys
        [Fact]
        public void Pkcs8PrivateKey_AlsoWorksAsPublicKey()
        {
            foreach (var signer in new IDigitalSigner[]
            {
                new RsaPssSigner(_encoder, OpenSslRsaPrivateKeyPem, OpenSslRsaPrivateKeyPem),
                new RsaPkcs1Signer(_encoder, OpenSslRsaPrivateKeyPem, OpenSslRsaPrivateKeyPem),
                new EcdsaSigner(_encoder, OpenSslP256PrivateKeyPem, OpenSslP256PrivateKeyPem),
                new EcdsaSigner(_encoder, OpenSslSecp256k1PrivateKeyPem, OpenSslSecp256k1PrivateKeyPem)
            })
            {
                Assert.True(signer.VerifyTextSignature("document", signer.SignText("document")));
            }
        }

        // RFC 5480 requires named curves; explicit parameters allow forged keys (CVE-2020-0601)
        [Fact]
        public void EllipticCurveKey_WithExplicitParameters_IsRejected()
            => Assert.Throws<ArgumentException>(() => new EcdsaSigner(_encoder, publicKeyPem: OpenSslP256ExplicitParametersPublicKeyPem));

        [Fact]
        public void GeneratedKeys_AndSignatures_AreAlwaysDifferent()
        {
            Assert.Equal(20, Enumerable.Range(0, 20).Select(_ => new Ed25519KeyPairHelper().GenerateKeyPair().PrivateKeyPem).Distinct().Count());
            Assert.Equal(20, Enumerable.Range(0, 20).Select(_ => new EcdsaSigner(_encoder, OpenSslP256PrivateKeyPem).SignText("x")).Distinct().Count());
        }
    }
}
