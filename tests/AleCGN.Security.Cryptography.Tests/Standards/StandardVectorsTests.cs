using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Rsa;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Hmac;
using AleCGN.Security.Cryptography.KeyAgreement;
using AleCGN.Security.Cryptography.KeyDerivation;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using AleCGN.Security.Cryptography.Signatures;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Xunit;
using Xunit.Abstractions;

namespace AleCGN.Security.Cryptography.Tests.Standards
{
    /// <summary>
    /// Runs the public API against thousands of vectors of Project Wycheproof (https://github.com/C2SP/wycheproof,
    /// Apache License 2.0) and of the NIST ACVP server (https://github.com/usnistgov/ACVP-Server), including
    /// malformed keys, signatures and ciphertexts that must be rejected. See README.md in this folder.
    /// </summary>
    public class StandardVectorsTests
    {
        private static readonly Base64Encoder _encoder = new Base64Encoder();
        private static readonly Lazy<ILookup<string, Vector>> _vectors = new Lazy<ILookup<string, Vector>>(LoadVectors);

        private readonly ITestOutputHelper _output;

        public StandardVectorsTests(ITestOutputHelper output)
        {
            _output = output;
        }

        [Theory]
        [InlineData("AES-GCM")]
        [InlineData("AES-CBC-HMAC")]
        [InlineData("ChaCha20-Poly1305")]
        [InlineData("XChaCha20-Poly1305")]
        [InlineData("HMAC")]
        [InlineData("HKDF")]
        [InlineData("PBKDF2")]
        [InlineData("RSA-OAEP")]
        [InlineData("RSA-PSS")]
        [InlineData("RSA-PKCS1")]
        [InlineData("ECDSA")]
        [InlineData("Ed25519")]
        [InlineData("ECDH")]
        [InlineData("X25519")]
        [InlineData("ML-KEM-decapsulate")]
        [InlineData("ML-KEM-encapsulate")]
        [InlineData("ML-DSA")]
        [InlineData("SLH-DSA")]
        public void OfficialVectors(string operation)
        {
            var vectors = _vectors.Value[operation].ToList();
            var failures = new List<string>();

            Assert.NotEmpty(vectors);

            Parallel.ForEach(vectors, vector =>
            {
                bool accepted;
                var error = string.Empty;

                try
                {
                    accepted = Run(operation, vector);
                }
                catch (Exception exception)
                {
                    accepted = false;
                    error = exception.GetType().Name + ": " + exception.Message;
                }

                // "acceptable": legacy or lenient encodings that implementations may accept or not
                if (vector.ExpectedResult != "acceptable" && accepted != (vector.ExpectedResult == "valid"))
                {
                    lock (failures)
                    {
                        failures.Add($"{vector.Source} #{vector.Line} ({vector.Parameter}): expected {vector.ExpectedResult}. {error}");
                    }
                }
            });

            _output.WriteLine($"{operation}: {vectors.Count} vectors");
            Assert.True(failures.Count == 0, $"{failures.Count} of {vectors.Count}:{Environment.NewLine}{string.Join(Environment.NewLine, failures.OrderBy(failure => failure).Take(30))}");
        }

        private static bool Run(string operation, Vector vector)
        {
            var fields = vector.Fields;

            switch (operation)
            {
                case "AES-GCM":
                    using (var cipher = CreateAesGcm(vector.Parameter, fields[0]))
                    {
                        return Decrypts(cipher.DecryptData, vector, AesAlgorithmId(vector.Parameter, 1));
                    }

                case "AES-CBC-HMAC":
                    using (var cipher = CreateAesCbc(vector.Parameter, fields[0]))
                    {
                        return Decrypts(cipher.DecryptData, vector, AesAlgorithmId((int.Parse(vector.Parameter) / 2).ToString(), 10));
                    }

                case "ChaCha20-Poly1305":
                    using (var cipher = new ChaCha20Poly1305(_encoder, fields[0]))
                    {
                        return Decrypts(cipher.DecryptData, vector, 4);
                    }

                case "XChaCha20-Poly1305":
                    using (var cipher = new XChaCha20Poly1305(_encoder, fields[0]))
                    {
                        return Decrypts(cipher.DecryptData, vector, 13);
                    }

                case "HMAC":
                    using (var hmac = CreateHmac(vector.Parameter, fields[0]))
                    {
                        return hmac.VerifyHmac(fields[1], fields[2]);
                    }

                case "HKDF":
                    return new Hkdf(_encoder, ParseHash(vector.Parameter))
                        .DeriveKey(fields[0], vector.GetInteger(3), fields[1], fields[2])
                        .SequenceEqual(fields[4]);

                case "PBKDF2":
                    var prf = (Pbkdf2PseudoRandomFunction)Enum.Parse(typeof(Pbkdf2PseudoRandomFunction), vector.Parameter);

                    return new Pbkdf2(_encoder, new Pbkdf2Configuration(prf, vector.GetInteger(2), 16, fields[3].Length))
                        .VerifyKey(fields[0], fields[1], fields[3]);

                case "RSA-OAEP":
                    return new RsaOaepEncryption(_encoder, privateKeyPem: PrivateKeyPem(fields[0]), oaepDigest: ParseHash(vector.Parameter))
                        .DecryptData(Envelope(6, new[] { (byte)ParseHash(vector.Parameter) }, fields[1]))
                        .SequenceEqual(fields[2]);

                case "RSA-PSS":
                    return Verifies(new RsaPssSigner(_encoder, null, PublicKeyPem(fields[0]), ParseHash(vector.Parameter)), vector, 8, (byte)ParseHash(vector.Parameter));

                case "RSA-PKCS1":
                    return Verifies(new RsaPkcs1Signer(_encoder, null, PublicKeyPem(fields[0]), ParseHash(vector.Parameter)), vector, 14, (byte)ParseHash(vector.Parameter));

                case "ECDSA":
                    return Verifies(new EcdsaSigner(_encoder, null, PublicKeyPem(fields[0]), ParseHash(vector.Parameter)), vector, 9, (byte)ParseHash(vector.Parameter));

                case "Ed25519":
                    return Verifies(new Ed25519Signer(_encoder, null, PublicKeyPem(fields[0])), vector, 15, 0);

                case "ML-DSA":
                    return Verifies(new MlDsaSigner(_encoder, null, PublicKeyPem(fields[0])), vector, 16, byte.Parse(vector.Parameter));

                case "SLH-DSA":
                    return Verifies(new SlhDsaSigner(_encoder, null, PublicKeyPem(fields[0])), vector, 17, byte.Parse(vector.Parameter));

                case "ECDH":
                    return new EcdhKeyAgreement(_encoder, PrivateKeyPem(fields[0])).ComputeSharedSecret(PublicKeyPem(fields[1])).SequenceEqual(fields[2]);

                case "X25519":
                    return new X25519KeyAgreement(_encoder, PrivateKeyPem(fields[0])).ComputeSharedSecret(PublicKeyPem(fields[1])).SequenceEqual(fields[2]);

                case "ML-KEM-decapsulate":
                    return new MlKem(_encoder, privateKeyPem: PrivateKeyPem(fields[0])).Decapsulate(fields[1]).SequenceEqual(fields[2]);

                case "ML-KEM-encapsulate":
                    return new MlKem(_encoder, publicKeyPem: PublicKeyPem(fields[0])).Encapsulate(out _).Length > 0;

                default:
                    throw new NotSupportedException(operation);
            }
        }

        // Fields: key, nonce, associated data, ciphertext, tag and plaintext
        private static bool Decrypts(Func<byte[], byte[], byte[]> decrypt, Vector vector, byte algorithmId)
            => decrypt(Envelope(algorithmId, vector.Fields[1], vector.Fields[4], vector.Fields[3]), vector.Fields[2]).SequenceEqual(vector.Fields[5]);

        // Fields: public key, message and signature
        private static bool Verifies(IDigitalSigner signer, Vector vector, byte algorithmId, byte variant)
            => signer.VerifySignature(vector.Fields[1], Envelope(algorithmId, new[] { variant }, vector.Fields[2]));

        private static byte AesAlgorithmId(string keySize, byte firstId)
            => (byte)(firstId + ((int.Parse(keySize) - 128) / 64));

        private static IAesGcmBase CreateAesGcm(string keySize, byte[] key)
        {
            switch (keySize)
            {
                case "128": return new AesGcm128(_encoder, key);
                case "192": return new AesGcm192(_encoder, key);
                default: return new AesGcm256(_encoder, key);
            }
        }

        /// <summary>
        /// The keys of the vectors are the MAC and encryption keys, which the library derives from a single key.
        /// </summary>
        private static IAesCbcBase CreateAesCbc(string keySize, byte[] keys)
        {
            var half = keys.Length / 2;
            var cipher = keySize == "256" ? new AesCbc128(_encoder, new byte[half])
                : keySize == "384" ? (IAesCbcBase)new AesCbc192(_encoder, new byte[half])
                : new AesCbc256(_encoder, new byte[half]);

            SetField("_macKey", keys.Take(half).ToArray());
            SetField("_encryptionKey", keys.Skip(half).ToArray());

            return cipher;

            void SetField(string name, byte[] value)
                => typeof(AesCbcBase).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic).SetValue(cipher, value);
        }

        private static IHmac CreateHmac(string hash, byte[] key)
        {
            switch (ParseHash(hash))
            {
                case HashAlgorithmKind.SHA1: return new HMACSHA1(_encoder, key);
                case HashAlgorithmKind.SHA256: return new HMACSHA256(_encoder, key);
                case HashAlgorithmKind.SHA384: return new HMACSHA384(_encoder, key);
                case HashAlgorithmKind.SHA512: return new HMACSHA512(_encoder, key);
                case HashAlgorithmKind.SHA3_256: return new HMACSHA3_256(_encoder, key);
                case HashAlgorithmKind.SHA3_384: return new HMACSHA3_384(_encoder, key);
                default: return new HMACSHA3_512(_encoder, key);
            }
        }

        private static HashAlgorithmKind ParseHash(string name)
            => (HashAlgorithmKind)Enum.Parse(typeof(HashAlgorithmKind), name);

        /// <summary>
        /// Binary envelope of the library (see "Payload format reference" in the README).
        /// </summary>
        private static byte[] Envelope(byte algorithmId, params byte[][] fields)
        {
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write(new byte[] { 0x41, 0x43, 0x47, 0x4E, 1, algorithmId, (byte)fields.Length });

                foreach (var field in fields)
                {
                    writer.Write(field.Length); // little-endian
                    writer.Write(field);
                }

                writer.Flush();

                return stream.ToArray();
            }
        }

        private static string PublicKeyPem(byte[] content) => Pem("PUBLIC KEY", content);

        private static string PrivateKeyPem(byte[] content) => Pem("PRIVATE KEY", content);

        private static string Pem(string type, byte[] content)
            => $"-----BEGIN {type}-----\n{Convert.ToBase64String(content, Base64FormattingOptions.InsertLineBreaks)}\n-----END {type}-----\n";

        private static ILookup<string, Vector> LoadVectors()
        {
            var assembly = typeof(StandardVectorsTests).Assembly;
            var vectors = new List<Vector>();
            var longFields = new List<string>();

            using (var stream = assembly.GetManifestResourceStream(assembly.GetManifestResourceNames().Single(name => name.EndsWith("vectors.tsv.gz"))))
            using (var reader = new StreamReader(new GZipStream(stream, CompressionMode.Decompress)))
            {
                string line;

                while ((line = reader.ReadLine()) != null)
                {
                    var columns = line.Split('\t');

                    // Repeated long fields are references to the first occurrence (see convert.py)
                    for (var index = 4; index < columns.Length; index++)
                    {
                        if (columns[index].StartsWith("@"))
                        {
                            columns[index] = longFields[int.Parse(columns[index].Substring(1), CultureInfo.InvariantCulture)];
                        }
                        else if (columns[index].Length >= 128)
                        {
                            longFields.Add(columns[index]);
                        }
                    }

                    vectors.Add(new Vector(vectors.Count + 1, columns));
                }
            }

            return vectors.ToLookup(vector => vector.Operation);
        }

        private sealed class Vector
        {
            private readonly string[] _columns;

            public Vector(int line, string[] columns)
            {
                _columns = columns;
                Line = line;
                Source = columns[0];
                Operation = columns[1];
                Parameter = columns[2];
                ExpectedResult = columns[3];
            }

            public int Line { get; }

            public string Source { get; }

            public string Operation { get; }

            public string Parameter { get; }

            public string ExpectedResult { get; }

            public byte[][] Fields
                => _fields ?? (_fields = _columns.Skip(4).Select(ParseHexadecimal).ToArray());

            private byte[][] _fields;

            public int GetInteger(int index)
                => int.Parse(_columns[4 + index], CultureInfo.InvariantCulture);

            private static byte[] ParseHexadecimal(string value)
            {
                // Integer columns are read by GetInteger
                var bytes = new byte[value.Length / 2];

                for (var index = 0; index < bytes.Length; index++)
                {
                    bytes[index] = byte.Parse(value.Substring(index * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                }

                return bytes;
            }
        }
    }
}
