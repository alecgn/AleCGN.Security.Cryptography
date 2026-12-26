using AleCGN.Security.Cryptography.Encoders;
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.Encoders
{
    public class FileEncoderTests : IDisposable
    {
        private readonly string _inputPath = TempFilePath();
        private readonly string _encodedPath = TempFilePath();
        private readonly string _decodedPath = TempFilePath();

        public void Dispose() => DeleteFiles(_inputPath, _encodedPath, _decodedPath);

        private static EncoderBase CreateEncoder(string name)
        {
            switch (name)
            {
                case "base64":
                    return new Base64Encoder();
                case "base64url":
                    return new Base64UrlEncoder();
                case "base32":
                    return new Base32Encoder();
                default:
                    return new HexadecimalEncoder();
            }
        }

        private static byte[] RandomContent(int size)
        {
            var content = new byte[size];

            new Random(size).NextBytes(content);

            return content;
        }

        // The 1 KB buffer holds encoding blocks of 1,020 bytes and decoding blocks of 1,024 characters. The sizes
        // cover every padding length and results around the boundaries of both.
        [Theory]
        [InlineData("base64")]
        [InlineData("base64url")]
        [InlineData("base32")]
        [InlineData("hex")]
        public async Task EncodeDecode_SameResultOfInMemoryEncoding(string name)
        {
            var encoder = CreateEncoder(name);
            var sizes = new[] { 1, 2, 3, 4, 5, 512, 640, 767, 768, 769, 1_019, 1_020, 1_021, 1_024, 2_040, 2_043, 10_000 };

            foreach (var size in sizes)
            {
                var content = RandomContent(size);

                File.WriteAllBytes(_inputPath, content);

                encoder.EncodeFile(_inputPath, _encodedPath, bufferSizeInKB: 1);
                Assert.Equal(encoder.Encode(content), File.ReadAllText(_encodedPath));
                encoder.DecodeFile(_encodedPath, _decodedPath, bufferSizeInKB: 1);
                Assert.Equal(content, File.ReadAllBytes(_decodedPath));

                await encoder.EncodeFileAsync(_inputPath, _encodedPath, bufferSizeInKB: 1);
                Assert.Equal(encoder.Encode(content), File.ReadAllText(_encodedPath));
                await encoder.DecodeFileAsync(_encodedPath, _decodedPath, bufferSizeInKB: 1);
                Assert.Equal(content, File.ReadAllBytes(_decodedPath));
            }
        }

        [Theory]
        [InlineData("base64")]
        [InlineData("base64url")]
        [InlineData("base32")]
        [InlineData("hex")]
        public void Decode_WrappedLines_UnicodeFile(string name)
        {
            var encoder = CreateEncoder(name);
            var content = RandomContent(5_000);
            var encoded = encoder.Encode(content);
            var lines = Enumerable.Range(0, (encoded.Length + 75) / 76)
                .Select(index => encoded.Substring(index * 76, Math.Min(76, encoded.Length - (index * 76))));

            File.WriteAllText(_encodedPath, string.Join("\r\n", lines) + "\r\n", Encoding.Unicode);

            encoder.DecodeFile(_encodedPath, _decodedPath, bufferSizeInKB: 1);

            Assert.Equal(content, File.ReadAllBytes(_decodedPath));
        }

        [Fact]
        public void Decode_HexadecimalPrefix_OnlyAtTheBeginning()
        {
            var encoder = new HexadecimalEncoder();
            var digits = new string('A', 1_022);

            File.WriteAllText(_encodedPath, "0x" + digits + "BB");
            encoder.DecodeFile(_encodedPath, _decodedPath, bufferSizeInKB: 1);
            Assert.Equal(encoder.Decode("0x" + digits + "BB"), File.ReadAllBytes(_decodedPath));

            // Second prefix exactly at the beginning of the second block
            File.WriteAllText(_encodedPath, "0x" + digits + "0xBB");
            Assert.Throws<ArgumentException>(() => encoder.DecodeFile(_encodedPath, _decodedPath, bufferSizeInKB: 1));
        }

        // Padding exactly at the end of the first block, followed by more content
        [Theory]
        [InlineData("base64")]
        [InlineData("base64url")]
        [InlineData("base32")]
        public void Decode_PaddingInTheMiddle_Throws(string name)
        {
            var padded = name == "base32"
                ? new string('A', 1_022 - 5) + "A======"
                : new string('A', 1_022) + "==";

            Assert.Equal(1_024, padded.Length);

            File.WriteAllText(_encodedPath, padded + "AAAAAAAA");

            Assert.Throws<ArgumentException>(
                () => CreateEncoder(name).DecodeFile(_encodedPath, _decodedPath, bufferSizeInKB: 1));
        }

        [Theory]
        [InlineData("base64", "!!!!")]
        [InlineData("base64", "AAAAA")]
        [InlineData("base32", "1111")]
        [InlineData("hex", "ABC")]
        [InlineData("hex", " \r\n\t")]
        public void Decode_InvalidContent_Throws(string name, string encoded)
        {
            File.WriteAllText(_encodedPath, encoded);

            Assert.Throws<ArgumentException>(() => CreateEncoder(name).DecodeFile(_encodedPath, _decodedPath));
        }

        [Fact]
        public async Task InvalidArguments_AndCancellation_Throw()
        {
            var encoder = new Base64Encoder();

            Assert.Throws<FileNotFoundException>(() => encoder.EncodeFile(_inputPath, _encodedPath));

            File.WriteAllBytes(_inputPath, new byte[0]);
            Assert.Throws<ArgumentException>(() => encoder.EncodeFile(_inputPath, _encodedPath));
            Assert.Throws<ArgumentException>(() => encoder.DecodeFile(_inputPath, _decodedPath));

            File.WriteAllBytes(_inputPath, RandomContent(10));
            Assert.Throws<ArgumentException>(() => encoder.EncodeFile(_inputPath, _encodedPath, bufferSizeInKB: 0));

            using (var cts = new CancellationTokenSource())
            {
                cts.Cancel();

                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => encoder.EncodeFileAsync(_inputPath, _encodedPath, cancellationToken: cts.Token));
                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => encoder.DecodeFileAsync(_inputPath, _decodedPath, cancellationToken: cts.Token));
            }
        }
    }
}
