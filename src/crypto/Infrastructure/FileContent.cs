namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    internal static class FileContent
    {
        /// <summary>
        /// Loads a whole file for the operations that the library does not stream.
        /// </summary>
        public static async Task<byte[]> ReadBytesAsync(string path, CancellationToken cancellationToken)
        {
            EnsureNotEmpty(path);

            if (new FileInfo(path).Length > Array.MaxLength)
            {
                throw new CliException($"The file is too large for this operation, which loads it into memory: {path}");
            }

            return await File.ReadAllBytesAsync(path, cancellationToken);
        }

        /// <summary>
        /// Except for hashes, the library does not process empty files.
        /// </summary>
        public static void EnsureNotEmpty(string path)
        {
            if (new FileInfo(path).Length == 0)
            {
                throw new CliException($"The file is empty: {path}");
            }
        }

        public static async Task<bool> StartsWithAsync(string path, byte[] prefix, CancellationToken cancellationToken)
        {
            using var stream = File.OpenRead(path);

            var buffer = new byte[prefix.Length];
            var bytesRead = await stream.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken);

            return buffer.AsSpan(0, bytesRead).SequenceEqual(prefix);
        }
    }
}
