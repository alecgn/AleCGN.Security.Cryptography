using System.Text;

namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    internal static class OutputFile
    {
        /// <summary>
        /// Writes to a temporary file in the destination folder and only moves it into place on success, so a
        /// failed operation (e.g. an authentication failure in the middle of a file decryption) never leaves
        /// partial content behind nor destroys an existing file.
        /// </summary>
        /// <param name="path">The destination file.</param>
        /// <param name="overwrite">Whether an existing destination file can be replaced.</param>
        /// <param name="write">Receives the path of the temporary file to be written.</param>
        /// <param name="isPrivate">On Unix, creates the file readable and writable only by its owner.</param>
        public static async Task WriteAsync(string path, bool overwrite, Func<string, Task> write, bool isPrivate = false)
        {
            EnsureCanWrite(path, overwrite);

            var fullPath = Path.GetFullPath(path);
            var temporaryPath = Path.Combine(Path.GetDirectoryName(fullPath)!, $".{Path.GetRandomFileName()}");

            try
            {
                CreateEmptyFile(temporaryPath, isPrivate);

                await write(temporaryPath);

                File.Move(temporaryPath, fullPath, overwrite);
            }
            finally
            {
                File.Delete(temporaryPath);
            }

            Console.Error.WriteLine($"File written: {path}");
        }

        public static Task WriteTextAsync(
            string path, bool overwrite, string text, bool isPrivate = false, CancellationToken cancellationToken = default)
            => WriteAsync(path, overwrite, temporaryPath => File.WriteAllTextAsync(temporaryPath, text, cancellationToken), isPrivate);

        public static Task WriteBytesAsync(string path, bool overwrite, byte[] data, CancellationToken cancellationToken = default)
            => WriteAsync(path, overwrite, temporaryPath => File.WriteAllBytesAsync(temporaryPath, data, cancellationToken));

        /// <summary>
        /// Shows on the standard output the content of a file written by the operation. A temporary file is used, so
        /// the content is never held in memory and nothing is shown when the operation fails or the result is not text.
        /// </summary>
        /// <param name="write">Receives the path of the temporary file to be written.</param>
        /// <param name="cancellationToken">The cancellation token.</param>
        public static async Task WriteToConsoleAsync(Func<string, Task> write, CancellationToken cancellationToken)
        {
            var temporaryPath = Path.Combine(Path.GetTempPath(), $"crypto-{Path.GetRandomFileName()}");

            try
            {
                CreateEmptyFile(temporaryPath, isPrivate: true);

                await write(temporaryPath);

                try
                {
                    await CopyTextAsync(temporaryPath, TextWriter.Null, cancellationToken);
                }
                catch (DecoderFallbackException)
                {
                    throw CreateNotTextException();
                }

                await CopyTextAsync(temporaryPath, Console.Out, cancellationToken);
                Console.WriteLine();
            }
            finally
            {
                File.Delete(temporaryPath);
            }
        }

        public static CliException CreateNotTextException()
            => new("The decoded content is not UTF-8 text; use --output to write it to a file.");

        public static void EnsureCanWrite(string path, bool overwrite)
        {
            if (Directory.Exists(path))
            {
                throw new CliException($"The output path is a folder: {path}");
            }

            if (!overwrite && File.Exists(path))
            {
                throw new CliException($"The output file already exists (use --force to overwrite it): {path}");
            }

            var folder = Path.GetDirectoryName(Path.GetFullPath(path));

            if (!Directory.Exists(folder))
            {
                throw new CliException($"The output folder does not exist: {folder}");
            }
        }

        private static async Task CopyTextAsync(string path, TextWriter writer, CancellationToken cancellationToken)
        {
            using var reader = new StreamReader(path, TextFormat.StrictUtf8, detectEncodingFromByteOrderMarks: false);

            var buffer = new char[64 * 1024];
            int charsRead;

            while ((charsRead = await reader.ReadAsync(buffer, cancellationToken)) > 0)
            {
                await writer.WriteAsync(buffer.AsMemory(0, charsRead), cancellationToken);
            }
        }

        private static void CreateEmptyFile(string path, bool isPrivate)
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };

            if (isPrivate && !OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            new FileStream(path, options).Dispose();
        }
    }
}
