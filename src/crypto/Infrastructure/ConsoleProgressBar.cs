namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    /// <summary>
    /// Percentage progress bar. It is drawn on stderr, so it never mixes with the command result,
    /// and it is omitted when stderr is redirected.
    /// </summary>
    internal sealed class ConsoleProgressBar : IProgress<int>, IDisposable
    {
        private const int _barWidth = 40;

        private readonly bool _enabled = !Console.IsErrorRedirected;
        private int _lastLineLength;

        public void Report(int percentageDone)
        {
            if (!_enabled)
            {
                return;
            }

            var filled = Math.Clamp(percentageDone, 0, 100) * _barWidth / 100;
            var line = $"[{new string('#', filled)}{new string('-', _barWidth - filled)}] {percentageDone,3}%";

            Console.Error.Write($"\r{line}");
            _lastLineLength = line.Length;
        }

        public void Dispose()
        {
            if (_lastLineLength > 0)
            {
                Console.Error.Write($"\r{new string(' ', _lastLineLength)}\r");
            }
        }
    }
}
