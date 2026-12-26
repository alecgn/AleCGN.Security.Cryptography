using AleCGN.Security.Cryptography.Resources;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.KeyDerivation
{
    /// <summary>
    /// Configuration to hash passwords with bcrypt in the <see cref="PasswordHasher"/>. The salt and hash sizes
    /// are fixed by the algorithm, which only accepts passwords of up to 72 bytes.
    /// </summary>
    public class BcryptConfiguration
    {
        internal const int MinimumCost = 4;
        internal const int MaximumCost = 31;

        private const int _defaultCost = 12;

        /// <param name="cost">Base-2 logarithm of the number of iterations, from 4 to 31.</param>
        public BcryptConfiguration(int cost)
        {
            if (cost < MinimumCost || cost > MaximumCost)
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentOutOfRange, nameof(cost));
            }

            Cost = cost;
        }


        public int Cost { get; }


        /// <summary>
        /// bcrypt with cost 12 (4,096 iterations).
        /// </summary>
        public static BcryptConfiguration Default
            => new BcryptConfiguration(_defaultCost);
    }
}
