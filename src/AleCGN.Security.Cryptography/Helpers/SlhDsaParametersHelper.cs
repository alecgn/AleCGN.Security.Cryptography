using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;

namespace AleCGN.Security.Cryptography.Helpers
{
    internal static class SlhDsaParametersHelper
    {
        // In the order of the SlhDsaParameterSets values: pure and pre-hash parameters.
        private static readonly (SlhDsaParameters Pure, SlhDsaParameters PreHash)[] _parameters =
        {
            (SlhDsaParameters.slh_dsa_sha2_128s, SlhDsaParameters.slh_dsa_sha2_128s_with_sha256),
            (SlhDsaParameters.slh_dsa_sha2_128f, SlhDsaParameters.slh_dsa_sha2_128f_with_sha256),
            (SlhDsaParameters.slh_dsa_sha2_192s, SlhDsaParameters.slh_dsa_sha2_192s_with_sha512),
            (SlhDsaParameters.slh_dsa_sha2_192f, SlhDsaParameters.slh_dsa_sha2_192f_with_sha512),
            (SlhDsaParameters.slh_dsa_sha2_256s, SlhDsaParameters.slh_dsa_sha2_256s_with_sha512),
            (SlhDsaParameters.slh_dsa_sha2_256f, SlhDsaParameters.slh_dsa_sha2_256f_with_sha512),
            (SlhDsaParameters.slh_dsa_shake_128s, SlhDsaParameters.slh_dsa_shake_128s_with_shake128),
            (SlhDsaParameters.slh_dsa_shake_128f, SlhDsaParameters.slh_dsa_shake_128f_with_shake128),
            (SlhDsaParameters.slh_dsa_shake_192s, SlhDsaParameters.slh_dsa_shake_192s_with_shake256),
            (SlhDsaParameters.slh_dsa_shake_192f, SlhDsaParameters.slh_dsa_shake_192f_with_shake256),
            (SlhDsaParameters.slh_dsa_shake_256s, SlhDsaParameters.slh_dsa_shake_256s_with_shake256),
            (SlhDsaParameters.slh_dsa_shake_256f, SlhDsaParameters.slh_dsa_shake_256f_with_shake256)
        };

        internal static SlhDsaParameters GetParameters(SlhDsaParameterSets parameterSet)
            => IsDefined(parameterSet) ? _parameters[(int)parameterSet].Pure : throw new ArgumentOutOfRangeException(nameof(parameterSet));

        internal static SlhDsaParameters GetPreHashParameters(SlhDsaParameterSets parameterSet)
            => IsDefined(parameterSet) ? _parameters[(int)parameterSet].PreHash : throw new ArgumentOutOfRangeException(nameof(parameterSet));

        internal static SlhDsaParameterSets GetParameterSet(SlhDsaKeyParameters key)
        {
            var index = Array.FindIndex(_parameters, parameters => parameters.Pure.ParameterSet == key.Parameters.ParameterSet);

            return index >= 0 ? (SlhDsaParameterSets)index : throw new KeyNotFoundException(key.Parameters.Name);
        }

        private static bool IsDefined(SlhDsaParameterSets parameterSet)
            => parameterSet >= 0 && (int)parameterSet < _parameters.Length;
    }
}
