using System.Security.Cryptography;

namespace OpensshUI.Services.Security;

public static class PasswordHasher
{
    private const int SaltSize = 16; // 128 bit
    private const int KeySize = 32;  // 256 bit
    public const int CurrentIterations = 600_000;

    public static string HashPassword(string password)
    {
        var saltBytes = RandomNumberGenerator.GetBytes(SaltSize);
        var keyBytes = Rfc2898DeriveBytes.Pbkdf2(
            password,
            saltBytes,
            CurrentIterations,
            HashAlgorithmName.SHA256,
            KeySize);

        var key = Convert.ToBase64String(keyBytes);
        var salt = Convert.ToBase64String(saltBytes);

        return $"{CurrentIterations}.{salt}.{key}";
    }

    public static bool NeedsRehash(string? hashedPassword)
    {
        if (string.IsNullOrWhiteSpace(hashedPassword)) return false;

        var parts = hashedPassword.Split('.', 3);
        if (parts.Length != 3) return false;

        return int.TryParse(parts[0], out var iterations) && iterations < CurrentIterations;
    }

    public static bool VerifyPassword(string password, string hashedPassword)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrWhiteSpace(hashedPassword)) return false;

        var parts = hashedPassword.Split('.', 3);
        if (parts.Length != 3) return false;

        if (!int.TryParse(parts[0], out var iterations) || iterations < 1000 || iterations > 1_000_000)
        {
            return false;
        }

        try
        {
            var salt = Convert.FromBase64String(parts[1]);
            var key = Convert.FromBase64String(parts[2]);
            if (salt.Length != SaltSize || key.Length != KeySize) return false;

            var keyToCheck = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                KeySize);

            return CryptographicOperations.FixedTimeEquals(key, keyToCheck);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
