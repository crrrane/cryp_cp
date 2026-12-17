using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;

namespace CourseProject.Server;

internal sealed class UserStore
{
    private readonly string _directory;
    private readonly IPasswordHasher<string> _hasher;

    public UserStore(string directory, IPasswordHasher<string> hasher)
    {
        _directory = Directory.CreateDirectory(Path.Combine(directory, "users")).FullName;
        _hasher = hasher;
    }

    public async Task<bool> RegisterAsync(string login, string password, CancellationToken cancellationToken)
    {
        var id = GetUserId(login);
        var path = Path.Combine(_directory, id);
        if (File.Exists(path)) return false;

        var hash = _hasher.HashPassword(id, password);
        var temporaryPath = Path.Combine(_directory, Path.GetRandomFileName());

        try
        {
            await File.WriteAllTextAsync(temporaryPath, hash, cancellationToken);
            File.Move(temporaryPath, path);
            return true;
        }
        catch (IOException) when (File.Exists(path))
        {
            return false;
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }

    public async Task<string?> AuthenticateAsync(string login, string password, CancellationToken cancellationToken)
    {
        var id = GetUserId(login);
        var path = Path.Combine(_directory, id);
        if (!File.Exists(path)) return null;

        var hash = await File.ReadAllTextAsync(path, cancellationToken);
        var result = _hasher.VerifyHashedPassword(id, hash, password);
        return result == PasswordVerificationResult.Failed ? null : id;
    }

    private static string GetUserId(string login)
    {
        var normalized = login.Trim().Normalize().ToUpperInvariant();
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));
    }
}
