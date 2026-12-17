using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CourseProject.Server;

internal sealed record FileEntry(string Path, long Size);

internal sealed class FileStore
{
    private const int BlockSize = 16;
    private const int BufferSize = 64 * 1024;
    private static readonly char[] InvalidCharacters = "<>:\"\\|?*".ToCharArray();
    private readonly Lock _deleteLock = new();
    private readonly string _directory;
    private readonly string _temporaryDirectory;

    public FileStore(string directory)
    {
        _directory = Directory.CreateDirectory(Path.Combine(directory, "files")).FullName;
        _temporaryDirectory = Directory.CreateDirectory(Path.Combine(directory, "temporary")).FullName;
    }

    public IReadOnlyList<FileEntry> List(string userId)
    {
        var root = new DirectoryInfo(Path.Combine(_directory, userId));
        if (!root.Exists || root.LinkTarget != null) return Array.Empty<FileEntry>();

        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        return root.EnumerateFiles("*", options)
            .Select(file => new FileEntry("/" + Path.GetRelativePath(root.FullName, file.FullName)
                .Replace(Path.DirectorySeparatorChar, '/'), file.Length))
            .OrderBy(file => file.Path, StringComparer.Ordinal)
            .ToArray();
    }

    public string? GetPath(string userId, string path)
    {
        if (string.IsNullOrEmpty(path) || path[0] != '/' || path.Length > 1024) return null;

        var result = Path.Combine(_directory, userId);
        if (new DirectoryInfo(result).LinkTarget != null) return null;

        foreach (var part in path[1..].Split('/'))
        {
            if (string.IsNullOrWhiteSpace(part) || part.EndsWith('.') || part.EndsWith(' ') ||
                part.IndexOfAny(InvalidCharacters) >= 0 || part.Any(char.IsControl) ||
                Encoding.UTF8.GetByteCount(part) > 255 || IsReservedName(part))
                return null;

            if (File.Exists(result)) return null;
            result = Path.Combine(result, part);
            if (new FileInfo(result).LinkTarget != null) return null;
        }

        return result;
    }

    private static bool IsReservedName(string part)
    {
        var index = part.IndexOf('.');
        var name = (index < 0 ? part : part[..index]).TrimEnd(' ').ToUpperInvariant();
        if (name is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$") return true;

        return name.Length == 4 && name[..3] is "COM" or "LPT" &&
            name[3] is >= '1' and <= '9' or '¹' or '²' or '³';
    }

    public async Task<bool> SaveAsync(string path, Stream input, CancellationToken cancellationToken)
    {
        var temporaryPath = Path.Combine(_temporaryDirectory, Path.GetRandomFileName());

        try
        {
            await using (var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, BufferSize, useAsync: true))
            {
                await input.CopyToAsync(output, BufferSize, cancellationToken);
                if (output.Length < 2 * BlockSize || output.Length % BlockSize != 0) return false;
            }

            cancellationToken.ThrowIfCancellationRequested();
            Publish(temporaryPath, path);
            return true;
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }

    private void Publish(string temporaryPath, string path)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.Move(temporaryPath, path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException &&
            HasConflict(path))
        {
            throw new FileConflictException(exception);
        }
    }

    private bool HasConflict(string path)
    {
        if (Directory.Exists(path)) return true;

        for (var current = path; current != null && current != _directory; current = Path.GetDirectoryName(current))
        {
            if (File.Exists(current)) return true;
        }

        return false;
    }

    public void Delete(string path)
    {
        lock (_deleteLock)
        {
            if ((File.GetAttributes(path) & FileAttributes.Directory) != 0)
                throw new FileNotFoundException();

            File.Delete(path);
        }
    }

    public static FileStream OpenRead(string path)
    {
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
            BufferSize, useAsync: true);
    }
}

internal sealed class FileConflictException : IOException
{
    public FileConflictException(Exception innerException)
        : base("The destination or one of its parent directories is occupied.", innerException)
    {
    }
}
