using System;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using CryptographicAlgorithms.Symmetric;

namespace CourseProject.Client;

public sealed record FileEntry(string Path, long Size);

public sealed class FileStorageClient
{
    private readonly HttpClient _client;

    public FileStorageClient(HttpClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    public async Task RegisterAsync(string login, string password, CancellationToken cancellationToken = default)
    {
        using var response = await _client.PostAsJsonAsync("api/register", new { login, password }, cancellationToken);
        response.EnsureSuccessStatusCode();
    }

    public async Task<string> LoginAsync(string login, string password, CancellationToken cancellationToken = default)
    {
        using var response = await _client.PostAsJsonAsync("api/login", new { login, password }, cancellationToken);
        response.EnsureSuccessStatusCode();

        var token = await response.Content.ReadFromJsonAsync<TokenResponse>(cancellationToken);
        if (string.IsNullOrEmpty(token?.AccessToken)) throw new InvalidDataException("Missing access token.");
        return token.AccessToken;
    }

    public async Task<FileEntry[]> ListAsync(string token, CancellationToken cancellationToken = default)
    {
        using var request = CreateRequest(HttpMethod.Get, token);
        using var response = await _client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();

        return await response.Content.ReadFromJsonAsync<FileEntry[]>(cancellationToken)
            ?? throw new InvalidDataException("Missing file list.");
    }

    public async Task UploadAsync(string token, string path, Stream input, FileCipherAlgorithm algorithm,
        ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
    {
        var encryption = FileEncryptionFactory.Create(algorithm, key.Span);
        using var request = CreateRequest(HttpMethod.Put, token, path);
        request.Content = new EncryptedFileContent(input, encryption);

        using var response = await _client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
    }

    public async Task DownloadAsync(string token, string path, Stream output, FileCipherAlgorithm algorithm,
        ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
    {
        var encryption = FileEncryptionFactory.Create(algorithm, key.Span);
        using var request = CreateRequest(HttpMethod.Get, token, path);
        using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);
        response.EnsureSuccessStatusCode();

        await using var input = await response.Content.ReadAsStreamAsync(cancellationToken);
        await encryption.DecryptAsync(input, output, cancellationToken);
    }

    public async Task DeleteAsync(string token, string path, CancellationToken cancellationToken = default)
    {
        using var request = CreateRequest(HttpMethod.Delete, token, path);
        using var response = await _client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
    }

    private static HttpRequestMessage CreateRequest(HttpMethod method, string token, string? path = null)
    {
        var address = path == null ? "api/files" : "api/files/content?path=" + Uri.EscapeDataString(path);
        var request = new HttpRequestMessage(method, address);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private sealed record TokenResponse(string AccessToken);
}
