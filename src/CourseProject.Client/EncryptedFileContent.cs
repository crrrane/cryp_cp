using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using CryptographicAlgorithms.Symmetric;

namespace CourseProject.Client;

internal sealed class EncryptedFileContent : HttpContent
{
    private readonly Stream _input;
    private readonly CbcEncryptionService _encryption;

    public EncryptedFileContent(Stream input, CbcEncryptionService encryption)
    {
        _input = input;
        _encryption = encryption;
        Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        return _encryption.EncryptAsync(_input, stream);
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context,
        CancellationToken cancellationToken)
    {
        return _encryption.EncryptAsync(_input, stream, cancellationToken);
    }

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }
}
