using System;
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace CourseProject.Server;

internal sealed class FileErrorMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<FileErrorMiddleware> _logger;

    public FileErrorMiddleware(RequestDelegate next, ILogger<FileErrorMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException &&
            exception is not BadHttpRequestException && !context.RequestAborted.IsCancellationRequested)
        {
            if (context.Response.HasStarted)
            {
                _logger.LogError(exception, "File transfer interrupted during {Method} {Path}.",
                    context.Request.Method, context.Request.Path);
                context.Abort();
                return;
            }

            var status = GetStatusCode(exception, context.Request.Method);
            var level = status switch
            {
                >= 500 => LogLevel.Error,
                StatusCodes.Status404NotFound => LogLevel.Information,
                _ => LogLevel.Warning
            };
            _logger.Log(level, exception, "File operation {Method} {Path} failed with status {StatusCode}.",
                context.Request.Method, context.Request.Path, status);
            context.Response.Clear();
            context.Response.StatusCode = status;
        }
    }

    private static int GetStatusCode(Exception exception, string method)
    {
        if (exception is FileConflictException) return StatusCodes.Status409Conflict;
        if (exception is UnauthorizedAccessException) return StatusCodes.Status403Forbidden;
        if (exception is PathTooLongException) return StatusCodes.Status400BadRequest;
        if (exception is FileNotFoundException or DirectoryNotFoundException && !HttpMethods.IsPut(method))
            return StatusCodes.Status404NotFound;

        const uint diskFull = 0x80070070;
        const uint handleDiskFull = 0x80070027;
        const uint sharingViolation = 0x80070020;
        const uint lockViolation = 0x80070021;
        var code = unchecked((uint)exception.HResult);
        if (code is diskFull or handleDiskFull) return StatusCodes.Status507InsufficientStorage;
        if (code is sharingViolation or lockViolation) return StatusCodes.Status409Conflict;

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            const int noSpace = 28;
            var quotaExceeded = OperatingSystem.IsMacOS() ? 69 : 122;
            var wouldBlock = OperatingSystem.IsMacOS() ? 35 : 11;
            if (code == noSpace || code == quotaExceeded) return StatusCodes.Status507InsufficientStorage;
            if (code == wouldBlock) return StatusCodes.Status409Conflict;
        }

        return StatusCodes.Status500InternalServerError;
    }
}
