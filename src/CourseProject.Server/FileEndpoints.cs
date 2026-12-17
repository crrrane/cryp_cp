using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;

namespace CourseProject.Server;

internal static class FileEndpoints
{
    public static IResult List(ClaimsPrincipal user, FileStore files)
    {
        return Results.Ok(files.List(GetUserId(user)));
    }

    public static async Task<IResult> UploadAsync(string path, HttpRequest request, ClaimsPrincipal user,
        FileStore files, CancellationToken cancellationToken)
    {
        var destination = files.GetPath(GetUserId(user), path);
        if (destination == null) return Results.BadRequest();
        if (File.Exists(destination) || Directory.Exists(destination)) return Results.Conflict();

        var saved = await files.SaveAsync(destination, request.Body, cancellationToken);
        return saved ? Results.StatusCode(StatusCodes.Status201Created) : Results.BadRequest();
    }

    public static IResult Download(string path, ClaimsPrincipal user, FileStore files)
    {
        var source = files.GetPath(GetUserId(user), path);
        if (source == null) return Results.BadRequest();
        if (Directory.Exists(source)) return Results.NotFound();

        return Results.Stream(FileStore.OpenRead(source), "application/octet-stream");
    }

    public static IResult Delete(string path, ClaimsPrincipal user, FileStore files)
    {
        var source = files.GetPath(GetUserId(user), path);
        if (source == null) return Results.BadRequest();

        files.Delete(source);
        return Results.NoContent();
    }

    private static string GetUserId(ClaimsPrincipal user)
    {
        return user.FindFirst(ClaimTypes.NameIdentifier)!.Value;
    }
}
