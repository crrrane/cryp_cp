using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.Http;

namespace CourseProject.Server;

internal sealed record Credentials(string Login, string Password)
{
    public bool IsValid()
    {
        return !string.IsNullOrWhiteSpace(Login) && Login.Length <= 128 &&
            !string.IsNullOrWhiteSpace(Password) && Password.Length <= 1024;
    }
}

internal static class UserEndpoints
{
    public static async Task<IResult> RegisterAsync(Credentials credentials, UserStore users,
        CancellationToken cancellationToken)
    {
        if (!credentials.IsValid()) return Results.BadRequest();

        var created = await users.RegisterAsync(credentials.Login, credentials.Password, cancellationToken);
        return created ? Results.StatusCode(StatusCodes.Status201Created) : Results.Conflict();
    }

    public static async Task<IResult> LoginAsync(Credentials credentials, UserStore users,
        CancellationToken cancellationToken)
    {
        if (!credentials.IsValid()) return Results.BadRequest();

        var id = await users.AuthenticateAsync(credentials.Login, credentials.Password, cancellationToken);
        if (id == null) return Results.Unauthorized();

        var identity = new ClaimsIdentity(BearerTokenDefaults.AuthenticationScheme);
        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, id));
        return Results.SignIn(new ClaimsPrincipal(identity));
    }
}
