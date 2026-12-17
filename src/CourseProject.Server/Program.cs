using System;
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace CourseProject.Server;

public static class Program
{
    public static async Task Main(string[] args)
    {
        await using var application = CreateApplication(args);
        await application.RunAsync();
    }

    public static WebApplication CreateApplication(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var directory = Path.GetFullPath(builder.Configuration["DataDirectory"] ?? "data",
            builder.Environment.ContentRootPath);

        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 16 * 1024);
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddAuthentication(BearerTokenDefaults.AuthenticationScheme).AddBearerToken();
        builder.Services.AddAuthorization();

        builder.Services.Configure<PasswordHasherOptions>(options => options.IterationCount = 220000);
        builder.Services.AddSingleton<IPasswordHasher<string>, PasswordHasher<string>>();
        builder.Services.AddSingleton(provider => new UserStore(directory,
            provider.GetRequiredService<IPasswordHasher<string>>()));
        builder.Services.AddSingleton(new FileStore(directory));

        var application = builder.Build();
        application.UseAuthentication();
        application.UseAuthorization();
        application.UseWhen(context => context.Request.Path.StartsWithSegments("/api/files"),
            branch => branch.UseMiddleware<FileErrorMiddleware>());

        application.MapPost("/api/register", UserEndpoints.RegisterAsync);
        application.MapPost("/api/login", UserEndpoints.LoginAsync);

        var files = application.MapGroup("/api/files").RequireAuthorization();
        files.MapGet("", FileEndpoints.List);
        files.MapPut("/content", FileEndpoints.UploadAsync)
            .WithMetadata(new RequestSizeLimitAttribute(1024L * 1024 * 1024));
        files.MapGet("/content", FileEndpoints.Download);
        files.MapDelete("/content", FileEndpoints.Delete);

        return application;
    }
}
