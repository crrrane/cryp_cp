using System;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using CourseProject.Client;

namespace CourseProject.ConsoleClient;

public static class Program
{
    private const string DefaultAddress = "http://127.0.0.1:5000/";

    public static async Task<int> Main(string[] args)
    {
        Console.InputEncoding = Encoding.UTF8;
        Console.OutputEncoding = Encoding.UTF8;

        var address = args.Length == 0 ? DefaultAddress : args[0].TrimEnd('/') + "/";
        if (args.Length > 1 || !Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0)
        {
            Console.Error.WriteLine("Укажите один адрес сервера, например http://127.0.0.1:5000/");
            return 1;
        }

        if (uri.Scheme == "http" && !uri.IsLoopback)
            Console.Error.WriteLine("Внимание! При подключении по HTTP пароль и токен передаются без защиты. Используйте HTTPS.");

        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        using var http = new HttpClient(handler) { BaseAddress = uri, Timeout = TimeSpan.FromMinutes(15) };
        var client = new FileStorageClient(http);
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify), "CourseProject");
        var keys = new FileKeyStore(uri, directory);
        var menu = new ClientMenu(client, keys, Console.In, Console.Out);

        Console.WriteLine($"Файловое хранилище   |   {uri}");
        Console.WriteLine($"Ключи сохраняются без шифрования в {Path.Combine(directory, "keys.db")}");
        await menu.RunAsync();
        return 0;
    }
}
