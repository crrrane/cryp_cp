using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CourseProject.Client;
using CryptographicAlgorithms.Symmetric;
using Microsoft.Data.Sqlite;

namespace CourseProject.ConsoleClient;

public sealed class ClientMenu
{
    private readonly FileStorageClient _client;
    private readonly FileKeyStore _keys;
    private readonly UserInput _input;
    private readonly TextWriter _output;
    private string? _token;
    private string? _login;

    public ClientMenu(FileStorageClient client, FileKeyStore keys, TextReader input, TextWriter output)
    {
        _client = client;
        _keys = keys;
        _input = new UserInput(input, output);
        _output = output;
    }

    public async Task RunAsync()
    {
        _output.WriteLine("Для отмены действия введите /назад. В скрытых полях можно нажать Esc.");

        while (true)
        {
            try
            {
                _output.WriteLine();
                if (_token == null)
                {
                    _output.WriteLine("1  Регистрация     2  Вход     0  Выход");
                    switch (_input.Read("Выберите действие > "))
                    {
                        case "1": await AuthenticateAsync(register: true); break;
                        case "2": await AuthenticateAsync(register: false); break;
                        case "0": return;
                        default: _output.WriteLine("Выберите пункт меню от 0 до 2."); break;
                    }
                }
                else
                {
                    _output.WriteLine($"Мои файлы   |   {_login}");
                    _output.WriteLine("1  Список файлов     2  Загрузить     3  Скачать");
                    _output.WriteLine("4  Удалить           5  Выйти из аккаунта");
                    _output.WriteLine("6  Скачать с ручным вводом ключа     0  Выход");
                    switch (_input.Read("Выберите действие > "))
                    {
                        case "1": await ListAsync(_token); break;
                        case "2": await UploadAsync(_token); break;
                        case "3": await DownloadAsync(_token, manual: false); break;
                        case "4": await DeleteAsync(_token); break;
                        case "5": Logout(); break;
                        case "6": await DownloadAsync(_token, manual: true); break;
                        case "0": return;
                        default: _output.WriteLine("Выберите пункт меню от 0 до 6."); break;
                    }
                }
            }
            catch (EndOfStreamException)
            {
                return;
            }
            catch (HttpRequestException exception)
            {
                ShowRequestError(exception.StatusCode);
            }
            catch (Exception exception)
            {
                _output.WriteLine(exception switch
                {
                    TaskCanceledException => "Время ожидания истекло. Проверьте подключение к серверу.",
                    OperationCanceledException => "Действие отменено.",
                    CryptographicException => "Не удалось расшифровать файл. Проверьте ключ и алгоритм.",
                    UnauthorizedAccessException => "Нет прав для доступа к файлу или папке.",
                    FileNotFoundException => "Локальный файл не найден.",
                    DirectoryNotFoundException => "Локальная папка не найдена.",
                    PathTooLongException => "Слишком длинный путь.",
                    InvalidDataException or JsonException => "Сервер вернул некорректный ответ.",
                    IOException => "Ошибка чтения или записи. Проверьте путь, доступ к файлу и место на диске.",
                    ArgumentException or NotSupportedException => "Проверьте путь к файлу и введённые данные.",
                    _ => "Не удалось выполнить действие. Повторите попытку."
                });
            }
        }
    }

    private async Task AuthenticateAsync(bool register)
    {
        var login = _input.Read("Логин > ");
        var password = _input.Read("Пароль > ", secret: true);
        if (login.Length > 128 || password.Length > 1024)
        {
            _output.WriteLine("Максимальная длина логина — 128 символов, пароля — 1024.");
            return;
        }

        if (register)
        {
            if (password != _input.Read("Повторите пароль > ", secret: true))
            {
                _output.WriteLine("Пароли не совпадают. Регистрация отменена.");
                return;
            }

            await _client.RegisterAsync(login, password);
            _output.WriteLine("Регистрация завершена. Выберите пункт 2 для входа.");
            return;
        }

        _token = await _client.LoginAsync(login, password);
        _login = login;
        _output.WriteLine("Вход выполнен.");
    }

    private void Logout()
    {
        _token = null;
        _login = null;
    }

    private async Task<FileEntry[]> ListAsync(string token)
    {
        var files = await _client.ListAsync(token);
        if (files.Length == 0)
        {
            _output.WriteLine("Хранилище пусто. Выберите пункт 2, чтобы загрузить файл.");
            return files;
        }

        _output.WriteLine("   №        Размер, байт   Путь на сервере");
        for (var i = 0; i < files.Length; i++)
            _output.WriteLine($"{i + 1,4}   {files[i].Size,16:N0}   {files[i].Path}");

        return files;
    }

    private async Task<string?> SelectFileAsync(string token)
    {
        var files = await ListAsync(token);
        if (files.Length == 0) return null;

        while (true)
        {
            var value = _input.Read("Номер файла (0 — назад) > ");
            if (value == "0") return null;
            if (int.TryParse(value, out var number) && number >= 1 && number <= files.Length)
                return files[number - 1].Path;

            _output.WriteLine($"Введите номер от 1 до {files.Length}.");
        }
    }

    private async Task UploadAsync(string token)
    {
        var source = Path.GetFullPath(_input.Read("Путь к файлу на компьютере > ").Trim('"'));
        await using var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read,
            64 * 1024, useAsync: true);

        var name = "/" + Path.GetFileName(source);
        var path = _input.Read($"Путь на сервере [Enter — {name}] > ", name);
        if (!path.StartsWith('/')) path = "/" + path;

        var fileKey = new FileKey(_input.ReadAlgorithm(), _input.ReadKey(allowGeneration: true));
        await TransferAsync(fileKey, upload: true, cancellationToken =>
            _client.UploadAsync(token, path, input, fileKey.Algorithm, fileKey.Key, cancellationToken),
            saveKeyFor: path);

        _output.WriteLine($"Файл загружен   {path}   |   {fileKey.Algorithm.ToString().ToUpperInvariant()}");
    }

    private async Task DownloadAsync(string token, bool manual)
    {
        var path = await SelectFileAsync(token);
        if (path == null) return;

        var name = Path.GetFileName(path);
        var destination = Path.GetFullPath(_input.Read($"Куда сохранить [Enter — {name}] > ", name).Trim('"'));
        if (Directory.Exists(destination)) destination = Path.Combine(destination, name);
        if (File.Exists(destination) || Directory.Exists(destination))
        {
            _output.WriteLine("Этот путь уже занят. Выберите другое имя для сохранения.");
            return;
        }

        FileKey? saved = null;
        if (!manual)
            AccessKeys(() => saved = _keys.Find(_login!, path), "Не удалось прочитать локальный ключ.");

        if (saved == null)
            _output.WriteLine("Используйте тот же алгоритм и ключ, что при загрузке.");
        else
            _output.WriteLine($"Используется сохранённый ключ {saved.Algorithm.ToString().ToUpperInvariant()}.");

        var fileKey = saved ?? new FileKey(_input.ReadAlgorithm(), _input.ReadKey(allowGeneration: false));
        try
        {
            await TransferAsync(fileKey, upload: false, cancellationToken =>
                SaveAsync(token, path, destination, fileKey.Algorithm, fileKey.Key, cancellationToken),
                saveKeyFor: saved == null ? path : null);
        }
        catch (CryptographicException) when (saved != null)
        {
            _output.WriteLine("Не удалось расшифровать файл. Выберите пункт 6 и введите ключ вручную.");
            return;
        }

        _output.WriteLine($"Файл сохранён   {destination}");
    }

    private async Task SaveAsync(string token, string path, string destination, FileCipherAlgorithm algorithm,
        byte[] key, CancellationToken cancellationToken)
    {
        var temporaryPath = Path.Combine(Path.GetDirectoryName(destination)!, Path.GetRandomFileName());
        var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            64 * 1024, useAsync: true);

        try
        {
            await using (output)
                await _client.DownloadAsync(token, path, output, algorithm, key, cancellationToken);

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryPath, destination);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }

    private async Task TransferAsync(FileKey fileKey, bool upload, Func<CancellationToken, Task> transfer,
        string? saveKeyFor)
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMinutes(15));

        void Cancel(object? sender, ConsoleCancelEventArgs args)
        {
            args.Cancel = true;
            cancellation.Cancel();
        }

        try
        {
            Console.CancelKeyPress += Cancel;
            _output.WriteLine(upload ? "Шифрование и загрузка…   Ctrl+C — отмена" :
                "Скачивание и расшифрование…   Ctrl+C — отмена");
            await transfer(cancellation.Token);
            if (saveKeyFor != null)
            {
                var saved = AccessKeys(() => _keys.Save(_login!, saveKeyFor, fileKey),
                    "Не удалось сохранить ключ на компьютере. Сохраните ключ и название алгоритма самостоятельно.");
                if (saved) _output.WriteLine("Ключ и алгоритм сохранены на этом компьютере.");
            }
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellation.Token);
        }
        finally
        {
            Console.CancelKeyPress -= Cancel;
            CryptographicOperations.ZeroMemory(fileKey.Key);
        }
    }

    private async Task DeleteAsync(string token)
    {
        var path = await SelectFileAsync(token);
        if (path == null) return;

        var answer = _input.Read($"Удалить {path} с сервера? Для подтверждения введите да > ");
        if (!answer.Equals("да", StringComparison.OrdinalIgnoreCase)) throw new OperationCanceledException();

        await _client.DeleteAsync(token, path);
        _output.WriteLine("Файл удалён.");
        AccessKeys(() => _keys.Delete(_login!, path), "Не удалось удалить локальный ключ.");
    }

    private bool AccessKeys(Action action, string error)
    {
        try
        {
            action();
            return true;
        }
        catch (Exception exception) when (exception is SqliteException or IOException or UnauthorizedAccessException
            or InvalidDataException or FormatException or InvalidCastException)
        {
            _output.WriteLine(error);
            return false;
        }
    }

    private void ShowRequestError(HttpStatusCode? status)
    {
        if (status == HttpStatusCode.Unauthorized && _token != null)
        {
            Logout();
            _output.WriteLine("Срок сеанса истёк. Войдите снова.");
            return;
        }

        _output.WriteLine(status switch
        {
            HttpStatusCode.BadRequest => "Проверьте введённые данные и путь на сервере.",
            HttpStatusCode.Unauthorized => "Неверный логин или пароль.",
            HttpStatusCode.Forbidden => "Сервер отказал в доступе.",
            HttpStatusCode.NotFound => "Файл не найден на сервере.",
            HttpStatusCode.Conflict when _token == null => "Этот логин уже занят.",
            HttpStatusCode.Conflict => "Путь уже занят или файл заблокирован.",
            HttpStatusCode.RequestEntityTooLarge => "Размер файла после шифрования превышает 1 ГиБ.",
            HttpStatusCode.InsufficientStorage => "На сервере недостаточно места.",
            null => "Не удалось связаться с сервером. Проверьте адрес и подключение.",
            _ => $"Ошибка сервера (HTTP {(int)status.Value}). Повторите попытку."
        });
    }
}
