using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Core;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;
using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
{
    BaseAddress = new Uri("http://127.0.0.1:5085/api/"),
    Timeout = TimeSpan.FromSeconds(30),
    MaxResponseContentBufferSize = FileEncryptor.MaxSize + 71
};

Console.WriteLine("Локальное хранилище • HTTP без TLS • / для отмены");
while (true)
{
    bool loggedIn = http.DefaultRequestHeaders.Authorization != null;
    Console.WriteLine(loggedIn
        ? "\n1. Показать список файлов\n2. Загрузить файл\n3. Скачать файл\n4. Удалить файл\n5. Выйти из аккаунта\n0. Закрыть программу"
        : "\n1. Регистрация\n2. Вход\n0. Выход");
    try
    {
        string choice = Ask("Выберите пункт").TrimStart('\uFEFF');
        if (choice == "0") break;
        switch (loggedIn, choice)
        {
            case (false, "1"): await Account(true); break;
            case (false, "2"): await Account(false); break;
            case (true, "1"): await ListFiles(); break;
            case (true, "2"): await Upload(); break;
            case (true, "3"): await Download(); break;
            case (true, "4"): await Delete(); break;
            case (true, "5"): await Logout(); break;
            default: Console.WriteLine("Нет такого пункта."); break;
        }
    }
    catch (EndOfStreamException) { break; }
    catch (TaskCanceledException) { Console.WriteLine("Время ожидания истекло."); }
    catch (OperationCanceledException) { Console.WriteLine("Отменено."); }
    catch (HttpRequestException) { Console.WriteLine("Сервер недоступен или соединение прервано."); }
    catch (UnauthorizedAccessException) { Console.WriteLine("Нет доступа к файлу или папке."); }
    catch (System.Text.Json.JsonException) { Console.WriteLine("Некорректный ответ сервера."); }
    catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException or FormatException or NotSupportedException)
    {
        Console.WriteLine("Ошибка. " + ex.Message);
    }
}

static string Ask(string prompt, bool secret = false)
{
    Console.Write(prompt + ": ");
    string value;
    if (secret && !Console.IsInputRedirected)
    {
        var input = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace && input.Length > 0) input.Length--;
            if (!char.IsControl(key.KeyChar)) input.Append(key.KeyChar);
        }
        Console.WriteLine();
        value = input.ToString();
    }
    else value = Console.ReadLine() ?? throw new EndOfStreamException();
    if (value == "/") throw new OperationCanceledException();
    if (string.IsNullOrWhiteSpace(value)) throw new FormatException("Введите значение.");
    return value;
}

void Check(HttpResponseMessage response)
{
    if (response.IsSuccessStatusCode) return;
    int code = (int)response.StatusCode;
    if (code == 401 && http.DefaultRequestHeaders.Authorization != null)
    {
        http.DefaultRequestHeaders.Authorization = null;
        throw new InvalidDataException("Сеанс недействителен. Войдите снова.");
    }
    throw new InvalidDataException(code switch
    {
        400 => "Проверьте формат логина, пароля или имени файла.",
        401 => "Неверный логин или пароль.",
        404 => "Файл не найден или недоступен.",
        409 => "Логин уже занят.",
        413 => "Слишком большой файл.",
        _ => $"Ошибка сервера HTTP {code}."
    });
}

async Task Account(bool register)
{
    string login = Ask("Логин (3–32 латинские буквы, цифры, _ или -)");
    string password = Ask("Пароль (8–128 символов, ввод скрыт)", true);
    using var response = await http.PostAsJsonAsync(register ? "register" : "login", new { login, password });
    Check(response);
    if (register) Console.WriteLine("Регистрация завершена. Теперь войдите.");
    else
    {
        var session = await response.Content.ReadFromJsonAsync<Session>();
        if (string.IsNullOrWhiteSpace(session?.Token)) throw new InvalidDataException("Нет токена.");
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session.Token);
        Console.WriteLine("Вход выполнен.");
    }
}

async Task Logout()
{
    using var response = await http.PostAsync("logout", null);
    Check(response);
    http.DefaultRequestHeaders.Authorization = null;
    Console.WriteLine("Вы вышли из аккаунта.");
}

async Task<bool> ListFiles()
{
    using var response = await http.GetAsync("files");
    Check(response);
    var files = await response.Content.ReadFromJsonAsync<StoredFile[]>() ?? [];
    if (files.Length == 0) Console.WriteLine("Список пуст.");
    foreach (var file in files)
        Console.WriteLine($"ID {file.Id} | {file.Name} | {file.Size} байт | {file.Path}");
    return files.Length > 0;
}

static byte[] ReadKey(bool generate)
{
    string text = Ask(generate ? "Ключ (32 HEX) или + для генерации" : "Ключ (32 HEX)", true);
    if (!generate || text != "+") return FileEncryptor.ParseKey(text);
    byte[] key = RandomNumberGenerator.GetBytes(16);
    Console.WriteLine("Сохраните ключ отдельно. Без него файл не восстановить!");
    Console.WriteLine(Convert.ToHexString(key));
    return key;
}

async Task Upload()
{
    string path = Ask("Путь к файлу").Trim('"');
    var info = new FileInfo(path);
    if (!info.Exists) throw new IOException("Файл не найден или недоступен.");
    if (info.Length > FileEncryptor.MaxSize) throw new IOException("Лимит файла — 10 МиБ.");
    Console.WriteLine("Реализована Camellia-128. В оригинале есть также ключи 192 и 256 бит.");
    Algorithm algorithm = Ask("1. Camellia-128  2. RC5-32/12/16") switch
    {
        "1" => Algorithm.Camellia, "2" => Algorithm.RC5,
        _ => throw new FormatException("Неизвестный алгоритм.")
    };
    Console.WriteLine("ECB — учебный режим. Видны повторы блоков. Не рекомендуется для конфиденциальных файлов.");
    Mode mode = Ask("1. ECB  2. CBC (рекомендуется)") switch
    {
        "1" => Mode.ECB, "2" => Mode.CBC,
        _ => throw new FormatException("Неизвестный режим.")
    };
    byte[] key = ReadKey(true);
    byte[] data = await File.ReadAllBytesAsync(path);
    byte[] encrypted = FileEncryptor.Encrypt(data, key, algorithm, mode);
    using var form = new MultipartFormDataContent();
    form.Add(new ByteArrayContent(encrypted), "file", info.Name);
    using var response = await http.PostAsync("files", form);
    Check(response);
    Console.WriteLine($"Файл загружен. {algorithm} / {mode}, {encrypted.Length} байт.");
}

static string FileRoute()
{
    if (!long.TryParse(Ask("ID файла"), out long id) || id <= 0)
        throw new FormatException("Нужен положительный номер.");
    return $"files/{id}";
}

async Task Download()
{
    if (!await ListFiles()) return;
    using var response = await http.GetAsync(FileRoute());
    Check(response);
    byte[] file = await response.Content.ReadAsByteArrayAsync();
    var header = FileEncryptor.ReadHeader(file);
    Console.WriteLine($"По заголовку {header.Algorithm} / {header.Mode}");
    byte[] data = FileEncryptor.Decrypt(file, ReadKey(false));
    string path = Ask("Путь сохранения с новым именем файла").Trim('"');
    if (File.Exists(path)) throw new IOException("Файл уже существует. Выберите другое имя.");
    path = Path.GetFullPath(path);
    string temp = Path.Combine(Path.GetDirectoryName(path)!, Guid.NewGuid().ToString("N") + ".tmp");
    var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true);
    try
    {
        await using (output)
            await output.WriteAsync(data);
        File.Move(temp, path);
    }
    finally
    {
        File.Delete(temp);
    }
    Console.WriteLine("Файл сохранён.");
}

async Task Delete()
{
    if (!await ListFiles()) return;
    string route = FileRoute();
    if (!Ask("Удалить файл? (да/нет)").Equals("да", StringComparison.OrdinalIgnoreCase))
        throw new OperationCanceledException();
    using var response = await http.DeleteAsync(route);
    Check(response);
    Console.WriteLine("Файл удалён.");
}

record Session(string Token);
record StoredFile(long Id, string Name, string Path, long Size);
