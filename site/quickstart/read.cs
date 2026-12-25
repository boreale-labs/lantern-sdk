using Lantern;

using var transport = new HttpTransport();
var library = await StaticLibrary.OpenAsync(
    new HttpStaticSource(transport, "https://lantern.boreale.dev/demo/"));

Console.WriteLine(library.Handshake.Name);
foreach (var app in await library.AppsAsync("switch"))
{
    Console.WriteLine($"{app.Type} {app.Name}");
}
