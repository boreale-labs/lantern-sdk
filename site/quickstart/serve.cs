using Lantern;
using Lantern.Server;

var library = new MemoryLibrary("/api/lantern");
library.AddAppBytes(
    new App
    {
        Id = "",
        Name = "Frost Garden",
        Platform = "switch",
        TitleId = "0100ABCD00010000",
        AppId = "0100ABCD00010000",
        Type = "base",
        VersionCode = 0,
        Size = 0,
        Format = "nsp",
        Sha256 = "",
        File = "",
    },
    "a made-up game"u8.ToArray());

var app = WebApplication.Create(args);
app.MapLantern(new LanternServer(library, new ServerOptions
{
    Uid = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f",
    Name = "My shelf",
}));
app.Run("http://127.0.0.1:8080");
