// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

using System.Text.Json;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>A server with no library (SPEC.md § 6): it serves homebrew and keeps saves, and holds no game.</summary>
public sealed class NoLibraryTests
{
    private const string Api = "/api/lantern/v1";

    private static LanternServer Shelf(bool homebrew)
    {
        var library = new MemoryLibrary("/api/lantern", journal: new MemoryJournal()) { WithoutLibrary = true };
        if (homebrew)
        {
            var bytes = "a tool"u8.ToArray();
            var file = LibraryFile.FromBytes(bytes);
            ManifestEntry[] manifest = [new() { Path = "/switch/org.example.nightlight/org.example.nightlight.nro", Size = bytes.Length, Sha256 = file.Sha256 }];
            library.AddHomebrew(
                new Homebrew
                {
                    Id = "org.example.nightlight",
                    Platform = "switch",
                    Name = "Night Light",
                    Version = "1",
                    Build = 1,
                    Package = new Package
                    {
                        File = "package",
                        Format = "nro",
                        Size = bytes.Length,
                        Sha256 = file.Sha256,
                        ManifestSha256 = HomebrewRules.ManifestDigest(manifest),
                        Manifest = manifest,
                    },
                },
                new Dictionary<string, LibraryFile> { ["package"] = file });
        }

        return new LanternServer(library, Served.Options() with { Auth = null });
    }

    private static async Task<ServerReply> SendAsync(LanternServer server, string path, string method = "GET") =>
        await server.HandleAsync(new ServerRequest(method, path) { Headers = new Headers().Set("Lantern-Platform", "switch") });

    // L-6-1, L-6-2, L-6-4
    [Fact]
    public async Task ItsRoutesAreNotFoundAndHomebrewFilesAreServed()
    {
        var server = Shelf(homebrew: true);
        foreach (var path in new[] { "/apps", "/changes", "/sections" })
        {
            Assert.Equal(404, (await SendAsync(server, Api + path)).Status);
        }

        var entry = await SendAsync(server, Api + "/homebrew/org.example.nightlight");
        Assert.Equal(200, entry.Status);
        using var document = JsonDocument.Parse(await entry.BytesAsync());
        var url = document.RootElement.GetProperty("package").GetProperty("file").GetString()!;
        Assert.Equal(200, (await SendAsync(server, url)).Status);
        Assert.Equal(200, (await SendAsync(server, url, "HEAD")).Status);
    }

    [Fact]
    public async Task NoFileWhenNoFamilyNamesOne() =>
        Assert.Equal(404, (await SendAsync(Shelf(homebrew: false), Api + "/files/f_nothing")).Status);
}
