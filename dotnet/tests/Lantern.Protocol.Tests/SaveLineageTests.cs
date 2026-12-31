// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;
using static Lantern.Tests.Shelf;

namespace Lantern.Tests;

/// <summary>Saves between consoles (SPEC.md § 9.6): the vectors, what a client sends, what a server keeps.</summary>
public sealed class SaveLineageTests
{
    private const string Title = "0100ABCD00010000";

    private static readonly byte[] Zip = [0x50, 0x4b, 0x05, 0x06, .. new byte[18]];

    private static Save Entry(JsonElement from, string? sealedBlock = null) => new()
    {
        Platform = from.TryGetProperty("platform", out var platform) ? platform.GetString()! : "switch",
        TitleId = from.TryGetProperty("title_id", out var title) ? title.GetString()! : Title,
        SaveId = from.TryGetProperty("save_id", out var id) ? id.GetString()! : "s_04",
        Created = "2026-12-31T00:00:00Z",
        Size = 1,
        Sha256 = from.TryGetProperty("sha256", out var sha) ? sha.GetString()! : new string('0', 64),
        Parents = from.TryGetProperty("parents", out var parents) ? [.. parents.EnumerateArray().Select(p => p.GetString()!)] : null,
        Sealed = sealedBlock,
    };

    private static string Text(JsonElement o, string name) => o.GetProperty(name).GetString()!;

    /// <summary>Gives the file key, then the wrap nonce, as a random source would.</summary>
    private static Action<Span<byte>> Fixed(params byte[][] draws)
    {
        var next = new Queue<byte[]>(draws);
        return into => next.Dequeue().CopyTo(into);
    }

    [Fact]
    public void TheVectorsContents()
    {
        foreach (var one in Spec.Vectors("save-lineage").GetProperty("contents").EnumerateArray())
        {
            var files = one.GetProperty("files").EnumerateObject()
                .Select(f => (f.Name, Data: Convert.FromHexString(f.Value.GetString()!)))
                .Select(f => new SaveFile(f.Name, f.Data.Length, Digests.Sha256Hex(f.Data)))
                .ToList();
            Assert.Equal(Text(one, "content_sha256"), SaveLineage.ContentSha256(files));
            files.Reverse();
            Assert.Equal(Text(one, "content_sha256"), SaveLineage.ContentSha256(files));
        }
    }

    [Fact]
    public void TheVectorsBlockIsMadeReadAndRefused()
    {
        var file = Spec.Vectors("save-lineage");
        var key = SaveKey.FromBytes(Convert.FromHexString(Text(file, "save_key")));
        var made = file.GetProperty("sealed");
        var entry = Entry(made.GetProperty("entry"), Text(made, "sealed"));
        using var clear = JsonDocument.Parse(Text(made, "block"));
        var block = new SaveBlock
        {
            Sha256 = Text(clear.RootElement, "sha256"),
            Parents = ["s_03"],
            Person = Text(clear.RootElement, "person"),
            Name = Text(clear.RootElement, "name"),
            ContentSha256 = Text(clear.RootElement, "content_sha256"),
        };
        var entropy = Fixed(Convert.FromHexString(Text(made, "file_key")), Convert.FromHexString(Text(made, "wrap_nonce")));
        Assert.Equal(entry.Sealed, SaveLineage.SealBlock(key, entry.Platform, entry.TitleId, block, entropy));

        var read = SaveLineage.ReadBlock(key, entry)!;
        Assert.Equal(["s_03"], read.Parents!);
        Assert.Equal((block.Sha256, block.Person, block.Name, block.ContentSha256), (read.Sha256, read.Person, read.Name, read.ContentSha256));
        foreach (var refused in file.GetProperty("refused").EnumerateArray())
        {
            Assert.Null(SaveLineage.ReadBlock(key, Entry(refused.GetProperty("entry"), Text(refused, "sealed"))));
        }

        Assert.Null(SaveLineage.ReadBlock(SaveKey.Generate(), entry));
        Assert.Null(SaveLineage.ReadBlock(key, Entry(made.GetProperty("entry"))));
        Assert.Null(SaveLineage.ReadBlock(key, Entry(made.GetProperty("entry"), "not base64")));
        Assert.Throws<DocumentException>(() => SaveLineage.SealBlock(key, "switch", Title, block with { Name = new string('n', 1024) }));
        Assert.Matches("^[0-9a-f]{32}$", SaveLineage.NewPersonId());
        Assert.NotEqual(SaveLineage.NewPersonId(), SaveLineage.NewPersonId());
    }

    // The copy a backup is (L-9.6-11 to L-9.6-13).
    [Fact]
    public void TheVectorsCopiesAreMadeAndRead()
    {
        var file = Spec.Vectors("save-lineage");
        var key = SaveKey.FromBytes(Convert.FromHexString(Text(file, "save_key")));
        var made = file.GetProperty("sealed");
        var from = made.GetProperty("entry");
        byte[] random = [.. Convert.FromHexString(Text(made, "file_key")), .. Convert.FromHexString(Text(made, "wrap_nonce"))];
        foreach (var one in file.GetProperty("copies").EnumerateArray())
        {
            var block = SaveLineage.ReadBlock(key, Entry(from, Text(one, "sealed")));
            Assert.NotNull(block);
            Assert.Equal("Lea", block.Name);
            Assert.Equal(one.GetProperty("copy").GetString(), block.Copy);
            var line = one.GetProperty("copy_parents");
            Assert.Equal(line.ValueKind == JsonValueKind.Null ? null : line.EnumerateArray().Select(p => p.GetString()!), block.CopyParents);
            if (block is { Copy: not null, CopyParents.Count: > 0 })
            {
                var at = 0;
                Assert.Equal(Text(one, "sealed"), SaveLineage.SealBlock(key, Text(from, "platform"), Text(from, "title_id"), block, into =>
                {
                    random.AsSpan(at, into.Length).CopyTo(into);
                    at += into.Length;
                }));
            }
        }
    }

    [Fact]
    public void TheOldestCopyParentsGoFirstThenTheField()
    {
        var file = Spec.Vectors("save-lineage");
        var key = SaveKey.FromBytes(Convert.FromHexString(Text(file, "save_key")));
        var from = file.GetProperty("sealed").GetProperty("entry");
        string[] ids = [.. Enumerable.Range(0, 10).Select(n => n.ToString("x32", System.Globalization.CultureInfo.InvariantCulture))];
        IReadOnlyList<string>? Read(string[] line, int name)
        {
            var block = new SaveBlock
            {
                Sha256 = Text(from, "sha256"),
                Parents = [.. from.GetProperty("parents").EnumerateArray().Select(p => p.GetString()!)],
                Name = new string('x', name),
                Copy = new string('a', 32),
                CopyParents = line,
            };
            var sealedBlock = SaveLineage.SealBlock(key, Text(from, "platform"), Text(from, "title_id"), block);
            var said = SaveLineage.ReadBlock(key, Entry(from, sealedBlock));
            Assert.NotNull(said);
            Assert.Equal(block.Copy, said.Copy);
            return said.CopyParents;
        }

        Assert.Equal(ids[..8], Read(ids, 1));
        var some = Read(ids, 700);
        Assert.NotNull(some);
        Assert.InRange(some.Count, 1, 7);
        Assert.Equal(ids[..some.Count], some);
        Assert.Null(Read(ids, 840));
        Assert.Empty(Read([], 1)!);
        Assert.Throws<DocumentException>(() => SaveLineage.SealBlock(key, "switch", "0100ABCD00010000", new SaveBlock { Copy = new string('A', 32) }));
        Assert.Throws<DocumentException>(() => SaveLineage.SealBlock(key, "switch", "0100ABCD00010000", new SaveBlock { CopyParents = ["no"] }));
    }

    [Fact]
    public void TheVectorsConclusions()
    {
        foreach (var one in Spec.Vectors("save-lineage").GetProperty("cases").EnumerateArray())
        {
            var concluded = SaveLineage.Conclude(
                [.. one.GetProperty("backups").EnumerateArray().Select(b => Entry(b))], one.GetProperty("base").GetString());
            var of = one.GetProperty("of");
            string[] heads = of.ValueKind == JsonValueKind.Array ? [.. of.EnumerateArray().Select(e => e.GetString()!)] : [of.GetString()!];
            Assert.Equal(Text(one, "concludes"), concluded.Verdict.ToString(), ignoreCase: true);
            Assert.Equal(heads, concluded.Heads);
        }
    }

    [Fact]
    public async Task AClientSaysParentsAndSealedInOneRequestAndInAnUpload()
    {
        var transport = Serve(r => r.Url.EndsWith("/uploads", StringComparison.Ordinal)
            ? Doc("upload", o => o["upload"] = "/api/lantern/v1/uploads/u_1", 201)
            : Doc("save", status: 201));
        var client = Client(transport);
        var key = SaveKey.Generate();

        await client.SaveUploadAsync(Title, Zip);
        Assert.Null(transport.Requests[^1].Headers["Lantern-Save-Parents"]);
        await client.SaveUploadAsync(Title, Zip, new SaveMeta { Parents = [] });
        Assert.Equal("none", transport.Requests[^1].Headers["Lantern-Save-Parents"]);
        await client.SaveUploadEncryptedAsync(Title, Zip, key, new SaveMeta { Parents = ["s_1", "s_2"], Sealed = "TFRO" });
        Assert.Equal("s_1,s_2", transport.Requests[^1].Headers["Lantern-Save-Parents"]);
        Assert.Equal("TFRO", transport.Requests[^1].Headers["Lantern-Save-Sealed"]);

        await client.UploadStartAsync(Title, Zip);
        Assert.False(Body(transport.Requests[^1]).AsObject().ContainsKey("parents"));
        await client.UploadStartAsync(Title, Zip, new SaveMeta { Parents = [] });
        Assert.Empty(Body(transport.Requests[^1])["parents"]!.AsArray());

        // A block is sealed by the upload, over the bytes it sends
        await client.SaveUploadEncryptedAsync(Title, Zip, key, new SaveMeta { Parents = ["s_1"], Block = new SaveBlock { Name = "Lea", Copy = new string('a', 32), CopyParents = [new string('b', 32)] } });
        var sent = transport.Requests[^1];
        var entry = new Save
        {
            Platform = "switch",
            TitleId = Title,
            SaveId = "s_2",
            Created = "2026-12-31T00:00:00Z",
            Size = sent.Body.Length,
            Sha256 = Digests.Sha256Hex(sent.Body.ToArray()),
            Parents = ["s_1"],
            Sealed = sent.Headers["Lantern-Save-Sealed"],
        };
        var said = SaveLineage.ReadBlock(key, entry)!;
        Assert.Equal(("Lea", new string('a', 32)), (said.Name, said.Copy));
        Assert.Equal([new string('b', 32)], said.CopyParents);

        await Assert.ThrowsAsync<DocumentException>(() => client.SaveUploadAsync(Title, Zip, new SaveMeta { Sealed = "TFRO" }));
        await Assert.ThrowsAsync<DocumentException>(() => client.SaveUploadAsync(Title, Zip, new SaveMeta { Parents = ["a", "a"] }));
        await Assert.ThrowsAsync<DocumentException>(() => client.SaveUploadAsync(Title, Zip, new SaveMeta { Parents = ["a b"] }));
    }

    private static ServerRequest Post(byte[] data, string path, params (string Name, string Value)[] more)
    {
        var headers = new Headers();
        headers.Set("Content-Type", "application/zip");
        headers.Set("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex(data)));
        foreach (var (name, value) in more)
        {
            headers.Set(name, value);
        }

        headers.Set("Authorization", "Bearer fictional-token-of-mila-0123456789abcdef");
        return new ServerRequest("POST", DemoBase + path) { Query = "platform=switch", Headers = headers, Body = data, Remote = "127.0.0.1" };
    }

    private const string DemoBase = "/api/lantern/v1/saves/" + Title;

    private static async Task<LanternServer> ServerAsync(ISaveStore store, SaveLimits? limits = null)
    {
        string[] scopes = ["library", "saves"];
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", scopes));
        var tokens = new MemoryTokens();
        await tokens.InsertAsync(
            TokenStore.Hash("fictional-token-of-mila-0123456789abcdef"),
            new TokenRecord { Id = "d_1", Account = "mila", Device = "console", Scopes = scopes, Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds() });
        return new LanternServer(DemoLibrary.Create(), Served.Options() with
        {
            Auth = new ServerAuth(accounts, tokens) { BearerOnly = true },
            Saves = new SaveOptions(store) { Limits = limits ?? new SaveLimits() },
        });
    }

    private static async Task<(int Status, JsonNode Body)> AnswerAsync(LanternServer server, ServerRequest request)
    {
        var reply = await server.HandleAsync(request);
        return (reply.Status, JsonNode.Parse(await reply.BytesAsync())!);
    }

    private static async Task<string> KeptAsync(LanternServer server, params (string Name, string Value)[] more)
    {
        var (status, body) = await AnswerAsync(server, Post(Zip, string.Empty, more));
        Assert.Equal(201, status);
        return body["save_id"]!.GetValue<string>();
    }

    private static async Task<IEnumerable<string>> IdsAsync(ISaveStore store) => (await store.SavesAsync("mila")).Select(s => s.SaveId);

    private static (string, string) Parents(string value) => ("Lantern-Save-Parents", value);

    // L-9.6-1, L-9.6-2
    [Fact]
    public async Task TheServerChecksAndKeepsTheHeaders()
    {
        var server = await ServerAsync(new MemorySaves());
        var (_, first) = await AnswerAsync(server, Post(Zip, string.Empty, Parents("none")));
        Assert.Empty(first["parents"]!.AsArray());
        var (_, second) = await AnswerAsync(server, Post(Zip, string.Empty, Parents("s_1, s_gone")));
        Assert.Equal("""["s_1","s_gone"]""", second["parents"]!.ToJsonString());
        Assert.Null((await AnswerAsync(server, Post(Zip, string.Empty))).Body["parents"]);

        var key = SaveKey.FromBytes(new byte[32]);
        var data = E2e.Encrypt(key, Zip, E2e.NewHeader(key, b => b.Clear()));
        var encrypted = ("Lantern-Save-Encryption", "lantern-save-e2e-1; key_id=" + key.KeyId);
        var block = SaveLineage.SealBlock(key, "switch", Title, new SaveBlock());
        var (status, entry) = await AnswerAsync(server, Post(data, string.Empty, encrypted, ("Lantern-Save-Sealed", block)));
        Assert.Equal((201, block), (status, entry["sealed"]!.GetValue<string>()));
        var other = SaveLineage.SealBlock(SaveKey.Generate(), "switch", Title, new SaveBlock());
        (string, string)[][] bad =
        [
            [Parents(string.Empty)], [Parents("a b")], [Parents("a,a")], [Parents("a,b,c,d,e,f,g,h,i")],
            [("Lantern-Save-Sealed", block)],
            [encrypted, ("Lantern-Save-Sealed", other)],
            [encrypted, ("Lantern-Save-Sealed", "not base64")],
            [encrypted, ("Lantern-Save-Sealed", new string('A', 1540))],
        ];
        foreach (var headers in bad)
        {
            Assert.Equal(400, (await AnswerAsync(server, Post(headers[0].Item1 == encrypted.Item1 ? data : Zip, string.Empty, headers))).Status);
        }
    }

    // L-9.6-3
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HeadsAndDevicesNewestAreKept(bool inFile)
    {
        using var stores = new Stores(inFile);
        var server = await ServerAsync(stores.Saves, new SaveLimits { Kept = 2 });
        var start = await KeptAsync(server, Parents("none"));
        var fork = await KeptAsync(server, Parents(start));
        var silent = await KeptAsync(server);
        var tip = start;
        for (var i = 0; i < 3; i++)
        {
            tip = await KeptAsync(server, Parents(tip));
        }

        Assert.Equal([fork, tip], await IdsAsync(stores.Saves));
        Assert.DoesNotContain(silent, await IdsAsync(stores.Saves));
        var senders = await ((ISaveLineageStore)stores.Saves).SendersAsync("mila");
        Assert.Equal("d_1", senders[tip]);

        // Another console's newest, sent with no parents, outlives the limit
        var lineage = (ISaveLineageStore)stores.Saves;
        var another = new Save
        {
            Platform = "switch",
            TitleId = Title,
            SaveId = "s_other",
            Created = "2026-12-31T00:00:00Z",
            Size = 5,
            Sha256 = Digests.Sha256Hex("first"u8.ToArray()),
        };
        await lineage.KeepSentAsync("mila", another, "d_2", "first"u8.ToArray());
        await KeptAsync(server, Parents(tip));
        Assert.Contains("s_other", await IdsAsync(stores.Saves));
    }

    // L-9.6-5
    [Fact]
    public async Task AFullAccountGets413AndLosesNothing()
    {
        var store = new MemorySaves();
        var limits = new SaveLimits { Body = Zip.Length, Size = Zip.Length, Chunk = Zip.Length, TotalSize = 2 * Zip.Length };
        var server = await ServerAsync(store, limits);
        await KeptAsync(server);
        ServerRequest Open() => Post(
            Encoding.UTF8.GetBytes($$"""{"schema":1,"size":{{Zip.Length}},"sha256":"{{Digests.Sha256Hex(Zip)}}"}"""), "/uploads", ("Content-Type", "application/json"));
        var (status, opened) = await AnswerAsync(server, Open()); // there is room now, and there is none at its last chunk
        Assert.Equal(201, status);
        await KeptAsync(server);
        var before = (await IdsAsync(store)).ToList();

        var full = await AnswerAsync(server, Post(Zip, string.Empty));
        Assert.Equal((413, "too_large"), (full.Status, full.Body["code"]!.GetValue<string>()));
        Assert.Equal(413, (await AnswerAsync(server, Open())).Status);
        var headers = new Headers();
        headers.Set("Authorization", "Bearer fictional-token-of-mila-0123456789abcdef");
        headers.Set("Content-Type", "application/offset+octet-stream");
        headers.Set("Upload-Offset", "0");
        var chunk = new ServerRequest("PATCH", opened["upload"]!.GetValue<string>()) { Headers = headers, Body = Zip, Remote = "127.0.0.1" };
        Assert.Equal(413, (await AnswerAsync(server, chunk)).Status);
        Assert.Empty(await store.UploadsAsync());
        Assert.Equal(before, await IdsAsync(store));

        // What the limit per title drops makes the room
        var roomy = await ServerAsync(store, limits with { Kept = 2 });
        await KeptAsync(roomy);
        Assert.Equal(2, (await IdsAsync(store)).Count());
    }

    [Fact]
    public async Task AStoreThatKeepsNoLineageStillWorks()
    {
        var store = new Plain(new MemorySaves());
        var server = await ServerAsync(store, new SaveLimits { Kept = 1 });
        await KeptAsync(server, Parents("none"));
        var (status, body) = await AnswerAsync(server, Post(Zip, string.Empty, Parents("a b")));
        Assert.Equal((201, (JsonNode?)null), (status, body["parents"]));
        Assert.Single(await IdsAsync(store));
        var hello = await AnswerAsync(server, new ServerRequest("GET", "/api/lantern/v1") { Remote = "127.0.0.1" });
        Assert.Null(hello.Body["limits"]!["save_lineage"]);
        Assert.Equal(2L << 30, hello.Body["limits"]!["saves_total_size"]!.GetValue<long>());

        var keeping = await ServerAsync(new MemorySaves(), new SaveLimits { TotalSize = 1 });
        var limits = (await AnswerAsync(keeping, new ServerRequest("GET", "/api/lantern/v1") { Remote = "127.0.0.1" })).Body["limits"]!;
        Assert.True(limits["save_lineage"]!.GetValue<bool>());
        Assert.Equal(1L << 30, limits["saves_total_size"]!.GetValue<long>());
    }

    /// <summary>An application's own store, which implements <see cref="ISaveStore"/> alone.</summary>
    private sealed class Plain(ISaveStore inner) : ISaveStore
    {
        public ValueTask<IReadOnlyList<Save>> SavesAsync(string user, CancellationToken cancellationToken = default) => inner.SavesAsync(user, cancellationToken);

        public ValueTask<LibraryFile?> ArchiveAsync(string user, string saveId, CancellationToken cancellationToken = default) => inner.ArchiveAsync(user, saveId, cancellationToken);

        public ValueTask KeepAsync(string user, Save save, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => inner.KeepAsync(user, save, data, cancellationToken);

        public ValueTask<bool> DropSaveAsync(string user, string saveId, CancellationToken cancellationToken = default) => inner.DropSaveAsync(user, saveId, cancellationToken);

        public ValueTask OpenUploadAsync(UploadSession session, CancellationToken cancellationToken = default) => inner.OpenUploadAsync(session, cancellationToken);

        public ValueTask<UploadSession?> UploadAsync(string id, CancellationToken cancellationToken = default) => inner.UploadAsync(id, cancellationToken);

        public ValueTask<IReadOnlyList<UploadSession>> UploadsAsync(CancellationToken cancellationToken = default) => inner.UploadsAsync(cancellationToken);

        public ValueTask<long> AppendAsync(string id, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => inner.AppendAsync(id, data, cancellationToken);

        public ValueTask<(string Sha256, byte[] Head)> UploadDigestAsync(string id, CancellationToken cancellationToken = default) => inner.UploadDigestAsync(id, cancellationToken);

        public ValueTask KeepUploadAsync(string id, Save save, CancellationToken cancellationToken = default) => inner.KeepUploadAsync(id, save, cancellationToken);

        public ValueTask AbandonAsync(string id, CancellationToken cancellationToken = default) => inner.AbandonAsync(id, cancellationToken);

        public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default) => inner.ForgetAsync(user, cancellationToken);
    }
}
