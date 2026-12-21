// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>The system version an app asks of the device (SPEC.md § 6.1 <c>min_system</c>, Annex A.1): said before the download, refused only when exact.</summary>
public sealed class MinSystemTests
{
    private static readonly byte[] Body = Encoding.UTF8.GetBytes("an app's file");

    private static JsonElement Vectors()
    {
        var file = Path.Combine(Spec.Dir(), "vectors", "min-system.json");
        Assert.SkipUnless(File.Exists(file), "the specification's submodule is older than min_system (git submodule update --remote spec)");
        return Spec.Vectors("min-system");
    }

    [Fact]
    public void EachCaseOfTheVectorsIsDecidedAsTheSpecificationSays()
    {
        foreach (var c in Vectors().GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var device = c.GetProperty("device").ValueKind == JsonValueKind.Null ? null : c.GetProperty("device").GetString();
            var check = SystemRules.CheckDocument(c.GetProperty("app"), device);
            Assert.True(check.Decision.ToString().Equals(c.GetProperty("decision").GetString(), StringComparison.OrdinalIgnoreCase), name);
            Assert.True(check.Says == c.GetProperty("says").GetString(), name);
        }
    }

    [Fact]
    public void TheTypedModelDecidesTheSameForTheAppsItReads()
    {
        foreach (var c in Vectors().GetProperty("cases").EnumerateArray())
        {
            var app = c.GetProperty("app");
            if (app.TryGetProperty("min_system", out var want) && want.GetProperty("exact").ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                continue; // the typed model refuses a document the loose check ignores (next test)
            }

            var device = c.GetProperty("device").ValueKind == JsonValueKind.Null ? null : c.GetProperty("device").GetString();
            var full = System.Text.Json.Nodes.JsonNode.Parse(app.GetRawText())!.AsObject(); // the vectors' apps are short of a file
            full["sha256"] = Digests.Sha256Hex(Body);
            full["file"] = "/api/lantern/v1/files/a_sys";
            var typed = SystemRules.Check(App.FromJson(JsonDocument.Parse(full.ToJsonString()).RootElement).MinSystem, device);
            Assert.Equal(SystemRules.CheckDocument(app, device), typed);
        }
    }

    [Fact]
    public void TheTypedModelRefusesAFlagThatIsNotABooleanWhichTheLooseCheckIgnores()
    {
        var wrong = Vectors().GetProperty("cases").EnumerateArray().Single(c => c.GetProperty("name").GetString()!.StartsWith("A flag that is not a boolean", StringComparison.Ordinal));
        Assert.Equal(SystemDecision.Ok, SystemRules.CheckDocument(wrong.GetProperty("app"), "9.0.0").Decision);
        Assert.Throws<DocumentException>(() => App.FromJson(wrong.GetProperty("app")));
    }

    [Fact]
    public void ASwitchRequiredSystemVersionReadsAsADottedVersion()
    {
        foreach (var c in Vectors().GetProperty("packing").EnumerateArray())
        {
            var version = c.GetProperty("version").ValueKind == JsonValueKind.Null ? null : c.GetProperty("version").GetString();
            Assert.Equal(version, SystemRules.VersionFromPacked(c.GetProperty("value").GetInt64()));
        }

        Assert.Null(SystemRules.VersionFromPacked(-1));
    }

    private static App AppOf(string? version, bool exact)
    {
        var o = System.Text.Json.Nodes.JsonNode.Parse($$"""
            {"id":"a_sys","platform":"switch","title_id":"0100ABCD00010000","app_id":"0100ABCD00010000","type":"base","version_code":0,
             "size":{{Body.Length}},"format":"nsp","sha256":"{{Digests.Sha256Hex(Body)}}","file":"/api/lantern/v1/files/a_sys"}
            """)!.AsObject();
        if (version is not null)
        {
            o["min_system"] = new System.Text.Json.Nodes.JsonObject { ["version"] = version, ["exact"] = exact };
        }

        return App.FromJson(JsonDocument.Parse(o.ToJsonString()).RootElement);
    }

    private static FakeTransport Shelf_() => Shelf.Serve(r =>
        Shelf.Path(r) == "/api/lantern/v1/files/a_sys/download" || Shelf.Path(r) == "/api/lantern/v1/files/a_sys"
            ? TransportResponse.Bytes(200, new Headers().Set("Content-Type", "application/octet-stream").Set("Repr-Digest", Digests.FormatDigest(Digests.Sha256Hex(Body))), Body)
            : Say.Json(404, Say.Problem(404, "not_found")));

    private static int FileRequests(FakeTransport t) => t.Requests.Count(r => Shelf.Path(r).StartsWith("/api/lantern/v1/files/", StringComparison.Ordinal));

    [Fact]
    public async Task AnExactVersionAboveTheDeviceIsSaidThenRefusedWhenNothingAnswersAndNothingIsDownloaded()
    {
        var transport = Shelf_();
        var sink = new MemorySink();
        var error = await Assert.ThrowsAsync<SystemTooOldException>(() =>
            Shelf.Client(transport).DownloadAppAsync(AppOf("18.1.0", true), sink, new SystemOptions("17.0.2")));
        Assert.Equal("system 18.1.0 or later; this device has 17.0.2", error.Says);
        Assert.Equal(0, FileRequests(transport));
    }

    [Fact]
    public async Task AFloorAboveTheDeviceIsSaidBeforeTheDownloadAndNeverRefusedForItself()
    {
        var transport = Shelf_();
        var sink = new MemorySink();
        SystemCheck? said = null;
        await Shelf.Client(transport).DownloadAppAsync(AppOf("18.1.0", false), sink, new SystemOptions("17.0.2", (check, _, _) =>
        {
            said = check;
            Assert.Equal(0, FileRequests(transport)); // said before a byte is asked for
            return Task.FromResult(true);
        }));
        Assert.Equal(SystemDecision.Warn, said!.Decision);
        Assert.Equal(Body, sink.Bytes);

        // with no one to ask, a floor goes on all the same (L-6.1-9)
        var quiet = new MemorySink();
        await Shelf.Client(Shelf_()).DownloadAppAsync(AppOf("18.1.0", false), quiet, new SystemOptions("17.0.2"));
        Assert.Equal(Body, quiet.Bytes);
    }

    [Fact]
    public async Task TheUserMayStopAFloorAndMayGoOnPastAnExactVersion()
    {
        var transport = Shelf_();
        await Assert.ThrowsAsync<SystemTooOldException>(() =>
            Shelf.Client(transport).DownloadAppAsync(AppOf("18.1.0", false), new MemorySink(), new SystemOptions("17.0.2", (_, _, _) => Task.FromResult(false))));
        Assert.Equal(0, FileRequests(transport));

        var sink = new MemorySink();
        SystemCheck? said = null;
        await Shelf.Client(Shelf_()).DownloadAppAsync(AppOf("18.1.0", true), sink, new SystemOptions("17.0.2", (check, _, _) =>
        {
            said = check;
            return Task.FromResult(true);
        }));
        Assert.Equal(SystemDecision.Refusable, said!.Decision);
        Assert.Equal(Body, sink.Bytes);
    }

    [Fact]
    public async Task ADeviceThatMeetsItOrThatCannotBeReadSaysNothing()
    {
        var asked = 0;
        SystemPrompt count = (_, _, _) =>
        {
            asked++;
            return Task.FromResult(true);
        };
        foreach (var system in new SystemOptions?[] { new("18.1.0", count), new("20.0.0", count), new(null, count), new("seventeen", count), null })
        {
            var sink = new MemorySink();
            await Shelf.Client(Shelf_()).DownloadAppAsync(AppOf("18.1.0", true), sink, system);
            Assert.Equal(Body, sink.Bytes);
        }

        // an app with no min_system, and the plain overload, which knows no device
        await Shelf.Client(Shelf_()).DownloadAppAsync(AppOf(null, false), new MemorySink(), new SystemOptions("1.0.0", count));
        await Shelf.Client(Shelf_()).DownloadAppAsync(AppOf("99.0.0", true), new MemorySink());
        Assert.Equal(0, asked);
    }

    [Fact]
    public async Task TheCheckComesBeforeASeededAndAViaDownloadToo()
    {
        var transport = Shelf_();
        await Assert.ThrowsAsync<SystemTooOldException>(() =>
            Shelf.Client(transport).DownloadAppWithSeedsAsync(AppOf("18.1.0", true), new MemorySink(), [], new SystemOptions("17.0.2")));
        await Assert.ThrowsAsync<SystemTooOldException>(() =>
            Shelf.Client(transport).DownloadAppViaAsync(AppOf("18.1.0", true), new MemorySink(), new Sources(), new SystemOptions("17.0.2")));
        Assert.Equal(0, FileRequests(transport));
    }
}
