// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>Permits, for when the server is away (SPEC.md § 27): the specification's vectors, on the side of the rules and of what a client keeps.</summary>
public sealed class OfflineTests
{
    private static readonly string Zero = new('0', 64);

    private readonly JsonElement _v = Spec.Vectors("offline");

    private string Uid => _v.GetProperty("uid").GetString()!;

    private long Time => _v.GetProperty("time").GetInt64();

    private byte[] Key => _v.GetProperty("key").GetProperty("public_key").GetBytesFromBase64();

    private SigningKey Signer => SigningKey.FromSeed(Convert.FromHexString(_v.GetProperty("key").GetProperty("seed").GetString()!));

    private JsonElement[] Cases(string name)
    {
        JsonElement[] cases = [.. _v.GetProperty(name).EnumerateArray()];
        Assert.NotEmpty(cases);
        return cases;
    }

    private static string[] Strings(JsonElement list) => [.. list.EnumerateArray().Select(s => s.GetString()!)];

    private static string? Text(JsonElement from, string name) =>
        from.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static JsonElement Json(string text) => JsonDocument.Parse(text).RootElement;

    // L-27.4-4
    [Fact]
    public void AListAndItsTree()
    {
        foreach (var c in Cases("trees"))
        {
            var (files, proofs, root) = (Strings(c.GetProperty("files")), Strings(c.GetProperty("proofs")), c.GetProperty("root").GetString()!);
            Assert.Equal(root, OfflineRules.FilesRoot(files));
            for (var i = 0; i < files.Length; i++)
            {
                Assert.Equal(proofs[i], OfflineRules.FileProof(files, files[i]));
                var (place, path) = OfflineRules.ReadProof(proofs[i])!.Value;
                Assert.Equal(i, place);
                Assert.True(OfflineRules.ProofLeads(files[i], place, files.Length, path, root));
                Assert.False(OfflineRules.ProofLeads(Zero, place, files.Length, path, root));
                Assert.False(OfflineRules.ProofLeads(files[i], place, place, path, root));
            }

            Assert.Throws<DocumentException>(() => OfflineRules.FileProof(files, Zero));
        }

        foreach (var wrong in new[] { null, string.Empty, "0", "01;path=::", "0;path=:AA==:", "0;path=:A:", "-1;path=::", new string('1', 2000) })
        {
            Assert.Null(OfflineRules.ReadProof(wrong));
        }
    }

    // L-27.2-2, L-27.5-7, L-27.5-8, L-27.6-1, L-27.6-2, L-27.6-5
    [Fact]
    public void WhatAClientKeepsSendsAndDoes()
    {
        foreach (var c in Cases("permits"))
        {
            var terms = new PermitTerms(Uid, Key, c.GetProperty("device_key").GetBytesFromBase64(), _v.GetProperty("lifetime").GetInt64(), Time);
            Assert.True(Text(c, "problem") == OfflineRules.PermitProblem(Text(c, "permit"), Strings(c.GetProperty("files")), terms), Text(c, "name"));
        }

        foreach (var c in Cases("cards"))
        {
            var vouched = OfflineRules.VouchedFor(Text(c, "card"), Uid, Key, Text(c, "peer"), Text(c, "presented_spki"), Time);
            Assert.True(c.GetProperty("vouched_for").GetBoolean() == vouched, Text(c, "name"));
        }

        foreach (var c in Cases("server"))
        {
            var said = c.GetProperty("status");
            int? status = said.ValueKind == JsonValueKind.Number && said.GetInt32() != 0 ? said.GetInt32() : null;
            var code = Text(c, "code") is { Length: > 0 } some ? some : null;
            var does = Text(c, "does");
            Assert.Equal(does, OfflineRules.WithoutServer(status, code).ToString(), ignoreCase: true);
            if (status is { } answered)
            {
                Assert.Equal(does == "erase", OfflineRules.Erases(new ProblemException(answered, ProblemKind.Other, code: code)));
            }
        }

        Assert.False(OfflineRules.Erases(new TransportException("no answer")));
        foreach (var c in Cases("holders"))
        {
            var (status, date) = (c.GetProperty("status"), c.GetProperty("date"));
            var does = OfflineRules.AfterHolder(
                status.ValueKind == JsonValueKind.Number ? status.GetInt32() : null,
                c.GetProperty("signed_at").GetInt64(),
                date.ValueKind == JsonValueKind.Number && date.GetInt64() != 0 ? date.GetInt64() : null,
                c.GetProperty("again").GetBoolean());
            Assert.Equal(Text(c, "does"), does.ToString(), ignoreCase: true);
        }
    }

    // L-27.1-1, L-27.3-1, L-27.4-6
    [Fact]
    public void TheStatementsAreMadeAgainToTheByte()
    {
        var text = Text(_v, "permit")!;
        var permit = OfflineRules.ReadPermit(text, Uid, Key)!;
        Assert.Equal(text, OfflineRules.SignPermit(Signer, permit));
        Assert.Throws<DocumentException>(() => OfflineRules.SignPermit(Signer, permit with { Account = "north" }));

        text = Text(Cases("cards")[0], "card")!;
        var card = OfflineRules.ReadCard(text, Uid, Key)!;
        Assert.Equal(text, OfflineRules.SignCard(Signer, card));
        Assert.Throws<DocumentException>(() => OfflineRules.SignCard(Signer, card with { Spki = "nope" }));

        var said = Cases("requests")[0].GetProperty("withdrawn");
        var withdrawn = OfflineRules.ReadWithdrawn(said, Uid, Key)!;
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(said.GetRawText()), OfflineRules.SignWithdrawn(Signer, Uid, withdrawn)));
        var newer = JsonNode.Parse(said.GetRawText())!;
        newer["schema"] = 2;
        foreach (var wrong in new[] { "null", "[]", "{}", newer.ToJsonString() })
        {
            Assert.Null(OfflineRules.ReadWithdrawn(Json(wrong), Uid, Key));
        }

        Assert.Null(OfflineRules.ReadWithdrawn(null, Uid, Key));
    }

    // L-27.6-8
    [Fact]
    public void AKeptPermitIsReadAsItWasWrittenAndOnlyWhole()
    {
        OfflineMirror[] mirrors =
        [
            new() { Url = "https://north.example.org/lantern" },
            new() { Url = "https://south.example.org", Spki = string.Concat(Enumerable.Repeat("ab", 32)) },
        ];
        var kept = KeptPermit.Of(Text(_v, "permit")!, Uid, Key, Strings(Cases("permits")[0].GetProperty("files")), mirrors, peers: true, asked: Time)!;
        var text = kept.ToJson().ToJsonString();
        var back = KeptPermit.FromJson(Json(text))!;
        Assert.Equal(text, back.ToJson().ToJsonString());
        Assert.True(back.Peers && back.Asked == Time && back.Mirrors.Count == 2);
        var first = kept.Files[0];
        Assert.True(kept.Lists(first) && !kept.Lists(Zero));
        Assert.True(kept.Good(kept.Says.Exp - 1) && !kept.Good(kept.Says.Exp));

        var device = SigningKey.FromSeed([.. Enumerable.Repeat((byte)9, 32)]);
        Headers Sign(string sha) => kept.Headers(device, sha, "GET", "https://north.example.org/x", null, 1_793_345_400, new string('n', 22));
        var headers = Sign(first);
        Assert.Equal((OfflineRules.NoCertificate, kept.Permit), (headers[OfflineRules.HolderHeader], headers[OfflineRules.PermitHeader]));
        Assert.Contains("""("@method" "@target-uri" "lantern-permit" "lantern-proof" "lantern-holder")""", headers["Signature-Input"], StringComparison.Ordinal);
        Assert.Throws<DocumentException>(() => Sign(Zero));

        void Refused(string what, Action<JsonNode> change)
        {
            var wrong = JsonNode.Parse(text)!;
            change(wrong);
            Assert.True(KeptPermit.FromJson(Json(wrong.ToJsonString())) is null, what);
        }

        Refused("a file less", k => k["files"]!.AsArray().RemoveAt(0));
        Refused("another server", k => k["uid"] = "0d9b7c52-3e18-4f6a-8b21-5c7d9e0f1a23");
        Refused("another grant key", k => k["key"] = device.PublicKeyBase64);
        Refused("a newer schema", k => k["schema"] = 2);
        Assert.Null(KeptPermit.FromJson(Json("null")));
    }

    // L-27.1-5
    [Fact]
    public void TheMirrorsAClientMayAsk()
    {
        var good = string.Concat(Enumerable.Repeat("ab", 32));
        var mirrors = OfflineRules.ReadMirrors(Json(
            $$"""
            ["x", {"url": "http://192.0.2.4/lantern"}, {"url": "https://north.example.org/lantern/", "spki": "{{good}}"},
             {"url": "https://south.example.org", "spki": "nope"}, {"url": "https://up.example.org", "spki": 5},
             {"url": "https://east.example.org?x=1"}, {"url": "https://west.example.org"}]
            """));
        Assert.Equal([("https://north.example.org/lantern", good), ("https://west.example.org", null)], mirrors.Select(m => (m.Url, m.Spki)));
        Assert.Empty(OfflineRules.ReadMirrors(null));
    }
}
