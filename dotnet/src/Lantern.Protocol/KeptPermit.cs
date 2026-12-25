// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// What a client keeps of a server for when it is away (SPEC.md § 27.6), for each profile of the console, with the catalogue:
/// the permit, its list and the mirrors that came with it, and the server's <c>uid</c> and grant key, read over the connection it
/// trusts. <see cref="LanternClient.PermitAsync"/> gives one.
/// </summary>
/// <remarks>
/// Keep <see cref="ToJson"/> where the token is kept, and written with the catalogue so that a power cut leaves the old ones or
/// the new ones. Erase it when its user signs out or removes the server, and when <see cref="OfflineRules.Erases"/> says so.
/// </remarks>
public sealed class KeptPermit
{
    private readonly Recent<string, string> _proofs = new(1024);

    private KeptPermit(string permit, PermitPayload says, ReadOnlyMemory<byte> serverKey, IReadOnlyList<string> files)
    {
        Permit = permit;
        Says = says;
        ServerKey = serverKey;
        Files = files;
    }

    /// <summary>The permit, as the server gave it.</summary>
    public string Permit { get; }

    /// <summary>What it states.</summary>
    public PermitPayload Says { get; }

    /// <summary>The 32 bytes of the server's grant key.</summary>
    public ReadOnlyMemory<byte> ServerKey { get; }

    /// <summary>The SHA-256 of the files it lists, in ascending order.</summary>
    public IReadOnlyList<string> Files { get; }

    /// <summary>The mirrors that take it; plain HTTP is for one on loopback alone.</summary>
    public IReadOnlyList<OfflineMirror> Mirrors { get; init; } = [];

    /// <summary>Whether the server lets consoles give files on a permit (<c>offline.peers</c>).</summary>
    public bool Peers { get; init; }

    /// <summary>When it was given, by the server's time.</summary>
    public long Asked { get; init; }

    /// <summary>The permit <paramref name="permit"/> of the server <paramref name="uid"/>, whose grant key is <paramref name="serverKey"/>, with its list; <c>null</c> when they do not go together.</summary>
    public static KeptPermit? Of(string permit, string uid, ReadOnlyMemory<byte> serverKey, IReadOnlyList<string> files, IReadOnlyList<OfflineMirror>? mirrors = null, bool peers = false, long asked = 0)
    {
        ArgumentNullException.ThrowIfNull(files);
        return OfflineRules.ReadPermit(permit, uid, serverKey.Span) is { } says && says.Count == files.Count
            && OfflineRules.IsList(files) && OfflineRules.FilesRoot(files) == says.Root
            ? new KeptPermit(permit, says, serverKey, files) { Mirrors = mirrors ?? [], Peers = peers, Asked = asked }
            : null;
    }

    /// <summary>
    /// Whether the permit lists this file. That is not to be shown as "available": it may be that nobody nearby holds it
    /// (L-27.6-6).
    /// </summary>
    public bool Lists(string sha256) => OfflineRules.PlaceOf(Files, sha256) >= 0;

    /// <summary>Whether it is still good at <paramref name="now"/>, in Unix seconds.</summary>
    public bool Good(long now) => now < Says.Exp;

    /// <summary>
    /// All a request for the file <paramref name="sha256"/> carries of its device (§ 27.4), signed for <paramref name="url"/> and
    /// for the holder whose certificate, on this very connection, has the fingerprint <paramref name="presented"/> (L-27.6-8);
    /// <c>null</c> over plain HTTP, on loopback. A new nonce for each request: a holder takes one once.
    /// </summary>
    /// <exception cref="DocumentException">The list does not have this file.</exception>
    public Headers Headers(SigningKey device, string sha256, string method, string url, string? presented, long created, string nonce)
    {
        ArgumentNullException.ThrowIfNull(device);
        if (!_proofs.TryGet(sha256, out var proof))
        {
            proof = OfflineRules.FileProof(Files, sha256);
            _proofs.Keep(sha256, proof);
        }

        var holder = presented ?? OfflineRules.NoCertificate;
        var signed = device.SignRequest(method, url, Named(Permit, proof, holder), null, [], created, nonce);
        return new Headers()
            .Set(OfflineRules.PermitHeader, Permit)
            .Set(OfflineRules.ProofHeader, proof)
            .Set(OfflineRules.HolderHeader, holder)
            .Set("Signature-Input", signed.SignatureInput)
            .Set("Signature", signed.Signature);
    }

    // What the signature covers after the method and the address (§ 27.4).
    internal static (string Name, string Value)[] Named(string permit, string proof, string holder) =>
        [("lantern-permit", permit), ("lantern-proof", proof), ("lantern-holder", holder)];

    /// <summary>What to keep, the same as the other libraries'.</summary>
    public JsonObject ToJson() => new()
    {
        ["schema"] = Documents.Schema,
        ["uid"] = Says.Uid,
        ["key"] = Convert.ToBase64String(ServerKey.Span),
        ["permit"] = Permit,
        ["files"] = new JsonArray([.. Files.Select(f => (JsonNode)JsonValue.Create(f))]),
        ["mirrors"] = new JsonArray([.. Mirrors.Select(m => m.ToJson())]),
        ["peers"] = Peers,
        ["asked"] = Asked,
    };

    /// <summary>What <see cref="ToJson"/> gave, checked again whole; <c>null</c> for anything else, a newer <c>schema</c> included.</summary>
    public static KeptPermit? FromJson(JsonElement document)
    {
        if (OfflineRules.Member(document, "schema") is not { } schema || OfflineRules.Count(schema) != Documents.Schema
            || OfflineRules.Word(document, "uid") is not { } uid || OfflineRules.Word(document, "permit") is not { } permit
            || PeerRules.FromBase64(OfflineRules.Word(document, "key") ?? string.Empty) is not { Length: 32 } key
            || OfflineRules.Member(document, "files") is not { ValueKind: JsonValueKind.Array } files
            || files.EnumerateArray().Any(f => f.ValueKind != JsonValueKind.String))
        {
            return null;
        }

        return Of(
            permit,
            uid,
            key,
            [.. files.EnumerateArray().Select(f => f.GetString()!)],
            OfflineRules.ReadMirrors(OfflineRules.Member(document, "mirrors")),
            OfflineRules.Member(document, "peers") is { ValueKind: JsonValueKind.True },
            OfflineRules.Member(document, "asked") is { } asked ? OfflineRules.Count(asked) ?? 0 : 0);
    }
}

/// <summary>What a server answered of what it withdrew (<see cref="LanternClient.AskWithdrawnAsync"/>).</summary>
/// <param name="Status">Its status; <c>null</c> when no answer came.</param>
/// <param name="Document">The document of a 200.</param>
/// <param name="Date">The <c>Date</c> of the answer, whatever it was, in Unix seconds.</param>
public sealed record WithdrawnAnswer(int? Status = null, JsonElement? Document = null, long? Date = null);
