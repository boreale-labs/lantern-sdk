// SPDX-License-Identifier: MIT

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern;

// One account's devices together (SPEC.md § 28): what a device seals for the others, and what it concludes from what it
// reads. A server is a letterbox that reads nothing: LanternClient.GroupExchangeAsync sends what changed and takes the
// others'. What to do with them is the app's. The library keeps nothing: the highest seq taken of each member and name
// (L-28-22), the device under which a member was first taken (L-28-28) and the largest count of a period (L-28-31) are the
// app's to keep across restarts. Vectors: vectors/groups.json.

/// <summary>A document of a group as it is sent: its name, its turn and its sealed bytes.</summary>
/// <param name="Name">The document's name, <c>[a-z][a-z0-9_]{0,31}</c>.</param>
/// <param name="Seq">Its turn.</param>
/// <param name="Sealed">The sealed bytes.</param>
public sealed record SealedDocument(string Name, long Seq, ReadOnlyMemory<byte> Sealed)
{
    /// <summary>The document as an exchange sends it.</summary>
    public JsonObject ToJson() => new() { ["name"] = Name, ["seq"] = Seq, ["sealed"] = Convert.ToBase64String(Sealed.Span) };
}

/// <summary>What a document says once open.</summary>
/// <param name="Member">The app's name for the device.</param>
/// <param name="Every">Of the document <c>presence</c> alone, the seconds until its sender's next exchange.</param>
/// <param name="Doc">Of any other, the app's document; <c>null</c> once withdrawn.</param>
public sealed record GroupPlaintext(string Member, long? Every = null, JsonObject? Doc = null);

/// <summary>What an exchange's answer is to a client (L-28-33, L-28-34).</summary>
public enum GroupAnswer
{
    /// <summary>The exchange went through, or this device alone takes no part yet.</summary>
    Ok,

    /// <summary>The server is out of reach: not a withdrawal.</summary>
    Unreachable,

    /// <summary>The server withdrew the service: stop applying what came by this channel alone, and say so.</summary>
    Withdrawn,
}

/// <summary>What to do with a member's document (L-28-26 to L-28-28).</summary>
public enum MemberVerdict
{
    /// <summary>Take it.</summary>
    Take,

    /// <summary>Ask its user to confirm the member; apply nothing else of it.</summary>
    Ask,

    /// <summary>Its device changed: take nothing until it is confirmed again, and say so.</summary>
    Changed,

    /// <summary>This device's own member.</summary>
    Ignore,
}

/// <summary>
/// The key of one homebrew's group, and its key id (SPEC.md § 9.4's). A process that only exchanges is given these two
/// and never the save key nor its phrase (L-28-15). Never send the key anywhere (L-28-14).
/// </summary>
public sealed class GroupKey
{
    private readonly byte[] _key;

    /// <summary>The key from its 32 bytes and its key id, as a background process is given them.</summary>
    /// <exception cref="DocumentException">Not a homebrew's id, not 32 bytes, or not 16 lower-case hex digits.</exception>
    public GroupKey(string homebrew, ReadOnlySpan<byte> key, string keyId)
    {
        CheckHomebrew(homebrew);
        ArgumentNullException.ThrowIfNull(keyId);
        if (key.Length != E2e.KeySize || keyId.Length != 16 || keyId.Any(c => !char.IsAsciiHexDigitLower(c)))
        {
            throw new DocumentException("key", "a group key is 32 bytes and its key id 16 lower-case hex digits");
        }

        Homebrew = homebrew;
        _key = key.ToArray();
        KeyId = keyId;
    }

    /// <summary>The homebrew whose group it is.</summary>
    public string Homebrew { get; }

    /// <summary>The save key's id.</summary>
    public string KeyId { get; }

    /// <summary>The 32 bytes of the key, to give a process that only exchanges. Never send them (L-28-14).</summary>
    public byte[] Key => [.. _key];

    /// <summary>HKDF-SHA-256 of the save key, info <c>lantern-group-e2e-1 wrap &lt;homebrew&gt;</c>.</summary>
    /// <exception cref="DocumentException">Not a homebrew's id.</exception>
    public static GroupKey FromSaveKey(SaveKey saveKey, string homebrew)
    {
        ArgumentNullException.ThrowIfNull(saveKey);
        CheckHomebrew(homebrew);
        var key = E2e.Hkdf(saveKey.Raw, Encoding.ASCII.GetBytes("lantern-group-e2e-1 wrap " + homebrew), E2e.KeySize);
        return new GroupKey(homebrew, key, saveKey.KeyId);
    }

    /// <summary>The homebrew and the key id, never the key.</summary>
    public override string ToString() => "GroupKey(" + Homebrew + ", key id " + KeyId + ")";

    /// <summary>
    /// Seals <paramref name="plaintext"/> as this device's document <paramref name="name"/> of turn <paramref name="seq"/>,
    /// with a new nonce each time (L-28-16).
    /// </summary>
    /// <exception cref="DocumentException">The name, the turn or the size is not one a group takes.</exception>
    public SealedDocument Seal(string deviceId, string name, long seq, ReadOnlySpan<byte> plaintext)
    {
        var nonce = new byte[E2e.NonceSize];
        RandomNumberGenerator.Fill(nonce);
        return Seal(deviceId, name, seq, plaintext, nonce);
    }

    // The vectors' tests alone give a nonce.
    internal SealedDocument Seal(string deviceId, string name, long seq, ReadOnlySpan<byte> plaintext, byte[] nonce)
    {
        ArgumentNullException.ThrowIfNull(deviceId);
        ArgumentNullException.ThrowIfNull(name);
        if (!GroupRules.IsName(name))
        {
            throw new DocumentException("name", "not a document's name of a group");
        }

        if (seq is < 1 or > GroupRules.SeqLimit)
        {
            throw new DocumentException("seq", "seq is 1 to 2^53-1");
        }

        if (plaintext.Length > GroupRules.SealedLimit - GroupRules.SealedLeast)
        {
            throw new DocumentException("plaintext", Text.Format($"a sealed document is {GroupRules.SealedLimit} bytes at most"));
        }

        byte[] head = [.. GroupRules.Magic, .. Convert.FromHexString(KeyId), .. nonce];
        byte[] sealedBytes = [.. head, .. E2e.Seal(_key, nonce, plaintext.ToArray(), Aad(head, deviceId, name, seq))];
        return new SealedDocument(name, seq, sealedBytes);
    }

    /// <summary>
    /// Its plaintext. <see cref="GroupRules.KeyIdOf"/> says which key another one needs (L-28-19).
    /// </summary>
    /// <exception cref="RefusedBackupException">Another key, device, name, homebrew or turn, or a changed byte: take nothing of it (L-28-18).</exception>
    public byte[] Open(string deviceId, string name, long seq, ReadOnlySpan<byte> sealedBytes)
    {
        ArgumentNullException.ThrowIfNull(deviceId);
        ArgumentNullException.ThrowIfNull(name);
        if (sealedBytes.Length > GroupRules.SealedLimit || GroupRules.KeyIdOf(sealedBytes) is not { } keyId)
        {
            throw new RefusedBackupException("not a group's document");
        }

        if (keyId != KeyId)
        {
            throw new RefusedBackupException("sealed with another key");
        }

        var head = sealedBytes[..40].ToArray();
        return E2e.Open(_key, head[16..], sealedBytes[40..].ToArray(), Aad(head, deviceId, name, seq))
            ?? throw new RefusedBackupException("it does not open");
    }

    /// <summary><see cref="Open"/> of the base64 that an answer gives.</summary>
    /// <exception cref="RefusedBackupException">As <see cref="Open"/>.</exception>
    public byte[] OpenText(string deviceId, string name, long seq, string sealedText)
    {
        ArgumentNullException.ThrowIfNull(sealedText);
        return GroupRules.TryBase64(sealedText, out var raw)
            ? Open(deviceId, name, seq, raw)
            : throw new RefusedBackupException("not a group's document");
    }

    private byte[] Aad(byte[] head, string deviceId, string name, long seq) =>
        [.. head, .. Encoding.UTF8.GetBytes(Text.Format($"{Homebrew}\n{deviceId}\n{name}\n{seq}"))];

    private static void CheckHomebrew(string homebrew)
    {
        ArgumentNullException.ThrowIfNull(homebrew);
        if (!Vocabulary.IsHomebrewId(homebrew))
        {
            throw new DocumentException("homebrew", "not a homebrew's id");
        }
    }
}

/// <summary>The rules of SPEC.md § 28 that every app shares, without input or output.</summary>
public static partial class GroupRules
{
    /// <summary>The largest sealed document (L-28-10).</summary>
    public const int SealedLimit = 16384;

    /// <summary>The most names a device keeps for one homebrew, and the most documents an exchange sends (L-28-10).</summary>
    public const int NamesLimit = 16;

    /// <summary>The smallest sealed document: the first bytes, the key id, the nonce and the tag (L-28-9).</summary>
    public const int SealedLeast = 56;

    /// <summary>Seconds between two exchanges while what is shared is in use (L-28-35).</summary>
    public const int InUse = 60;

    /// <summary>Seconds between two exchanges otherwise (L-28-35).</summary>
    public const int AtRest = 300;

    /// <summary>The least seconds between two exchanges otherwise (L-28-36).</summary>
    public const int LeastInterval = 30;

    /// <summary>The largest <c>seq</c>.</summary>
    public const long SeqLimit = (1L << 53) - 1;

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    internal static ReadOnlySpan<byte> Magic => "LTNGRP01"u8;

    [GeneratedRegex(@"^[a-z][a-z0-9_]{0,31}\z", RegexOptions.CultureInvariant)]
    private static partial Regex NameForm();

    [GeneratedRegex(@"^[0-9a-z_-]{1,32}\z", RegexOptions.CultureInvariant)]
    private static partial Regex MemberForm();

    /// <summary>Whether <paramref name="name"/> names a document of a group.</summary>
    public static bool IsName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return NameForm().IsMatch(name);
    }

    /// <summary>The key id of a sealed document, in clear; <c>null</c> for anything else.</summary>
    public static string? KeyIdOf(ReadOnlySpan<byte> sealedBytes) =>
        sealedBytes.Length >= SealedLeast && sealedBytes[..8].SequenceEqual(Magic) ? Convert.ToHexStringLower(sealedBytes[8..16]) : null;

    // Base64 as it is written: no blank, which the base class library would skip.
    internal static bool TryBase64(string text, out byte[] raw)
    {
        raw = [];
        if (text.Length % 4 != 0 || text.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('+' or '/' or '=')))
        {
            return false;
        }

        var found = new byte[text.Length / 4 * 3];
        if (!Convert.TryFromBase64String(text, found, out var length))
        {
            return false;
        }

        raw = found[..length];
        return true;
    }

    private static byte[] Bytes(JsonObject value) => Encoding.UTF8.GetBytes(value.ToJsonString(Plain));

    private static void CheckMember(string member)
    {
        ArgumentNullException.ThrowIfNull(member);
        if (!MemberForm().IsMatch(member))
        {
            throw new DocumentException("member", "member is 1 to 32 of [0-9a-z_-]");
        }
    }

    /// <summary>The plaintext of the document <c>presence</c>, sent anew at each exchange (L-28-23).</summary>
    /// <exception cref="DocumentException">The member or <paramref name="every"/> (30 to 900) is of another form.</exception>
    public static byte[] Presence(string member, int every)
    {
        CheckMember(member);
        return every is < 30 or > 900
            ? throw new DocumentException("every", "every is 30 to 900 seconds")
            : Bytes(new JsonObject { ["schema"] = Documents.Schema, ["member"] = member, ["every"] = every });
    }

    /// <summary>
    /// The plaintext of any other document; <paramref name="doc"/> carries its own <c>schema</c>, or is <c>null</c> once the app
    /// withdraws it. Put no password, PIN, token or key in it (L-28-17).
    /// </summary>
    /// <exception cref="DocumentException">The member is of another form.</exception>
    public static byte[] Document(string member, JsonObject? doc)
    {
        CheckMember(member);
        return Bytes(new JsonObject { ["schema"] = Documents.Schema, ["member"] = member, ["doc"] = doc?.DeepClone() });
    }

    /// <summary>
    /// What an open document says; <c>null</c>, as absent and without an error, for a newer schema or another form
    /// (L-28-20). Read <c>doc["schema"]</c> the same way: it is the app's.
    /// </summary>
    public static GroupPlaintext? ReadPlaintext(string name, ReadOnlySpan<byte> plaintext)
    {
        JsonElement said;
        try
        {
            said = LanternJson.Load(plaintext, new LoadOptions { Where = "a group's document" });
        }
        catch (DocumentException)
        {
            return null;
        }

        if (said.ValueKind != JsonValueKind.Object
            || !said.TryGetProperty("schema", out var schema) || schema.ValueKind != JsonValueKind.Number || !schema.TryGetInt64(out var version) || version != Documents.Schema
            || !said.TryGetProperty("member", out var named) || named.ValueKind != JsonValueKind.String || named.GetString() is not { } member || !MemberForm().IsMatch(member))
        {
            return null;
        }

        if (name == "presence")
        {
            return said.TryGetProperty("every", out var every) && every.ValueKind == JsonValueKind.Number && every.TryGetInt64(out var seconds) && seconds is >= 30 and <= 900
                ? new GroupPlaintext(member, seconds)
                : null;
        }

        if (!said.TryGetProperty("doc", out var doc) || doc.ValueKind is not (JsonValueKind.Object or JsonValueKind.Null))
        {
            return null;
        }

        return new GroupPlaintext(member, Doc: doc.ValueKind == JsonValueKind.Null ? null : JsonObject.Create(doc));
    }

    /// <summary>
    /// The <c>seq</c> to send for a name: above every one sent before, and no less than the clock's Unix time (L-28-21).
    /// <paramref name="last"/>: the highest sent, or the one the server says it keeps when higher.
    /// </summary>
    public static long NextSeq(long? last, long now) => Math.Max(now, (last ?? 0) + 1);

    /// <summary>Whether a document of turn <paramref name="seq"/> is taken, <paramref name="highest"/> being the highest taken for its member and name (L-28-22).</summary>
    public static bool Takes(long? highest, long seq) => highest is null || seq > highest;

    /// <summary>
    /// Whether a member is away (L-28-24). <paramref name="quiet"/>: the seconds, by this device's own clock, since its
    /// <c>presence</c> last took a higher <c>seq</c> than an earlier exchange gave since this process started; <c>null</c>
    /// when it never did: what a first exchange gives says nothing.
    /// </summary>
    public static bool IsAway(long every, double? quiet) => quiet is null || quiet >= Math.Max(3 * every, 180);

    /// <summary>The names to send again, with a higher <c>seq</c>: those an answer does not list at the <c>seq</c> last sent (L-28-40).</summary>
    public static IReadOnlyList<string> ToResend(IReadOnlyDictionary<string, long> sent, IReadOnlyDictionary<string, long> listed)
    {
        ArgumentNullException.ThrowIfNull(sent);
        ArgumentNullException.ThrowIfNull(listed);
        return new ReadOnlyCollection<string>([.. sent.Where(e => !listed.TryGetValue(e.Key, out var kept) || kept != e.Value).Select(e => e.Key)]);
    }

    /// <summary>
    /// What an exchange's answer is (L-28-33, L-28-34). <paramref name="status"/> is <c>null</c> when the server was not
    /// reached; <paramref name="tookPart"/>, whether this device kept something there before; <paramref name="offered"/>,
    /// <c>features.groups</c> of a handshake taken with that token, <c>null</c> when none was.
    /// </summary>
    public static GroupAnswer ReadAnswer(int? status, string? code, bool tookPart, long? offered = null)
    {
        if (offered == 0 || (status == 401 && code == "unauthorized") || (status == 403 && code == "account_frozen"))
        {
            return GroupAnswer.Withdrawn;
        }

        if (status == 403 && code == "forbidden")
        {
            return tookPart ? GroupAnswer.Withdrawn : GroupAnswer.Ok; // limits.groups_new, for a device that never took part
        }

        return status is >= 200 and < 300 ? GroupAnswer.Ok : GroupAnswer.Unreachable;
    }

    /// <summary>
    /// What to do with a member's document (L-28-26 to L-28-28). <paramref name="devices"/> maps a confirmed member to the
    /// <c>device_id</c> it was first taken under.
    /// </summary>
    public static MemberVerdict JudgeMember(
        IReadOnlyCollection<string> confirmed, IReadOnlyDictionary<string, string> devices, string own, string member, string deviceId)
    {
        ArgumentNullException.ThrowIfNull(confirmed);
        ArgumentNullException.ThrowIfNull(devices);
        if (member == own)
        {
            return MemberVerdict.Ignore;
        }

        if (!confirmed.Contains(member))
        {
            return MemberVerdict.Ask;
        }

        return devices.TryGetValue(member, out var first) && first != deviceId ? MemberVerdict.Changed : MemberVerdict.Take;
    }

    /// <summary>
    /// A count that only grows within a period, such as the minutes played in a day: the largest taken, over every channel,
    /// never their sum (L-28-30, L-28-31).
    /// </summary>
    public static long? DayCount(long? taken, params ReadOnlySpan<long?> told)
    {
        foreach (var value in told)
        {
            if (value is { } v && (taken is null || v > taken))
            {
                taken = v;
            }
        }

        return taken;
    }
}
