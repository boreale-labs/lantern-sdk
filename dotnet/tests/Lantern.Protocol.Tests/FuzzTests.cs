// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// Seeded fuzzing of what reads bytes from a peer: a JSON document, a <c>Range</c> header and a relative path. The
/// same targets as the Go library's Fuzz* tests, without a fuzzing engine: a fixed seed and a mutation of known inputs, so a failure
/// repeats.
/// </summary>
public sealed partial class FuzzTests
{
    private const int Rounds = 4000;

    private static readonly string[] JsonSeeds =
    [
        "{}", "[1,2.5,\"x\",null,true]", "{\"a\":{\"b\":[{}]}}", "{\"a\":\"\U0001F600\"}", "9007199254740991", "\"\\ud800\"",
    ];

    private static readonly string[] RangeSeeds =
    [
        "bytes=0-0", "bytes=5-", "bytes=-5", "bytes=0-9,20-29", "bytes=9-0", "items=1-2", "bytes=", "bytes=-0", "bytes=0-99999999999999999999",
    ];

    private static readonly string[] PathSeeds =
    [
        "v1/blobs/sha256/ab", "../x", "/x", "a:b", "a/../b", "a\\b", "a?b", "a#b", string.Empty, "é/ü", "a/./b",
    ];

    private static readonly string[] Splices =
    [
        "{", "}", "[", "]", "\"", "\\u", "1e400", "-0", "ÿ", "\\ud800", "\n", "\0",
    ];

    [Fact]
    public void LoadIsADocumentOrADocumentException()
    {
        var next = Prng(0x4C414E54);
        for (var i = 0; i < Rounds; i++)
        {
            var raw = Encoding.UTF8.GetBytes(Mutate(next, JsonSeeds[(int)(next() % (uint)JsonSeeds.Length)]));
            System.Text.Json.JsonElement value;
            try
            {
                value = LanternJson.Load(raw);
            }
            catch (DocumentException)
            {
                continue;
            }

            // A loaded value has a canonical form, which loads again and is stable.
            var first = Canonical.Serialize(value);
            try
            {
                var again = LanternJson.Load(first);
                Assert.Equal(first, Canonical.Serialize(again));
            }
            catch (DocumentException e)
            {
                Assert.True(e.Message.Contains("2**53", StringComparison.Ordinal), Encoding.UTF8.GetString(first) + ": " + e.Message);
            }
        }
    }

    [Theory]
    [InlineData("1e400")]
    [InlineData("-1e400")]
    [InlineData("{\"a\":[1e999]}")]
    public void ANumberBeyondADoubleIsNotADocument(string text) =>
        Assert.Throws<DocumentException>(() => LanternJson.Load(Encoding.UTF8.GetBytes(text)));

    // The whole way, from the header to the bytes: the parser is private.
    private static async Task<(int Status, string? ContentRange, byte[] Body)> Ask(LanternServer server, string path, string? range)
    {
        var headers = new Headers();
        if (range is not null)
        {
            headers.Set("Range", range);
        }

        var reply = await server.HandleAsync(new ServerRequest("GET", path) { Headers = headers });
        return (reply.Status, reply.Headers["Content-Range"], await reply.BytesAsync());
    }

    private static async Task<(LanternServer Server, string Path, byte[] Data)> AFileOf600Bytes()
    {
        var library = DemoLibrary.Create();
        var server = new LanternServer(library, new ServerOptions { Uid = DemoLibrary.Uid, Name = "Fuzzed shelf", Base = DemoLibrary.Base });
        var app = (await library.AppsAsync()).First(a => a.Size == 600);
        var data = (await Ask(server, app.File, null)).Body;
        Assert.Equal(app.Sha256, Digests.Sha256Hex(data));
        return (server, app.File, data);
    }

    [Fact]
    public async Task ARangeIsTheBytesItSaysTheWholeFileOrA416()
    {
        var (server, path, data) = await AFileOf600Bytes();
        var next = Prng(7);
        var seen = new HashSet<int>();
        for (var i = 0; i < Rounds; i++)
        {
            var range = Mutate(next, RangeSeeds[(int)(next() % (uint)RangeSeeds.Length)]);
            var (status, contentRange, body) = await Ask(server, path, range);
            seen.Add(status);
            switch (status)
            {
                case 200:
                    Assert.Null(contentRange);
                    Assert.Equal(data, body);
                    break;
                case 206:
                    var said = ContentRange().Match(contentRange ?? string.Empty);
                    Assert.True(said.Success, $"{range}: {contentRange}");
                    var first = int.Parse(said.Groups[1].Value, CultureInfo.InvariantCulture);
                    var last = int.Parse(said.Groups[2].Value, CultureInfo.InvariantCulture);
                    Assert.True(first <= last && last < data.Length, $"{range}: {contentRange}");
                    Assert.Equal(data[first..(last + 1)], body);
                    break;
                default:
                    Assert.True(status == 416, $"{range}: {status}");
                    Assert.Equal("bytes */600", contentRange);
                    break;
            }
        }

        Assert.Equal([200, 206, 416], seen.Order());
    }

    // `\d` is every Unicode digit in .NET: such a Range read as a number past the end, a 416.
    [Theory]
    [InlineData("bytes=\u0663-")]
    [InlineData("bytes=-\uff15")]
    [InlineData("bytes=0-\u0663")]
    public async Task ARangeOfDigitsThatAreNotAsciiIsNoRange(string range)
    {
        var (server, path, _) = await AFileOf600Bytes();
        Assert.Equal(200, (await Ask(server, path, range)).Status);
    }

    [GeneratedRegex(@"^bytes ([0-9]+)-([0-9]+)/600\z")]
    private static partial Regex ContentRange();

    [Fact]
    public void RelativeOkNeverNamesAnotherAddress()
    {
        var next = Prng(11);
        for (var i = 0; i < Rounds; i++)
        {
            var path = Mutate(next, PathSeeds[(int)(next() % (uint)PathSeeds.Length)]);
            if (!StaticLayout.RelativeOk(path))
            {
                continue;
            }

            Assert.False(path.StartsWith('/'), path);
            Assert.False(path.Length > 1 && char.IsAsciiLetter(path[0]) && path.IndexOf(':', StringComparison.Ordinal) > 0
                && path.Take(path.IndexOf(':', StringComparison.Ordinal)).All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '.' or '-'), path);
            Assert.DoesNotContain("..", path.Split('/'));
            Assert.False(path.Any(c => c is '\\' or '?' or '#' or '\u007f' || c < ' '), path);
        }
    }

    /// <summary>xorshift32: the same sequence on every run.</summary>
    private static Func<uint> Prng(uint seed)
    {
        var s = seed == 0 ? 1u : seed;
        return () =>
        {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            return s;
        };
    }

    private static string Mutate(Func<uint> next, string seed)
    {
        var text = seed;
        for (var n = (int)(next() % 5); n > 0; n--)
        {
            var at = (int)(next() % (uint)(text.Length + 1));
            switch (next() % 4)
            {
                case 0:
                    text = text[..at] + (char)(next() % 256) + (at < text.Length ? text[(at + 1)..] : string.Empty);
                    break;
                case 1:
                    text = text[..at] + (char)(next() % 256) + text[at..];
                    break;
                case 2:
                    text = text[..at] + text[Math.Min(text.Length, at + 1 + (int)(next() % 3))..];
                    break;
                default:
                    text = text[..at] + Splices[(int)(next() % (uint)Splices.Length)] + text[at..];
                    break;
            }
        }

        return text;
    }
}
