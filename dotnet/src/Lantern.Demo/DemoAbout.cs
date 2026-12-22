// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.IO.Compression;
using Lantern.Server;

namespace Lantern.Demo;

/// <summary>What the demo's server says of itself (SPEC.md § 4.2).</summary>
public static class DemoAbout
{
    /// <summary>The demo's <c>about</c>.</summary>
    public static ServerAbout About { get; } = new()
    {
        Provider = "Mira",
        Text = new ServerText(new Dictionary<string, string>
        {
            ["en"] = "A small shelf of games that do not exist.",
            ["fr"] = "Une petite étagère de jeux qui n'existent pas.",
        }),
        Icon = Png(96),
        Website = "https://shelf.example.org/",
        AccountUrl = "https://shelf.example.org/account",
    };

    /// <summary>A square PNG of one colour, <paramref name="side"/> pixels a side, drawn here.</summary>
    public static byte[] Png(int side)
    {
        var row = new byte[1 + (3 * side)];
        for (var x = 0; x < side; x++)
        {
            ((ReadOnlySpan<byte>)[0xF2, 0xA9, 0x3B]).CopyTo(row.AsSpan(1 + (3 * x)));
        }

        using var pixels = new MemoryStream();
        using (var packed = new ZLibStream(pixels, CompressionLevel.Optimal, leaveOpen: true))
        {
            for (var y = 0; y < side; y++)
            {
                packed.Write(row);
            }
        }

        var header = new byte[13];
        BinaryPrimitives.WriteInt32BigEndian(header, side);
        BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(4), side);
        header[8] = 8; // bits a sample
        header[9] = 2; // red, green, blue
        return [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. Chunk("IHDR"u8, header), .. Chunk("IDAT"u8, pixels.ToArray()), .. Chunk("IEND"u8, [])];
    }

    private static byte[] Chunk(ReadOnlySpan<byte> kind, ReadOnlySpan<byte> data)
    {
        var chunk = new byte[12 + data.Length];
        BinaryPrimitives.WriteInt32BigEndian(chunk, data.Length);
        kind.CopyTo(chunk.AsSpan(4));
        data.CopyTo(chunk.AsSpan(8));
        BinaryPrimitives.WriteUInt32BigEndian(chunk.AsSpan(8 + data.Length), Crc32(chunk.AsSpan(4, 4 + data.Length)));
        return chunk;
    }

    private static uint Crc32(ReadOnlySpan<byte> data)
    {
        var crc = uint.MaxValue;
        foreach (var b in data)
        {
            crc ^= b;
            for (var bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1) == 0 ? crc >> 1 : (crc >> 1) ^ 0xEDB88320;
            }
        }

        return ~crc;
    }
}
