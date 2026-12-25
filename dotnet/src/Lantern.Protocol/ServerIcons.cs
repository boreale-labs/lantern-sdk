// SPDX-License-Identifier: MIT

using System.Buffers.Binary;

namespace Lantern;

/// <summary>The first thing wrong with a server's icon, or with a message's image, in the order a client looks.</summary>
public enum IconProblem
{
    /// <summary>Nothing: a client may show it.</summary>
    None,

    /// <summary>Not the size said, or above 256 KiB (512 KiB for a message's image).</summary>
    Size,

    /// <summary>Not the SHA-256 said.</summary>
    Sha256,

    /// <summary>Neither a PNG nor a JPEG, or not the one said.</summary>
    Type,

    /// <summary>An animated PNG.</summary>
    Animated,

    /// <summary>
    /// Not square, not as wide as said, or a side out of 64 to 512 pixels; for a message's image, not as said, or out of
    /// 64x64 to 1280x720 pixels.
    /// </summary>
    Dimensions,
}

/// <summary>What an image's first bytes say of it.</summary>
/// <param name="Type">Its media type.</param>
/// <param name="Width">Its width, in pixels.</param>
/// <param name="Height">Its height, in pixels.</param>
/// <param name="Animated">Whether it is an animated PNG.</param>
public sealed record ImageShape(string Type, long Width, long Height, bool Animated);

/// <summary>
/// A server's icon (SPEC.md § 4.2, <c>about.icon</c>), checked from its bytes without decoding it, by the server that
/// gives it (L-4.2-13) and by the client that shows it (L-4.2-15); <see cref="LanternClient.ServerIconAsync"/> reads
/// and checks it. An icon proves nothing about the server: a client never shows it as a verification (L-4.2-16).
/// </summary>
public static class ServerIcons
{
    /// <summary>The largest icon, in bytes.</summary>
    public const int MaxSize = 256 * 1024;

    /// <summary>The smallest side, in pixels.</summary>
    public const int MinSide = 64;

    /// <summary>The largest side, in pixels.</summary>
    public const int MaxSide = 512;

    /// <summary>The type and size of an image, read from its headers; <c>null</c> when it is neither a PNG nor a JPEG.</summary>
    public static ImageShape? Shape(ReadOnlySpan<byte> data)
    {
        if (data.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
        {
            return Png(data);
        }

        return data.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) ? Jpeg(data) : null;
    }

    private static ImageShape? Png(ReadOnlySpan<byte> data)
    {
        if (data.Length < 24 || !data[8..16].SequenceEqual((ReadOnlySpan<byte>)[0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]))
        {
            return null;
        }

        // An APNG's acTL comes before its pixels
        var animated = false;
        for (long at = 8; at + 8 <= data.Length;)
        {
            var chunk = data[(int)at..];
            var type = chunk[4..8];
            if (type.SequenceEqual("IDAT"u8) || type.SequenceEqual("IEND"u8))
            {
                break;
            }

            animated |= type.SequenceEqual("acTL"u8);
            at += 12L + BinaryPrimitives.ReadUInt32BigEndian(chunk);
        }

        return new ImageShape(
            "image/png", BinaryPrimitives.ReadUInt32BigEndian(data[16..]), BinaryPrimitives.ReadUInt32BigEndian(data[20..]), animated);
    }

    private static ImageShape? Jpeg(ReadOnlySpan<byte> data)
    {
        var at = 2;
        while (at + 9 <= data.Length && data[at] == 0xFF)
        {
            var marker = data[at + 1];
            if (marker == 0xFF)
            {
                at++; // a fill byte
                continue;
            }

            // The frame's header
            if (marker is >= 0xC0 and <= 0xCF and not (0xC4 or 0xC8 or 0xCC))
            {
                return new ImageShape(
                    "image/jpeg", BinaryPrimitives.ReadUInt16BigEndian(data[(at + 7)..]), BinaryPrimitives.ReadUInt16BigEndian(data[(at + 5)..]), false);
            }

            at += 2 + BinaryPrimitives.ReadUInt16BigEndian(data[(at + 2)..]);
        }

        return null;
    }

    /// <summary>
    /// The first thing wrong with the bytes an icon's address gave, before anything decodes them;
    /// <see cref="IconProblem.None"/> when a client may show it. With a problem it shows something of its own, and no error.
    /// </summary>
    public static IconProblem Check(ServerIcon icon, ReadOnlySpan<byte> data)
    {
        ArgumentNullException.ThrowIfNull(icon);
        var problem = PictureProblem(data, icon.Size, MaxSize, icon.Sha256, icon.Type, out var shape);
        return problem != IconProblem.None ? problem
            : shape!.Width == shape.Height && shape.Width == icon.Width && shape.Width is >= MinSide and <= MaxSide ? IconProblem.None
            : IconProblem.Dimensions;
    }

    /// <summary>
    /// The first thing wrong with the bytes of an image said to be of <paramref name="size"/> bytes, <paramref name="most"/>
    /// at most, of this SHA-256 and this type; without one, its <paramref name="shape"/>, whose dimensions are left to check.
    /// </summary>
    internal static IconProblem PictureProblem(ReadOnlySpan<byte> data, long size, int most, string sha256, string type, out ImageShape? shape)
    {
        shape = null;
        if (data.Length != size || data.Length > most)
        {
            return IconProblem.Size;
        }

        if (Digests.Sha256Hex(data) != sha256)
        {
            return IconProblem.Sha256;
        }

        shape = Shape(data);
        return shape is null || shape.Type != type ? IconProblem.Type
            : shape.Animated ? IconProblem.Animated
            : IconProblem.None;
    }

    /// <summary>Whether a client reads the icon at all: one above 256 KiB is not even asked for (L-4.2-13).</summary>
    internal static bool Readable(ServerIcon? icon) => icon is { Size: > 0 and <= MaxSize };
}
