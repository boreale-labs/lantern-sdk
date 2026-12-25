// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>Documents as the server copies and completes them: a model's JSON with its <c>schema</c> set or left out.</summary>
internal static class Docs
{
    /// <summary>The document without its <c>schema</c>, as a library keeps it.</summary>
    public static JsonElement Bare(JsonObject document)
    {
        document.Remove("schema");
        return JsonSerializer.SerializeToElement(document);
    }

    /// <summary>The document with <paramref name="name"/> set to <paramref name="value"/>.</summary>
    public static JsonElement With(JsonObject document, string name, string value)
    {
        document[name] = value;
        return JsonSerializer.SerializeToElement(document);
    }

    /// <summary>The document as a reply shows it: its <c>schema</c> first.</summary>
    public static JsonObject Replied(JsonObject document)
    {
        var o = new JsonObject { ["schema"] = Documents.Schema };
        foreach (var (key, value) in document)
        {
            if (key != "schema")
            {
                o[key] = value?.DeepClone();
            }
        }

        return o;
    }

    /// <summary>The integer that <paramref name="node"/> is, or <c>null</c>.</summary>
    public static long? Number(JsonNode? node) => node is JsonValue value && value.TryGetValue<long>(out var number) ? number : null;

    /// <summary>The text that <paramref name="node"/> is, or <c>null</c>.</summary>
    public static string? Words(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    /// <summary>What <paramref name="read"/> makes of <paramref name="node"/>, or <c>null</c> when it is another document.</summary>
    public static TDocument? TryRead<TDocument>(JsonNode? node, Func<JsonElement, TDocument> read)
        where TDocument : class
    {
        try
        {
            return read(JsonSerializer.SerializeToElement(node));
        }
        catch (DocumentException)
        {
            return null;
        }
    }

    /// <summary>The document without its <c>schema</c> and without <paramref name="extra"/>, the fields that this version does not know.</summary>
    public static JsonElement Known(JsonObject document, IReadOnlyDictionary<string, JsonNode?> extra)
    {
        foreach (var name in extra.Keys)
        {
            document.Remove(name);
        }

        return Bare(document);
    }

    /// <summary>Adds the fields of <paramref name="document"/> to <paramref name="target"/>.</summary>
    public static void Into(JsonObject target, JsonObject document)
    {
        foreach (var (name, value) in document)
        {
            target[name] = value?.DeepClone();
        }
    }

    /// <summary>The list <paramref name="name"/> of <paramref name="document"/>, put there when it has none.</summary>
    public static JsonArray List(JsonObject document, string name)
    {
        if (document[name] is not JsonArray list)
        {
            document[name] = list = [];
        }

        return list;
    }

    /// <summary>The object <paramref name="name"/> of <paramref name="document"/>, put there when it has none.</summary>
    public static JsonObject Table(JsonObject document, string name)
    {
        if (document[name] is not JsonObject table)
        {
            document[name] = table = [];
        }

        return table;
    }
}
