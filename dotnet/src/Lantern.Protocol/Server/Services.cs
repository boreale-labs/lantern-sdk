// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>The level the server's owner gives a service that may be required (SPEC.md § 5.12).</summary>
public enum ServiceLevel
{
    /// <summary>Offered, and nothing said of it.</summary>
    Optional,

    /// <summary>A client may show it as chosen, saying that the server proposes it.</summary>
    Proposed,

    /// <summary>A device that offers it does not pair without it.</summary>
    Required,
}

public sealed partial class LanternServer
{
    private volatile IReadOnlyDictionary<string, ServiceLevel> _services = new Dictionary<string, ServiceLevel>();

    private volatile bool _savesNew;

    /// <summary>Whether new saves are taken (SPEC.md § 9.1): see <see cref="SaveOptions.TakesNew"/>. It may change while the server runs.</summary>
    public bool SavesNew
    {
        get => _savesNew;
        set => _savesNew = value;
    }

    // The services a level may be given to: the requirable ones, and groups, which is at most proposed.
    private static readonly string[] LeveledServices = [.. AsksRules.RequirableServices, "groups"];

    /// <summary>
    /// The level of each service that the server's owner set (SPEC.md § 5.12): <c>app_backups</c>, <c>saves</c> and <c>groups</c> (never required), one not
    /// named being optional. A level is said in <c>asks.services</c> only while the service is offered and takes new ones
    /// (L-5.12-1). A required one is asked at pairing alone: no paired device is held for it (L-5.12-10). It may change while
    /// the server runs.
    /// </summary>
    /// <exception cref="DocumentException">Another name than those, <c>groups</c> required, or a level other than optional for a service without its store.</exception>
    public IReadOnlyDictionary<string, ServiceLevel> Services
    {
        get => _services;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            Dictionary<string, ServiceLevel> kept = new(StringComparer.Ordinal);
            foreach (var (name, level) in value)
            {
                if (!LeveledServices.Contains(name) || !Enum.IsDefined(level) || (name == "groups" && level == ServiceLevel.Required))
                {
                    throw new DocumentException(
                        "services",
                        Text.Format($"a level is given to {string.Join(", ", LeveledServices)}, groups never required: telemetry says its own in its settings, and messages admit none"));
                }

                if (level == ServiceLevel.Optional)
                {
                    continue;
                }

                if (name switch { "saves" => _saves is null, "groups" => _groups is null, _ => _appBackups is null })
                {
                    throw new DocumentException("services", Text.Format($"{name} is given a level and has no store"));
                }

                kept[name] = level;
            }

            _services = kept.AsReadOnly();
        }
    }

    // (required, proposed) as `asks.services` says them now: what the owner set, of the services offered that take new ones.
    private (List<string> Required, List<string> Proposed) ServicesAsked()
    {
        var levels = _services;
        List<string> At(ServiceLevel level) =>
        [
            .. LeveledServices.Where(name => levels.GetValueOrDefault(name) == level && name switch
            {
                "saves" => _saves is not null && SavesNew,
                "groups" => Offered("groups") && GroupsNew,
                _ => AppBackupsMode == AppBackupsMode.Open,
            }),
        ];
        return (At(ServiceLevel.Required), At(ServiceLevel.Proposed));
    }

    // The handshake's `asks`, the same for every caller (L-4.2-19): telemetry's and the services'; null with neither.
    private Asks? CurrentAsks()
    {
        var telemetry = _telemetry?.Asks();
        var (required, proposed) = ServicesAsked();
        return required.Count == 0 && proposed.Count == 0
            ? telemetry
            : new Asks { Telemetry = telemetry?.Telemetry, Services = new ServicesAsks { Required = required, Proposed = proposed } };
    }
}
