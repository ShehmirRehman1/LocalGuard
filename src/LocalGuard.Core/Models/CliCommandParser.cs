namespace LocalGuard.Core.Models;

public enum CliMode
{
    Gui = 0,
    Help = 1,
    HeadlessScan = 2,
    Update = 3
}

public sealed class CliInvocation
{
    public CliMode Mode { get; set; } = CliMode.Gui;
    public bool DryRun { get; set; }
    public bool Yes { get; set; }

    /// <summary>Started by the schedule and not by a person, so it may be put off until a better moment.</summary>
    public bool Unattended { get; set; }
    public bool Online { get; set; }
    public bool Notify { get; set; }

    /// <summary>Opened by LocalGuard's own installer after an update.</summary>
    public bool IsAfterUpdate { get; set; }
    public bool Cleanup { get; set; }
    public MaintenanceProfile Profile { get; set; } = MaintenanceProfile.Balanced;
    public List<string> OnlySources { get; set; } = [];
    public string? ParseError { get; set; }
}

public static class CliCommandParser
{
    public static CliInvocation Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);

        var inv = new CliInvocation();
        if (args.Count == 0) return inv;

        var profileExplicit = false;
        var hasHeadlessUpdateDefault = false;

        var i = 0;
        while (i < args.Count)
        {
            var arg = args[i].Trim();
            i++;
            if (arg.Equals("--help", StringComparison.OrdinalIgnoreCase) ||
                arg.Equals("-h", StringComparison.OrdinalIgnoreCase))
            {
                inv.Mode = CliMode.Help;
                return inv;
            }

            if (arg.Equals("--headless-scan", StringComparison.OrdinalIgnoreCase))
            {
                inv.Mode = CliMode.HeadlessScan;
                continue;
            }

            if (arg.Equals("update", StringComparison.OrdinalIgnoreCase) ||
                arg.Equals("--headless-update", StringComparison.OrdinalIgnoreCase))
            {
                inv.Mode = CliMode.Update;
                inv.Online = true;
                if (arg.Equals("--headless-update", StringComparison.OrdinalIgnoreCase))
                {
                    inv.Yes = true;
                    inv.Unattended = true;
                    hasHeadlessUpdateDefault = true;
                }
                continue;
            }

            if (arg.Equals("--dry-run", StringComparison.OrdinalIgnoreCase)) inv.DryRun = true;
            else if (arg.Equals("--yes", StringComparison.OrdinalIgnoreCase) || arg.Equals("-y", StringComparison.OrdinalIgnoreCase)) inv.Yes = true;
            else if (arg.Equals("--online", StringComparison.OrdinalIgnoreCase)) inv.Online = true;
            else if (arg.Equals("--notify", StringComparison.OrdinalIgnoreCase)) inv.Notify = true;
            else if (arg.Equals("--updated", StringComparison.OrdinalIgnoreCase)) inv.IsAfterUpdate = true;
            else if (arg.Equals("--cleanup", StringComparison.OrdinalIgnoreCase)) inv.Cleanup = true;
            else if (arg.Equals("--profile", StringComparison.OrdinalIgnoreCase))
            {
                if (i >= args.Count)
                {
                    inv.ParseError = "Missing value for '--profile'.";
                    return inv;
                }

                var rawVal = args[i].Trim();
                i++;
                if (rawVal.StartsWith('-') ||
                    int.TryParse(rawVal, out _) ||
                    !Enum.TryParse<MaintenanceProfile>(rawVal, ignoreCase: true, out var prof) ||
                    !Enum.IsDefined(prof))
                {
                    inv.ParseError = $"Invalid maintenance profile '{rawVal}'.";
                    return inv;
                }

                inv.Profile = prof;
                profileExplicit = true;
            }
            else if (arg.Equals("--only", StringComparison.OrdinalIgnoreCase))
            {
                if (i >= args.Count)
                {
                    inv.ParseError = "Missing value for '--only'.";
                    return inv;
                }

                var rawOnly = args[i].Trim();
                i++;
                if (rawOnly.StartsWith('-'))
                {
                    inv.ParseError = $"Invalid value '{rawOnly}' for '--only'.";
                    return inv;
                }

                var split = rawOnly.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (split.Length == 0)
                {
                    inv.ParseError = "At least one ecosystem source is required after '--only'.";
                    return inv;
                }
                inv.OnlySources.AddRange(split);
            }
            else
            {
                inv.ParseError = $"Unknown CLI argument '{arg}'.";
                return inv;
            }
        }

        if (hasHeadlessUpdateDefault && !profileExplicit)
        {
            inv.Profile = MaintenanceProfile.Conservative;
        }

        // Explicit --dry-run overrides --headless-update implicit --yes
        if (inv.DryRun)
        {
            inv.Yes = false;
        }

        // Default to dry-run if `update` is run without `--yes` so safety-first never mutates unexpectedly
        if (inv.Mode == CliMode.Update && !inv.Yes)
        {
            inv.DryRun = true;
        }

        return inv;
    }
}
