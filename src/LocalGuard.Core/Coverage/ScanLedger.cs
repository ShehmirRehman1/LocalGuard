using LocalGuard.Core.Guide;
using System.Diagnostics;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Coverage;

/// <summary>Keeps one record for every check of a scan. A check without a result stays visible as "not run".</summary>
public sealed class ScanLedger
{
    private const string DriveHealth = "hardware.drive-health";

    /// <summary>The checks that Windows answers only to an administrator, so that the answer comes from the last administrator check.</summary>
    private static readonly string[] AdminCheckIds = [DriveHealth, "security.antivirus-exceptions"];

    private readonly Lock _lock = new();
    private readonly Dictionary<string, (ScanCheck Check, CheckRecord Record)> _entries = new(StringComparer.Ordinal);
    private readonly HashSet<string> _started = new(StringComparer.Ordinal);
    private readonly HashSet<string> _finished = new(StringComparer.Ordinal);
    private readonly Dictionary<(string Host, string Purpose), NetworkContact> _contacts = [];

    public ScanLedger(CheckPlatforms platform)
    {
        foreach (var check in ScanCheckCatalog.For(platform)) Expect(check);
    }

    public static CheckPlatforms CurrentPlatform =>
        OperatingSystem.IsWindows() ? CheckPlatforms.Windows : OperatingSystem.IsMacOS() ? CheckPlatforms.MacOS : CheckPlatforms.Linux;

    /// <summary>Told whenever a check starts or ends, on the thread of that check.</summary>
    public Action? Moved { get; init; }

    public ScanProgress Progress()
    {
        lock (_lock) return new ScanProgress([.. _entries.Values.Select(e => new ScanStep(e.Record.Id, e.Record.Title, e.Record.Area, _started.Contains(e.Record.Id) && !_finished.Contains(e.Record.Id), _finished.Contains(e.Record.Id), e.Record.Outcome, e.Record.Items))]);
    }

    internal void Start(string id)
    {
        lock (_lock) _started.Add(id);
        Moved?.Invoke();
    }

    /// <summary>Adds a check that depends on this PC, for example one per package manager.</summary>
    public void Expect(ScanCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        lock (_lock)
        {
            _entries.TryAdd(check.Id, (check, new CheckRecord
            {
                Id = check.Id, Title = check.Title, Area = check.Area, Limit = check.Limit, HowToFix = check.HowToFix, Reason = "This check did not report back. That is a fault in LocalGuard."
            }));
        }
    }

    internal void Finish(CheckScope scope, long durationMs)
    {
        lock (_lock)
        {
            if (!_entries.TryGetValue(scope.Id, out var entry))
            {
                Expect(ScanCheckCatalog.Find(scope.Id) ?? throw new InvalidOperationException($"The check '{scope.Id}' is not in the catalog."));
                entry = _entries[scope.Id];
            }

            scope.Complete(entry.Record, entry.Check.IsJudged);
            entry.Record.DurationMs = durationMs;
            _finished.Add(scope.Id);
        }

        Moved?.Invoke();
    }

    public void NoteContact(string host, string purpose, bool failed)
    {
        lock (_lock)
        {
            if (!_contacts.TryGetValue((host, purpose), out var contact)) _contacts[(host, purpose)] = contact = new NetworkContact { Host = host, Purpose = purpose };
            contact.Requests++;
            if (failed) contact.Failed++;
        }
    }

    /// <summary>Security results carry their own answer, which can also come from an earlier administrator check.</summary>
    public void ApplyResults(IEnumerable<SecurityCheckResult> results)
    {
        ArgumentNullException.ThrowIfNull(results);
        lock (_lock)
        {
            // One check can have several answers, and a good one must not hide that another is missing
            foreach (var answers in results.GroupBy(r => ScanCheckCatalog.ForResult(r.Id)?.Id, StringComparer.Ordinal))
            {
                if (answers.Key is null || !_entries.TryGetValue(answers.Key, out var entry)) continue;
                var missing = answers.Where(r => r.Status == HealthStatus.Unknown).Select(r => string.IsNullOrWhiteSpace(r.PlainSummary) ? "No answer." : r.PlainSummary).Distinct(StringComparer.Ordinal).ToList();
                if (missing.Count > 0) (entry.Record.Outcome, entry.Record.Reason) = (answers.Any(r => r.Status != HealthStatus.Unknown) ? CheckOutcome.Partial : CheckOutcome.CouldNotCheck, string.Join(" ", missing));
                else if (entry.Record.Outcome != CheckOutcome.Partial) (entry.Record.Outcome, entry.Record.Reason) = (CheckOutcome.Ok, string.Empty);
            }
        }
    }

    /// <summary>Drive values and settings that came from the last administrator check, with its date, because they can be older than the scan.</summary>
    public void ApplyAdminAnswers(HardwareInfo hardware)
    {
        ArgumentNullException.ThrowIfNull(hardware);
        if (hardware.PrivilegedProbeTimestampUtc is not { } read) return;
        var note = $"Read by the administrator check on {read.ToLocalTime().ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)}.";
        lock (_lock)
        {
            foreach (var id in AdminCheckIds)
            {
                if (!_entries.TryGetValue(id, out var entry) || (id != DriveHealth && !entry.Record.IsAnswered)) continue;
                if (id == DriveHealth)
                {
                    var drives = hardware.Disks.Where(d => d.IsPhysicalDisk).ToList();
                    if (!entry.Record.IsGap || drives.Count == 0 || drives.Exists(d => d is { WearPercent: null, TemperatureCelsius: null, PowerOnHours: null })) continue;
                    (entry.Record.Outcome, entry.Record.Reason) = (CheckOutcome.Ok, string.Empty);
                }

                entry.Record.Limit = $"{entry.Record.Limit} {note}".Trim();
            }
        }
    }

    public void ApplyFindings(IEnumerable<DiagnosticFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        lock (_lock)
        {
            foreach (var finding in findings.Where(f => f.Severity > FindingSeverity.Info))
            {
                if (ScanCheckCatalog.ForRule(finding.RuleId) is not { } check || !_entries.TryGetValue(check.Id, out var entry)) continue;
                entry.Record.Problems++;
                if (entry.Record.Outcome is CheckOutcome.Ok or CheckOutcome.InfoOnly) entry.Record.Outcome = CheckOutcome.Problem;
            }
        }
    }

    public ScanCoverage ToCoverage()
    {
        lock (_lock)
        {
            return new ScanCoverage
            {
                Checks = [.. _entries.Values.Select(e => e.Record)],
                NetworkContacts = [.. _contacts.Values.OrderBy(c => c.Host, StringComparer.Ordinal)]
            };
        }
    }
}

/// <summary>Runs checks so that each one leaves a record, also when it fails.</summary>
public static class Checks
{
    public static void Run(string id, Action<CheckScope> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        RunAsync(id, scope =>
        {
            body(scope);
            return Task.CompletedTask;
        }).GetAwaiter().GetResult();
    }

    public static T Run<T>(string id, T whenFailed, Func<CheckScope, T> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        var result = whenFailed;
        Run(id, scope => { result = body(scope); });
        return result;
    }

    public static async Task<T> RunAsync<T>(string id, T whenFailed, Func<CheckScope, Task<T>> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        var result = whenFailed;
        await RunAsync(id, async scope => { result = await body(scope).ConfigureAwait(false); }).ConfigureAwait(false);
        return result;
    }

    public static async Task RunAsync(string id, Func<CheckScope, Task> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        var scope = new CheckScope(id);
        var clock = Stopwatch.StartNew();
        RunContext.Current?.Ledger?.Start(id);
        using (RunContext.Enter(scope))
        {
            try
            {
                await body(scope).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || RunContext.Current is { Ledger: not null, Stop.IsCancellationRequested: false })
            {
                RunContext.Log.Error("Checks", $"The check {id} stopped", ex);
            }
        }

        clock.Stop();
        RunContext.Current?.Ledger?.Finish(scope, clock.ElapsedMilliseconds);
        var record = new CheckRecord();
        scope.Complete(record, isJudged: false);
        RunContext.Log.Log(new LogEvent(record.IsGap ? LogLevel.Warn : LogLevel.Info, "check.end", "Checks", record.Reason.Length > 0 ? record.Reason : record.Items is { } items ? $"Read {Words.Count(items, "item")}." : "Done.")
        {
            Check = id, Outcome = record.IsAnswered ? "Answered" : record.Outcome.ToString(), DurationMs = clock.ElapsedMilliseconds
        });
    }
}
