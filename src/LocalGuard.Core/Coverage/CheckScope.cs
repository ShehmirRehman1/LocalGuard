namespace LocalGuard.Core.Coverage;

/// <summary>Collects what one running check found out about itself.</summary>
public sealed class CheckScope(string id)
{
    private readonly Lock _lock = new();
    private readonly List<string> _errors = [];
    private (CheckOutcome Outcome, string Reason)? _verdict;
    private string _firstFailure = string.Empty;
    private bool _isRecovered;
    private int? _items;
    private string _limit = string.Empty;

    public string Id { get; } = id;

    /// <summary>True once something went wrong while this check ran.</summary>
    public bool HasFailures
    {
        get
        {
            lock (_lock) return _errors.Count > 0;
        }
    }

    /// <summary>How many things were read. Zero is a real answer: it means the list was read and is empty.</summary>
    public void Found(int count)
    {
        lock (_lock) _items = (_items ?? 0) + count;
    }

    public void NotApplicable(string reason) => Decide(CheckOutcome.NotApplicable, reason);
    public void Skipped(string reason) => Decide(CheckOutcome.Skipped, reason);
    public void CouldNotCheck(string reason) => Decide(CheckOutcome.CouldNotCheck, reason);
    public void Partly(string reason) => Decide(CheckOutcome.Partial, reason);

    /// <summary>Another way of reading gave the full answer, so earlier errors do not count against the check.</summary>
    public void Recovered()
    {
        lock (_lock) _isRecovered = true;
    }

    /// <summary>Something the check leaves out by design, for this PC.</summary>
    public void Limit(string text)
    {
        lock (_lock) _limit = text;
    }

    /// <summary>Called for every logged error while this check runs.</summary>
    public void NoteFailure(string message, Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        lock (_lock)
        {
            if (_errors.Count < 20) _errors.Add($"{message}: {exception.Message.Trim()}");
            else if (_errors.Count == 20) _errors.Add("More errors followed. The log has all of them.");
            if (_firstFailure.Length == 0) _firstFailure = Explain(message, exception);
        }
    }

    public void Complete(CheckRecord record, bool isJudged)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            record.Items = _items;
            record.Errors = [.. _errors];
            if (_limit.Length > 0) record.Limit = _limit;
            (record.Outcome, record.Reason) = _verdict ?? (_firstFailure.Length > 0 && !_isRecovered
                ? (_items is > 0 ? CheckOutcome.Partial : CheckOutcome.CouldNotCheck, _firstFailure)
                : (isJudged ? CheckOutcome.Ok : CheckOutcome.InfoOnly, string.Empty));
        }
    }

    private void Decide(CheckOutcome outcome, string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        lock (_lock) _verdict = (outcome, reason);
    }

    private static string Explain(string message, Exception ex) =>
        ex is System.Security.SecurityException
            ? "Windows refused access to a part of this. The errors of this check name each place."
            : ex is UnauthorizedAccessException || ex.Message.Contains("denied", StringComparison.OrdinalIgnoreCase)
            ? "Windows shows this only to an administrator."
            : ex is TimeoutException or OperationCanceledException
                ? "It took too long to answer."
                : $"{message} ({ex.Message.Trim().TrimEnd('.')}).";
}
