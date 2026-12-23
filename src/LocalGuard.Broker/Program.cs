using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using LocalGuard.Broker;
using LocalGuard.Core.Models;

var jsonOptions = new JsonSerializerOptions
{
    WriteIndented = true,
    PropertyNamingPolicy = JsonNamingPolicy.CamelCase
};

var lineJsonOptions = new JsonSerializerOptions
{
    WriteIndented = false,
    PropertyNamingPolicy = JsonNamingPolicy.CamelCase
};

var parsed = BrokerProgramHelpers.ParseCliArgs(args);
if (parsed.ParseError is not null)
{
    await Console.Error.WriteLineAsync($"Usage error: {parsed.ParseError}").ConfigureAwait(false);
    await Console.Error.WriteLineAsync("Usage: LocalGuard.Broker --request <request.json> --result <result.json>").ConfigureAwait(false);
    return 1;
}

if (parsed.IsBatchMode)
{
    var (resOk, canonicalResPath, resErr) = BrokerProgramHelpers.ValidateIpcFilePath(parsed.ResultPath, "localguard-batch-res-", mustExist: false);
    if (!resOk || canonicalResPath is null)
    {
        await Console.Error.WriteLineAsync($"Rejected batch result path: {resErr}").ConfigureAwait(false);
        return 1;
    }

    return await RunBatchModeAsync(parsed.BatchRequestPath!, parsed.PipeName, canonicalResPath, jsonOptions, lineJsonOptions).ConfigureAwait(false);
}

var (singleReqOk, canonicalReqPath, singleReqErr) = BrokerProgramHelpers.ValidateIpcFilePath(parsed.RequestPath, "localguard-req-", mustExist: true);
var (singleResOk, canonicalSingleResPath, singleResErr) = BrokerProgramHelpers.ValidateIpcFilePath(parsed.ResultPath, "localguard-res-", mustExist: false);
if (!singleReqOk || canonicalReqPath is null || !singleResOk || canonicalSingleResPath is null)
{
    await Console.Error.WriteLineAsync($"Usage/path validation failed: {singleReqErr ?? singleResErr}").ConfigureAwait(false);
    return 1;
}

if (!BrokerProgramHelpers.IsProcessElevated())
{
    var denied = new BrokerResult
    {
        Succeeded = false,
        ExitCode = 5,
        Summary = "LocalGuard.Broker must be launched with Administrator / root privileges.",
        RedactedOutput = "Elevation required."
    };
    BrokerProgramHelpers.SafeWriteResultJson(canonicalSingleResPath, JsonSerializer.Serialize(denied, jsonOptions));
    return denied.ExitCode;
}

BrokerResult singleResult;
try
{
    var reqJson = await File.ReadAllTextAsync(canonicalReqPath).ConfigureAwait(false);
    var request = JsonSerializer.Deserialize<BrokerRequest>(reqJson, jsonOptions);
    singleResult = request is null
        ? new BrokerResult { Succeeded = false, ExitCode = 2, Summary = "Request JSON could not be parsed." }
        : await BrokerExecutor.ExecuteAsync(request).ConfigureAwait(false);
}
catch (Exception ex)
{
    singleResult = new BrokerResult { Succeeded = false, ExitCode = 1, Summary = ex.Message, RedactedOutput = ex.Message };
}
finally
{
    BrokerProgramHelpers.SafeDeleteRequestFile(canonicalReqPath);
}

BrokerProgramHelpers.SafeWriteResultJson(canonicalSingleResPath, JsonSerializer.Serialize(singleResult, jsonOptions));
return singleResult.ExitCode;

static async Task<int> RunBatchModeAsync(
    string rawReqFile,
    string? pipe,
    string canonicalResFile,
    JsonSerializerOptions jsonOptions,
    JsonSerializerOptions lineJsonOptions)
{
    var (reqOk, canonicalReqFile, reqErr) = BrokerProgramHelpers.ValidateIpcFilePath(rawReqFile, "localguard-batch-", mustExist: true);
    if (!reqOk || canonicalReqFile is null)
    {
        BrokerProgramHelpers.SafeWriteResultJson(canonicalResFile, JsonSerializer.Serialize(new BrokerBatchResult
        {
            Succeeded = false,
            FailedCount = 1,
            StepResults = [new BrokerStepResult { Summary = reqErr ?? "Invalid batch request path.", ExitCode = 1 }]
        }, jsonOptions));
        return 1;
    }

    if (!BrokerProgramHelpers.IsValidPipeName(pipe))
    {
        BrokerProgramHelpers.SafeDeleteRequestFile(canonicalReqFile);
        BrokerProgramHelpers.SafeWriteResultJson(canonicalResFile, JsonSerializer.Serialize(new BrokerBatchResult
        {
            Succeeded = false,
            FailedCount = 1,
            StepResults = [new BrokerStepResult { Summary = "Batch mode requires a valid LocalGuard.Broker.<32hex> pipe.", ExitCode = 4 }]
        }, jsonOptions));
        return 4;
    }

    if (!BrokerProgramHelpers.IsProcessElevated())
    {
        BrokerProgramHelpers.SafeDeleteRequestFile(canonicalReqFile);
        BrokerProgramHelpers.SafeWriteResultJson(canonicalResFile, JsonSerializer.Serialize(new BrokerBatchResult
        {
            Succeeded = false,
            FailedCount = 1,
            StepResults = [new BrokerStepResult { Summary = "Elevation required for batch execution.", ExitCode = 5 }]
        }, jsonOptions));
        return 5;
    }

    BrokerBatchRequest? batchReq;
    try
    {
        var reqJson = await File.ReadAllTextAsync(canonicalReqFile).ConfigureAwait(false);
        batchReq = JsonSerializer.Deserialize<BrokerBatchRequest>(reqJson, jsonOptions);
    }
    catch (Exception ex)
    {
        BrokerProgramHelpers.SafeWriteResultJson(canonicalResFile, JsonSerializer.Serialize(new BrokerBatchResult
        {
            Succeeded = false,
            FailedCount = 1,
            StepResults = [new BrokerStepResult { Summary = $"Corrupt batch request JSON: {ex.Message}", ExitCode = 2 }]
        }, jsonOptions));
        return 2;
    }
    finally
    {
        // Delete request file immediately so the SessionToken is ephemeral
        BrokerProgramHelpers.SafeDeleteRequestFile(canonicalReqFile);
    }

    if (batchReq is null)
    {
        BrokerProgramHelpers.SafeWriteResultJson(canonicalResFile, JsonSerializer.Serialize(new BrokerBatchResult { Succeeded = false, FailedCount = 1 }, jsonOptions));
        return 2;
    }

    using var cts = new CancellationTokenSource();
    NamedPipeClientStream? pipeClient = null;
    StreamWriter? writer = null;
    var writeLock = new object();

    void EmitEvent(BrokerStreamEvent evt)
    {
        if (writer is null) return;
        try
        {
            var json = JsonSerializer.Serialize(evt, lineJsonOptions);
            lock (writeLock)
            {
                writer.WriteLine(json);
                writer.Flush();
            }
        }
        catch (Exception)
        {
            // Quiet: LocalGuard is gone, so nobody is left to tell. The remaining steps stop and the result file says so.
            try { cts.Cancel(); }
            catch (ObjectDisposedException) { /* Quiet: the work has already ended */ }
        }
    }

    Task? cancelListener = null;
    try
    {
        // Anonymous impersonation prevents server-side token impersonation (CWE-269 / SDL)
        pipeClient = new NamedPipeClientStream(
            ".",
            pipe!,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Anonymous);

        await pipeClient.ConnectAsync(10000).ConfigureAwait(false);
        await using var pipeWriter = new StreamWriter(pipeClient, new UTF8Encoding(false), leaveOpen: true);
        writer = pipeWriter;

        // Authenticate first — fail closed without catching send errors
        var authJson = JsonSerializer.Serialize(new BrokerStreamEvent
        {
            EventType = "Auth",
            Message = batchReq.SessionToken
        }, lineJsonOptions);
        await writer.WriteLineAsync(authJson).ConfigureAwait(false);
        await writer.FlushAsync().ConfigureAwait(false);

        var activePipe = pipeClient;
        cancelListener = Task.Run(async () =>
        {
            using var reader = new StreamReader(activePipe, new UTF8Encoding(false), leaveOpen: true);
            while (!cts.IsCancellationRequested)
            {
                string? line;
                try
                {
                    line = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Quiet: the work has ended, so nothing is left to stop
                    break;
                }
                catch (Exception)
                {
                    // Quiet: a broken connection counts as "stop", which the result reports
                    await cts.CancelAsync().ConfigureAwait(false);
                    break;
                }

                if (line is null)
                {
                    // Client disconnected (EOF) -> abort remaining elevated work
                    await cts.CancelAsync().ConfigureAwait(false);
                    break;
                }

                if (line.Trim().Equals("CANCEL", StringComparison.OrdinalIgnoreCase))
                {
                    await cts.CancelAsync().ConfigureAwait(false);
                    break;
                }
            }
        });

        var batchResult = await BrokerExecutor.ExecuteBatchAsync(batchReq, EmitEvent, cts.Token).ConfigureAwait(false);
        BrokerProgramHelpers.SafeWriteResultJson(canonicalResFile, JsonSerializer.Serialize(batchResult, jsonOptions));
        return batchResult.Succeeded ? 0 : 1;
    }
    catch (Exception ex)
    {
        // Without a connection the steps would run unwatched, so none of them runs
        var reason = $"Not started or not finished, because the connection to LocalGuard failed: {ex.Message}";
        BrokerProgramHelpers.SafeWriteResultJson(canonicalResFile, JsonSerializer.Serialize(new BrokerBatchResult
        {
            Succeeded = false,
            FailedCount = batchReq.Steps.Count,
            StepResults = [.. batchReq.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Action = s.Action, TargetId = s.TargetId, ExitCode = 4, Summary = reason, RedactedOutput = reason })]
        }, jsonOptions));
        return 4;
    }
    finally
    {
        await cts.CancelAsync().ConfigureAwait(false);
        if (cancelListener is not null)
        {
            try { await cancelListener.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch (TimeoutException) { /* Quiet: the program ends right after this */ }
        }
        if (pipeClient is not null)
        {
            try { await pipeClient.DisposeAsync().ConfigureAwait(false); }
            catch (IOException) { /* Quiet: the connection was already gone */ }
        }
    }
}
