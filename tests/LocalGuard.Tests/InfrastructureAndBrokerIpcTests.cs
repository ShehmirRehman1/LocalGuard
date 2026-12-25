using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using LocalGuard.Broker;
using LocalGuard.Core.Concurrency;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class InfrastructureAndBrokerIpcTests
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    [Fact]
    public void LocalGuardDb_Initialize_ReplacesCorruptDbAndRecoversCleanly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-db-recover-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var dbPath = Path.Combine(tempDir, "localguard.db");

        try
        {
            // Simulate truncated/corrupted SQLite file after power loss
            File.WriteAllBytes(dbPath, Encoding.UTF8.GetBytes("NOT A VALID SQLITE DATABASE HEADER -- CORRUPT PAYLOAD"));
            File.WriteAllBytes(dbPath + "-wal", [0xDE, 0xAD, 0xBE, 0xEF]);

            var db = new LocalGuardDb(dbPath);
            db.Initialize();

            Assert.False(string.IsNullOrWhiteSpace(db.LastRecoveryWarning));
            Assert.Empty(Directory.GetFiles(tempDir, "*.bak"));
            Assert.False(File.Exists(dbPath + "-wal"));

            var snapshot = new DeviceScanSnapshot
            {
                MachineName = "RECOVER-TEST",
                OverallStatus = HealthStatus.Healthy
            };
            db.SaveSnapshot(snapshot);
            var loaded = db.GetLatestSnapshot();
            Assert.NotNull(loaded);
            Assert.Equal("RECOVER-TEST", loaded!.MachineName);

            var events = db.GetRecentAuditEvents(10);
            Assert.Contains(events, e => e.Action == "RecoverCorruptDatabase" && e.Result == "Recovered");
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { /* Cleanup */ }
        }
    }

    [Fact]
    public void LocalGuardProcessLocks_EnforcesMutualExclusionAcrossThreadsAndReleasesCleanly()
    {
        var lockName = $"LocalGuard.Test.Lock.{Guid.NewGuid():N}";

        using var first = LocalGuardProcessLocks.TryAcquire(lockName, TimeSpan.Zero);
        Assert.NotNull(first);

        static bool TryAcquireOnDedicatedThread(string name)
        {
            var acquired = false;
            var worker = new Thread(() =>
            {
                using var handle = LocalGuardProcessLocks.TryAcquire(name, TimeSpan.Zero);
                acquired = handle is not null;
            })
            {
                IsBackground = true
            };
            worker.Start();
            worker.Join();
            return acquired;
        }

        Assert.False(TryAcquireOnDedicatedThread(lockName));

        first!.Dispose();

        Assert.True(TryAcquireOnDedicatedThread(lockName));
    }

    /// <summary>A task may begin on one thread and end on another. Another LocalGuard that waits must then get its turn.</summary>
    [Fact]
    public void ALock_IsFreeAgain_WhenAnotherThreadEndsTheTask()
    {
        var name = $"LocalGuard.Test.Lock.{Guid.NewGuid():N}";
        using var otherProgram = new Mutex(initiallyOwned: false, OperatingSystem.IsWindows() ? $@"Local\{name}" : name);
        var held = LocalGuardProcessLocks.TryAcquire(name, TimeSpan.Zero);
        Assert.NotNull(held);
        Assert.False(OnAThread(() => otherProgram.WaitOne(TimeSpan.Zero)));

        OnAThread(() => { held.Dispose(); return true; });

        Assert.True(OnAThread(() =>
        {
            if (!otherProgram.WaitOne(TimeSpan.Zero)) return false;
            otherProgram.ReleaseMutex();
            return true;
        }));

        static bool OnAThread(Func<bool> work)
        {
            var result = false;
            var thread = new Thread(() => result = work()) { IsBackground = true };
            thread.Start();
            thread.Join();
            return result;
        }
    }

    [Fact]
    public async Task BrokerSubprocess_RejectsInvalidArgsTraversalAndUnprivilegedRequests()
    {
        var brokerDll = Path.Combine(AppContext.BaseDirectory, "LocalGuard.Broker.dll");
        Assert.True(File.Exists(brokerDll), $"Expected LocalGuard.Broker.dll at {brokerDll}");

        // 1. Invalid CLI options -> exit 1
        var badCli = await RunBrokerDllAsync(["--unknown-flag", "abc"]);
        Assert.Equal(1, badCli.ExitCode);

        // 2. Traversal outside LocalGuard\ipc -> exit 1
        var outsidePath = Path.Combine(Path.GetTempPath(), $"localguard-batch-res-{Guid.NewGuid():N}.json");
        var pipe = $"LocalGuard.Broker.{Guid.NewGuid():N}";
        var traversal = await RunBrokerDllAsync(["--batch-request", outsidePath, "--pipe", pipe, "--result", outsidePath]);
        Assert.Equal(1, traversal.ExitCode);

        // 3. Valid IPC file in private LocalGuard\ipc directory
        var ipcDir = GetPrivateIpcDirectory();
        Directory.CreateDirectory(ipcDir);
        var id = Guid.NewGuid().ToString("N");
        var batchReqPath = Path.Combine(ipcDir, $"localguard-batch-{id}.json");
        var batchResPath = Path.Combine(ipcDir, $"localguard-batch-res-{id}.json");

        try
        {
            if (!BrokerProgramHelpers.IsProcessElevated())
            {
                await File.WriteAllTextAsync(batchReqPath, JsonSerializer.Serialize(new BrokerBatchRequest
                {
                    Steps = [new BrokerBatchStep { Action = BrokerActionId.DismCheckHealth, Reason = "Subprocess test" }]
                }, JsonOptions), TestContext.Current.CancellationToken);

                var unpriv = await RunBrokerDllAsync(["--batch-request", batchReqPath, "--pipe", pipe, "--result", batchResPath]);
                Assert.Equal(5, unpriv.ExitCode);
                Assert.True(File.Exists(batchResPath));
                var res = JsonSerializer.Deserialize<BrokerBatchResult>(await File.ReadAllTextAsync(batchResPath, TestContext.Current.CancellationToken), JsonOptions);
                Assert.NotNull(res);
                Assert.False(res!.Succeeded);
                Assert.Equal(5, Assert.Single(res.StepResults).ExitCode);
            }

            // Missing/invalid pipe rejected even before elevation or during batch validation
            await File.WriteAllTextAsync(batchReqPath, "{corrupt-json", TestContext.Current.CancellationToken);
            var invalidPipe = await RunBrokerDllAsync(["--batch-request", batchReqPath, "--pipe", "not-a-valid-pipe", "--result", batchResPath]);
            Assert.Equal(4, invalidPipe.ExitCode);
            Assert.False(File.Exists(batchReqPath));
        }
        finally
        {
            foreach (var f in new[] { batchReqPath, batchResPath })
            {
                try { if (File.Exists(f)) File.Delete(f); } catch { /* Cleanup */ }
            }
        }
    }

    [Fact]
    public async Task BrokerClient_RealTwoProcessNamedPipe_AuthenticatesValidChildAndRejectsRoguePidAndWrongToken()
    {
        var pwshExe = ResolvePowerShellExecutable();
        if (pwshExe is null) return;

        static string NewPipeName()
        {
            var gid = Guid.NewGuid().ToString("N");
            return OperatingSystem.IsMacOS() ? $"lgb.{gid[..16]}" : $"LocalGuard.Broker.{gid}";
        }

        var pipeName = NewPipeName();
        var validToken = "real-two-proc-token-" + Guid.NewGuid().ToString("N");

        // 1. Happy path across two real OS processes with redaction & Win32 PID verification
        using (var pipeServer = BrokerClient.CreateRestrictedPipeServer(pipeName))
        {
            var script = """
                $ErrorActionPreference = 'Stop'
                $client = [System.IO.Pipes.NamedPipeClientStream]::new('.', $env:LG_TEST_PIPE, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
                $client.Connect(5000)
                try {
                    $writer = [System.IO.StreamWriter]::new($client, [System.Text.UTF8Encoding]::new($false), 1024, $true)
                    $writer.WriteLine('{"eventType":"Auth","message":"' + $env:LG_TEST_TOKEN + '"}')
                    $writer.WriteLine('{"eventType":"OutputLine","stepId":"s1","message":"https://alice:topsecret@corp.local:8443/feed"}')
                    $writer.Flush()
                } finally {
                    $client.Dispose()
                }
                """;
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

            using var child = StartEncodedPowerShell(pwshExe, encoded, pipeName, validToken);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await pipeServer.WaitForConnectionAsync(cts.Token);

            Assert.True(BrokerClient.VerifyPipePeerMatchesProcess(pipeServer, child));

            var events = new List<BrokerStreamEvent>();
            var ok = await BrokerClient.AuthenticateAndReadStreamAsync(pipeServer, validToken, e => events.Add(e), cts.Token);
            await child.WaitForExitAsync(cts.Token);

            Assert.True(ok);
            Assert.Single(events);
            Assert.DoesNotContain("topsecret", events[0].Message);
            Assert.Contains("***:***", events[0].Message);
        }

        // 2. Rogue PID rejection on Windows: another process connects instead of the expected process
        if (OperatingSystem.IsWindows())
        {
            var roguePipe = NewPipeName();
            using var pipeServer = BrokerClient.CreateRestrictedPipeServer(roguePipe);

            var expectedScript = Convert.ToBase64String(Encoding.Unicode.GetBytes("Start-Sleep -Milliseconds 1500"));
            var rogueScript = Convert.ToBase64String(Encoding.Unicode.GetBytes("""
                $c = [System.IO.Pipes.NamedPipeClientStream]::new('.', $env:LG_TEST_PIPE, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
                $c.Connect(5000)
                Start-Sleep -Milliseconds 600
                $c.Dispose()
                """));

            using var expectedProc = StartEncodedPowerShell(pwshExe, expectedScript, roguePipe, validToken);
            using var rogueProc = StartEncodedPowerShell(pwshExe, rogueScript, roguePipe, validToken);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

            await pipeServer.WaitForConnectionAsync(cts.Token);
            Assert.False(BrokerClient.VerifyPipePeerMatchesProcess(pipeServer, expectedProc));
            Assert.True(BrokerClient.VerifyPipePeerMatchesProcess(pipeServer, rogueProc));

            try { if (!expectedProc.HasExited) expectedProc.Kill(); } catch { /* Cleanup */ }
            await rogueProc.WaitForExitAsync(cts.Token);
        }

        // 3. Wrong token rejected across two real OS processes
        var badTokenPipe = NewPipeName();
        using (var pipeServer = BrokerClient.CreateRestrictedPipeServer(badTokenPipe))
        {
            var badScript = Convert.ToBase64String(Encoding.Unicode.GetBytes("""
                $c = [System.IO.Pipes.NamedPipeClientStream]::new('.', $env:LG_TEST_PIPE, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None)
                $c.Connect(5000)
                try {
                    $w = [System.IO.StreamWriter]::new($c, [System.Text.UTF8Encoding]::new($false), 1024, $true)
                    $w.WriteLine('{"eventType":"Auth","message":"attacker-wrong-token"}')
                    $w.WriteLine('{"eventType":"OutputLine","stepId":"s1","message":"should-never-deliver"}')
                    $w.Flush()
                } finally {
                    $c.Dispose()
                }
                """));

            using var attackerProc = StartEncodedPowerShell(pwshExe, badScript, badTokenPipe, "attacker-wrong-token");
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

            await pipeServer.WaitForConnectionAsync(cts.Token);
            var events = new List<BrokerStreamEvent>();
            var ok = await BrokerClient.AuthenticateAndReadStreamAsync(pipeServer, validToken, e => events.Add(e), cts.Token);
            await attackerProc.WaitForExitAsync(cts.Token);

            Assert.False(ok);
            Assert.Empty(events);
        }
    }

    private static async Task<ProcessRunResult> RunBrokerDllAsync(string[] brokerArgs)
    {
        var brokerDll = Path.Combine(AppContext.BaseDirectory, "LocalGuard.Broker.dll");
        return await ProcessRunner.RunAsync("dotnet", [brokerDll, .. brokerArgs], 15_000, CancellationToken.None);
    }

    private static string GetPrivateIpcDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }
        return Path.Combine(localAppData, "LocalGuard", "ipc");
    }

    private static string? ResolvePowerShellExecutable()
    {
        var pwsh = ProcessRunner.ResolveExecutable("pwsh");
        if (pwsh is not null) return pwsh;
        if (OperatingSystem.IsWindows())
        {
            var winPs = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            if (File.Exists(winPs)) return winPs;
        }
        return null;
    }

    private static Process StartEncodedPowerShell(string exe, string encodedCommand, string pipeName, string token)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(encodedCommand);
        psi.Environment["LG_TEST_PIPE"] = pipeName;
        psi.Environment["LG_TEST_TOKEN"] = token;
        return Process.Start(psi) ?? throw new InvalidOperationException("Failed starting test PowerShell child process.");
    }
}
