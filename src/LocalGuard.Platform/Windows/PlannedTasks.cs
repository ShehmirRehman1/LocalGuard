using System.Text;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Windows;

/// <param name="FromWindows">How many tasks in Windows' own folder are not listed, because nothing foreign is in them.</param>
/// <param name="Unreadable">Lines of the answer that make no sense.</param>
internal sealed record TaskList(List<ScheduledTaskEntry> Tasks, int FromWindows, int Unreadable);

/// <summary>What Windows starts at a set time or event.</summary>
internal static class PlannedTasks
{
    private const string OwnFolder = @"\Microsoft\Windows\";
    private const int Columns = 9; // PC, name, next run, state, logon mode, last run, last result, author, program

    public static async Task<List<ScheduledTaskEntry>> ReadAsync(Func<string, (bool? IsSigned, string? Publisher)> verify, CheckScope check, CancellationToken ct)
    {
        var answer = await ProcessRunner.RunAsync("schtasks.exe", ["/query", "/fo", "CSV", "/v"], 60_000, ct).ConfigureAwait(false);
        if (!answer.Started || answer.ExitCode != 0 || string.IsNullOrWhiteSpace(answer.StdOut))
        {
            check.CouldNotCheck($"The Windows task list could not be read ({ProcessRunner.Describe(answer)}).");
            return [];
        }

        var list = Parse(answer.StdOut, Environment.SystemDirectory, verify);
        check.Found(list.Tasks.Count);
        check.Limit($@"{list.FromWindows} tasks in Windows' own folder (\Microsoft\Windows) are counted but not listed, because their program comes from Microsoft or is a part of Windows without a file.");
        if (list.Unreadable > 0) check.Partly($"{Words.Count(list.Unreadable, "line")} of the Windows task list could not be read.");
        return list.Tasks;
    }

    internal static TaskList Parse(string csv, string systemFolder, Func<string, (bool? IsSigned, string? Publisher)> verify)
    {
        var tasks = new List<ScheduledTaskEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var fromWindows = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var known = new Dictionary<string, (bool? IsSigned, string? Publisher)>(StringComparer.OrdinalIgnoreCase); // many tasks start the same program
        var unreadable = 0;
        var lines = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToList();
        foreach (var line in lines.Skip(1).Where(l => l != lines[0])) // the titles come again for every folder
        {
            var cells = ReadCells(line);
            if (cells.Count < Columns)
            {
                unreadable++;
                continue;
            }

            var (path, action) = (cells[1], cells[8]);
            if (path.Length == 0 || !seen.Add($"{path}|{action}")) continue; // a task can start several programs, and comes again for every time it starts
            if (!known.TryGetValue(action, out var signature)) known[action] = signature = StartCommand.Verify(action, systemFolder, verify);
            var (isSigned, publisher) = signature;
            if (path.StartsWith(OwnFolder, StringComparison.OrdinalIgnoreCase) && (isSigned is null || (isSigned == true && StartupPlaces.IsMicrosoftName(publisher))))
            {
                fromWindows.Add(path);
                continue;
            }

            var program = StartCommand.Program(action, systemFolder);
            tasks.Add(new ScheduledTaskEntry
            {
                TaskName = Path.GetFileName(path.TrimEnd('\\')),
                Path = path,
                NextRun = cells[2],
                State = cells[3],
                Author = cells[7],
                Action = action,
                ResolvedTargetPath = File.Exists(program) ? program : null,
                IsAuthenticodeSigned = isSigned,
                Publisher = publisher
            });
        }

        return new TaskList(tasks, fromWindows.Count, unreadable);
    }

    private static List<string> ReadCells(string line)
    {
        var cells = new List<string>();
        var cell = new StringBuilder();
        var isQuoted = false;
        var at = 0;
        while (at < line.Length)
        {
            var sign = line[at++];
            if (sign == '"' && isQuoted && at < line.Length && line[at] == '"') cell.Append(line[at++]); // two quotes stand for one
            else if (sign == '"') isQuoted = !isQuoted;
            else if (sign == ',' && !isQuoted)
            {
                cells.Add(cell.ToString());
                cell.Clear();
            }
            else cell.Append(sign);
        }

        cells.Add(cell.ToString());
        return cells;
    }
}
