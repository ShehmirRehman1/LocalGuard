using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using LocalGuard.App.ViewModels;
using LocalGuard.App.Views;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The question before every change, as a person sees and answers it.</summary>
[Collection(nameof(OpensTheApp))]
public sealed class QuestionSheetTests
{
    private static Question Harmless => Question.For(BrokerActionId.EnableFirewallAllProfiles, null, "x");

    private static Question Deleting => new()
    {
        Title = "Empty the Recycle Bin?", Target = "3 things, 2 GB", WhatChanges = "Deletes everything in it for good, on all drives.", Stays = "Everything outside the Recycle Bin.",
        Permission = "No permission needed.", Undo = "Cannot be undone.", Verb = "Empty", IsDestructive = true
    };

    [Fact]
    public Task TheSheet_ShowsEverythingAPersonNeeds() => WholeWindowTests.Opened((window, env, settle) =>
    {
        foreach (var (question, name) in new[] { (Harmless, "q-permission"), (Deleting, "q-delete"), (Question.For(BrokerActionId.ProtectionTurnOn, "folder-protection", "x"), "q-protection") })
        {
            _ = env.Main.Ask!(question);
            settle();
            WholeWindowTests.Picture(window, name);
            var texts = WholeWindowTests.Seen<TextBlock>(window).Select(t => t.Text).ToList();
            Assert.All(new[] { question.Title, question.WhatChanges, question.Stays, question.Undo, question.Permission }, t => Assert.Contains(t, texts));
            Assert.Equal(["Cancel", question.Verb], WholeWindowTests.Seen<Button>(window).Where(b => b.IsEffectivelyEnabled).Select(b => b.Content));
        }
    });

    [Fact]
    public Task WhatAQuestionIsAbout_IsAListWithOneLineForEachThing() => WholeWindowTests.Opened((window, env, settle) =>
    {
        _ = env.Main.Ask!(Harmless with { Lists = [new QuestionList("Open right now", [new TodoThing("Notes", "1.0 → 1.1"), new TodoThing("Player", string.Empty)])] });
        settle();
        WholeWindowTests.Picture(window, "q-list");
        var texts = WholeWindowTests.Seen<TextBlock>(window).Select(t => t.Text).ToList();
        Assert.All(new[] { "Open right now", "Notes", "1.0 → 1.1", "Player" }, t => Assert.Contains(t, texts));
    });

    [Fact]
    public Task Enter_SaysYes_ButNeverDeletes() => WholeWindowTests.Opened((window, env, settle) =>
    {
        Assert.True(AnswerWith(Harmless, Key.Enter, PhysicalKey.Enter));
        Assert.False(AnswerWith(Deleting, Key.Enter, PhysicalKey.Enter));
        Assert.False(AnswerWith(Harmless, Key.Escape, PhysicalKey.Escape));

        bool AnswerWith(Question question, Key key, PhysicalKey physical)
        {
            var answer = env.Main.Ask!(question);
            settle();
            window.KeyPress(key, RawInputModifiers.None, physical, null);
            window.KeyRelease(key, RawInputModifiers.None, physical, null);
            settle();
            Assert.True(answer.IsCompleted);
            return answer.Result;
        }
    });

    [Fact]
    public Task ASecondQuestion_AndAClosedWindow_AreANo() => WholeWindowTests.Opened((window, env, settle) =>
    {
        var first = env.Main.Ask!(Harmless);
        settle();
        var second = env.Main.Ask!(Deleting);
        settle();
        Assert.True(first.IsCompleted && !first.Result);
        Assert.False(second.IsCompleted);

        window.Close();
        settle();
        Assert.True(second.IsCompleted && !second.Result);
    });
}
