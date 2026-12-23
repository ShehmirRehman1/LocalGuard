namespace LocalGuard.Core.Models;

public enum ExtensionOrigin
{
    Unknown = 0,

    /// <summary>From the add-on store of the browser, which checks and updates it.</summary>
    Store = 1,

    /// <summary>Added by a program on this PC.</summary>
    OtherProgram = 2,

    /// <summary>Loaded from a folder in developer mode.</summary>
    Folder = 3,

    /// <summary>Required by a rule of a company or a program with administrator permission.</summary>
    Policy = 4,

    Website = 5
}

/// <summary>An extension of one browser profile. Parts of the browser itself are not listed.</summary>
public sealed class BrowserExtension
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Browser { get; set; } = string.Empty;

    /// <summary>The folder name of the profile, never the name of the person.</summary>
    public string Profile { get; set; } = string.Empty;
    public ExtensionOrigin Origin { get; set; }

    /// <summary>Null when the browser's settings do not say it clearly.</summary>
    public bool? IsOn { get; set; }

    /// <summary>The far-reaching things it may do now, in plain words. Harmless ones are left out.</summary>
    public List<string> Abilities { get; set; } = [];

    public bool IsOutsideStore => Origin is ExtensionOrigin.OtherProgram or ExtensionOrigin.Folder or ExtensionOrigin.Website;

    public string DescribeOrigin() => Origin switch
    {
        ExtensionOrigin.Store => "from the browser's store",
        ExtensionOrigin.OtherProgram => "added by a program on this PC",
        ExtensionOrigin.Folder => "loaded from a folder",
        ExtensionOrigin.Policy => "required by a rule on this PC",
        ExtensionOrigin.Website => "from a website",
        _ => "origin not known"
    };

    public string DescribeState() => IsOn switch { true => "on", false => "off", null => "on or off not known" };
}
