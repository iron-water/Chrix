// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Tasks.Inputs;

namespace Chrix.Tasks.Inputs.Tests;

internal static class SelectionTests
{
    static (string Name, Func<Task> Body) Case(string name, Action body) =>
        (name, () => { body(); return Task.CompletedTask; });

    public static IEnumerable<(string Name, Func<Task> Body)> Cases()
    {
        yield return Case("selection.all-and-none", AllAndNone);
        yield return Case("selection.prefix-and-globs", PrefixAndGlobs);
        yield return Case("selection.exclude-wins", ExcludeWins);
        yield return Case("selection.invalid-patterns-rejected", InvalidPatternsRejected);
        yield return Case("selection.describe-deterministic", DescribeDeterministic);
    }

    static void AllAndNone()
    {
        Check.True(InputSelection.All.IsAll, "all");
        Check.True(InputSelection.All.AllowsFile("any/path.txt"), "all allows files");
        Check.True(InputSelection.All.AllowsDirectory("any"), "all allows directories");
        Check.False(InputSelection.None.AllowsFile("any/path.txt"), "none denies files");
        Check.False(InputSelection.None.AllowsDirectory("any"), "none denies directories");
        Check.Equal("all", InputSelection.All.Describe(), "all label");
        Check.Equal("none", InputSelection.None.Describe(), "none label");
    }

    static void PrefixAndGlobs()
    {
        var src = InputSelection.Only(["src"]);
        Check.True(src.AllowsFile("src/a.cs"), "literal path selects the path");
        Check.True(src.AllowsFile("src/sub/b.cs"), "literal path selects descendants");
        Check.False(src.AllowsFile("src2/a.cs"), "prefix boundary is respected");
        Check.False(src.AllowsFile("lib/a.cs"), "unrelated path excluded");
        Check.True(src.AllowsDirectory("src"), "directory allowed");
        Check.True(src.AllowsDirectory("src/sub"), "nested directory allowed");

        var direct = InputSelection.Only(["src/*.cs"]);
        Check.True(direct.AllowsFile("src/a.cs"), "single star matches one segment");
        Check.False(direct.AllowsFile("src/sub/b.cs"), "single star does not cross '/'");
        Check.False(direct.AllowsFile("lib/a.cs"), "path outside pattern");

        var logs = InputSelection.Only(["**/*.log"]);
        Check.True(logs.AllowsFile("a.log"), "** matches zero directories");
        Check.True(logs.AllowsFile("x/y/z.log"), "** matches nested directories");
        Check.False(logs.AllowsFile("x/y/z.txt"), "extension still matters");

        var subtree = InputSelection.Only(["src/*"]);
        Check.True(subtree.AllowsFile("src/a.cs"), "matched file");
        Check.True(subtree.AllowsFile("src/sub/b.cs"), "matched directory selects its subtree");
        Check.False(subtree.AllowsFile("lib/sub/b.cs"), "unmatched directory stays out");

        var trailing = InputSelection.Only(["spec/"]);
        Check.True(trailing.AllowsFile("spec/a.md"), "trailing slash selects subtree");
        Check.True(trailing.AllowsFile("spec/x/y.md"), "trailing slash deep subtree");
        Check.False(trailing.AllowsFile("spec2/a.md"), "trailing slash boundary");

        var wildcard = InputSelection.Only(["src/*/main.cs"]);
        Check.True(wildcard.AllowsFile("src/app/main.cs"), "single-segment wildcard directory");
        Check.False(wildcard.AllowsFile("src/app/sub/main.cs"), "single-segment wildcard stays shallow");
    }

    static void ExcludeWins()
    {
        var selection = InputSelection.Only(["**"], exclude: ["**/*.tmp", "src/gen/**", "secrets"]);
        Check.True(selection.AllowsFile("src/app.cs"), "included normal file");
        Check.False(selection.AllowsFile("src/app.tmp"), "excluded extension");
        Check.False(selection.AllowsFile("a.tmp"), "excluded at root");
        Check.False(selection.AllowsFile("src/gen/out.cs"), "excluded subtree");
        Check.False(selection.AllowsFile("secrets/key.txt"), "excluded literal subtree");
        Check.False(selection.AllowsDirectory("src/gen"), "excluded directory itself");
        Check.False(selection.AllowsDirectory("secrets"), "excluded literal directory");
        Check.True(selection.AllowsDirectory("src"), "sibling directory still allowed");
        Check.False(selection.IsExcluded("src/app.cs"), "not excluded");
        Check.True(selection.IsExcluded("src/gen/out.cs"), "IsExcluded sees ancestors");
    }

    static void InvalidPatternsRejected()
    {
        foreach (string pattern in new[] { "../x", "/abs", "", "a/../b", "C:\\x", "a//b", "a:b" })
        {
            var error = Check.Throws<InputPathException>(() => InputSelection.Only([pattern]), $"pattern '{pattern}' must be rejected");
            Check.Equal(InputErrorCodes.SelectionInvalidPattern, error.Code, $"pattern '{pattern}' code");
        }
    }

    static void DescribeDeterministic()
    {
        var selection = InputSelection.Only(["b", "a"], ["y", "x"]);
        Check.Equal("include=[a,b];exclude=[x,y]", selection.Describe(), "label sorts patterns");
        Check.Equal(selection.Describe(), InputSelection.Only(["a", "b"], ["x", "y"]).Describe(), "order-independent label");
    }
}
