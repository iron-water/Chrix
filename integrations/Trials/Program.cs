// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Trials;

public static class Program
{
    public static Task<int> Main(string[] args) => TeamCli.RunAsync(args, Console.Out, Console.Error);
}
