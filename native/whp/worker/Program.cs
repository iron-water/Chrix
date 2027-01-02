// SPDX-License-Identifier: GPL-2.0-or-later
using Chrix.Product;

try { return TaskEndpoint.Run(args is ["task", ..] ? args[1..] : args); }
catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or FormatException)
{
    Console.Error.WriteLine("chrix-tasks: " + error.GetType().Name);
    return 2;
}
