        // [chrix-host] 客体工作区的命令执行 provider 优先：不解析宿主 shell，也不回退本地执行。
        if (CommandProvider is { } resolveCommandProvider && resolveCommandProvider(call, cmd, requestedShell) is { } providedProvider)
            return await RunProvidedCommandAsync(call, providedProvider, cmd, workingDirectory, timeoutSeconds,
                description, escalate, justification, ct).ConfigureAwait(false);
