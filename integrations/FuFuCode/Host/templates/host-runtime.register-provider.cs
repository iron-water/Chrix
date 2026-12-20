            // [chrix-host] opt-in（FUFUCODE_CHRIX=1）：把 chrix 工作区 provider 注册进宿主服务表；未开启时不注册、不改默认行为。
            await Chrix.FuFuCode.Host.ChrixHostIntegration.RegisterWorkspaceProviderAsync(extensions.Services, layout.Root, cancellationToken).ConfigureAwait(false);
