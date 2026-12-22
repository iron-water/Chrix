// SPDX-License-Identifier: GPL-2.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.Sdk.Tests;

/// <summary>
/// SDK contract cases. The same suite runs against the Python fake server (fake:all target) and,
/// with <c>--pipe</c>, against a real chrixd control pipe. Tests whose method needs a capability
/// the real server does not declare are skipped with an explicit reason.
/// </summary>
internal static class ContractTests
{
    public static IEnumerable<TestCase> All()
    {
        TestCase Case(string name, Func<TestContext, Task> body, bool fakeOnly = false) => new()
        {
            Name = name,
            Group = "contract",
            Targets = fakeOnly ? ["fake"] : ["all"],
            Body = body,
        };

        yield return Case("connect_and_capabilities", ConnectAndCapabilities);
        yield return Case("machine_lifecycle_and_instance_id", MachineLifecycleAndInstanceId);
        yield return Case("expected_id_guard", ExpectedIdGuard);
        yield return Case("rpc_errors_and_connection_health", RpcErrorsAndConnectionHealth);
        yield return Case("params_serialization_forms", ParamsSerializationForms);
        yield return Case("exec_run_with_streams", ExecRunWithStreams);
        yield return Case("exec_large_binary_roundtrip", ExecLargeBinaryRoundtrip);
        yield return Case("stream_direction_and_single_use", StreamDirectionAndSingleUse);
        yield return Case("fs_write_read_roundtrip", FsWriteReadRoundtrip);
        yield return Case("exec_spawn_wait_signal", ExecSpawnWaitSignal);
        yield return Case("concurrent_calls", ConcurrentCalls);
        yield return Case("cancellation_local_preserves_connection", CancellationLocalPreservesConnection);
        yield return Case("exec_cancel_cross_connection", ExecCancelCrossConnection);
        yield return Case("events_subscribe_notification_and_query", EventsSubscribeNotificationAndQuery);
        yield return Case("pipe_env_resolution_end_to_end", PipeEnvResolutionEndToEnd, fakeOnly: true);
    }

    // ---------------------------------------------------------------- cases

    private static async Task ConnectAndCapabilities(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var caps = client.Capabilities;
        var vocabulary = ctx.Spec.CapabilityVocabulary;

        Assert.Equal(ctx.PipeName, client.PipeName, "client exposes the resolved pipe name");
        Assert.True(caps.Count == caps.Distinct().Count(), "capabilities must be unique");
        foreach (var capability in caps)
        {
            Assert.True(vocabulary.Contains(capability), $"server declared unknown capability '{capability}'");
            Assert.True(client.Supports(capability), $"Supports({capability}) must be true");
            foreach (var requirement in ctx.Spec.CapabilityRequires[capability])
            {
                Assert.True(caps.Contains(requirement), $"capability '{capability}' requires '{requirement}' to be declared too");
            }
        }

        if (ctx.Mode == "fake")
        {
            var expected = new HashSet<string>(vocabulary);
            Assert.True(expected.SetEquals(caps),
                $"fake --capabilities all must declare the openrpc vocabulary; missing=[{string.Join(",", expected.Except(caps))}] extra=[{string.Join(",", caps.Except(expected))}]");
        }

        if (caps.Count < vocabulary.Count)
        {
            var missing = vocabulary.First(c => !caps.Contains(c));
            Assert.False(client.Supports(missing), $"Supports({missing}) must be false");
            var error = Assert.Throws<ChrixRpcException>(() => client.RequireCapability(missing), $"RequireCapability({missing})");
            Assert.Equal(-32003, error.Code, "RequireCapability must throw -32003");
        }

        var again = await client.CallAsync("initialize", new { major = 1 }).ConfigureAwait(false);
        Assert.Equal(1, again.GetProperty("major").GetInt32(), "repeated initialize major");
        Assert.True(Helpers.ReadCapabilities(again).SetEquals(caps), "repeated initialize must return the same capabilities");
        Assert.False(client.Capabilities is HashSet<string>, "Capabilities must not expose a mutable HashSet");
    }

    private static async Task MachineLifecycleAndInstanceId(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = ctx.NewName("life");

        var created = await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
        Assert.Equal(name, created.GetProperty("name").GetString(), "machine.create name");
        Assert.Equal("stopped", created.GetProperty("state").GetString(), "new machine is stopped");
        Assert.Equal("amd64", created.GetProperty("arch").GetString(), "omitted arch defaults to amd64");
        // The v1 contract fixes only arch=amd64 and live=false; CPU, RAM and image are server
        // policy ("以应答中的有效配置为准"), so assert shape and bounds, not fake-only defaults.
        Assert.True(created.GetProperty("cpus").GetInt32() >= 1, "cpus must be >= 1");
        Assert.True(created.GetProperty("ramMiB").GetInt32() >= 1, "ramMiB must be >= 1");
        Assert.True(created.GetProperty("image").GetString() is { Length: > 0 }, "image must be a non-empty catalog identifier");
        Assert.False(created.GetProperty("live").GetBoolean(), "omitted live defaults to false");
        var instanceId = Helpers.AssertInstanceId(created);

        var listed = await client.CallAsync("machine.list").ConfigureAwait(false);
        Assert.True(listed.GetProperty("machines").EnumerateArray().Any(m => m.GetProperty("name").GetString() == name),
            "machine.list contains the created machine");

        var got = await client.CallAsync("machine.get", new { name }).ConfigureAwait(false);
        Assert.Equal(instanceId, got.GetProperty("instanceId").GetString(), "machine.get returns the same instanceId");

        // Explicit topology values are echoed back by the server instead of being replaced by defaults.
        var explicitName = ctx.NewName("lifeex");
        var explicitMachine = await client.CallAsync("machine.create", new { name = explicitName, cpus = 2, ramMiB = 1024 })
            .ConfigureAwait(false);
        Assert.Equal(2, explicitMachine.GetProperty("cpus").GetInt32(), "explicit cpus is echoed back");
        Assert.Equal(1024, explicitMachine.GetProperty("ramMiB").GetInt32(), "explicit ramMiB is echoed back");
        Assert.False(explicitMachine.GetProperty("live").GetBoolean(), "omitted live stays false with explicit topology");
        await client.CallAsync("machine.delete", new { name = explicitName }).ConfigureAwait(false);

        var configured = await client.CallAsync("machine.configure", new { name, cpus = 4 }).ConfigureAwait(false);
        Assert.Equal(4, configured.GetProperty("cpus").GetInt32(), "machine.configure updates cpus");
        Assert.Equal(instanceId, configured.GetProperty("instanceId").GetString(), "configure keeps the instanceId");

        var started = await client.CallAsync("machine.start", new { name }).ConfigureAwait(false);
        Assert.Equal("running", started.GetProperty("state").GetString(), "machine.start state");
        Assert.Equal(instanceId, started.GetProperty("instanceId").GetString(), "start keeps the instanceId");

        var stopped = await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        Assert.Equal("stopped", stopped.GetProperty("state").GetString(), "machine.stop state");
        Assert.Equal(instanceId, stopped.GetProperty("instanceId").GetString(), "stop keeps the instanceId");

        var deleted = await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
        Assert.True(deleted.GetProperty("deleted").GetBoolean(), "machine.delete returns deleted=true");

        var gone = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.get", new { name }),
            "machine.get after delete").ConfigureAwait(false);
        Assert.Equal(-32004, gone.Code, "deleted machine must be -32004");
        ctx.Spec.AssertDeclaredError("machine.get", gone.Code);

        var recreated = await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
        var newInstanceId = Helpers.AssertInstanceId(recreated);
        Assert.True(newInstanceId != instanceId, "delete + recreate must assign a new instanceId");
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task ExpectedIdGuard(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = ctx.NewName("exp");
        var created = await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
        var instanceId = Helpers.AssertInstanceId(created);

        var matched = await client.CallAsync("machine.get", new { name, expectedId = instanceId }).ConfigureAwait(false);
        Assert.Equal(instanceId, matched.GetProperty("instanceId").GetString(), "matching expectedId passes");

        var stale = new string('0', 31) + "1";
        var mismatch = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.get", new { name, expectedId = stale }),
            "stale expectedId").ConfigureAwait(false);
        Assert.Equal(-32005, mismatch.Code, "stale expectedId must be -32005");
        ctx.Spec.AssertDeclaredError("machine.get", mismatch.Code);

        var missing = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.get", new { name = "zz-no-such-" + ctx.NewName("x"), expectedId = instanceId }),
            "unknown machine with expectedId").ConfigureAwait(false);
        Assert.Equal(-32004, missing.Code, "unknown machine must be -32004 even with expectedId");

        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task RpcErrorsAndConnectionHealth(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);

        var unknownMethod = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("no.such.method", new { }),
            "unknown method").ConfigureAwait(false);
        Assert.Equal(-32601, unknownMethod.Code, "unknown method must be -32601");

        var invalidParams = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.create", new { name = "BAD NAME" }),
            "invalid params").ConfigureAwait(false);
        Assert.Equal(-32602, invalidParams.Code, "invalid params must be -32602");
        ctx.Spec.AssertDeclaredError("machine.create", invalidParams.Code);

        var name = ctx.NewName("dup");
        await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
        var conflict = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.create", new { name }),
            "duplicate machine").ConfigureAwait(false);
        Assert.Equal(-32005, conflict.Code, "duplicate machine must be -32005");
        ctx.Spec.AssertDeclaredError("machine.create", conflict.Code);
        Assert.True(conflict.Message.Length > 0, "error message must be non-empty");

        var listed = await client.CallAsync("machine.list").ConfigureAwait(false);
        Assert.True(listed.GetProperty("machines").ValueKind == JsonValueKind.Array, "connection healthy after RPC errors");
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task ParamsSerializationForms(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = ctx.NewName("ser");

        var created = await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
        Assert.Equal(name, created.GetProperty("name").GetString(), "anonymous object params");

        var viaDictionary = await client.CallAsync("machine.list", new Dictionary<string, object?>()).ConfigureAwait(false);
        Assert.True(viaDictionary.GetProperty("machines").ValueKind == JsonValueKind.Array, "dictionary params");

        var omitted = await client.CallAsync("machine.list").ConfigureAwait(false);
        Assert.True(omitted.GetProperty("machines").ValueKind == JsonValueKind.Array, "null params omit the params member");

        using (var document = JsonDocument.Parse($"{{\"name\":\"{name}\"}}"))
        {
            var got = await client.CallAsync("machine.get", document.RootElement).ConfigureAwait(false);
            Assert.Equal(name, got.GetProperty("name").GetString(), "JsonElement params");
        }

        var undefinedElement = await client.CallAsync("machine.list", default(JsonElement)).ConfigureAwait(false);
        Assert.True(undefinedElement.GetProperty("machines").ValueKind == JsonValueKind.Array, "default(JsonElement) omits params");

        // null-valued optional members are omitted instead of being sent as JSON null
        var gotWithNull = await client.CallAsync("machine.get", new { name, cwd = (string?)null }).ConfigureAwait(false);
        Assert.Equal(name, gotWithNull.GetProperty("name").GetString(), "null optional members must be omitted");

        await Assert.ThrowsAsync<ArgumentException>(() => client.CallAsync("machine.list", "nope"), "string params").ConfigureAwait(false);
        await Assert.ThrowsAsync<ArgumentException>(() => client.CallAsync("machine.list", new[] { 1, 2, 3 }), "array params").ConfigureAwait(false);
        using (var arrayDocument = JsonDocument.Parse("[1,2,3]"))
        {
            await Assert.ThrowsAsync<ArgumentException>(
                () => client.CallAsync("machine.list", arrayDocument.RootElement),
                "JsonElement array params").ConfigureAwait(false);
        }

        await Assert.ThrowsAsync<ArgumentException>(() => client.CallAsync(""), "empty method name").ConfigureAwait(false);

        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task ExecRunWithStreams(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = await Helpers.CreateStartedMachineAsync(ctx, client, "exec").ConfigureAwait(false);

        var (result, stdout) = await RunExecWithStdoutAsync(client, name, ["/bin/echo", "hello", "world"]).ConfigureAwait(false);
        Assert.Equal(0, result.GetProperty("exit").GetInt32(), "echo exit code");
        Assert.Equal("hello world\n", Encoding.UTF8.GetString(stdout), "echo stdout through the download stream");

        Assert.Equal(0, (await client.CallAsync("exec.run", new { name, argv = new[] { "/bin/true" } }).ConfigureAwait(false)).GetProperty("exit").GetInt32(), "true exit");
        Assert.Equal(1, (await client.CallAsync("exec.run", new { name, argv = new[] { "/bin/false" } }).ConfigureAwait(false)).GetProperty("exit").GetInt32(), "false exit");
        Assert.Equal(7, (await client.CallAsync("exec.run", new { name, argv = new[] { "/bin/sh", "-c", "exit 7" } }).ConfigureAwait(false)).GetProperty("exit").GetInt32(), "sh exit 7");

        var (_, cwdOut) = await RunExecWithStdoutAsync(client, name, ["/bin/sh", "-c", "pwd"], cwd: "/tmp").ConfigureAwait(false);
        Assert.Equal("/tmp\n", Encoding.UTF8.GetString(cwdOut), "exec cwd is honored");

        var (outId, outStream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        var (errId, errStream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var outTask = Helpers.ReadAllAsync(outStream);
            var errTask = Helpers.ReadAllAsync(errStream);
            var mixed = await client.CallAsync("exec.run", new
            {
                name,
                argv = new[] { "/bin/sh", "-c", "printf out; printf err >&2" },
                stdout = outId,
                stderr = errId,
            }).ConfigureAwait(false);
            Assert.Equal(0, mixed.GetProperty("exit").GetInt32(), "mixed stdout/stderr exit");
            Assert.Equal("out", Encoding.UTF8.GetString(await outTask.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false)), "stdout stream content");
            Assert.Equal("err", Encoding.UTF8.GetString(await errTask.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false)), "stderr stream content");
        }
        finally
        {
            await outStream.DisposeAsync().ConfigureAwait(false);
            await errStream.DisposeAsync().ConfigureAwait(false);
        }

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task ExecLargeBinaryRoundtrip(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = await Helpers.CreateStartedMachineAsync(ctx, client, "big").ConfigureAwait(false);
        var payload = RandomNumberGenerator.GetBytes(1 << 20);

        var (inputId, input) = await client.OpenStreamAsync("upload").ConfigureAwait(false);
        var (outputId, output) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var readTask = Helpers.ReadAllAsync(output);
            var writeTask = Task.Run(async () =>
            {
                await input.WriteAsync(payload).ConfigureAwait(false);
                await input.DisposeAsync().ConfigureAwait(false);
            });
            var result = await client.CallAsync("exec.run", new
            {
                name,
                argv = new[] { "/bin/cat" },
                stdin = inputId,
                stdout = outputId,
            }).ConfigureAwait(false);
            await writeTask.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            var echoed = await readTask.WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            Assert.Equal(0, result.GetProperty("exit").GetInt32(), "cat exit");
            Assert.SequenceEqual(payload, echoed, "1 MiB binary roundtrip through upload → cat → download");
        }
        finally
        {
            await input.DisposeAsync().ConfigureAwait(false);
            await output.DisposeAsync().ConfigureAwait(false);
        }

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task StreamDirectionAndSingleUse(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = await Helpers.CreateStartedMachineAsync(ctx, client, "str").ConfigureAwait(false);

        var (uploadId, upload) = await client.OpenStreamAsync("upload").ConfigureAwait(false);
        Assert.True(upload.CanWrite && !upload.CanRead, "upload stream is write-only");
        await Assert.ThrowsAsync<NotSupportedException>(
            () => upload.ReadAsync(new byte[1]).AsTask(),
            "reading an upload stream").ConfigureAwait(false);

        var (downloadId, download) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        Assert.True(download.CanRead && !download.CanWrite, "download stream is read-only");
        await Assert.ThrowsAsync<NotSupportedException>(
            () => download.WriteAsync(new byte[1]).AsTask(),
            "writing a download stream").ConfigureAwait(false);

        var wrongDirection = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("exec.run", new { name, argv = new[] { "/bin/true" }, stdout = uploadId }),
            "upload stream used as stdout").ConfigureAwait(false);
        Assert.Equal(-32602, wrongDirection.Code, "wrong stream direction must be -32602");
        await upload.DisposeAsync().ConfigureAwait(false);

        var duplicate = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("exec.run", new { name, argv = new[] { "/bin/true" }, stdout = downloadId, stderr = downloadId }),
            "the same streamId referenced twice").ConfigureAwait(false);
        Assert.Equal(-32005, duplicate.Code, "duplicate stream reference must be -32005");

        var claimed = await client.CallAsync("exec.run", new { name, argv = new[] { "/bin/true" }, stdout = downloadId }).ConfigureAwait(false);
        Assert.Equal(0, claimed.GetProperty("exit").GetInt32(), "the download stream still claims cleanly after rejected references");
        await download.DisposeAsync().ConfigureAwait(false);

        var reused = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("exec.run", new { name, argv = new[] { "/bin/true" }, stdout = downloadId }),
            "reusing a claimed stream").ConfigureAwait(false);
        Assert.Equal(-32004, reused.Code, "a claimed stream is single-use (-32004)");

        var closeClaimed = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("stream.close", new { streamId = downloadId }),
            "stream.close on a claimed stream").ConfigureAwait(false);
        Assert.Equal(-32004, closeClaimed.Code, "claimed stream is no longer known to stream.close");

        var closeUnknown = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("stream.close", new { streamId = "st-does-not-exist" }),
            "stream.close on an unknown id").ConfigureAwait(false);
        Assert.Equal(-32004, closeUnknown.Code, "unknown stream must be -32004");

        await Assert.ThrowsAsync<ArgumentException>(
            () => client.OpenStreamAsync("sideways"),
            "invalid direction").ConfigureAwait(false);

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task FsWriteReadRoundtrip(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        ctx.RequireCapability(client, "guestFs");
        var name = await Helpers.CreateStartedMachineAsync(ctx, client, "fs").ConfigureAwait(false);

        var payload = Encoding.UTF8.GetBytes("hello guest fs " + new string('x', 100));
        var (writeId, writeStream) = await client.OpenStreamAsync("upload").ConfigureAwait(false);
        await writeStream.WriteAsync(payload).ConfigureAwait(false);
        await writeStream.DisposeAsync().ConfigureAwait(false);
        var written = await client.CallAsync("fs.write", new { name, path = "/tmp/sdk.txt", streamId = writeId, expectedBytes = payload.Length }).ConfigureAwait(false);
        Assert.Equal(payload.Length, written.GetProperty("bytesWritten").GetInt32(), "fs.write bytesWritten");

        var stat = await client.CallAsync("fs.stat", new { name, path = "/tmp/sdk.txt" }).ConfigureAwait(false);
        Assert.Equal("file", stat.GetProperty("kind").GetString(), "fs.stat kind");
        Assert.Equal(payload.Length, stat.GetProperty("sizeBytes").GetInt32(), "fs.stat sizeBytes");

        var (readId, readStream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var readTask = Helpers.ReadAllAsync(readStream);
            var read = await client.CallAsync("fs.read", new { name, path = "/tmp/sdk.txt", streamId = readId }).ConfigureAwait(false);
            var content = await readTask.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            Assert.Equal(payload.Length, read.GetProperty("bytesRead").GetInt32(), "fs.read bytesRead");
            Assert.SequenceEqual(payload, content, "fs.read returns the written bytes");
        }
        finally
        {
            await readStream.DisposeAsync().ConfigureAwait(false);
        }

        var (windowId, windowStream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var windowTask = Helpers.ReadAllAsync(windowStream);
            var window = await client.CallAsync("fs.read", new { name, path = "/tmp/sdk.txt", streamId = windowId, offsetBytes = 6, lengthBytes = 5 }).ConfigureAwait(false);
            var windowBytes = await windowTask.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            Assert.Equal(5, window.GetProperty("bytesRead").GetInt32(), "fs.read window bytesRead");
            Assert.Equal("guest", Encoding.UTF8.GetString(windowBytes), "fs.read offset/length window");
        }
        finally
        {
            await windowStream.DisposeAsync().ConfigureAwait(false);
        }

        var (badId, badStream) = await client.OpenStreamAsync("upload").ConfigureAwait(false);
        await badStream.WriteAsync(new byte[] { 1, 2, 3 }).ConfigureAwait(false);
        await badStream.DisposeAsync().ConfigureAwait(false);
        var mismatch = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("fs.write", new { name, path = "/tmp/never.txt", streamId = badId, expectedBytes = 99 }),
            "expectedBytes mismatch").ConfigureAwait(false);
        Assert.Equal(-32005, mismatch.Code, "expectedBytes mismatch must be -32005");
        var notPublished = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("fs.stat", new { name, path = "/tmp/never.txt" }),
            "file must not be published on expectedBytes mismatch").ConfigureAwait(false);
        Assert.Equal(-32004, notPublished.Code, "unpublished file must be -32004");

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task ExecSpawnWaitSignal(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        ctx.RequireCapability(client, "execAsync");
        var name = await Helpers.CreateStartedMachineAsync(ctx, client, "spawn").ConfigureAwait(false);

        var spawned = await client.CallAsync("exec.spawn", new { name, argv = new[] { "/bin/sleep", "30" } }).ConfigureAwait(false);
        var executionId = spawned.GetProperty("executionId").GetString()!;

        var timedOut = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("exec.wait", new { name, executionId, timeoutMs = 150 }),
            "exec.wait with a short timeout while running").ConfigureAwait(false);
        Assert.Equal(-32005, timedOut.Code, "an elapsed wait must be -32005");

        var signalled = await client.CallAsync("exec.signal", new { name, executionId, signal = 9 }).ConfigureAwait(false);
        Assert.True(signalled.GetProperty("sent").GetBoolean(), "exec.signal returns sent=true");

        var done = await client.CallAsync("exec.wait", new { name, executionId, timeoutMs = 5000 }).ConfigureAwait(false);
        Assert.Equal(137, done.GetProperty("exit").GetInt32(), "SIGKILL must be 128+9=137");

        var again = await client.CallAsync("exec.wait", new { name, executionId }).ConfigureAwait(false);
        Assert.Equal(137, again.GetProperty("exit").GetInt32(), "wait after completion returns the retained exit");

        var cancelAfter = await client.CallAsync("exec.cancel", new { name, executionId }).ConfigureAwait(false);
        Assert.False(cancelAfter.GetProperty("cancelled").GetBoolean(), "cancel after completion must be cancelled=false");

        var unknown = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("exec.cancel", new { name, executionId = "zz-no-such-exec" }),
            "cancel unknown executionId").ConfigureAwait(false);
        Assert.Equal(-32004, unknown.Code, "unknown executionId must be -32004");

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    // 16-way machine.list runs concurrently on the real daemon (~20 ms each). The 5 concurrent
    // machine.create calls are also sent concurrently, but the daemon serializes mutations behind
    // its registry gate and each create hashes + copies + fsyncs the 1 GiB overlay template
    // (~3.3-4.5 s on real hardware), so the create phase takes ~17-25 s. These timeouts only cap a
    // hang; concurrency and assertions are unchanged.
    private static readonly TimeSpan ConcurrentListTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan ConcurrentCreateTimeout = TimeSpan.FromSeconds(120);

    private static async Task ConcurrentCalls(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);

        var listings = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => client.CallAsync("machine.list")))
            .WaitAsync(ConcurrentListTimeout).ConfigureAwait(false);
        foreach (var listing in listings)
        {
            Assert.True(listing.GetProperty("machines").ValueKind == JsonValueKind.Array, "concurrent machine.list results");
        }

        var names = Enumerable.Range(0, 5).Select(i => ctx.NewName("cc" + i)).ToArray();
        var created = await Task.WhenAll(names.Select(n => client.CallAsync("machine.create", new { name = n })))
            .WaitAsync(ConcurrentCreateTimeout).ConfigureAwait(false);
        for (int i = 0; i < names.Length; i++)
        {
            Assert.Equal(names[i], created[i].GetProperty("name").GetString(), "concurrent machine.create names");
            Helpers.AssertInstanceId(created[i]);
        }

        var listed = await client.CallAsync("machine.list").ConfigureAwait(false);
        var listedNames = listed.GetProperty("machines").EnumerateArray().Select(m => m.GetProperty("name").GetString()).ToHashSet();
        foreach (var n in names)
        {
            Assert.True(listedNames.Contains(n), $"concurrently created machine '{n}' must be listed");
            await client.CallAsync("machine.delete", new { name = n }).ConfigureAwait(false);
        }
    }

    private static async Task CancellationLocalPreservesConnection(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = await Helpers.CreateStartedMachineAsync(ctx, client, "cancel").ConfigureAwait(false);
        var executionId = "sdk-cancel-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3));

        using var cts = new CancellationTokenSource();
        var call = client.CallAsync(
            "exec.run",
            new { name, argv = new[] { "/bin/sleep", "30" }, timeoutMs = 1200, executionId },
            cts.Token);
        cts.CancelAfter(100);
        await Assert.ThrowsAsync<OperationCanceledException>(
            () => call,
            "cancelling the token must cancel the waiting call").ConfigureAwait(false);

        // The server keeps processing the abandoned exec.run (fake is sequential per connection);
        // its late response must be dropped while later calls still work on the same connection.
        var listed = await client.CallAsync("machine.list").WaitAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
        Assert.True(listed.GetProperty("machines").ValueKind == JsonValueKind.Array, "call after a cancelled call");
        var again = await client.CallAsync("machine.list").ConfigureAwait(false);
        Assert.True(again.GetProperty("machines").ValueKind == JsonValueKind.Array, "second call after the abandoned response");

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task ExecCancelCrossConnection(TestContext ctx)
    {
        await using var runner = await ctx.ConnectAsync().ConfigureAwait(false);
        await using var controller = await ctx.ConnectAsync().ConfigureAwait(false);
        var name = await Helpers.CreateStartedMachineAsync(ctx, runner, "xcan").ConfigureAwait(false);
        var executionId = "sdk-xcan-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3));

        var runTask = runner.CallAsync("exec.run", new { name, argv = new[] { "/bin/sleep", "30" }, executionId });
        bool? cancelled = null;
        var deadline = DateTime.UtcNow.AddSeconds(8);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                var response = await controller.CallAsync("exec.cancel", new { name, executionId }).ConfigureAwait(false);
                cancelled = response.GetProperty("cancelled").GetBoolean();
                break;
            }
            catch (ChrixRpcException ex) when (ex.Code == -32004)
            {
                await Task.Delay(20).ConfigureAwait(false);
            }
        }

        Assert.True(cancelled == true, "exec.cancel on a second connection must observe the running execution");
        var result = await runTask.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        var exit = result.GetProperty("exit").GetInt32();
        Assert.True(exit > 128 && exit <= 255, $"cancelled execution must exit 128+signal, got {exit}");

        var afterCompletion = await controller.CallAsync("exec.cancel", new { name, executionId }).ConfigureAwait(false);
        Assert.False(afterCompletion.GetProperty("cancelled").GetBoolean(), "cancel after completion must be cancelled=false");
        var unknown = await Assert.ThrowsAsync<ChrixRpcException>(
            () => controller.CallAsync("exec.cancel", new { name, executionId = "zz-no-such-exec" }),
            "cancel unknown executionId").ConfigureAwait(false);
        Assert.Equal(-32004, unknown.Code, "unknown executionId must be -32004");

        await runner.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await runner.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task EventsSubscribeNotificationAndQuery(TestContext ctx)
    {
        await using var client = await ctx.ConnectAsync().ConfigureAwait(false);
        ctx.RequireCapability(client, "events");
        var name = ctx.NewName("evt");
        await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);

        var subscription = await client.CallAsync("events.subscribe", new { name }).ConfigureAwait(false);
        var subscriptionId = subscription.GetProperty("subscriptionId").GetString()!;
        Assert.True(Helpers.IsLowerHexString(subscriptionId, 32), $"subscriptionId must be 32 hex characters, got '{subscriptionId}'");
        var head = subscription.GetProperty("head");
        Assert.Equal(JsonValueKind.String, head.GetProperty("seq").ValueKind, "cursor.seq is a decimal string");

        var received = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Notification += (method, parameters) =>
        {
            if (method == "events.item"
                && parameters.TryGetProperty("subscriptionId", out var id)
                && id.GetString() == subscriptionId)
            {
                received.TrySetResult(parameters);
            }
        };

        await client.CallAsync("machine.start", new { name }).ConfigureAwait(false);
        var notification = await received.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        var item = notification.GetProperty("item");
        Assert.Equal("machine.started", item.GetProperty("kind").GetString(), "first notification after subscribe is machine.started");
        Assert.Equal(name, item.GetProperty("name").GetString(), "event item name");
        Assert.Equal(JsonValueKind.String, item.GetProperty("cursor").GetProperty("seq").ValueKind, "item cursor.seq is a decimal string");

        var query = await client.CallAsync("events.query", new { name, limit = 10 }).ConfigureAwait(false);
        Assert.True(query.GetProperty("items").GetArrayLength() >= 1, "events.query returns at least the started event");
        Assert.True(query.GetProperty("next").TryGetProperty("seq", out _), "events.query next cursor");
        Assert.True(query.GetProperty("hasMore").ValueKind is JsonValueKind.True or JsonValueKind.False, "events.query hasMore is a boolean");

        var unsubscribed = await client.CallAsync("events.unsubscribe", new { subscriptionId }).ConfigureAwait(false);
        Assert.Equal(JsonValueKind.Object, unsubscribed.ValueKind, "events.unsubscribe result is an object");
        Assert.Equal(0, unsubscribed.EnumerateObject().Count(), "events.unsubscribe returns {}");

        var again = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("events.unsubscribe", new { subscriptionId }),
            "unsubscribing twice").ConfigureAwait(false);
        Assert.Equal(-32004, again.Code, "unknown subscription must be -32004");

        await client.CallAsync("machine.stop", new { name }).ConfigureAwait(false);
        await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
    }

    private static async Task PipeEnvResolutionEndToEnd(TestContext ctx)
    {
        var savedPipe = Environment.GetEnvironmentVariable("CHRIX_PIPE");
        var savedHome = Environment.GetEnvironmentVariable("CHRIX_HOME");
        var home = Path.Combine(Path.GetTempPath(), "chrix-sdk-home-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4)));
        Directory.CreateDirectory(home);
        try
        {
            var baseName = $"chrix-sdktest-env-{Environment.ProcessId}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3))}";
            Environment.SetEnvironmentVariable("CHRIX_PIPE", baseName);
            Environment.SetEnvironmentVariable("CHRIX_HOME", null);
            await using (var fake = await FakeServer.StartAsync(ctx.RepoRoot, "none", pipeOverride: baseName).ConfigureAwait(false))
            {
                await using var client = await MachineClient.ConnectAsync().ConfigureAwait(false);
                Assert.Equal(baseName, client.PipeName, "ConnectAsync(null) must resolve CHRIX_PIPE");
                var listed = await client.CallAsync("machine.list").ConfigureAwait(false);
                Assert.True(listed.GetProperty("machines").ValueKind == JsonValueKind.Array, "machine.list via the CHRIX_PIPE-resolved pipe");
            }

            // CHRIX_PIPE is explicit isolation and stays verbatim even when CHRIX_HOME is set.
            Environment.SetEnvironmentVariable("CHRIX_HOME", home);
            Assert.Equal(baseName, MachineClient.ResolvePipeName(), "CHRIX_PIPE wins verbatim over CHRIX_HOME");

            // Without CHRIX_PIPE the default chrix-<SID> gets the CHRIX_HOME suffix.
            Environment.SetEnvironmentVariable("CHRIX_PIPE", null);
            if (!OperatingSystem.IsWindows())
            {
                throw new SkipException("default pipe names use the Windows user SID");
            }

            string sid;
            using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
            {
                sid = identity.User!.Value;
            }

            var suffix = Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(home).TrimEnd('\\', '/').ToUpperInvariant())))[..16];
            var suffixed = $"chrix-{sid}-{suffix}";
            Assert.Equal(suffixed, MachineClient.ResolvePipeName(), "default pipe + CHRIX_HOME resolution");

            await using (var fake = await FakeServer.StartAsync(ctx.RepoRoot, "none", pipeOverride: suffixed).ConfigureAwait(false))
            {
                await using var client = await MachineClient.ConnectAsync().ConfigureAwait(false);
                Assert.Equal(suffixed, client.PipeName, "ConnectAsync(null) must resolve the CHRIX_HOME-suffixed default pipe");
                var name = ctx.NewName("env");
                var created = await client.CallAsync("machine.create", new { name }).ConfigureAwait(false);
                Assert.Equal(name, created.GetProperty("name").GetString(), "machine.create via the suffixed pipe");
                await client.CallAsync("machine.delete", new { name }).ConfigureAwait(false);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("CHRIX_PIPE", savedPipe);
            Environment.SetEnvironmentVariable("CHRIX_HOME", savedHome);
            try
            {
                Directory.Delete(home, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    // ---------------------------------------------------------------- helpers

    private static async Task<(JsonElement Result, byte[] Stdout)> RunExecWithStdoutAsync(
        MachineClient client, string name, string[] argv, string? cwd = null)
    {
        var (streamId, stream) = await client.OpenStreamAsync("download").ConfigureAwait(false);
        try
        {
            var readTask = Helpers.ReadAllAsync(stream);
            var parameters = new Dictionary<string, object?> { ["name"] = name, ["argv"] = argv, ["stdout"] = streamId };
            if (cwd is not null)
            {
                parameters["cwd"] = cwd;
            }

            var result = await client.CallAsync("exec.run", parameters).ConfigureAwait(false);
            var stdout = await readTask.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
            return (result, stdout);
        }
        finally
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }
}
