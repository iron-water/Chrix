// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Chrix.Sdk;

namespace Chrix.Sdk.Tests;

/// <summary>
/// Deterministic framing / protocol security tests driven against an in-process scripted pipe
/// server. Every "protocol violation" case checks three things: the pending call fails with
/// <see cref="ChrixProtocolException"/>, the client closes the control connection (observed by
/// the server reading EOF) and later calls fail with the same terminal protocol error.
/// </summary>
internal static class FramingTests
{
    public static IEnumerable<TestCase> All()
    {
        TestCase Case(string name, Func<TestContext, Task> body) => new()
        {
            Name = name,
            Group = "framing",
            Targets = ["scripted"],
            Body = body,
        };

        yield return Case("framing_split_and_coalesced_frames", SplitAndCoalescedFrames);
        yield return Case("framing_out_of_order_responses_with_notification", OutOfOrderResponsesWithNotification);
        yield return Case("framing_zero_length_frame_closes_connection", _ => ExpectProtocolViolation(
            "zero-length frame", (conn, _) => conn.WriteRawAsync(new byte[4])));
        yield return Case("framing_oversize_length_header_closes_connection", _ => ExpectProtocolViolation(
            "oversize length header",
            async (conn, _) =>
            {
                var header = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(header, 262145);
                await conn.WriteRawAsync(header).ConfigureAwait(false);
            }));
        yield return Case("framing_truncated_header_eof_is_protocol_error", _ => ExpectProtocolViolation(
            "truncated header",
            async (conn, _) =>
            {
                await conn.WriteRawAsync(new byte[] { 0x10, 0x00 }).ConfigureAwait(false);
                conn.CloseServerSide();
            },
            expectClientClose: false));
        yield return Case("framing_truncated_payload_eof_is_protocol_error", _ => ExpectProtocolViolation(
            "truncated payload",
            async (conn, _) =>
            {
                var header = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(header, 10);
                await conn.WriteRawAsync(header).ConfigureAwait(false);
                await conn.WriteRawAsync(new byte[] { 0x7b, 0x22, 0x61 }).ConfigureAwait(false);
                conn.CloseServerSide();
            },
            expectClientClose: false));
        yield return Case("framing_invalid_utf8_is_protocol_error", _ => ExpectProtocolViolation(
            "invalid UTF-8",
            (conn, _) => conn.WriteRawAsync(ScriptedConnection.Frame(new byte[] { 0x7b, 0xff, 0xfe, 0x7d }))));
        yield return Case("framing_invalid_json_is_protocol_error", _ => ExpectProtocolViolation(
            "invalid JSON", (conn, _) => conn.SendFrameAsync("not-json")));
        yield return Case("framing_batch_array_is_protocol_error", _ => ExpectProtocolViolation(
            "batch array", (conn, _) => conn.SendFrameAsync("[{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}]")));
        yield return Case("framing_scalar_json_is_protocol_error", _ => ExpectProtocolViolation(
            "scalar JSON", (conn, _) => conn.SendFrameAsync("42")));
        yield return Case("framing_wrong_jsonrpc_version_is_protocol_error", _ => ExpectProtocolViolation(
            "wrong jsonrpc",
            (conn, req) => conn.SendFrameAsync($"{{\"jsonrpc\":\"1.0\",\"id\":{req.Id},\"result\":{{}}}}")));
        yield return Case("framing_response_with_both_result_and_error_is_protocol_error", _ => ExpectProtocolViolation(
            "result+error",
            (conn, req) => conn.SendFrameAsync(
                $"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"result\":{{}},\"error\":{{\"code\":-32603,\"message\":\"x\"}}}}")));
        yield return Case("framing_response_without_result_or_error_is_protocol_error", _ => ExpectProtocolViolation(
            "neither result nor error",
            (conn, req) => conn.SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id}}}")));
        yield return Case("framing_response_with_method_is_protocol_error", _ => ExpectProtocolViolation(
            "response with method",
            (conn, req) => conn.SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"method\":\"x\",\"result\":{{}}}}")));
        yield return Case("framing_unknown_response_id_is_protocol_error", _ => ExpectProtocolViolation(
            "unknown response id", (conn, req) => conn.SendResultAsync(req.Id + 1000, "{}")));
        yield return Case("framing_wrong_id_type_is_protocol_error", _ => ExpectProtocolViolation(
            "string id",
            (conn, req) => conn.SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"id\":\"{req.Id}\",\"result\":{{}}}}")));
        yield return Case("framing_null_id_is_protocol_error", _ => ExpectProtocolViolation(
            "null id", (conn, _) => conn.SendFrameAsync("{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{}}")));
        yield return Case("framing_fractional_id_is_protocol_error", _ => ExpectProtocolViolation(
            "fractional id", (conn, _) => conn.SendFrameAsync("{\"jsonrpc\":\"2.0\",\"id\":1.5,\"result\":{}}")));
        yield return Case("framing_non_object_result_is_protocol_error", async _ =>
        {
            await ExpectProtocolViolation("string result",
                (conn, req) => conn.SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"result\":\"ok\"}}")).ConfigureAwait(false);
            await ExpectProtocolViolation("array result",
                (conn, req) => conn.SendFrameAsync($"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"result\":[]}}")).ConfigureAwait(false);
        });
        yield return Case("framing_bad_error_shape_is_protocol_error", async _ =>
        {
            await ExpectProtocolViolation("error code not integer",
                (conn, req) => conn.SendFrameAsync(
                    $"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"error\":{{\"code\":\"-32004\",\"message\":\"x\"}}}}")).ConfigureAwait(false);
            await ExpectProtocolViolation("error message empty",
                (conn, req) => conn.SendFrameAsync(
                    $"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"error\":{{\"code\":-32004,\"message\":\"\"}}}}")).ConfigureAwait(false);
            await ExpectProtocolViolation("error message missing",
                (conn, req) => conn.SendFrameAsync(
                    $"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"error\":{{\"code\":-32004}}}}")).ConfigureAwait(false);
            await ExpectProtocolViolation("error not object",
                (conn, req) => conn.SendFrameAsync(
                    $"{{\"jsonrpc\":\"2.0\",\"id\":{req.Id},\"error\":\"boom\"}}")).ConfigureAwait(false);
        });
        yield return Case("framing_notification_non_object_params_is_protocol_error", _ => ExpectProtocolViolation(
            "notification params array",
            (conn, _) => conn.SendFrameAsync("{\"jsonrpc\":\"2.0\",\"method\":\"events.item\",\"params\":[]}")));
        yield return Case("handshake_major_mismatch_is_protocol_error", HandshakeMajorMismatch);
        yield return Case("handshake_bad_capabilities_is_protocol_error", HandshakeBadCapabilities);
        yield return Case("handshake_error_response_surfaces_rpc_exception", HandshakeErrorResponse);
        yield return Case("rpc_error_preserves_code_message_data", RpcErrorPreservesCodeMessageData);
        yield return Case("clean_eof_at_frame_boundary_fails_pending_with_closed", CleanEofFailsPendingWithClosed);
        yield return Case("request_oversize_params_rejected_locally_connection_survives", OversizeRequestRejectedLocally);
        yield return Case("dispose_fails_pending_and_is_idempotent", DisposeFailsPendingAndIsIdempotent);
    }

    // ---------------------------------------------------------------- helpers

    private static async Task ExpectProtocolViolation(
        string name,
        Func<ScriptedConnection, ScriptedRequest, Task> writeViolation,
        bool expectClientClose = true)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            await conn.HandshakeAsync().ConfigureAwait(false);
            var request = await conn.ReadRequestAsync().ConfigureAwait(false)
                ?? throw new TestFailure($"{name}: client did not send a request after the handshake");
            if (request.Method != "machine.list")
            {
                throw new TestFailure($"{name}: unexpected method {request.Method}");
            }

            await writeViolation(conn, request).ConfigureAwait(false);
            if (expectClientClose)
            {
                await conn.WaitForClientCloseAsync(3000).ConfigureAwait(false);
            }
        });

        await using var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);

        Exception? observed = null;
        try
        {
            await client.CallAsync("machine.list").ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            observed = ex;
        }

        if (observed is not ChrixProtocolException)
        {
            throw new TestFailure($"{name}: expected ChrixProtocolException for the pending call, got {Assert.Describe(observed)}");
        }

        Exception? second = null;
        try
        {
            await client.CallAsync("machine.list").ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            second = ex;
        }

        if (second is not ChrixProtocolException)
        {
            throw new TestFailure($"{name}: later calls must fail with ChrixProtocolException, got {Assert.Describe(second)}");
        }

        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        if (server.HandlerError is not null)
        {
            throw new TestFailure($"{name}: scripted server failed: {Assert.Describe(server.HandlerError)}");
        }

        if (expectClientClose && !server.ClientClosed)
        {
            throw new TestFailure($"{name}: client did not close the control connection after the violation");
        }
    }

    private static async Task ExpectHandshakeFailure(
        string name,
        Func<ScriptedConnection, ScriptedRequest, Task> respond,
        Func<Exception, bool> predicate,
        string expected)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            var request = await conn.ReadRequestAsync().ConfigureAwait(false)
                ?? throw new TestFailure($"{name}: client did not send initialize");
            if (request.Method != "initialize")
            {
                throw new TestFailure($"{name}: first request must be initialize, got {request.Method}");
            }

            await respond(conn, request).ConfigureAwait(false);
            await conn.WaitForClientCloseAsync(3000).ConfigureAwait(false);
        });

        Exception? observed = null;
        try
        {
            await using var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            observed = ex;
        }

        if (observed is null || !predicate(observed))
        {
            throw new TestFailure($"{name}: expected {expected}, got {Assert.Describe(observed)}");
        }

        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        if (server.HandlerError is not null)
        {
            throw new TestFailure($"{name}: scripted server failed: {Assert.Describe(server.HandlerError)}");
        }

        if (!server.ClientClosed)
        {
            throw new TestFailure($"{name}: client did not close the control connection after the failed handshake");
        }
    }

    // ---------------------------------------------------------------- cases

    private static async Task SplitAndCoalescedFrames(TestContext ctx)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            await conn.HandshakeAsync().ConfigureAwait(false);
            var first = await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing first request");
            var second = await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing second request");

            var frame1 = ScriptedConnection.Frame(
                Encoding.UTF8.GetBytes($"{{\"jsonrpc\":\"2.0\",\"id\":{first.Id},\"result\":{{\"which\":\"first\"}}}}"));
            await conn.WriteRawAsync(frame1.AsMemory(0, 2)).ConfigureAwait(false);
            await Task.Delay(25).ConfigureAwait(false);
            await conn.WriteRawAsync(frame1.AsMemory(2, 3)).ConfigureAwait(false);
            await Task.Delay(25).ConfigureAwait(false);
            await conn.WriteRawAsync(frame1.AsMemory(5, 7)).ConfigureAwait(false);
            await Task.Delay(25).ConfigureAwait(false);
            await conn.WriteRawAsync(frame1.AsMemory(12)).ConfigureAwait(false);

            var frame2 = ScriptedConnection.Frame(
                Encoding.UTF8.GetBytes($"{{\"jsonrpc\":\"2.0\",\"id\":{second.Id},\"result\":{{\"which\":\"second\"}}}}"));
            var note = ScriptedConnection.Frame(
                Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"method\":\"events.item\",\"params\":{\"subscriptionId\":\"sub\",\"item\":{\"kind\":\"x\"}}}"));
            var combined = new byte[frame2.Length + note.Length];
            frame2.CopyTo(combined, 0);
            note.CopyTo(combined, frame2.Length);
            await conn.WriteRawAsync(combined).ConfigureAwait(false);
        });

        await using var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);
        var received = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Notification += (method, parameters) =>
        {
            if (method == "events.item")
            {
                received.TrySetResult(parameters);
            }
        };

        var first = client.CallAsync("machine.list");
        var second = client.CallAsync("machine.list");
        var results = await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        var which = results.Select(r => r.GetProperty("which").GetString()).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.True(which.SequenceEqual(new[] { "first", "second" }), $"both responses must complete, got [{string.Join(",", which)}]");

        var noteParams = await received.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.Equal("sub", noteParams.GetProperty("subscriptionId").GetString(), "notification params delivered");

        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.True(server.HandlerError is null, $"scripted server failed: {Assert.Describe(server.HandlerError)}");
    }

    private static async Task OutOfOrderResponsesWithNotification(TestContext ctx)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            await conn.HandshakeAsync().ConfigureAwait(false);
            var requests = new List<ScriptedRequest>();
            for (int i = 0; i < 3; i++)
            {
                requests.Add(await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing request"));
            }

            await conn.SendNotificationAsync("events.item", "{\"subscriptionId\":\"s1\",\"item\":{\"kind\":\"machine.created\"}}").ConfigureAwait(false);
            foreach (var request in requests.AsEnumerable().Reverse())
            {
                var tag = request.Parameters.GetProperty("tag").GetString();
                await conn.SendResultAsync(request.Id, $"{{\"tag\":\"{tag}\"}}").ConfigureAwait(false);
            }
        });

        await using var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);
        var tags = new[] { "alpha", "beta", "gamma" };
        var received = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Notification += (method, parameters) =>
        {
            if (method == "events.item")
            {
                received.TrySetResult(parameters);
            }
        };

        var calls = tags.Select(tag => client.CallAsync("test.echo", new { tag })).ToArray();
        var results = await Task.WhenAll(calls).WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        for (int i = 0; i < tags.Length; i++)
        {
            Assert.Equal(tags[i], results[i].GetProperty("tag").GetString(),
                $"the response for call '{tags[i]}' must be matched by id regardless of arrival order");
        }

        var note = await received.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.Equal("s1", note.GetProperty("subscriptionId").GetString(), "interleaved notification delivered");
        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.True(server.HandlerError is null, $"scripted server failed: {Assert.Describe(server.HandlerError)}");
    }

    private static async Task HandshakeMajorMismatch(TestContext ctx)
    {
        await ExpectHandshakeFailure(
            "major 2",
            (conn, req) => conn.SendResultAsync(req.Id, "{\"major\":2,\"capabilities\":[]}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
        await ExpectHandshakeFailure(
            "major string",
            (conn, req) => conn.SendResultAsync(req.Id, "{\"major\":\"1\",\"capabilities\":[]}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
        await ExpectHandshakeFailure(
            "wrong jsonrpc",
            (conn, req) => conn.SendFrameAsync($"{{\"jsonrpc\":\"1.0\",\"id\":{req.Id},\"result\":{{\"major\":1,\"capabilities\":[]}}}}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
        await ExpectHandshakeFailure(
            "id mismatch",
            (conn, req) => conn.SendResultAsync(req.Id + 7, "{\"major\":1,\"capabilities\":[]}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
    }

    private static async Task HandshakeBadCapabilities(TestContext ctx)
    {
        await ExpectHandshakeFailure(
            "capabilities missing",
            (conn, req) => conn.SendResultAsync(req.Id, "{\"major\":1}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
        await ExpectHandshakeFailure(
            "capabilities duplicate",
            (conn, req) => conn.SendResultAsync(req.Id, "{\"major\":1,\"capabilities\":[\"a\",\"a\"]}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
        await ExpectHandshakeFailure(
            "capabilities non-string",
            (conn, req) => conn.SendResultAsync(req.Id, "{\"major\":1,\"capabilities\":[1]}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
        await ExpectHandshakeFailure(
            "capabilities not array",
            (conn, req) => conn.SendResultAsync(req.Id, "{\"major\":1,\"capabilities\":{}}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
        await ExpectHandshakeFailure(
            "capability empty string",
            (conn, req) => conn.SendResultAsync(req.Id, "{\"major\":1,\"capabilities\":[\"\"]}"),
            ex => ex is ChrixProtocolException,
            "ChrixProtocolException").ConfigureAwait(false);
    }

    private static async Task HandshakeErrorResponse(TestContext ctx)
    {
        await ExpectHandshakeFailure(
            "version mismatch error",
            (conn, req) => conn.SendErrorAsync(req.Id, -32002, "Unsupported protocol major"),
            ex => ex is ChrixRpcException rpc && rpc.Code == -32002,
            "ChrixRpcException(-32002)").ConfigureAwait(false);
    }

    private static async Task RpcErrorPreservesCodeMessageData(TestContext ctx)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            await conn.HandshakeAsync().ConfigureAwait(false);
            var first = await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing first request");
            await conn.SendErrorAsync(first.Id, -32004, "machine not found", "{\"detail\":\"no-such\"}").ConfigureAwait(false);
            var second = await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing second request");
            await conn.SendResultAsync(second.Id, "{\"ok\":true}").ConfigureAwait(false);
        });

        await using var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);
        var error = await Assert.ThrowsAsync<ChrixRpcException>(
            () => client.CallAsync("machine.get", new { name = "x" }),
            "error response").ConfigureAwait(false);
        Assert.Equal(-32004, error.Code, "error.code preserved");
        Assert.Equal("machine not found", error.Message, "error.message preserved");
        Assert.True(error.ErrorData is { } data && data.GetProperty("detail").GetString() == "no-such", "error.data preserved");

        var ok = await client.CallAsync("machine.list").ConfigureAwait(false);
        Assert.True(ok.GetProperty("ok").GetBoolean(), "the connection stays usable after an RPC error");
        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.True(server.HandlerError is null, $"scripted server failed: {Assert.Describe(server.HandlerError)}");
    }

    private static async Task CleanEofFailsPendingWithClosed(TestContext ctx)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            await conn.HandshakeAsync().ConfigureAwait(false);
            _ = await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing request");
            conn.CloseServerSide();
        });

        await using var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);
        await Assert.ThrowsAsync<ChrixConnectionClosedException>(
            () => client.CallAsync("machine.list"),
            "clean EOF at a frame boundary must fail the pending call with connection closed").ConfigureAwait(false);
        await Assert.ThrowsAsync<ChrixConnectionClosedException>(
            () => client.CallAsync("machine.list"),
            "later calls fail with connection closed after peer EOF").ConfigureAwait(false);
        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.True(server.HandlerError is null, $"scripted server failed: {Assert.Describe(server.HandlerError)}");
    }

    private static async Task OversizeRequestRejectedLocally(TestContext ctx)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            await conn.HandshakeAsync().ConfigureAwait(false);
            // Only the small request may reach the server: the oversize one is rejected locally,
            // and if it were sent the server's frame reader would flag the length violation.
            var request = await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing request");
            var tag = request.Parameters.GetProperty("tag").GetString();
            await conn.SendResultAsync(request.Id, $"{{\"tag\":\"{tag}\"}}").ConfigureAwait(false);
        });

        await using var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);
        var blob = new string('x', 300_000);
        await Assert.ThrowsAsync<ArgumentException>(
            () => client.CallAsync("test.echo", new { tag = "huge", blob }),
            "a request larger than maxFrameBytes must be rejected locally").ConfigureAwait(false);

        var ok = await client.CallAsync("test.echo", new { tag = "small" }).ConfigureAwait(false);
        Assert.Equal("small", ok.GetProperty("tag").GetString(), "the connection stays usable after a locally rejected oversize request");
        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.True(server.HandlerError is null, $"scripted server failed: {Assert.Describe(server.HandlerError)}");
    }

    private static async Task DisposeFailsPendingAndIsIdempotent(TestContext ctx)
    {
        await using var server = new ScriptedServer(async conn =>
        {
            await conn.HandshakeAsync().ConfigureAwait(false);
            _ = await conn.ReadRequestAsync().ConfigureAwait(false) ?? throw new TestFailure("missing request");
            await conn.WaitForClientCloseAsync(3000).ConfigureAwait(false);
        });

        var client = await MachineClient.ConnectAsync(server.Pipe).ConfigureAwait(false);
        var pending = client.CallAsync("machine.list");
        await Task.Delay(50).ConfigureAwait(false);
        await client.DisposeAsync().ConfigureAwait(false);
        await Assert.ThrowsAsync<ChrixConnectionClosedException>(() => pending, "a pending call fails with connection closed on dispose").ConfigureAwait(false);
        await client.DisposeAsync().ConfigureAwait(false);
        await Assert.ThrowsAsync<ChrixConnectionClosedException>(
            () => client.CallAsync("machine.list"),
            "calls after dispose fail with connection closed").ConfigureAwait(false);
        await server.Completion.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.True(server.HandlerError is null, $"scripted server failed: {Assert.Describe(server.HandlerError)}");
        Assert.True(server.ClientClosed, "dispose must close the control pipe");
    }
}
