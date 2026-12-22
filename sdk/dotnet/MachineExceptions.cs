// SPDX-License-Identifier: GPL-2.0-or-later
using System.Text.Json;

namespace Chrix.Sdk;

/// <summary>
/// A JSON-RPC error response returned by the Chrix Machine API v1 (the <c>error</c> member
/// of the response envelope). Branch on <see cref="Code"/>, show <see cref="Message"/> to
/// humans and treat <see cref="ErrorData"/> as optional structured context (never credentials
/// or raw guest output).
/// </summary>
public sealed class ChrixRpcException : Exception
{
    public ChrixRpcException(int code, string message, JsonElement? errorData = null, Exception? innerException = null)
        : base(message, innerException)
    {
        Code = code;
        ErrorData = errorData;
    }

    /// <summary>JSON-RPC error code, for example -32003 unsupported, -32004 not found, -32005 conflict.</summary>
    public int Code { get; }

    /// <summary>Optional structured error data supplied by the server.</summary>
    public JsonElement? ErrorData { get; }
}

/// <summary>
/// The peer (or the local encoder) violated the Machine API v1 wire contract: bad framing,
/// invalid UTF-8/JSON, an illegal envelope, an unmatched response id or a malformed handshake.
/// When the peer is at fault the client closes the control connection and fails pending calls.
/// </summary>
public sealed class ChrixProtocolException : Exception
{
    public ChrixProtocolException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}

/// <summary>
/// The control connection is closed (peer EOF, transport failure, protocol abort or client
/// dispose). Calls that were pending fail with this exception, and so do later calls.
/// </summary>
public sealed class ChrixConnectionClosedException : IOException
{
    public ChrixConnectionClosedException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}
