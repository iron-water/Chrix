// SPDX-License-Identifier: GPL-2.0-or-later
// JSON-lines bridge used by tests/task-sdk/live/run.py to drive the real Node
// task SDK (sdk/js/chrix-tasks.mjs) one call at a time.
//
// stdin/stdout protocol (one JSON object per line):
//   {"id":"c1","op":"call","method":"task.run","params":{...},"token":"...","home":"...","cli":["dotnet","..."],"timeoutMs":60000}
//     -> {"id":"c1","ok":true,"result":{...}} | {"id":"c1","ok":false,"error":{"kind":"rpc","code":"...","message":"..."}}
//   {"id":"s1","op":"start", ...same fields...}
//     -> {"id":"s1","ok":true,"started":true}
//     -> later {"event":"done","id":"s1","ok":true,"result":{...}} | {"event":"done","id":"s1","ok":false,"error":{...}}
//   {"id":"s1","op":"cancel"} -> {"id":"s1","ok":true,"cancelRequested":true}
//   {"id":"quit","op":"quit"} -> {"id":"quit","ok":true,"bye":true} then exit 0
//
// The bridge never prints tokens; it only forwards them to the SDK as the
// explicit token option (which places them in the child environment only).

import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const sdkArg = process.argv[2];
if (!sdkArg) {
  process.stderr.write('usage: node node_driver.mjs <path/to/sdk/js/chrix-tasks.mjs>\n');
  process.exit(64);
}

const sdk = await import(pathToFileURL(path.resolve(sdkArg)).href);
const {
  TaskClient,
  TaskRpcError,
  TaskProtocolError,
  TaskTimeoutError,
  TaskTransportError,
  TaskCancelledError,
} = sdk;

const controllers = new Map();

function mapError(error) {
  if (error instanceof TaskRpcError) {
    return { kind: 'rpc', code: error.code, message: error.message, method: error.method ?? null };
  }
  if (error instanceof TaskCancelledError) {
    return { kind: 'cancelled', message: error.message };
  }
  if (error instanceof TaskTimeoutError) {
    return { kind: 'timeout', message: error.message };
  }
  if (error instanceof TaskProtocolError) {
    return { kind: 'protocol', message: error.message };
  }
  if (error instanceof TaskTransportError) {
    return { kind: 'transport', message: error.message, exitCode: error.exitCode ?? null };
  }
  if (error instanceof TypeError || error instanceof RangeError) {
    return { kind: 'invalid', message: error.message };
  }
  return { kind: 'error', message: String((error && error.message) || error) };
}

function makeClient(cmd) {
  return new TaskClient(cmd.cli, {
    token: cmd.token ?? null,
    home: cmd.home ?? null,
    timeoutMs: cmd.timeoutMs ?? 60000,
  });
}

function writeLine(obj, callback) {
  process.stdout.write(JSON.stringify(obj) + '\n', callback);
}

function reply(id, result) {
  writeLine({ id, ...result });
}

async function handleCall(cmd) {
  const id = cmd.id;
  try {
    const client = makeClient(cmd);
    const result = await client.call(cmd.method, cmd.params ?? {});
    reply(id, { ok: true, result });
  } catch (error) {
    reply(id, { ok: false, error: mapError(error) });
  }
}

function handleStart(cmd) {
  const id = cmd.id;
  const controller = new AbortController();
  controllers.set(id, controller);
  reply(id, { ok: true, started: true });
  let client;
  try {
    client = makeClient(cmd);
  } catch (error) {
    controllers.delete(id);
    writeLine({ event: 'done', id, ok: false, error: mapError(error) });
    return;
  }
  client.call(cmd.method, cmd.params ?? {}, { signal: controller.signal }).then(
    result => {
      controllers.delete(id);
      writeLine({ event: 'done', id, ok: true, result });
    },
    error => {
      controllers.delete(id);
      writeLine({ event: 'done', id, ok: false, error: mapError(error) });
    },
  );
}

function handleCancel(cmd) {
  const id = cmd.id;
  const controller = controllers.get(id);
  if (controller) controller.abort();
  reply(id, { ok: true, cancelRequested: Boolean(controller) });
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', line => {
  const text = line.trim();
  if (!text) return;
  let cmd;
  try {
    cmd = JSON.parse(text);
  } catch (error) {
    writeLine({ id: null, ok: false, error: { kind: 'driver', message: 'invalid JSON command' } });
    return;
  }
  switch (cmd.op) {
    case 'call':
      void handleCall(cmd);
      break;
    case 'start':
      handleStart(cmd);
      break;
    case 'cancel':
      handleCancel(cmd);
      break;
    case 'quit':
      writeLine({ id: cmd.id ?? 'quit', ok: true, bye: true }, () => process.exit(0));
      break;
    default:
      reply(cmd.id ?? null, { ok: false, error: { kind: 'driver', message: `unknown op: ${cmd.op}` } });
      break;
  }
});

rl.on('close', () => {
  // stdin EOF: let in-flight promises settle, then exit naturally.
  if (controllers.size === 0) process.exit(0);
});

process.on('unhandledRejection', error => {
  process.stderr.write(`node_driver: unhandled rejection: ${error && error.message ? error.message : error}\n`);
});
