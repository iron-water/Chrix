#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run one disposable in-guest service and wait for the selected HTTP body before exec."""
import base64
import hashlib
import http.client
import json
import os
import signal
import subprocess
import sys
import time


def report(state, body=b'', status=0):
    value = dict(state=state, httpStatus=status, size=len(body),
                 digest=hashlib.sha256(body).hexdigest() if status else None,
                 preview=base64.b64encode(body[:1024]).decode('ascii') if state == 'ready' else '')
    os.write(100, b'CHRIX_SERVICE=' + json.dumps(value, separators=(',', ':')).encode() + b'\n')
    os.close(100)


def main():
    os.set_inheritable(100, False)
    with open('/task/service.json', encoding='utf8') as file:
        config = json.load(file)
    try:
        service = subprocess.Popen(config['argv'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
    except OSError:
        report('startFailed')
        return 125
    try:
        deadline = time.monotonic() + config['readySeconds']
        last, status = b'', 0
        while time.monotonic() < deadline:
            if service.poll() is not None:
                report('exited', last, status)
                return 125
            conn = http.client.HTTPConnection('127.0.0.1',config['port'],timeout=.5)
            try:
                conn.request('GET', config['path'], headers={'Connection':'close'})
                reply = conn.getresponse()
                data = reply.read(65537)
                if len(data) > 65536:
                    report('responseLimit')
                    return 125
                last, status = data, reply.status
                if status == 200 and hashlib.sha256(last).hexdigest() == config['expectedSha256'] and service.poll() is None:
                    report('ready', last, status)
                    try:
                        check = subprocess.Popen(sys.argv[1:], close_fds=True)
                    except OSError:
                        return 127
                    while check.poll() is None:
                        if service.poll() is not None:
                            check.kill()
                            check.wait()
                            return 125
                        time.sleep(.025)
                    return check.returncode if check.returncode >= 0 else 128 - check.returncode
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
            time.sleep(.1)
        report('versionMismatch' if status == 200 else 'notReady', last, status)
        return 125
    finally:
        try:
            os.killpg(service.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        service.wait()


if __name__ == '__main__':
    raise SystemExit(main())
