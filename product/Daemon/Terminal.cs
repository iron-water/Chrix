// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.Product;

internal static class Terminal
{
    internal static Task<object> Handle(RpcCall call) => call.Method switch
    {
        "pty.open" => Execution.Begin(call, spawn: true, terminal: true),
        "pty.resize" => Execution.Resize(call),
        "pty.close" => Execution.Close(call),
        _ => throw new RpcFault(-32601, "unknown execution method")
    };

    // GuestTerminal's existing agent opcode can launch only the built-in interactive shell
    // and cannot half-close input or pass argv. Machine API PTYs use the same Linux devpts
    // subsystem, but the per-execution guest relay owns the master and the child after exec.
    // Like GuestTerminal, the default shell uses the guest's mio account if present. Explicit
    // programs keep line discipline/signals, but disable echo and output CR insertion so bytes
    // are not duplicated by both the PTY and the guest program.
    internal const string GuestSource = """
        import fcntl, os, pwd, struct, subprocess, termios

        class PtyDevice:
            def __init__(self, cols, rows, explicit):
                self.master, self.slave = os.openpty()
                self.eof = None
                try:
                    self.resize(cols, rows)
                    if explicit:
                        attrs = termios.tcgetattr(self.slave)
                        attrs[1] &= ~termios.ONLCR
                        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
                        termios.tcsetattr(self.slave, termios.TCSANOW, attrs)
                except BaseException:
                    self.close()
                    raise

            def resize(self, cols, rows):
                if not 1 <= cols <= 65535 or not 1 <= rows <= 65535:
                    raise OSError(22, 'bad guest terminal size')
                fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack('<HHHH', rows, cols, 0, 0))

            def start(self, argv, cwd):
                try:
                    user = pwd.getpwnam('mio')
                except KeyError:
                    user = None
                home = user.pw_dir if user else '/root'
                env = dict(os.environ, HOME=home, TERM='xterm-256color', COLORTERM='truecolor')
                if user:
                    env.update(USER=user.pw_name, LOGNAME=user.pw_name)
                if argv is None:
                    shell = '/bin/bash' if os.path.exists('/bin/bash') else '/bin/sh'
                    argv = [shell, '-i']

                def child():
                    os.setsid()
                    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
                    if user:
                        os.fchown(0, user.pw_uid, user.pw_gid)
                        os.fchmod(0, 0o620)
                        os.initgroups(user.pw_name, user.pw_gid)
                        os.setgid(user.pw_gid)
                        os.setuid(user.pw_uid)
                    os.chdir(cwd or home)

                try:
                    return subprocess.Popen(argv, stdin=self.slave, stdout=self.slave, stderr=self.slave,
                        preexec_fn=child, env=env)
                finally:
                    os.close(self.slave)
                    self.slave = None

            def send_eof(self):
                # A PTY cannot half-close. Canonical VEOF completes both a preceding partial
                # line and the next empty read. Never insert a literal control byte in raw mode.
                try:
                    if self.eof is None:
                        attrs = termios.tcgetattr(self.master)
                        key = attrs[6][termios.VEOF]
                        if not attrs[3] & termios.ICANON or key == b'\0':
                            return True
                        self.eof = key * 2
                    if self.eof:
                        self.eof = self.eof[os.write(self.master, self.eof):]
                    return not self.eof
                except BlockingIOError:
                    return False
                except OSError as ex:
                    if ex.errno == 5: # EIO: slave has gone away
                        return True
                    raise

            def close_master(self):
                if self.master is not None:
                    os.close(self.master)
                    self.master = None

            def close(self):
                self.close_master()
                if self.slave is not None:
                    os.close(self.slave)
                    self.slave = None
        """;
}
