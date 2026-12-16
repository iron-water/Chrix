"""Optional, explicit WinHTTP HTTP(S) proxy/PAC resolution for ONE URL in ONE running Chrix env.
Reads the current user's proxy configuration; never changes it, carries host credentials, runs WPAD
discovery implicitly, or falls back to a direct connection if a configured policy cannot resolve.
"""
import argparse,ctypes as C,ctypes.wintypes as W,ipaddress,shlex,subprocess,sys,threading,urllib.parse
from pathlib import Path
R=Path(__file__).resolve().parents[1]
class IE(C.Structure):_fields_=[('detect',W.BOOL),('pac',C.c_void_p),('proxy',C.c_void_p),('bypass',C.c_void_p)]
class Auto(C.Structure):_fields_=[('flags',W.DWORD),('detect',W.DWORD),('url',W.LPCWSTR),('reserved',C.c_void_p),('dwReserved',W.DWORD),('autoLogon',W.BOOL)]
class ProxyEntry(C.Structure):_fields_=[('useProxy',W.BOOL),('bypass',W.BOOL),('scheme',W.DWORD),('proxy',W.LPWSTR),('port',W.WORD)]
class ProxyResult(C.Structure):_fields_=[('count',W.DWORD),('entries',C.POINTER(ProxyEntry))]
class AsyncResult(C.Structure):_fields_=[('result',C.c_size_t),('error',W.DWORD)]
STATUS_CB=C.WINFUNCTYPE(None,W.HANDLE,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD)
WINHTTP_FLAG_ASYNC=0x10000000
CB_COMPLETE=0x01000000
CB_ERROR=0x00200000
def lib():
    h=C.WinDLL('winhttp',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    def define(module,name,args,ret):f=getattr(module,name);f.argtypes=args;f.restype=ret
    define(h,'WinHttpGetIEProxyConfigForCurrentUser',[C.POINTER(IE)],W.BOOL)
    define(h,'WinHttpOpen',[W.LPCWSTR,W.DWORD,W.LPCWSTR,W.LPCWSTR,W.DWORD],W.HANDLE)
    define(h,'WinHttpCreateProxyResolver',[W.HANDLE,C.POINTER(W.HANDLE)],W.DWORD)
    define(h,'WinHttpGetProxyForUrlEx',[W.HANDLE,W.LPCWSTR,C.POINTER(Auto),C.c_void_p],W.DWORD)
    define(h,'WinHttpGetProxyResult',[W.HANDLE,C.POINTER(ProxyResult)],W.DWORD)
    define(h,'WinHttpFreeProxyResult',[C.POINTER(ProxyResult)],None)
    define(h,'WinHttpSetStatusCallback',[W.HANDLE,C.c_void_p,W.DWORD,C.c_void_p],C.c_void_p)
    define(h,'WinHttpCloseHandle',[W.HANDLE],W.BOOL)
    define(h,'WinHttpSetTimeouts',[W.HANDLE,C.c_int,C.c_int,C.c_int,C.c_int],W.BOOL)
    define(k,'GlobalFree',[C.c_void_p],C.c_void_p)
    return h,k
def consume(k,p):
    if not p:return ''
    try:return C.wstring_at(p)
    finally:k.GlobalFree(p)
def url(s):
    u=urllib.parse.urlsplit(s)
    if len(s)>2048 or u.scheme not in ('http','https') or not u.hostname or u.port==0 or u.username is not None or u.password is not None or any(ord(c)<33 or ord(c)==127 or c=='\\' for c in s):raise ValueError('require a credential-free HTTP(S) URL')
    return u
def normalize_endpoint(addr):
    if not addr or any(c.isspace() for c in addr):raise ValueError('unsupported proxy list; direct fallback refused')
    p=url(addr if '://' in addr else 'http://'+addr)
    if p.path not in ('','/') or p.query or p.fragment or p.scheme!='http':raise ValueError('only an ordinary HTTP CONNECT-capable proxy endpoint is supported')
    name=p.hostname
    try:local=ipaddress.ip_address(name).is_loopback
    except ValueError:local=name.lower()=='localhost'
    if local:name='host.chrix.internal'
    elif ':' in name:raise ValueError('IPv6 proxy is not supported by this guest network')
    return f'http://{name}:{p.port or 80}'
def endpoint(spec,scheme):
    by_scheme={};unkeyed=[]
    for raw in spec.split(';'):
        item=raw.strip()
        if not item:continue
        if '=' in item:
            proto,addr=item.split('=',1)
            k=proto.strip().lower()
            if not k or k in by_scheme:raise ValueError('unsupported proxy list; direct fallback refused')
            by_scheme[k]=addr.strip()
        else:
            unkeyed.append(item)
    if len(unkeyed)>1 or (unkeyed and by_scheme):raise ValueError('unsupported proxy list; direct fallback refused')
    addr=by_scheme.get(scheme) if by_scheme else (unkeyed[0] if unkeyed else None)
    return normalize_endpoint(addr)
def resolve(target,explicit=None):
    targetUrl=url(target);h,k=lib();pac=explicit
    if pac is None:
        conf=IE()
        if not h.WinHttpGetIEProxyConfigForCurrentUser(C.byref(conf)):raise OSError(C.get_last_error(),'cannot read user proxy policy')
        pac,proxy,bypass=[consume(k,x) for x in (conf.pac,conf.proxy,conf.bypass)]
        if not pac:
            if conf.detect:raise ValueError('WPAD discovery not enabled by this adapter; provide a permitted PAC URL')
            if proxy and bypass:raise ValueError('static bypass rules require per-domain policy support; no direct fallback')
            return endpoint(proxy,targetUrl.scheme) if proxy else 'DIRECT'
    url(pac);session=h.WinHttpOpen('Chrix explicit proxy/1',1,None,None,WINHTTP_FLAG_ASYNC)
    if not session:raise OSError(C.get_last_error(),'WinHTTP session')
    res_h=W.HANDLE()
    done=threading.Event();state=[0,0]
    @STATUS_CB
    def on_status(handle,ctx,status,info,infolen):
        if status==CB_COMPLETE:
            state[0]=CB_COMPLETE;state[1]=0;done.set()
        elif status==CB_ERROR:
            err=C.cast(info,C.POINTER(AsyncResult)).contents.error if (info and infolen>=C.sizeof(AsyncResult)) else 0
            state[0]=CB_ERROR;state[1]=int(err);done.set()
    cb_ptr=C.cast(on_status,C.c_void_p)
    try:
        if not h.WinHttpSetTimeouts(session,4000,4000,4000,4000):raise OSError(C.get_last_error(),'WinHTTP timeouts')
        if h.WinHttpSetStatusCallback(session,cb_ptr,CB_COMPLETE|CB_ERROR,None)==C.c_void_p(-1).value:
            raise OSError(C.get_last_error(),'WinHTTP callback')
        rc=h.WinHttpCreateProxyResolver(session,C.byref(res_h))
        if rc!=0:raise OSError(rc,'PAC resolver unavailable: no direct fallback')
        opt=Auto(2,0,pac,None,0,False)
        rc=h.WinHttpGetProxyForUrlEx(res_h,target,C.byref(opt),None)
        if rc!=997:raise OSError(rc,'PAC unavailable: no direct fallback')
        if not done.wait(8.0):raise OSError(12002,'PAC unavailable: no direct fallback')
        if state[0]!=CB_COMPLETE:raise OSError(state[1],'PAC unavailable: no direct fallback')
        pr=ProxyResult()
        rc=h.WinHttpGetProxyResult(res_h,C.byref(pr))
        if rc!=0:raise OSError(rc,'PAC unavailable: no direct fallback')
        try:
            if pr.count==0:raise ValueError('invalid or unsupported PAC result: no direct fallback')
            if pr.count!=1:raise ValueError('ambiguous or multi-hop PAC result: no direct fallback')
            e=pr.entries[0]
            if not e.useProxy and e.bypass and not e.proxy:return 'DIRECT'
            if not e.useProxy:raise ValueError('ambiguous PAC result: no direct fallback')
            if e.scheme!=1:raise ValueError('only an ordinary HTTP CONNECT-capable proxy endpoint is supported')
            if not e.proxy or e.port==0:raise ValueError('invalid PAC proxy endpoint: no direct fallback')
            return normalize_endpoint(f'http://{e.proxy}:{e.port}')
        finally:
            h.WinHttpFreeProxyResult(C.byref(pr))
    finally:
        if res_h.value:h.WinHttpCloseHandle(res_h)
        h.WinHttpSetStatusCallback(session,None,0,None)
        h.WinHttpCloseHandle(session)
GUEST="""import http.client,sys,urllib.parse
target,proxy,cafile=sys.argv[1:]
u=urllib.parse.urlsplit(target)
direct=proxy=='DIRECT'
p=u if direct else urllib.parse.urlsplit(proxy)
path=urllib.parse.urlunsplit(('', '', u.path or '/', u.query, ''))
if u.scheme=='https':
    import ssl
    ctx=ssl.create_default_context(cafile=cafile or None)
    conn=http.client.HTTPSConnection(p.hostname,p.port or (443 if direct else 80),timeout=10,context=ctx)
    if not direct:
        conn.set_tunnel(u.hostname,u.port or 443)
else:
    conn=http.client.HTTPConnection(p.hostname,p.port or 80,timeout=10)
    if not direct:
        path=urllib.parse.urlunsplit((u.scheme,u.netloc,u.path or '/',u.query,''))
try:
    conn.request('GET',path,headers={'Host':u.netloc})
    with conn.getresponse() as res:
        if not 200<=res.status<300:sys.exit('GET refused: HTTP '+str(res.status))
        data=res.read(65537)
        if len(data)>65536:sys.exit('response exceeds 64 KiB')
finally:
    conn.close()
sys.stdout.buffer.write(data)
"""
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=['resolve','get']);a.add_argument('url');a.add_argument('--pac');a.add_argument('--environment');a.add_argument('--bin',type=Path,default=R/'.work/chrix-v1-dev')
    a.add_argument('--guest-ca-file',help='trust this absolute guest PEM CA file for this HTTPS GET only (default: guest trust store)')
    p=a.parse_args();u=url(p.url)
    if p.action=='get' and not p.environment:a.error('get requires --environment NAME')
    if p.guest_ca_file is not None and (p.action!='get' or u.scheme!='https' or not p.guest_ca_file.startswith('/')):a.error('--guest-ca-file requires an HTTPS GET and an absolute guest path')
    proxy=resolve(p.url,p.pac)
    if p.action=='resolve':print(proxy);return 0
    # Exactly one route/request. HTTPSConnection authenticates the tunnel target, not the proxy.
    cmd='exec '+shlex.join(['python3','-I','-S','-c',GUEST,p.url,proxy,p.guest_ca_file or ''])
    if len(cmd.encode('utf-8'))>4096:raise ValueError('request exceeds guest command length limit')
    return subprocess.run([p.bin.resolve()/'chrix.exe','exec',p.environment,cmd,'--timeout','120']).returncode
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,OSError) as e:sys.exit('chrix proxy: '+str(e))
