"""Fixed-target HTTP/WebSocket routing; no user-supplied upstreams or shared data cache."""
import asyncio
import base64
from contextlib import asynccontextmanager
import hmac
from importlib.util import find_spec
import re
import os
from pathlib import Path
from urllib.parse import urlsplit
import httpx2 as httpx
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, Response, StreamingResponse, RedirectResponse
from starlette.requests import ClientDisconnect
from starlette.staticfiles import StaticFiles
from starlette.routing import Route, WebSocketRoute
from starlette.middleware.trustedhost import TrustedHostMiddleware
from websockets.asyncio.client import connect

MODULES={'telecom':8631,'network':8632,'devsecops':8633}
HOP={b'connection',b'keep-alive',b'proxy-authenticate',b'proxy-authorization',b'te',b'trailer',b'transfer-encoding',b'upgrade',b'host',b'authorization'}
MAX_BODY=1025*1024*1024
# All three environments pin the same Streamlit version. Share only its hashed
# bundled assets; uploads, application pages and reports always remain no-store.
BUNDLE=Path(find_spec('streamlit').origin).parent/'static'
STATIC=StaticFiles(directory=BUNDLE)
IMMUTABLE='public, max-age=31536000, immutable'

def shared_asset(path):
    return bool(re.fullmatch(r'static/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+\.[A-Za-z0-9_-]{8,}\.(?:js|css|woff2?|ttf|svg|png|webp|jpg)',path) and (BUNDLE/path).is_file())

async def asset(request):
    if not authorized(request.headers):return denial()
    path=request.path_params['path']
    candidate=(BUNDLE/path).resolve()
    if not path.startswith('static/') or '..' in path.split('/') or not candidate.is_relative_to((BUNDLE/'static').resolve()) or not candidate.is_file():return Response('Unknown asset',404)
    response=await STATIC.get_response(path,request.scope)
    response.headers['Cache-Control']=(IMMUTABLE if shared_asset(path) else 'no-cache') if response.status_code in (200,304) else 'no-store'
    return response


def authorized(headers):
    if os.getenv('SUITE_HOSTED')!='1' or os.getenv('SUITE_PUBLIC_ACCESS')=='1':return True
    user,password=os.getenv('SUITE_AUTH_USER',''),os.getenv('SUITE_AUTH_PASSWORD','')
    if not user or len(password)<20:return False
    expected='Basic '+base64.b64encode((user+':'+password).encode()).decode()
    return hmac.compare_digest(headers.get('authorization','').encode(),expected.encode())

def safe_headers(raw):
    nominated=set()
    for key,value in raw:
        if key.lower()==b'connection':nominated.update(x.strip().lower() for x in value.split(b','))
    return [(k,v) for k,v in raw if k.lower() not in HOP|nominated and not k.lower().startswith(b'x-forwarded-') and k.lower()!=b'forwarded']

def denial():return Response('Authentication required',401,headers={'WWW-Authenticate':'Basic realm="Incedo suite"'})

async def home(request):
    if not authorized(request.headers):return denial()
    page=(Path(__file__).parent/'home.html').read_text().replace('data-hosted="false"','data-hosted="'+str(os.getenv('SUITE_HOSTED')=='1').lower()+'"')
    return HTMLResponse(page,headers={'X-Suite-Revision':os.getenv('RENDER_GIT_COMMIT','local'),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'same-origin','Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"})

async def health(request):return Response('ok') if authorized(request.headers) else denial()

async def proxy(request):
    if not authorized(request.headers):return denial()
    module=request.path_params['module']
    if module not in MODULES:return Response('Unknown application',404)
    path=request.path_params['path']
    if request.method in ('GET','HEAD') and shared_asset(path):
        return RedirectResponse('/_suite/assets/'+path,status_code=308,headers={'Cache-Control':IMMUTABLE})
    try:size=int(request.headers.get('content-length','0'))
    except ValueError:return Response('Invalid content length',400)
    maximum=65*1024*1024 if os.getenv('SUITE_HOSTED')=='1' else MAX_BODY
    if size<0 or size>maximum:return Response('Upload exceeds gateway limit',413)
    manager=request.app.state.hosted
    if manager and not await manager.ensure(module,activate=request.url.path=='/'+module+'/'):
        return Response('This hosted workspace is inactive or unavailable. Open it from Home; only one module can run at a time.',503)
    consumed=0
    async def body():
        nonlocal consumed
        async for chunk in request.stream():
            consumed+=len(chunk)
            if consumed>maximum:raise ValueError('Upload limit')
            yield chunk
    url=f'http://127.0.0.1:{MODULES[module]}'+request.url.path
    if request.url.query:url+='?'+request.url.query
    try:
        outgoing=request.app.state.client.build_request(request.method,url,headers=safe_headers(request.headers.raw)+([(b'x-forwarded-proto',b'https')] if os.getenv('SUITE_HOSTED')=='1' else []),content=body())
        upstream=await request.app.state.client.send(outgoing,stream=True)
    except ClientDisconnect:return Response(status_code=499)
    except (httpx.HTTPError,ValueError):return Response('Application unavailable. Check the suite terminal; completed files are preserved.',503)
    async def stream():
        try:
            async for chunk in upstream.aiter_raw():yield chunk
        finally:await upstream.aclose()
    response=StreamingResponse(stream(),status_code=upstream.status_code)
    response.raw_headers=[(k,v) for k,v in safe_headers(upstream.headers.raw) if k.lower()!=b'cache-control']+[(b'cache-control',b'no-store')]
    return response

async def socket(websocket):
    module=websocket.path_params['module']
    origin=websocket.headers.get('origin','')
    expected=os.getenv('SUITE_PUBLIC_ORIGIN','').rstrip('/') or ('http://'+websocket.headers.get('host',''))
    if module not in MODULES or not authorized(websocket.headers) or origin!=expected:
        await websocket.close(code=1008);return
    if websocket.app.state.hosted and not await websocket.app.state.hosted.ensure(module):
        await websocket.close(code=1013);return
    url=f'ws://127.0.0.1:{MODULES[module]}'+websocket.url.path
    if websocket.url.query:url+='?'+websocket.url.query
    protocols=websocket.scope.get('subprotocols',[])
    headers=[(k.decode(),v.decode()) for k,v in safe_headers(websocket.headers.raw) if not k.lower().startswith(b'sec-websocket-') and k.lower()!=b'origin']
    try:
        async with connect(url,subprotocols=protocols or None,origin=origin,additional_headers=headers,max_size=MAX_BODY,open_timeout=30,ping_timeout=120,compression=None,proxy=None) as upstream:
            await websocket.accept(subprotocol=upstream.subprotocol)
            async def inbound():
                while True:
                    message=await websocket.receive()
                    if message['type']=='websocket.disconnect':break
                    await upstream.send(message.get('bytes') if message.get('bytes') is not None else message['text'])
            async def outbound():
                async for message in upstream:
                    if isinstance(message,bytes):await websocket.send_bytes(message)
                    else:await websocket.send_text(message)
            tasks=[asyncio.create_task(inbound()),asyncio.create_task(outbound())]
            try:
                done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
                for task in done:task.result()
            finally:
                for task in tasks:task.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
    except Exception:
        try:await websocket.close(code=1011)
        except RuntimeError:pass

@asynccontextmanager
async def lifespan(app):
    async with httpx.AsyncClient(timeout=httpx.Timeout(120,connect=5),follow_redirects=False,trust_env=False,limits=httpx.Limits(max_connections=24)) as client:
        app.state.client=client
        from suite.hosted import HostedModules
        app.state.hosted=HostedModules(client) if os.getenv('SUITE_HOSTED')=='1' else None
        try:yield
        finally:
            if app.state.hosted:await app.state.hosted.stop()

app=Starlette(lifespan=lifespan,routes=[Route('/_suite/assets/{path:path}',asset),Route('/',home),Route('/health',health),Route('/{module}/{path:path}',proxy,methods=['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS']),WebSocketRoute('/{module}/{path:path}',socket)])

app.add_middleware(TrustedHostMiddleware,allowed_hosts=['127.0.0.1','localhost',urlsplit(os.getenv('SUITE_PUBLIC_ORIGIN','')).hostname or 'localhost'])
